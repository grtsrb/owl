package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"owl/internal/snapshot"
)

type Config struct {
	ServerURL string
	Token     string
	Interval  time.Duration
	// Timeout bounds one collect+push cycle.
	Timeout time.Duration
	// AllowInsecureHTTP permits http:// server URLs (local development only).
	AllowInsecureHTTP bool
}

// Validate checks the config. Plain http:// is refused unless AllowInsecureHTTP is set, so a
// token is never sent in cleartext by accident.
func (c Config) Validate() error {
	if c.ServerURL == "" || c.Token == "" {
		return errors.New("server URL (OWL_SERVER_URL) and token (OWL_TOKEN) are required")
	}
	u, err := url.Parse(c.ServerURL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid server URL %q", c.ServerURL)
	}
	switch u.Scheme { // url.Parse lowercases the scheme, so "HTTP://" can't slip through
	case "https":
	case "http":
		if !c.AllowInsecureHTTP {
			return errors.New("refusing to send the token over plain http; use https or set OWL_ALLOW_INSECURE_HTTP=true (local dev only)")
		}
	default:
		return fmt.Errorf("unsupported server URL scheme %q", u.Scheme)
	}
	if c.Timeout <= 0 {
		return errors.New("timeout must be positive")
	}
	return nil
}

// NewHTTPClient returns the client the agent pushes with. It never follows redirects: the ingest
// endpoint doesn't redirect, and following one could resend the bearer token to another URL
// (e.g. downgraded to http).
func NewHTTPClient() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	// Drop idle connections well before the server does (Owl's closes them after 60 s — its ReadTimeout —
	// which is exactly the agent's minimum gap between pushes): reusing one the server is closing fails
	// the push with EOF (Go doesn't retry a POST), seen live with the package follow-up push.
	t.IdleConnTimeout = 30 * time.Second
	return &http.Client{
		Transport: t,
		Timeout:   30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// Source collects a snapshot: a Kubernetes cluster (Collector) or a Docker host (DockerCollector).
type Source interface {
	Collect(ctx context.Context) (*snapshot.Snapshot, error)
}

// PackageWatcher is a Source that reports installed packages: the server's reply says which ones
// (milestone 17).
type PackageWatcher interface {
	SetWatched(names []string) bool
}

// Watcher is a Source that can signal changes; the agent then pushes right after them and the regular
// push becomes a heartbeat.
type Watcher interface {
	Watch(ctx context.Context, log func(msg string, args ...any)) <-chan struct{}
}

// Pushes on changes: after Quiet without further changes, at most MaxWait after the first one, and never
// closer than MinGap to the previous push (a crash-looping container costs one push a minute).
const (
	eventQuiet   = 10 * time.Second
	eventMaxWait = time.Minute
	eventMinGap  = time.Minute
)

type Agent struct {
	Source  Source
	Version string
	Config  Config
	HTTP    *http.Client
	Log     *slog.Logger
	// now and the event timings are replaceable in tests.
	now                          func() time.Time
	quiet, maxWait, minGap       time.Duration
	retryAfterCap, retryAfterMin time.Duration
	noJitter                     bool
}

func (a *Agent) clock() time.Time {
	if a.now != nil {
		return a.now()
	}
	return time.Now()
}

func (a *Agent) timings() (quiet, maxWait, minGap time.Duration) {
	if a.quiet == 0 {
		return eventQuiet, eventMaxWait, eventMinGap
	}
	return a.quiet, a.maxWait, a.minGap
}

// Run pushes every Interval until ctx is cancelled — and, if the source is a Watcher, soon after each
// change. Failures are logged and retried on the next tick; a short jitter spreads agents so they don't
// all hit the server at once.
func (a *Agent) Run(ctx context.Context) error {
	if err := a.Config.Validate(); err != nil {
		return err
	}
	if a.Config.Interval < time.Minute {
		return fmt.Errorf("interval %s is too short (minimum 1m)", a.Config.Interval)
	}
	var changes <-chan struct{}
	if w, ok := a.Source.(Watcher); ok {
		changes = w.Watch(ctx, func(msg string, args ...any) { a.Log.Warn(msg, args...) })
	}
	jitter := time.Duration(rand.Int64N(int64(30 * time.Second)))
	if a.noJitter {
		jitter = 0
	}
	a.Log.Info("agent started", "server", a.Config.ServerURL, "interval", a.Config.Interval,
		"firstRunIn", jitter.Round(time.Second), "pushOnChanges", changes != nil)
	quiet, maxWait, minGap := a.timings()

	start := a.clock()
	heartbeat := start.Add(jitter) // the next regular push
	var lastPush, firstChange, lastChange time.Time
	timer := time.NewTimer(jitter)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-changes:
			now := a.clock()
			if firstChange.IsZero() {
				firstChange = now
			}
			lastChange = now
		case <-timer.C:
		}
		now := a.clock()
		due := heartbeat
		if !firstChange.IsZero() {
			ev := minTime(lastChange.Add(quiet), firstChange.Add(maxWait))
			if !lastPush.IsZero() {
				ev = maxTime(ev, lastPush.Add(minGap))
			}
			due = minTime(due, ev)
		}
		if now.Before(due) {
			resetTimer(timer, due.Sub(now))
			continue
		}
		if err := a.runCycle(ctx); err != nil {
			a.Log.Error("cycle failed", "err", err)
		}
		lastPush = a.clock()
		firstChange, lastChange = time.Time{}, time.Time{}
		heartbeat = lastPush.Add(a.Config.Interval)
		resetTimer(timer, a.Config.Interval)
	}
}

func resetTimer(t *time.Timer, d time.Duration) {
	if !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
	t.Reset(d)
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// RunOnce validates the config, then collects and pushes a single snapshot.
func (a *Agent) RunOnce(ctx context.Context) error {
	if err := a.Config.Validate(); err != nil {
		return err
	}
	return a.runCycle(ctx)
}

func (a *Agent) runCycle(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, a.Config.Timeout)
	defer cancel()
	start := time.Now()
	snap, err := a.Source.Collect(ctx)
	if err != nil {
		return fmt.Errorf("collect: %w", err)
	}
	if err := a.push(ctx, snap); err != nil {
		return err
	}
	a.Log.Info("snapshot pushed", "workloads", len(snap.Workloads), "nodes", len(snap.Cluster.Nodes),
		"events", snap.Events, "took", time.Since(start).Round(time.Millisecond))
	return nil
}

// push sends the snapshot, retrying transient failures (network errors, 5xx, 429) with backoff.
func (a *Agent) push(ctx context.Context, snap *snapshot.Snapshot) error {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if err := json.NewEncoder(zw).Encode(snap); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	body := buf.Bytes()
	url := strings.TrimRight(a.Config.ServerURL, "/") + snapshot.IngestPath

	backoff := 2 * time.Second
	for attempt := 1; ; attempt++ {
		retry, after, err := a.pushOnce(ctx, url, body)
		if err == nil {
			return nil
		}
		if !retry || attempt == 4 {
			return fmt.Errorf("push (attempt %d): %w", attempt, err)
		}
		wait := max(backoff, after) // the server's Retry-After (429), if longer
		a.Log.Warn("push failed, retrying", "attempt", attempt, "in", wait, "err", err)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
		backoff *= 2
	}
}

// maxReply bounds the server's answer the agent reads: room for the largest watched list it accepts
// (maxWatched names of up to 128 characters, quoted, comma-separated) plus the rest of the reply.
const maxReply = maxWatched*(128+3) + 16<<10

// maxErrorText: how much of a refusal's body goes into an error (a proxy's HTML error page can be large).
const maxErrorText = 1024

// applyReply hands the watched-package list of an accepted push to the source. A reply without one (an
// older server) changes nothing.
func (a *Agent) applyReply(raw []byte) {
	pw, ok := a.Source.(PackageWatcher)
	if !ok {
		return
	}
	var r snapshot.IngestReply
	if err := json.Unmarshal(raw, &r); err != nil {
		if len(raw) > 0 {
			a.Log.Warn("can't read the server's reply; keeping the watched packages", "err", err.Error())
		}
		return
	}
	if r.WatchPackages == nil {
		return // an older server
	}
	if pw.SetWatched(*r.WatchPackages) {
		a.Log.Info("watched packages updated", "count", len(*r.WatchPackages))
	}
}

// retryAfter reads a 429's Retry-After in seconds, capped (a server can't park the agent for long).
func (a *Agent) retryAfter(h string) time.Duration {
	capd := a.retryAfterCap
	if capd == 0 {
		capd = 2 * time.Minute
	}
	n, err := strconv.Atoi(strings.TrimSpace(h))
	if err != nil || n <= 0 {
		return 0
	}
	d := time.Duration(n) * time.Second
	if a.retryAfterMin != 0 { // tests: scale seconds down
		d = time.Duration(n) * a.retryAfterMin
	}
	return min(d, capd)
}

func (a *Agent) pushOnce(ctx context.Context, url string, body []byte) (retry bool, after time.Duration, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return false, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+a.Config.Token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("User-Agent", "service-owl-agent/"+a.Version)
	resp, err := a.HTTP.Do(req)
	if err != nil {
		return true, 0, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxReply))
	msg := raw
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(raw, &e) == nil && e.Error != "" {
		msg = []byte(e.Error) // the server's JSON error: log the sentence, not escaped JSON
	}
	if len(msg) > maxErrorText {
		msg = append(msg[:maxErrorText:maxErrorText], "…"...)
	}
	switch {
	case resp.StatusCode < 300:
		if len(raw) == maxReply {
			a.Log.Warn("the server's reply is larger than the agent reads; the watched-package list is ignored", "limit", maxReply)
		}
		a.applyReply(raw)
		return false, 0, nil
	case resp.StatusCode == http.StatusTooManyRequests:
		return true, a.retryAfter(resp.Header.Get("Retry-After")), fmt.Errorf("server returned %s: %s", resp.Status, strings.TrimSpace(string(msg)))
	case resp.StatusCode >= 500:
		return true, 0, fmt.Errorf("server returned %s: %s", resp.Status, strings.TrimSpace(string(msg)))
	default: // 401/403/400/409: retrying won't help — a bad/revoked token, schema mismatch, another engine
		return false, 0, fmt.Errorf("server rejected snapshot: %s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
}
