package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"owl/internal/snapshot"
)

// Docker API versions the host agent speaks: at least MinDockerAPI (Docker 20.10), at most MaxDockerAPI
// (the newest one tested; a newer engine is asked for this one). Only fields that exist in all of them
// are read.
const (
	MinDockerAPI = "1.41"
	MaxDockerAPI = "1.57"
)

// Compose labels. Only project and service leave the host; oneoff is read to skip `compose run`
// containers. Every other label stays on the host (they often hold secrets).
const (
	labelProject = "com.docker.compose.project"
	labelService = "com.docker.compose.service"
	labelOneOff  = "com.docker.compose.oneoff"
)

// DockerCollector builds a host snapshot from the Docker API, reached only through the socket proxy
// (DOCKER_HOST=tcp://socket-proxy:2375): GET /version, /info, /containers/json, /images/json and
// /events — nothing else. No Docker SDK: it would pull ~100 packages into the slim agent.
type DockerCollector struct {
	// BaseURL is the proxy, e.g. http://socket-proxy:2375 (from DOCKER_HOST, see DockerBaseURL).
	BaseURL string
	Version string
	// HTTP is for the short requests; the event stream uses its own client without a timeout.
	HTTP *http.Client
	// DpkgDir is the host's /var/lib/dpkg, mounted read-only (milestone 17; "" = packages off).
	DpkgDir string
	// Log receives warnings that don't fail a push (an unreadable package database). Optional.
	Log *slog.Logger

	api     atomic.Value  // negotiated "1.NN", set by Collect
	live    atomic.Bool   // the event stream is connected
	refresh time.Duration // tests: streamRefresh

	pkgMu    sync.Mutex
	watched  map[string]bool // package names the server asked for (SetWatched)
	notify   func()          // Watch's signal: SetWatched pushes again when the list changes
	dpkgPoll time.Duration   // tests: dpkgPoll
}

// DockerBaseURL turns DOCKER_HOST into the proxy's base URL. Only tcp:// (the proxy) is accepted: the
// agent never talks to the Docker socket itself.
func DockerBaseURL(dockerHost string) (string, error) {
	if dockerHost == "" {
		return "", errors.New("DOCKER_HOST is not set (expected tcp://socket-proxy:2375 — the agent only talks to the socket proxy)")
	}
	u, err := url.Parse(dockerHost)
	if err != nil || u.Scheme != "tcp" || u.Host == "" || (u.Path != "" && u.Path != "/") || u.User != nil {
		return "", fmt.Errorf("DOCKER_HOST %q: expected tcp://<socket proxy>:<port> (the agent never uses the Docker socket directly)", dockerHost)
	}
	return "http://" + u.Host, nil
}

type dockerVersion struct {
	Version       string `json:"Version"`
	APIVersion    string `json:"ApiVersion"`
	MinAPIVersion string `json:"MinAPIVersion"`
	Platform      struct {
		Name string `json:"Name"`
	} `json:"Platform"`
}

type dockerInfo struct {
	ID              string `json:"ID"`
	OperatingSystem string `json:"OperatingSystem"`
	OSVersion       string `json:"OSVersion"`
	OSType          string `json:"OSType"`
	KernelVersion   string `json:"KernelVersion"`
	Architecture    string `json:"Architecture"`
	ServerVersion   string `json:"ServerVersion"`
}

type dockerContainer struct {
	ID      string            `json:"Id"`
	Names   []string          `json:"Names"`
	Image   string            `json:"Image"`
	ImageID string            `json:"ImageID"`
	Created int64             `json:"Created"`
	State   string            `json:"State"`
	Status  string            `json:"Status"`
	Labels  map[string]string `json:"Labels"`
}

type dockerImage struct {
	ID          string   `json:"Id"`
	RepoDigests []string `json:"RepoDigests"`
}

// NewDockerHTTPClient is for the socket proxy: never through an HTTP proxy from the environment (a host's
// .env may set HTTP_PROXY for the push to Owl; the proxy can't reach the internal socket-proxy name).
func NewDockerHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			ResponseHeaderTimeout: 20 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (d *DockerCollector) get(ctx context.Context, path string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.BaseURL+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "owl-agent/"+d.Version)
	resp, err := d.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusMethodNotAllowed {
			return fmt.Errorf("GET %s: the socket proxy refused it (%s) — check its allowlist in the Compose file", pathOnly(path), resp.Status)
		}
		return fmt.Errorf("GET %s: %s: %s", pathOnly(path), resp.Status, strings.TrimSpace(string(msg)))
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(v)
}

func pathOnly(p string) string { p, _, _ = strings.Cut(p, "?"); return p }

// negotiate picks the API version: the engine's, capped at MaxDockerAPI; refuses engines below MinDockerAPI.
func negotiate(v dockerVersion) (string, error) {
	engine := v.APIVersion
	if engine == "" {
		return "", errors.New("the Docker engine didn't report its API version")
	}
	if apiLess(engine, MinDockerAPI) {
		return "", fmt.Errorf("Docker %s (API %s) is too old: the agent needs API %s (Docker 20.10) or newer", v.Version, engine, MinDockerAPI)
	}
	if apiLess(MaxDockerAPI, engine) {
		if v.MinAPIVersion != "" && apiLess(MaxDockerAPI, v.MinAPIVersion) {
			return "", fmt.Errorf("Docker %s no longer speaks API %s: this agent is too old for it, upgrade the agent", v.Version, MaxDockerAPI)
		}
		return MaxDockerAPI, nil
	}
	return engine, nil
}

// apiLess compares "1.41"-style versions numerically.
func apiLess(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			return x < y
		}
	}
	return false
}

func (d *DockerCollector) Collect(ctx context.Context) (*snapshot.Snapshot, error) {
	var ver dockerVersion
	if err := d.get(ctx, "/version", &ver); err != nil {
		return nil, err
	}
	api, err := negotiate(ver)
	if err != nil {
		return nil, err
	}
	d.api.Store(api)
	p := "/v" + api
	var info dockerInfo
	if err := d.get(ctx, p+"/info", &info); err != nil {
		return nil, err
	}
	if info.ID == "" {
		return nil, errors.New("the Docker engine didn't report its ID (/info)")
	}
	var containers []dockerContainer
	if err := d.get(ctx, p+"/containers/json?all=1", &containers); err != nil {
		return nil, err
	}
	var images []dockerImage
	if err := d.get(ctx, p+"/images/json", &images); err != nil {
		return nil, err
	}
	engine := ver.Version
	if engine == "" {
		engine = info.ServerVersion
	}
	db, pkgs, pending, err := d.packages()
	if err != nil {
		// The containers still count. The packages are unknown this time — not gone: pending keeps the host's
		// last ones (an empty report would resolve its Critical packages and alert again next push).
		db, pkgs, pending = "dpkg", nil, true
		if d.Log != nil {
			d.Log.Warn("can't read the package database", "dir", d.DpkgDir, "err", err.Error())
		}
	}
	var watched []string
	if db == "dpkg" && !pending {
		watched = d.watchedNames()
	}
	return &snapshot.Snapshot{
		SchemaVersion: snapshot.SchemaVersion,
		AgentVersion:  d.Version,
		CollectedAt:   time.Now().UTC(),
		Host: &snapshot.Host{EngineVersion: engine, EnginePlatform: ver.Platform.Name, APIVersion: ver.APIVersion,
			OperatingSystem: info.OperatingSystem, OSVersion: info.OSVersion, OSType: info.OSType,
			KernelVersion: info.KernelVersion, Architecture: info.Architecture, EngineID: info.ID,
			PackageDB: db, Packages: pkgs, PackagesPending: pending, Watched: watched},
		Workloads: dockerWorkloads(containers, images),
		Events:    d.live.Load(),
	}, nil
}

// dockerWorkloads groups containers into workloads: a Compose service (namespace = project) or a container
// without Compose. Running and paused containers are what the workload "wants" (DesiredReplicas); a
// stopped or created one counts like a Deployment scaled to 0 — listed, not running.
func dockerWorkloads(containers []dockerContainer, images []dockerImage) []snapshot.Workload {
	digests := map[string][]string{}
	for _, im := range images {
		digests[im.ID] = im.RepoDigests
	}
	type key struct{ kind, ns, name string }
	groups := map[key][]dockerContainer{}
	var order []key
	for _, c := range containers {
		if strings.EqualFold(c.Labels[labelOneOff], "true") {
			continue // `docker compose run`: a one-off task, not part of what the host runs
		}
		k := key{kind: snapshot.KindContainer, name: containerName(c)}
		if p, s := c.Labels[labelProject], c.Labels[labelService]; p != "" && s != "" {
			k = key{kind: snapshot.KindCompose, ns: p, name: s}
		}
		if k.name == "" {
			continue
		}
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], c)
	}
	sort.Slice(order, func(i, j int) bool {
		a, b := order[i], order[j]
		if a.ns != b.ns {
			return a.ns < b.ns
		}
		if a.name != b.name {
			return a.name < b.name
		}
		return a.kind < b.kind
	})
	out := make([]snapshot.Workload, 0, len(order))
	for _, k := range order {
		cs := groups[k]
		// The newest container shows what the workload is meant to run now (a `compose up` replaces
		// containers one by one; older ones still running = rollout in progress).
		sort.SliceStable(cs, func(i, j int) bool { return cs[i].Created > cs[j].Created })
		w := snapshot.Workload{Kind: k.kind, Namespace: k.ns, Name: k.name,
			Containers: []snapshot.Container{{Name: k.name, Image: imageRef(cs[0], digests)}}}
		type rk struct{ image, id string }
		running := map[rk]*snapshot.RunningImage{}
		var rorder []rk
		for _, c := range cs {
			if c.State != "running" && c.State != "paused" && c.State != "restarting" {
				continue
			}
			w.DesiredReplicas++
			r := rk{imageRef(c, digests), digestRef(c, digests)}
			ri := running[r]
			if ri == nil {
				ri = &snapshot.RunningImage{Container: k.name, Image: r.image, ImageID: r.id}
				running[r] = ri
				rorder = append(rorder, r)
			}
			ri.Pods++
			if c.State == "running" && !strings.Contains(c.Status, "(unhealthy)") && !strings.Contains(c.Status, "(health: starting)") {
				ri.Ready++
			}
		}
		for _, r := range rorder {
			w.Running = append(w.Running, *running[r])
		}
		out = append(out, w)
	}
	return out
}

func containerName(c dockerContainer) string {
	for _, n := range c.Names {
		if n = strings.TrimPrefix(n, "/"); n != "" && !strings.Contains(n, "/") {
			return n
		}
	}
	return ""
}

// imageRef is the image a container was started from, as written in the Compose file or `docker run`.
// After the tag moved to a newer image (a pull without recreating), Docker shows the old image's ID
// instead; then the repository from the image's digest is used (the version is unknown then).
func imageRef(c dockerContainer, digests map[string][]string) string {
	if !strings.HasPrefix(c.Image, "sha256:") {
		return c.Image
	}
	if ds := digests[c.ImageID]; len(ds) > 0 {
		return ds[0]
	}
	return c.Image
}

// digestRef is the registry digest to scan ("repo@sha256:…"), from the image's RepoDigests — the entry for
// the container's own repository if there are several. "" = no registry digest (built on the host, with
// the classic image store).
func digestRef(c dockerContainer, digests map[string][]string) string {
	ds := digests[c.ImageID]
	if len(ds) == 0 {
		// No registry digest (built or loaded on the host, classic image store): the local image ID, like a
		// kubelet's for an image built on the node — the server lists it as not scannable, not in a registry.
		if strings.HasPrefix(c.ImageID, "sha256:") {
			return c.ImageID
		}
		return ""
	}
	want := repoOf(c.Image)
	for _, d := range ds {
		if repo, _, ok := strings.Cut(d, "@"); ok && repo == want {
			return d
		}
	}
	return ds[0]
}

// repoOf strips the tag and digest from an image reference ("nginx:1.27" → "nginx",
// "reg:5000/a/b:1@sha256:…" → "reg:5000/a/b").
func repoOf(ref string) string {
	ref, _, _ = strings.Cut(ref, "@")
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		ref = ref[:i]
	}
	return ref
}

// Watch follows the Docker event stream and signals on changes to containers and images (the channel
// has room for one signal; more are folded into it). It reconnects with backoff when the stream breaks
// and signals after each reconnect (something may have changed meanwhile). Live reports whether the
// stream is connected. It returns when ctx ends.
func (d *DockerCollector) Watch(ctx context.Context, log func(msg string, args ...any)) <-chan struct{} {
	ch := make(chan struct{}, 1)
	signal := func() {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	d.pkgMu.Lock()
	d.notify = signal
	d.pkgMu.Unlock()
	go d.watchPackages(ctx.Done(), signal)
	go func() {
		backoff := time.Second
		var since time.Time
		interrupted, flapping := false, false
		for ctx.Err() == nil {
			start := time.Now()
			connected, err := d.stream(ctx, since, interrupted && !flapping, signal)
			d.live.Store(false)
			if ctx.Err() != nil {
				return
			}
			// Only a stream that stayed up a while counts as recovered: one that closes right after connecting
			// (a proxy in a restart loop, an idle timeout) keeps backing off, and its reconnects don't signal —
			// otherwise every reconnect would be a push. The heartbeat still reports meanwhile.
			switch {
			case connected && time.Since(start) >= streamStable:
				backoff, flapping = time.Second, false
			case connected:
				flapping = true
			}
			// A planned refresh (err == nil) reconnects quietly; after an interruption the first connect
			// signals, since something may have changed while nobody was listening.
			interrupted = interrupted && !connected || err != nil
			if err != nil {
				log("event stream interrupted, polling until it reconnects", "err", err.Error(), "retryIn", backoff.String())
			}
			since = time.Now().Add(-time.Second) // replay what happened while reconnecting
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, 5*time.Minute)
		}
	}()
	return ch
}

// streamStable: how long a stream must stay connected before a break counts as a fresh interruption.
var streamStable = 30 * time.Second

// streamRefresh: the stream is reopened this often, so a connection that silently died (a proxy restart
// without a reset) is noticed; events in between are replayed with `since`.
const streamRefresh = 10 * time.Minute

var eventFilter = url.QueryEscape(`{"type":["container","image"],"event":["create","start","stop","die","destroy","rename","update","pause","unpause","tag","untag","delete"]}`)

// stream reads the event stream once. connected = the stream was opened.
func (d *DockerCollector) stream(ctx context.Context, since time.Time, signalOnConnect bool, signal func()) (connected bool, err error) {
	api, _ := d.api.Load().(string)
	if api == "" {
		var ver dockerVersion
		if err := d.get(ctx, "/version", &ver); err != nil {
			return false, err
		}
		if api, err = negotiate(ver); err != nil {
			return false, err
		}
		d.api.Store(api)
	}
	refresh := streamRefresh
	if d.refresh != 0 {
		refresh = d.refresh
	}
	sctx, cancel := context.WithTimeout(ctx, refresh)
	defer cancel()
	q := "?filters=" + eventFilter
	if !since.IsZero() {
		q += "&since=" + strconv.FormatInt(since.Unix(), 10)
	}
	req, err := http.NewRequestWithContext(sctx, http.MethodGet, d.BaseURL+"/v"+api+"/events"+q, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("User-Agent", "owl-agent/"+d.Version)
	resp, err := streamClient.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusForbidden {
			return false, errors.New("the socket proxy refused GET /events — allow it in the Compose file to get pushes on changes")
		}
		return false, fmt.Errorf("GET /events: %s", resp.Status)
	}
	d.live.Store(true)
	if signalOnConnect {
		signal() // reconnected after an interruption: the state may have changed meanwhile
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		if len(strings.TrimSpace(sc.Text())) > 0 {
			signal()
		}
	}
	if sctx.Err() != nil && ctx.Err() == nil {
		return true, nil // planned refresh
	}
	if err := sc.Err(); err != nil {
		return true, err
	}
	return true, errors.New("the event stream closed")
}

// streamClient has no overall timeout (the stream is long-lived) but bounds connecting and the headers.
var streamClient = &http.Client{
	Transport: &http.Transport{
		Proxy:                 nil, // never an HTTP proxy from the environment (see NewDockerHTTPClient)
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ResponseHeaderTimeout: 15 * time.Second,
		DisableCompression:    true,
	},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// Live: the event stream is connected (pushes follow changes).
func (d *DockerCollector) Live() bool { return d.live.Load() }
