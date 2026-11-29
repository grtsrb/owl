package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"owl/internal/snapshot"
)

// Shapes as Docker 29.10 (containerd image store) answered them through socket-proxy 1.13.2 (2026-11-29).
const (
	fakeVersion = `{"Platform":{"Name":"Docker Engine - Community"},"Version":"29.10.1","ApiVersion":"1.57","MinAPIVersion":"1.40","Os":"linux","Arch":"arm64"}`
	fakeInfo    = `{"ID":"83b54b42-0493-4025-a383-ca4aa03526af","OSType":"linux","OperatingSystem":"Ubuntu 24.04.1 LTS","OSVersion":"24.04",
		"KernelVersion":"6.8.0-49-generic","Architecture":"x86_64","ServerVersion":"29.10.1","HttpProxy":"http://user:xxxxx@proxy:3128"}`
	nginxIndex = "sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10"
	oldNginx   = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	localApp   = "sha256:ea0a040fde70f19e2aaef99ac0887459faedab236c909c8b07cb79a8ca5df857"
	redisIndex = "sha256:c8bb255c3559b3e458766db810a0000000000000000000000000000000000000"
)

func fakeContainers() string {
	return `[
 {"Id":"a1","Names":["/shop-web-1"],"Image":"nginx:1.27-alpine","ImageID":"` + nginxIndex + `","Created":200,"State":"running","Status":"Up 2 hours (healthy)",
  "Labels":{"com.docker.compose.project":"shop","com.docker.compose.service":"web","traefik.http.middlewares.auth.basicauth.users":"admin:$apr1$secret","maintainer":"NGINX"}},
 {"Id":"a2","Names":["/shop-web-2"],"Image":"sha256:` + oldNginx[7:] + `","ImageID":"` + oldNginx + `","Created":100,"State":"running","Status":"Up 3 days (unhealthy)",
  "Labels":{"com.docker.compose.project":"shop","com.docker.compose.service":"web"}},
 {"Id":"a3","Names":["/shop-migrate-run-1a2b"],"Image":"nginx:1.27-alpine","ImageID":"` + nginxIndex + `","Created":300,"State":"exited","Status":"Exited (0)",
  "Labels":{"com.docker.compose.project":"shop","com.docker.compose.service":"migrate","com.docker.compose.oneoff":"True"}},
 {"Id":"b1","Names":["/app"],"Image":"local-app:1.0","ImageID":"` + localApp + `","Created":50,"State":"running","Status":"Up 1 minute","Labels":{"org.opencontainers.image.version":"9.9"}},
 {"Id":"c1","Names":["/stopped"],"Image":"redis:7.2.4-alpine","ImageID":"` + redisIndex + `","Created":10,"State":"exited","Status":"Exited (137) 2 days ago","Labels":{}}
]`
}

func fakeImages() string {
	return `[
 {"Id":"` + nginxIndex + `","RepoTags":["nginx:1.27-alpine"],"RepoDigests":["mirror.example.com/library/nginx@` + nginxIndex + `","nginx@` + nginxIndex + `"]},
 {"Id":"` + oldNginx + `","RepoTags":[],"RepoDigests":["nginx@` + oldNginx + `"]},
 {"Id":"` + localApp + `","RepoTags":["local-app:1.0"],"RepoDigests":[]},
 {"Id":"` + redisIndex + `","RepoTags":["redis:7.2.4-alpine"],"RepoDigests":["redis@` + redisIndex + `"]},
 {"Id":"sha256:unused","RepoTags":["postgres:16"],"RepoDigests":["postgres@sha256:unused"]}
]`
}

// fakeDocker answers like the socket proxy: the allowlisted GETs, 403 for anything else.
func fakeDocker(t *testing.T, events http.HandlerFunc) (*httptest.Server, *[]string) {
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.Method+" "+r.URL.Path)
		mu.Unlock()
		if r.Method != http.MethodGet {
			http.Error(w, "forbidden", http.StatusMethodNotAllowed)
			return
		}
		switch r.URL.Path {
		case "/version":
			io.WriteString(w, fakeVersion)
		case "/v1.57/info":
			io.WriteString(w, fakeInfo)
		case "/v1.57/containers/json":
			if r.URL.Query().Get("all") != "1" {
				t.Errorf("containers without all=1: stopped containers would be missed")
			}
			io.WriteString(w, fakeContainers())
		case "/v1.57/images/json":
			io.WriteString(w, fakeImages())
		case "/v1.57/events":
			if events != nil {
				events(w, r)
				return
			}
			fallthrough
		default:
			http.Error(w, "forbidden", http.StatusForbidden)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &paths
}

func TestDockerCollect(t *testing.T) {
	srv, paths := fakeDocker(t, nil)
	d := &DockerCollector{BaseURL: srv.URL, Version: "test", HTTP: NewHTTPClient()}
	snap, err := d.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	h := snap.Host
	if h == nil || h.EngineVersion != "29.10.1" || h.EnginePlatform != "Docker Engine - Community" || h.OperatingSystem != "Ubuntu 24.04.1 LTS" ||
		h.EngineID != "83b54b42-0493-4025-a383-ca4aa03526af" || h.GoArch() != "amd64" || snap.Cluster.KubernetesVersion != "" {
		t.Errorf("host: %+v", h)
	}
	raw, _ := json.Marshal(snap)
	for _, leak := range []string{"basicauth", "apr1", "maintainer", "opencontainers", "oneoff", "proxy", "postgres"} {
		if strings.Contains(string(raw), leak) {
			t.Errorf("snapshot contains %q — only project/service labels and used images may leave the host:\n%s", leak, raw)
		}
	}
	got := map[string]snapshot.Workload{}
	for _, w := range snap.Workloads {
		got[w.Kind+"/"+w.Namespace+"/"+w.Name] = w
	}
	if len(got) != 3 {
		t.Fatalf("workloads (the compose run one-off must be skipped): %v", keys(got))
	}
	web := got["compose/shop/web"]
	if web.DesiredReplicas != 2 || web.Containers[0].Image != "nginx:1.27-alpine" || len(web.Running) != 2 {
		t.Fatalf("web: %+v", web)
	}
	// The newest container shows the intended image; the older one (tag moved since) is still running.
	if r := web.Running[0]; r.Image != "nginx:1.27-alpine" || r.ImageID != "nginx@"+nginxIndex || r.Pods != 1 || r.Ready != 1 {
		t.Errorf("running[0] (prefers the container's own repository among RepoDigests): %+v", r)
	}
	if r := web.Running[1]; r.Image != "nginx@"+oldNginx || r.ImageID != "nginx@"+oldNginx || r.Ready != 0 {
		t.Errorf("running[1] (unhealthy, image shown by ID): %+v", r)
	}
	app := got["container//app"]
	if app.DesiredReplicas != 1 || len(app.Running) != 1 || app.Running[0].ImageID != localApp {
		t.Errorf("app (built on the host, classic store: the local image ID, listed as not in a registry): %+v", app)
	}
	stopped := got["container//stopped"]
	if stopped.DesiredReplicas != 0 || len(stopped.Running) != 0 || stopped.Containers[0].Image != "redis:7.2.4-alpine" {
		t.Errorf("stopped container counts like scaled to 0: %+v", stopped)
	}
	for _, p := range *paths {
		if !strings.HasPrefix(p, "GET ") {
			t.Errorf("non-GET request: %s", p)
		}
	}
}

func keys[V any](m map[string]V) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestDockerNegotiate(t *testing.T) {
	for _, c := range []struct{ engine, min, want, err string }{
		{"1.57", "1.40", "1.57", ""},
		{"1.47", "1.24", "1.47", ""},
		{"1.41", "1.12", "1.41", ""},
		{"1.40", "1.12", "", "too old"},
		{"1.60", "1.44", MaxDockerAPI, ""},
		{"1.70", "1.60", "", "upgrade the agent"},
		{"", "", "", "didn't report"},
	} {
		got, err := negotiate(dockerVersion{Version: "x", APIVersion: c.engine, MinAPIVersion: c.min})
		if got != c.want || (c.err == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), c.err) {
			t.Errorf("negotiate(%s, min %s) = %q, %v; want %q, %q", c.engine, c.min, got, err, c.want, c.err)
		}
	}
}

func TestDockerBaseURL(t *testing.T) {
	if u, err := DockerBaseURL("tcp://socket-proxy:2375"); err != nil || u != "http://socket-proxy:2375" {
		t.Errorf("%q %v", u, err)
	}
	for _, bad := range []string{"", "unix:///var/run/docker.sock", "/var/run/docker.sock", "http://x:2375", "tcp://", "tcp://u:p@x:2375", "tcp://x:2375/path"} {
		if _, err := DockerBaseURL(bad); err == nil {
			t.Errorf("DOCKER_HOST %q accepted — the agent must only talk to the socket proxy", bad)
		}
	}
}

func TestDockerProxyRefusal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/version" {
			io.WriteString(w, fakeVersion)
			return
		}
		http.Error(w, "forbidden", http.StatusForbidden)
	}))
	defer srv.Close()
	_, err := (&DockerCollector{BaseURL: srv.URL, HTTP: NewHTTPClient()}).Collect(context.Background())
	if err == nil || !strings.Contains(err.Error(), "socket proxy refused") || !strings.Contains(err.Error(), "/v1.57/info") {
		t.Errorf("err = %v", err)
	}
}

// The event stream signals on each event, live is reported, and after the stream breaks the agent
// reconnects (with since=) and signals once — a planned refresh doesn't.
func TestDockerWatch(t *testing.T) {
	old := streamStable
	streamStable = 0 // the test's first stream lives only milliseconds
	t.Cleanup(func() { streamStable = old })
	var conns atomic.Int32
	release := make(chan struct{})
	srv, _ := fakeDocker(t, func(w http.ResponseWriter, r *http.Request) {
		n := conns.Add(1)
		if !strings.Contains(r.URL.Query().Get("filters"), `"container"`) {
			t.Errorf("events without the type filter: %s", r.URL.RawQuery)
		}
		if n > 1 && r.URL.Query().Get("since") == "" {
			t.Errorf("reconnect without since: events in the gap would be lost")
		}
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		if n == 1 {
			fmt.Fprintln(w, `{"Type":"container","Action":"start"}`)
			w.(http.Flusher).Flush()
			<-release // then the stream breaks
			return
		}
		<-r.Context().Done()
	})
	d := &DockerCollector{BaseURL: srv.URL, HTTP: NewHTTPClient()}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := d.Watch(ctx, func(string, ...any) {})
	expectSignal(t, ch, "event")
	if !d.Live() {
		t.Error("not live while the stream is connected")
	}
	if snap, _ := d.Collect(ctx); !snap.Events {
		t.Error("snapshot doesn't say events while live")
	}
	close(release)
	expectSignal(t, ch, "reconnect after a break")
	if conns.Load() < 2 {
		t.Errorf("connections: %d", conns.Load())
	}
}

// The stream is reopened regularly (a silently dead connection is noticed); that reconnect is quiet —
// otherwise every refresh would be a push.
func TestDockerWatchRefreshQuiet(t *testing.T) {
	var conns atomic.Int32
	srv, _ := fakeDocker(t, func(w http.ResponseWriter, r *http.Request) {
		conns.Add(1)
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	d := &DockerCollector{BaseURL: srv.URL, HTTP: NewHTTPClient(), refresh: 50 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := d.Watch(ctx, func(string, ...any) {})
	select {
	case <-ch:
		t.Fatal("a planned refresh signalled a change")
	case <-time.After(1500 * time.Millisecond):
	}
	if conns.Load() < 2 {
		t.Errorf("stream not refreshed: %d connections", conns.Load())
	}
}

// A stream that closes right after connecting (a proxy in a restart loop) backs off and doesn't signal on
// every reconnect — otherwise the host would push every minute while looking "live".
func TestDockerWatchFlapping(t *testing.T) {
	var conns atomic.Int32
	srv, _ := fakeDocker(t, func(w http.ResponseWriter, r *http.Request) {
		conns.Add(1)
		w.WriteHeader(http.StatusOK) // and close at once
	})
	d := &DockerCollector{BaseURL: srv.URL, HTTP: NewHTTPClient()}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := d.Watch(ctx, func(string, ...any) {})
	signals := 0
	deadline := time.After(4 * time.Second)
loop:
	for {
		select {
		case <-ch:
			signals++
		case <-deadline:
			break loop
		}
	}
	t.Logf("connections=%d signals=%d", conns.Load(), signals)
	// 1 s, 2 s backoff: at most 3 connections in 4 s; at most one signal (the first break after the first connect).
	if n := conns.Load(); n > 3 {
		t.Errorf("%d connections in 4s: no backoff", n)
	}
	if signals > 1 {
		t.Errorf("%d signals from a flapping stream", signals)
	}
}

// The Docker API client never goes through an HTTP proxy from the environment (HTTP_PROXY in a host's .env
// is for the push to Owl; the corporate proxy can't reach socket-proxy:2375).
func TestDockerClientNoProxy(t *testing.T) {
	for _, c := range []*http.Client{NewDockerHTTPClient(), streamClient} {
		tr, ok := c.Transport.(*http.Transport)
		if !ok || tr.Proxy != nil {
			t.Errorf("transport uses a proxy: %#v", c.Transport)
		}
	}
}

func TestDockerWatchRefused(t *testing.T) {
	srv, _ := fakeDocker(t, nil) // /events → 403
	d := &DockerCollector{BaseURL: srv.URL, HTTP: NewHTTPClient()}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	logged := make(chan string, 4)
	d.Watch(ctx, func(msg string, args ...any) { logged <- fmt.Sprint(msg, args) })
	select {
	case m := <-logged:
		if !strings.Contains(m, "refused GET /events") {
			t.Errorf("log: %s", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no log")
	}
	if d.Live() {
		t.Error("live without a stream")
	}
}

func expectSignal(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("no signal for %s", what)
	}
}

type fakeWatcher struct {
	ch      chan struct{}
	collect atomic.Int32
}

func (f *fakeWatcher) Collect(context.Context) (*snapshot.Snapshot, error) {
	f.collect.Add(1)
	return &snapshot.Snapshot{SchemaVersion: snapshot.SchemaVersion}, nil
}
func (f *fakeWatcher) Watch(context.Context, func(string, ...any)) <-chan struct{} { return f.ch }

// Pushes follow changes: a burst is one push, never closer than minGap; a steady stream of changes
// (crash loop) is about one push per minGap.
func TestPushOnChanges(t *testing.T) {
	var pushes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pushes.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()
	f := &fakeWatcher{ch: make(chan struct{}, 1)}
	a := newTestAgent(srv.URL)
	a.Source = f
	a.noJitter = true
	a.quiet, a.maxWait, a.minGap = 50*time.Millisecond, 200*time.Millisecond, 300*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = a.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	waitFor(t, func() bool { return pushes.Load() == 1 }, "first push")
	start := time.Now()
	for range 10 { // a burst (compose up of 10 containers)
		f.ch <- struct{}{}
		time.Sleep(5 * time.Millisecond)
	}
	waitFor(t, func() bool { return pushes.Load() == 2 }, "push after the burst")
	if el := time.Since(start); el < 250*time.Millisecond {
		t.Errorf("pushed %s after the previous push — minGap is 300ms", el)
	}
	time.Sleep(400 * time.Millisecond)
	if n := pushes.Load(); n != 2 {
		t.Errorf("a burst gave %d pushes, want 1", n-1)
	}

	// A crash loop: a change every 20ms for 1.2s → about 1.2s/300ms = 4 pushes, never one per change.
	before := pushes.Load()
	stop := time.After(1200 * time.Millisecond)
loop:
	for {
		select {
		case <-stop:
			break loop
		case <-time.After(20 * time.Millisecond):
			select {
			case f.ch <- struct{}{}:
			default:
			}
		}
	}
	if n := pushes.Load() - before; n < 2 || n > 5 {
		t.Errorf("crash loop: %d pushes in 1.2s, want ~4 (one per minGap)", n)
	}
}

func waitFor(t *testing.T, ok func() bool, what string) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestRetryAfter(t *testing.T) {
	a := &Agent{}
	for h, want := range map[string]time.Duration{"": 0, "x": 0, "-3": 0, "30": 30 * time.Second, "86400": 2 * time.Minute} {
		if got := a.retryAfter(h); got != want {
			t.Errorf("Retry-After %q = %s, want %s", h, got, want)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "7")
		http.Error(w, "pushing too often", http.StatusTooManyRequests)
	}))
	defer srv.Close()
	retry, after, err := newTestAgent(srv.URL).pushOnce(context.Background(), srv.URL, []byte("{}"))
	if !retry || after != 7*time.Second || err == nil {
		t.Errorf("429: retry=%v after=%s err=%v", retry, after, err)
	}
}

var _ = slog.Default
