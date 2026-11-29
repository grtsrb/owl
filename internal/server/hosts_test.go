package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"owl/internal/auth"
	"owl/internal/catalog"
	"owl/internal/snapshot"
	"owl/internal/store"
	"owl/internal/store/sqlite"
)

func hostSnap(engineID string, images map[string]string) *snapshot.Snapshot {
	s := &snapshot.Snapshot{SchemaVersion: snapshot.SchemaVersion, AgentVersion: "test", Events: true,
		Host: &snapshot.Host{EngineVersion: "29.10.1", EnginePlatform: "Docker Engine - Community",
			OperatingSystem: "Ubuntu 24.04.1 LTS", OSVersion: "24.04", Architecture: "x86_64", EngineID: engineID}}
	for name, img := range images {
		s.Workloads = append(s.Workloads, snapshot.Workload{Kind: snapshot.KindCompose, Namespace: "sentry", Name: name,
			DesiredReplicas: 1, Containers: []snapshot.Container{{Name: name, Image: img}}})
	}
	return s
}

// A host's token only takes host snapshots and a cluster's only cluster snapshots; the kind is fixed.
func TestHostIngestShape(t *testing.T) {
	srv, db, clusterToken := setup(t)
	ctx := context.Background()
	code, out := call(t, "POST", srv.URL+"/api/v1/clusters", `{"name":"hz-sentry","kind":"host","stage":"live","tenant":"DevOps"}`, true)
	if code != http.StatusCreated {
		t.Fatalf("create host: %d %v", code, out)
	}
	hostToken := out["token"].(string)
	if k := out["cluster"].(map[string]any)["kind"]; k != "host" {
		t.Fatalf("kind = %v", k)
	}

	ok := hostSnap("engine-a", map[string]string{"relay": "getsentry/relay:25.10.0"})
	if code := push(t, srv.URL, hostToken, ok); code != http.StatusAccepted {
		t.Fatalf("host push: %d", code)
	}
	k8s := snap("v1.33.6+k3s1", map[string]string{"web": "nginx:1.27.3"})
	if code := push(t, srv.URL, hostToken, k8s); code != http.StatusBadRequest {
		t.Errorf("cluster snapshot with a host token: %d, want 400", code)
	}
	if code := push(t, srv.URL, clusterToken, ok); code != http.StatusBadRequest {
		t.Errorf("host snapshot with a cluster token: %d, want 400", code)
	}
	mixed := hostSnap("engine-a", nil)
	mixed.Workloads = k8s.Workloads // Deployments from a host
	if code := push(t, srv.URL, hostToken, mixed); code != http.StatusBadRequest {
		t.Errorf("Deployment from a host: %d, want 400", code)
	}
	smuggled := snap("v1.33.6+k3s1", nil)
	smuggled.Workloads = ok.Workloads // compose services from a cluster
	if code := push(t, srv.URL, clusterToken, smuggled); code != http.StatusBadRequest {
		t.Errorf("compose service from a cluster: %d, want 400", code)
	}
	noID := hostSnap("", nil)
	if code := push(t, srv.URL, hostToken, noID); code != http.StatusBadRequest {
		t.Errorf("host snapshot without engine ID: %d, want 400", code)
	}
	if code, out := call(t, "PATCH", srv.URL+"/api/v1/clusters/hz-sentry", `{"stage":"live","tenant":"DevOps","kind":"cluster"}`, true); code != http.StatusBadRequest {
		t.Errorf("changing the kind: %d %v, want 400", code, out)
	}
	if code, out := call(t, "POST", srv.URL+"/api/v1/clusters", `{"name":"x","kind":"vm","stage":"live","tenant":"DevOps"}`, true); code != http.StatusBadRequest {
		t.Errorf("kind vm: %d %v, want 400", code, out)
	}

	c, err := db.GetCluster(ctx, "hz-sentry")
	if err != nil {
		t.Fatal(err)
	}
	if c.Kind != store.KindHost || c.Host == nil || c.Host.EngineVersion != "29.10.1" || c.NodeArch != "amd64" || !c.Events || c.EngineID != "engine-a" {
		t.Errorf("host after push: %+v host=%+v", c, c.Host)
	}
	if rows, _ := db.CurrentImages(ctx, c.ID); len(rows) != 1 || rows[0].Kind != snapshot.KindCompose || rows[0].Namespace != "sentry" {
		t.Errorf("rows: %+v", rows)
	}
}

// A second Docker engine with the same host token is refused (409) and shown; a token rotation lets
// whichever engine pushes next own the host.
func TestHostSecondEngine(t *testing.T) {
	srv, _, _ := setup(t)
	_, out := call(t, "POST", srv.URL+"/api/v1/clusters", `{"name":"aws-sftp","kind":"host","stage":"live","tenant":"DevOps"}`, true)
	token := out["token"].(string)
	if code := push(t, srv.URL, token, hostSnap("engine-a", map[string]string{"sftp": "rclone/rclone:1.68.2"})); code != http.StatusAccepted {
		t.Fatalf("first engine: %d", code)
	}
	if code := push(t, srv.URL, token, hostSnap("engine-b", map[string]string{"other": "nginx:1.27.3"})); code != http.StatusConflict {
		t.Fatalf("second engine: %d, want 409", code)
	}
	host := findCluster(t, srv.URL, "aws-sftp")
	if host["otherEngineAt"] == nil {
		t.Errorf("the refused engine isn't shown: %v", host)
	}
	if h := host["host"].(map[string]any); h["engineVersion"] != "29.10.1" || h["engineNote"] != nil || h["osNote"] != nil {
		t.Errorf("an upstream engine on Ubuntu is scored, no notes: %v", h)
	}
	// The first engine keeps working, and the state is still its own.
	if code := push(t, srv.URL, token, hostSnap("engine-a", map[string]string{"sftp": "rclone/rclone:1.68.2"})); code != http.StatusAccepted {
		t.Fatalf("first engine again: %d", code)
	}

	_, out = call(t, "POST", srv.URL+"/api/v1/clusters/aws-sftp/rotate-token", "", true)
	token = out["token"].(string)
	if code := push(t, srv.URL, token, hostSnap("engine-b", map[string]string{"other": "nginx:1.27.3"})); code != http.StatusAccepted {
		t.Fatalf("after a rotation the next engine owns the host: %d", code)
	}
	if host := findCluster(t, srv.URL, "aws-sftp"); host["otherEngineAt"] != nil {
		t.Errorf("rotation should clear the conflict: %v", host)
	}
}

func findCluster(t *testing.T, base, name string) map[string]any {
	t.Helper()
	var list []map[string]any
	getJSON(t, base+"/api/v1/clusters", &list)
	for _, c := range list {
		if c["name"] == name {
			return c
		}
	}
	t.Fatalf("%s not listed", name)
	return nil
}

// The server accepts one push per source per gap (429 + Retry-After otherwise), counts refusals for the
// status, and a push it didn't accept doesn't use up the slot.
func TestPushGate(t *testing.T) {
	db, err := sqlite.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	addTestUsers(t, db)
	ctx := context.Background()
	c, _ := db.CreateCluster(ctx, "it-hetzner", store.StageStaging, "IT")
	token, hash, prefix := auth.NewToken()
	_ = db.AddToken(ctx, c.ID, hash, prefix)
	cat, _ := catalog.Builtin()
	srv := httptest.NewServer((&Server{Store: db, Catalog: cat, IngestMinGap: time.Hour, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}).Handler())
	t.Cleanup(srv.Close)

	bad := snap("v1.33.6+k3s1", nil)
	bad.SchemaVersion = 99
	if code := push(t, srv.URL, token, bad); code != http.StatusBadRequest {
		t.Fatalf("bad push: %d", code)
	}
	good := snap("v1.33.6+k3s1", map[string]string{"web": "nginx:1.27.3"})
	if code := push(t, srv.URL, token, good); code != http.StatusAccepted {
		t.Fatalf("a refused push must not use up the slot: %d", code)
	}
	resp := pushResp(t, srv.URL, token, good)
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("second push: %d Retry-After=%q", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	if rp := findCluster(t, srv.URL, "it-hetzner")["refusedPushes"]; rp == nil || rp.(map[string]any)["count"].(float64) != 1 {
		t.Errorf("refusedPushes = %v", rp)
	}
}

func TestPushGateRelease(t *testing.T) {
	var g pushGate
	t0 := time.Now()
	release, wait := g.reserve(1, time.Minute, t0)
	if wait != 0 {
		t.Fatal(wait)
	}
	if _, wait := g.reserve(1, time.Minute, t0.Add(time.Second)); wait != 59*time.Second {
		t.Errorf("wait = %s", wait)
	}
	release()
	if _, wait := g.reserve(1, time.Minute, t0.Add(2*time.Second)); wait != 0 {
		t.Errorf("released slot still taken: %s", wait)
	}
	if _, wait := g.reserve(2, time.Minute, t0.Add(2*time.Second)); wait != 0 {
		t.Errorf("sources share a slot: %s", wait)
	}
	if rp := g.recentRefusals(1, t0.Add(2*time.Hour)); rp != nil {
		t.Errorf("refusals older than an hour are still shown: %+v", rp)
	}
}

func getJSON(t *testing.T, url string, v any) {
	t.Helper()
	req, _ := http.NewRequest("GET", url, nil)
	withSession(req, testViewerToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
		t.Fatal(err)
	}
}

func pushResp(t *testing.T, url, token string, s *snapshot.Snapshot) *http.Response {
	t.Helper()
	body, _ := json.Marshal(s)
	req, _ := http.NewRequest(http.MethodPost, url+snapshot.IngestPath, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}
