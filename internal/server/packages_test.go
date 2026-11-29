package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"testing"

	"owl/internal/auth"
	"owl/internal/catalog"
	"owl/internal/snapshot"
	"owl/internal/store"
	"owl/internal/store/sqlite"
)

// pushReply is push that also returns the server's answer.
func pushReply(t *testing.T, url, token string, s *snapshot.Snapshot) (int, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_ = json.NewEncoder(zw).Encode(s)
	zw.Close()
	req, _ := http.NewRequest(http.MethodPost, url+snapshot.IngestPath, &buf)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Encoding", "gzip")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// Milestone 17: a host's reply names the watched packages (a cluster's doesn't), and the server stores
// only those — never more of the host's package list than it asked for, nor entries that aren't dpkg data.
func TestHostPackagesWatched(t *testing.T) {
	ctx := context.Background()
	db, err := sqlite.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cat, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	cat.ByID("rclone").Packages = []string{"rclone"}
	cat.ByID("socket-proxy").Packages = []string{"strongswan-swanctl", "rclone"} // stand-in until step 4's entries
	srv := httptest.NewServer((&Server{Store: db, Catalog: cat, IngestMinGap: -1, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}).Handler())
	defer srv.Close()

	h, err := db.CreateSource(ctx, store.NewSource{Name: "hz-vpn", Kind: store.KindHost, Stage: store.StageLive, Tenant: "DevOps"})
	if err != nil {
		t.Fatal(err)
	}
	token, hash, prefix := auth.NewToken()
	if err := db.AddToken(ctx, h.ID, hash, prefix); err != nil {
		t.Fatal(err)
	}
	s := hostSnap("engine-a", nil)
	s.Host.PackageDB = "dpkg"
	s.Host.Packages = []snapshot.Package{
		{Name: "rclone", Source: "rclone", Version: "1.60.1+dfsg-3ubuntu0.24.04.6"},
		{Name: "rclone", Source: "rclone", Version: "1.60.1+dfsg-3ubuntu0.24.04.6"}, // duplicate
		{Name: "strongswan-swanctl", Source: "strongswan", Version: "5.9.13-2ubuntu4.24.04.5"},
		{Name: "secret-internal-tool", Source: "secret-internal-tool", Version: "1.0-1"}, // not asked for
		{Name: "strongswan-swanctl", Source: "Bad Source", Version: "1.0"},               // not dpkg data
		{Name: "strongswan-swanctl", Source: "strongswan", Version: "not a version"},
	}
	code, out := pushReply(t, srv.URL, token, s)
	if code != http.StatusAccepted {
		t.Fatalf("push: %d %v", code, out)
	}
	if got := out["watchPackages"]; !reflect.DeepEqual(got, []any{"rclone", "strongswan-swanctl"}) {
		t.Errorf("watchPackages = %v (sorted, unique)", got)
	}
	c, err := db.GetCluster(ctx, "hz-vpn")
	if err != nil {
		t.Fatal(err)
	}
	want := []snapshot.Package{{Name: "rclone", Source: "rclone", Version: "1.60.1+dfsg-3ubuntu0.24.04.6"},
		{Name: "strongswan-swanctl", Source: "strongswan", Version: "5.9.13-2ubuntu4.24.04.5"}}
	if c.Host == nil || c.Host.PackageDB != "dpkg" || !reflect.DeepEqual(c.Host.Packages, want) {
		t.Errorf("stored: %+v", c.Host)
	}

	// A cluster's reply has no package list: its agent can't report packages.
	csrv, _, ctoken := setup(t)
	code, out = pushReply(t, csrv.URL, ctoken, snap("v1.33.6+k3s1", map[string]string{"web": "nginx:1.27.3"}))
	if _, has := out["watchPackages"]; code != http.StatusAccepted || has {
		t.Errorf("cluster reply: %d %v", code, out)
	}
}
