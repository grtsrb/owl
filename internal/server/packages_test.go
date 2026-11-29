package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"owl/internal/auth"
	"owl/internal/catalog"
	"owl/internal/snapshot"
	"owl/internal/store"
	"owl/internal/store/sqlite"
	"owl/internal/upstream"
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
	var names []string
	for _, n := range out["watchPackages"].([]any) {
		names = append(names, n.(string))
	}
	if !slices.IsSorted(names) || !slices.Contains(names, "rclone") || !slices.Contains(names, "strongswan-swanctl") ||
		!slices.Contains(names, "openssh-server") || len(slices.Compact(slices.Clone(names))) != len(names) {
		t.Errorf("watchPackages = %v (the catalog's packages, sorted, unique)", names)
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

// End to end: an Ubuntu host reports openssh-server; the report scores it by Ubuntu's fixes for 24.04
// (Critical, "Update with apt") and the component's other data (GitHub lines, target) plays no part.
func TestHostPackagesReport(t *testing.T) {
	ctx := context.Background()
	db, err := sqlite.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	addTestUsers(t, db)
	cat, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Store: db, Catalog: cat, IngestMinGap: -1, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Upstream: &upstream.Client{}}
	s.upstream = map[string]*upstream.Info{"openssh": {ComponentID: "openssh", AdvisorySource: "ubuntu", UbuntuFetched: true,
		Ubuntu: []upstream.UbuntuAdvisory{{ID: "UBUNTU-CVE-2024-6387", CVE: "CVE-2024-6387", Severity: "high",
			URL: "https://ubuntu.com/security/CVE-2024-6387", Releases: map[string][]upstream.UbuntuRange{
				"Ubuntu:24.04:LTS": {{Introduced: "0", Fixed: "1:9.6p1-3ubuntu13.3"}},
				"Ubuntu:22.04:LTS": {{Introduced: "0", Fixed: "1:8.9p1-3ubuntu0.10"}}}}}}}
	if err := s.ReloadCatalog(ctx); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	h, _ := db.CreateSource(ctx, store.NewSource{Name: "hz-vpn", Kind: store.KindHost, Stage: store.StageLive, Tenant: "DevOps"})
	token, hash, prefix := auth.NewToken()
	_ = db.AddToken(ctx, h.ID, hash, prefix)

	sn := hostSnap("engine-a", nil)
	sn.Host.PackageDB = "dpkg"
	sn.Host.Packages = []snapshot.Package{{Name: "openssh-server", Source: "openssh", Version: "1:9.6p1-3ubuntu13.2"}}
	if code, out := pushReply(t, srv.URL, token, sn); code != http.StatusAccepted {
		t.Fatalf("push: %d %v", code, out)
	}
	code, rep := call(t, "GET", srv.URL+"/api/v1/report", "", false)
	if code != http.StatusOK {
		t.Fatalf("report: %d", code)
	}
	var ssh map[string]any
	for _, c := range rep["components"].([]any) {
		if c := c.(map[string]any); c["id"] == "openssh" {
			ssh = c
		}
	}
	if ssh == nil {
		t.Fatalf("openssh not in the report: %v", rep["components"])
	}
	in := ssh["instances"].([]any)[0].(map[string]any)
	act := in["action"].(map[string]any)
	if ssh["level"] != "critical" || in["kind"] != "package" || in["namespace"] != "apt" || in["packageBuild"] != "ubuntu" ||
		in["distro"] != "Ubuntu:24.04:LTS" || in["version"] != "1:9.6p1-3ubuntu13.2" || act["kind"] != "apt" ||
		!strings.Contains(act["why"].(string), "1:9.6p1-3ubuntu13.3") {
		t.Errorf("openssh: level=%v instance=%v", ssh["level"], in)
	}
}

// History for packages (milestone 17): an apt upgrade, an install and a removal are recorded; an agent
// restart (its first push doesn't know what to report yet) neither drops the packages nor records
// anything; a push that didn't read the package database (an older Compose file) records nothing either.
func TestHostPackagesHistory(t *testing.T) {
	ctx := context.Background()
	srv, db, _ := setup(t)
	h, _ := db.CreateSource(ctx, store.NewSource{Name: "hz-vpn", Kind: store.KindHost, Stage: store.StageLive, Tenant: "DevOps"})
	token, hash, prefix := auth.NewToken()
	_ = db.AddToken(ctx, h.ID, hash, prefix)
	ssh := snapshot.Package{Name: "openssh-server", Source: "openssh", Version: "1:9.6p1-3ubuntu13.3"}
	swan := snapshot.Package{Name: "strongswan-swanctl", Source: "strongswan", Version: "5.9.13-2ubuntu4.24.04.4"}
	pushPkgs := func(db string, pending bool, pkgs ...snapshot.Package) {
		t.Helper()
		s := hostSnap("engine-a", nil)
		s.Host.PackageDB, s.Host.PackagesPending, s.Host.Packages = db, pending, pkgs
		if code, out := pushReply(t, srv.URL, token, s); code != http.StatusAccepted {
			t.Fatalf("push: %d %v", code, out)
		}
	}
	stored := func() []snapshot.Package {
		c, _ := db.GetCluster(ctx, "hz-vpn")
		return c.Host.Packages
	}
	pkgChanges := func() []string {
		cs, _ := db.ListChanges(ctx, "hz-vpn", "", 100)
		var out []string
		for _, c := range cs {
			if c.Kind == "package" {
				out = append(out, string(c.Type)+" "+c.Namespace+"/"+c.Workload+" "+c.OldValue+">"+c.NewValue)
			}
		}
		slices.Sort(out)
		return out
	}

	pushPkgs("dpkg", false, ssh) // first report
	pushPkgs("dpkg", true)       // agent restarted: pending
	if got := stored(); len(got) != 1 || got[0] != ssh {
		t.Errorf("a pending push must keep the packages: %+v", got)
	}
	if c := pkgChanges(); len(c) != 0 {
		t.Errorf("restart recorded %v", c)
	}
	up := ssh
	up.Version = "1:9.6p1-3ubuntu13.16"
	pushPkgs("dpkg", false, up, swan) // apt upgrade + strongSwan installed
	pushPkgs("dpkg", false, up)       // strongSwan removed
	pushPkgs("", false)               // the mount is gone (an older Compose file): packages unknown, nothing recorded
	if got := stored(); len(got) != 0 {
		t.Errorf("without the package database the host shows no packages: %+v", got)
	}
	pushPkgs("dpkg", false, up, swan) // back: compared with an unknown state — nothing recorded
	want := []string{
		"added apt/strongswan-swanctl >5.9.13-2ubuntu4.24.04.4",
		"package_changed apt/openssh-server 1:9.6p1-3ubuntu13.3>1:9.6p1-3ubuntu13.16",
		"removed apt/strongswan-swanctl 5.9.13-2ubuntu4.24.04.4>",
	}
	if got := pkgChanges(); !reflect.DeepEqual(got, want) {
		t.Errorf("history:\n got %v\nwant %v", got, want)
	}
}

// A custom component can watch apt packages (milestone 17): the next push's reply asks host agents for
// them; a package a built-in component owns is refused, like an image.
func TestCustomComponentPackages(t *testing.T) {
	ctx := context.Background()
	srv, db, _ := setup(t)
	h, _ := db.CreateSource(ctx, store.NewSource{Name: "hz-edge", Kind: store.KindHost, Stage: store.StageLive, Tenant: "DevOps"})
	token, hash, prefix := auth.NewToken()
	_ = db.AddToken(ctx, h.ID, hash, prefix)

	if code, out := call(t, "POST", srv.URL+"/api/v1/catalog/custom",
		`{"component":{"id":"my-ssh","name":"My SSH","packages":["openssh-server"],"ubuntu":"openssh"}}`, true); code != http.StatusConflict ||
		!strings.Contains(fmt.Sprint(out), "openssh-server already belongs to the built-in component") {
		t.Errorf("built-in's package: %d %v", code, out)
	}
	if code, out := call(t, "POST", srv.URL+"/api/v1/catalog/custom",
		`{"component":{"id":"nginx-apt","name":"nginx (apt)","packages":["nginx","nginx-common"],"ubuntu":"nginx"}}`, true); code != http.StatusCreated {
		t.Fatalf("create: %d %v", code, out)
	}
	_, out := pushReply(t, srv.URL, token, hostSnap("engine-a", nil))
	var names []string
	for _, n := range out["watchPackages"].([]any) {
		names = append(names, n.(string))
	}
	if !slices.Contains(names, "nginx") || !slices.Contains(names, "nginx-common") {
		t.Errorf("the custom component's packages aren't watched: %v", names)
	}
}

// Review fixes: (#3) a package the catalog just learned isn't recorded as installed, nor one it forgot as
// removed — only names watched on both pushes count; (#9) a name reported twice (two architectures) is one
// package; (#2) packages seen for the first time — after the agent's pending first push, so nothing goes
// into History — still kick the upstream fetch (else Unknown for up to 6 hours).
func TestHostPackagesWatchedChanges(t *testing.T) {
	ctx := context.Background()
	db, err := sqlite.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cat, _ := catalog.Builtin()
	s := &Server{Store: db, Catalog: cat, IngestMinGap: -1, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	h, _ := db.CreateSource(ctx, store.NewSource{Name: "hz-vpn", Kind: store.KindHost, Stage: store.StageLive, Tenant: "DevOps"})
	token, hash, prefix := auth.NewToken()
	_ = db.AddToken(ctx, h.ID, hash, prefix)
	kicked := func() bool {
		select {
		case <-s.fetchKicks():
			return true
		default:
			return false
		}
	}
	push := func(pending bool, watched []string, pkgs ...snapshot.Package) {
		t.Helper()
		sn := hostSnap("engine-a", nil)
		sn.Host.PackageDB, sn.Host.PackagesPending, sn.Host.Watched, sn.Host.Packages = "dpkg", pending, watched, pkgs
		if code, out := pushReply(t, srv.URL, token, sn); code != http.StatusAccepted {
			t.Fatalf("push: %d %v", code, out)
		}
	}
	ssh := snapshot.Package{Name: "openssh-server", Source: "openssh", Version: "1:9.6p1-3ubuntu13.20"}
	swan := snapshot.Package{Name: "strongswan-swanctl", Source: "strongswan", Version: "5.9.13-2ubuntu4.24.04.5"}
	swanI386 := swan
	swanI386.Version = "5.9.13-2ubuntu4.24.04.4" // the same name for a second architecture, one fix behind

	push(true, nil) // a new agent's first push
	kicked()        // (first snapshot)
	push(false, []string{"openssh-server"}, ssh)
	if !kicked() {
		t.Error("#2: packages seen for the first time must kick the upstream fetch")
	}
	push(false, []string{"openssh-server"}, ssh)
	if kicked() {
		t.Error("nothing changed: no kick")
	}
	// The catalog learns strongswan-swanctl (an Owl upgrade or a custom component): the next push reports it.
	push(false, []string{"openssh-server", "strongswan-swanctl"}, ssh, swan, swanI386)
	push(false, []string{"openssh-server", "strongswan-swanctl"}, ssh, swanI386, swan) // same, other order
	// And forgets openssh-server.
	push(false, []string{"strongswan-swanctl"}, swan, swanI386)

	cs, _ := db.ListChanges(ctx, "hz-vpn", "", 100)
	for _, c := range cs {
		if c.Kind == "package" {
			t.Errorf("#3/#9: recorded %s %s %s→%s — the catalog changed, the host didn't", c.Type, c.Workload, c.OldValue, c.NewValue)
		}
	}
}
