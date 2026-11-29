package agent

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"owl/internal/snapshot"
)

// dpkgDir writes a status file into a fresh directory (the mount of the host's /var/lib/dpkg).
func dpkgDir(t *testing.T, status string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "status"), []byte(status), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// replaceStatus rewrites the file the way dpkg does: a new file renamed over the old one.
func replaceStatus(t *testing.T, dir, status string) {
	t.Helper()
	tmp := filepath.Join(dir, "status-new")
	if err := os.WriteFile(tmp, []byte(status), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, "status")); err != nil {
		t.Fatal(err)
	}
}

const statusOld = `Package: openssh-server
Status: install ok installed
Source: openssh
Version: 1:9.6p1-3ubuntu13.3
Description: secure shell (SSH) server
 Lots of text that must never leave the host.

Package: secret-internal-tool
Status: install ok installed
Version: 1.0-1

Package: strongswan-swanctl
Status: install ok installed
Source: strongswan
Version: 5.9.13-2ubuntu4.24.04.1
`

func TestSetWatched(t *testing.T) {
	d := &DockerCollector{}
	if !d.SetWatched([]string{"openssh-server", "strongswan-swanctl", "Bad Name", "../etc", ""}) {
		t.Fatal("first list: changed")
	}
	if got := d.watchedSet(); len(got) != 2 || !got["openssh-server"] || !got["strongswan-swanctl"] {
		t.Errorf("only valid Debian names are kept: %v", got)
	}
	if d.SetWatched([]string{"strongswan-swanctl", "openssh-server"}) {
		t.Error("the same set in another order is no change")
	}
	if !d.SetWatched(nil) || len(d.watchedSet()) != 0 {
		t.Error("an empty list clears it")
	}
	many := make([]string, maxWatched+50)
	for i := range many {
		many[i] = "pkg" + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + "-" + string(rune('a'+i/26%26)) + string(rune('a'+i/676%26))
	}
	d.SetWatched(many)
	if n := len(d.watchedSet()); n > maxWatched {
		t.Errorf("%d names kept, at most %d", n, maxWatched)
	}
}

func TestPackagesOnlyWatched(t *testing.T) {
	d := &DockerCollector{DpkgDir: dpkgDir(t, statusOld)}
	db, pkgs, pending, err := d.packages()
	if err != nil || db != "dpkg" || len(pkgs) != 0 || !pending {
		t.Errorf("no watched list yet = pending: %q %v %v %v", db, pkgs, pending, err)
	}
	d.SetWatched([]string{"openssh-server", "strongswan-swanctl", "not-installed"})
	db, pkgs, pending, err = d.packages()
	want := []snapshot.Package{{Name: "openssh-server", Source: "openssh", Version: "1:9.6p1-3ubuntu13.3"},
		{Name: "strongswan-swanctl", Source: "strongswan", Version: "5.9.13-2ubuntu4.24.04.1"}}
	if err != nil || db != "dpkg" || pending || !reflect.DeepEqual(pkgs, want) {
		t.Errorf("got %q %+v %v %v", db, pkgs, pending, err)
	}
	d.SetWatched([]string{}) // the server watches nothing: not pending, just none
	if _, pkgs, pending, _ := d.packages(); pending || pkgs != nil {
		t.Errorf("empty watched list: pending=%v %v", pending, pkgs)
	}
}

func TestPackagesNoDatabase(t *testing.T) {
	for name, dir := range map[string]string{"off": "", "no directory": filepath.Join(t.TempDir(), "missing"), "no status file": t.TempDir()} {
		d := &DockerCollector{DpkgDir: dir}
		d.SetWatched([]string{"openssh-server"})
		if db, pkgs, pending, err := d.packages(); db != "" || pkgs != nil || pending || err != nil {
			t.Errorf("%s: %q %v %v (an older Compose file or a host without dpkg is no error)", name, db, pkgs, err)
		}
	}
}

// A package database the agent can't parse doesn't cost the containers: the push goes out without packages.
func TestCollectUnreadablePackages(t *testing.T) {
	srv, _ := fakeDocker(t, nil)
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "status"), 0o755); err != nil { // a directory: reading fails
		t.Fatal(err)
	}
	d := &DockerCollector{BaseURL: srv.URL, Version: "test", HTTP: NewHTTPClient(), DpkgDir: dir, Log: newTestAgent("").Log}
	d.SetWatched([]string{"openssh-server"})
	snap, err := d.Collect(context.Background())
	if err != nil || len(snap.Workloads) == 0 || snap.Host.PackageDB != "" || snap.Host.Packages != nil {
		t.Fatalf("collect: %v %+v", err, snap)
	}
}

// The whole loop: the first push has no packages; the server's reply names the watched ones and the agent
// pushes again soon with them — only those, nothing else from the status file. An apt upgrade (dpkg renames
// a new status file over the old one) is pushed without waiting for the heartbeat.
func TestPackagesPushLoop(t *testing.T) {
	docker, _ := fakeDocker(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	var mu sync.Mutex
	var got []*snapshot.Snapshot
	var raws []string
	owl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		var raw json.RawMessage
		if err := json.NewDecoder(zr).Decode(&raw); err != nil {
			t.Error(err)
			return
		}
		var s snapshot.Snapshot
		_ = json.Unmarshal(raw, &s)
		mu.Lock()
		got, raws = append(got, &s), append(raws, string(raw))
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{"cluster": "h", "changes": 0,
			"watchPackages": []string{"openssh-server", "strongswan-swanctl"}})
	}))
	defer owl.Close()

	dir := dpkgDir(t, statusOld)
	d := &DockerCollector{BaseURL: docker.URL, Version: "test", HTTP: NewHTTPClient(), DpkgDir: dir,
		dpkgPoll: 20 * time.Millisecond}
	a := newTestAgent(owl.URL)
	a.Source = d
	a.noJitter = true
	a.quiet, a.maxWait, a.minGap = 30*time.Millisecond, 100*time.Millisecond, 100*time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = a.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	count := func() int { mu.Lock(); defer mu.Unlock(); return len(got) }
	waitFor(t, func() bool { return count() >= 2 }, "the follow-up push after the watched list arrived")
	mu.Lock()
	first, second, secondRaw := got[0], got[1], raws[1]
	mu.Unlock()
	if first.Host.PackageDB != "dpkg" || len(first.Host.Packages) != 0 || !first.Host.PackagesPending {
		t.Errorf("first push (no watched list yet: pending): %+v", first.Host)
	}
	if second.Host.PackagesPending || len(second.Host.Packages) != 2 || second.Host.Packages[0].Version != "1:9.6p1-3ubuntu13.3" {
		t.Errorf("second push: %+v", second.Host.Packages)
	}
	for _, leak := range []string{"secret-internal-tool", "Lots of text", "Description"} {
		if strings.Contains(secondRaw, leak) {
			t.Errorf("snapshot contains %q — only watched packages' name, source and version leave the host", leak)
		}
	}

	time.Sleep(150 * time.Millisecond) // quiet: no more pushes without a change
	before := count()
	replaceStatus(t, dir, strings.Replace(statusOld, "1:9.6p1-3ubuntu13.3", "1:9.6p1-3ubuntu13.16", 1))
	waitFor(t, func() bool { return count() > before }, "a push after apt upgrade")
	mu.Lock()
	last := got[len(got)-1]
	mu.Unlock()
	if last.Host.Packages[0].Version != "1:9.6p1-3ubuntu13.16" {
		t.Errorf("after the upgrade: %+v", last.Host.Packages)
	}
}

// A changed package database signals only while something is watched (nothing to report otherwise).
func TestWatchPackagesQuietWhenNothingWatched(t *testing.T) {
	dir := dpkgDir(t, statusOld)
	d := &DockerCollector{DpkgDir: dir, dpkgPoll: 10 * time.Millisecond}
	ch := make(chan struct{}, 1)
	done := make(chan struct{})
	defer close(done)
	go d.watchPackages(done, func() {
		select {
		case ch <- struct{}{}:
		default:
		}
	})
	time.Sleep(30 * time.Millisecond)
	replaceStatus(t, dir, statusOld+"\n")
	select {
	case <-ch:
		t.Fatal("signalled with nothing watched")
	case <-time.After(100 * time.Millisecond):
	}
	d.SetWatched([]string{"openssh-server"})
	replaceStatus(t, dir, statusOld)
	expectSignal(t, ch, "a changed status file while a package is watched")
}

// An older server's reply has no watchPackages: the agent keeps what it had (and reports nothing new).
func TestApplyReplyOlderServer(t *testing.T) {
	d := &DockerCollector{}
	d.SetWatched([]string{"openssh-server"})
	a := newTestAgent("")
	a.Source = d
	a.applyReply([]byte(`{"cluster":"h","changes":0}`))
	a.applyReply([]byte(`not json`))
	if len(d.watchedSet()) != 1 {
		t.Error("a reply without the field must not clear the list")
	}
	a.applyReply([]byte(`{"watchPackages":[]}`))
	if len(d.watchedSet()) != 0 {
		t.Error("an explicit empty list clears it")
	}
}
