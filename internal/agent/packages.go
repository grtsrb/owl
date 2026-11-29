package agent

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"

	"owl/internal/dpkg"
	"owl/internal/snapshot"
)

// Installed packages on a Docker host (milestone 17): the Compose file mounts the host's /var/lib/dpkg
// read-only at DefaultDpkgDir — the directory, because dpkg replaces `status` by rename and a file bind
// mount would keep showing the old one. The agent reports only the packages the server asked for
// (snapshot.IngestReply.WatchPackages), never the whole list.

// DefaultDpkgDir is where the host Compose file mounts /var/lib/dpkg.
const DefaultDpkgDir = "/host/dpkg"

// maxWatched bounds the list a server can make the agent look for.
const maxWatched = 2000

// dpkgPoll: how often the agent checks whether the package database changed (unattended-upgrades
// installs fixes without a deploy). One stat — no file watcher.
const dpkgPoll = time.Minute

// SetWatched replaces the package names to report. It keeps only valid Debian names (at most
// maxWatched) and returns whether the set changed — the agent then pushes again soon, so a fresh start
// doesn't wait for the heartbeat to report packages.
func (d *DockerCollector) SetWatched(names []string) bool {
	set := map[string]bool{}
	for _, n := range names {
		if len(set) == maxWatched {
			break
		}
		if dpkg.ValidName(n) {
			set[n] = true
		}
	}
	d.pkgMu.Lock()
	defer d.pkgMu.Unlock()
	if d.watched != nil && len(set) == len(d.watched) { // nil = never told: even an empty list is news
		same := true
		for n := range set {
			if !d.watched[n] {
				same = false
				break
			}
		}
		if same {
			return false
		}
	}
	d.watched = set
	if d.notify != nil {
		d.notify()
	}
	return true
}

// watchedNames: the watched list, sorted (sent with the packages).
func (d *DockerCollector) watchedNames() []string {
	set := d.watchedSet()
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func (d *DockerCollector) watchedSet() map[string]bool {
	d.pkgMu.Lock()
	defer d.pkgMu.Unlock()
	return d.watched
}

// packages reads the watched packages. db = "dpkg" when the status file is readable; pending = it is, but
// the server hasn't sent a watched list yet (nothing is known to report). A missing directory or file (an
// older Compose file, a host without dpkg) is no error.
func (d *DockerCollector) packages() (db string, pkgs []snapshot.Package, pending bool, err error) {
	if d.DpkgDir == "" {
		return "", nil, false, nil
	}
	f, err := os.Open(filepath.Join(d.DpkgDir, "status"))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil, false, nil
	} else if err != nil {
		return "", nil, false, err
	}
	defer f.Close()
	watched := d.watchedSet()
	if watched == nil {
		return "dpkg", nil, true, nil
	}
	found, err := dpkg.ParseStatus(f, watched)
	if err != nil {
		return "", nil, false, err
	}
	for _, p := range found {
		pkgs = append(pkgs, snapshot.Package{Name: p.Name, Source: p.Source, Version: p.Version})
	}
	return "dpkg", pkgs, false, nil
}

// statusStamp identifies the status file's current version: dpkg rewrites it by rename, so the inode
// changes — and size/mtime cover an in-place write.
type statusStamp struct {
	mod  time.Time
	size int64
	sys  any
}

func (d *DockerCollector) stamp() (statusStamp, bool) {
	fi, err := os.Stat(filepath.Join(d.DpkgDir, "status"))
	if err != nil {
		return statusStamp{}, false
	}
	return statusStamp{mod: fi.ModTime(), size: fi.Size(), sys: inode(fi)}, true
}

// watchPackages signals when the package database changes while some package is watched.
func (d *DockerCollector) watchPackages(done <-chan struct{}, signal func()) {
	if d.DpkgDir == "" {
		return
	}
	every := dpkgPoll
	if d.dpkgPoll != 0 {
		every = d.dpkgPoll
	}
	last, ok := d.stamp()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
		}
		cur, cok := d.stamp()
		if cok != ok || cur.mod != last.mod || cur.size != last.size || !sameSys(cur.sys, last.sys) {
			last, ok = cur, cok
			if len(d.watchedSet()) > 0 {
				signal()
			}
		}
	}
}

func sameSys(a, b any) bool {
	x, okx := a.(uint64)
	y, oky := b.(uint64)
	return okx == oky && x == y
}
