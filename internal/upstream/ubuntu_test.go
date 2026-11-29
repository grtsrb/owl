package upstream

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"owl/internal/store"
)

// Ubuntu builds (milestone 17), checked end to end on real OSV data (testdata/cves/ubuntu-<source>.json,
// trimmed to these CVEs; re-record with OWL_RECORD_CVES=1, see TestRecordUbuntuFixtures). Each row checked
// against ubuntu.com/security/<CVE>.
var ubuntuCases = []struct {
	source, ecosystem, version, cve string
	affected                        bool
	severity, fix                   string // when affected; fix "" = Ubuntu hasn't fixed it (NoFix)
}{
	// regreSSHion: Ubuntu rates it high; fixed per release in Ubuntu's numbering.
	{"openssh", "Ubuntu:24.04:LTS", "1:9.6p1-3ubuntu13.2", "CVE-2024-6387", true, "high", "1:9.6p1-3ubuntu13.3"},
	{"openssh", "Ubuntu:24.04:LTS", "1:9.6p1-3ubuntu13.3", "CVE-2024-6387", false, "", ""},
	{"openssh", "Ubuntu:24.04:LTS", "1:9.6p1-3ubuntu13.20", "CVE-2024-6387", false, "", ""},
	{"openssh", "Ubuntu:22.04:LTS", "1:8.9p1-3ubuntu0.6", "CVE-2024-6387", true, "high", "1:8.9p1-3ubuntu0.10"},
	// The epoch matters: without "1:" any version would sort below the fix.
	{"openssh", "Ubuntu:24.04:LTS", "9.9p1-1", "CVE-2024-6387", true, "high", "1:9.6p1-3ubuntu13.3"},
	// Not fixed by Ubuntu yet on 24.04: affected, no fix (a note, never a level).
	{"openssh", "Ubuntu:24.04:LTS", "1:9.6p1-3ubuntu13.20", "CVE-2026-110928", true, "medium", ""},
	// strongSwan: fixed in 24.04.5 on 24.04, other numbers on 22.04.
	{"strongswan", "Ubuntu:24.04:LTS", "5.9.13-2ubuntu4.24.04.4", "CVE-2026-78123", true, "medium", "5.9.13-2ubuntu4.24.04.5"},
	{"strongswan", "Ubuntu:24.04:LTS", "5.9.13-2ubuntu4.24.04.5", "CVE-2026-78123", false, "", ""},
	{"strongswan", "Ubuntu:22.04:LTS", "5.9.5-2ubuntu2.7", "CVE-2026-78123", true, "medium", "5.9.5-2ubuntu2.8"},
	// Ubuntu Pro (ESM) data is never used, and a release Owl has no data for matches nothing.
	{"strongswan", "Ubuntu:Pro:14.04:LTS", "5.1.2-0ubuntu2.11", "CVE-2026-78123", false, "", ""},
	{"strongswan", "Ubuntu:30.04:LTS", "1.0-1", "CVE-2026-78123", false, "", ""},
}

func ubuntuSources() []string {
	var out []string
	for _, c := range ubuntuCases {
		if !slices.Contains(out, c.source) {
			out = append(out, c.source)
		}
	}
	return out
}

func TestKnownUbuntuCVEs(t *testing.T) {
	ctx := context.Background()
	for _, src := range ubuntuSources() {
		db := openCache(t)
		raw, err := os.ReadFile(filepath.Join(cveDir, "ubuntu-"+src+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var entries map[string]json.RawMessage
		if err := json.Unmarshal(raw, &entries); err != nil {
			t.Fatal(err)
		}
		for k, body := range entries {
			if err := db.PutCache(ctx, store.CacheEntry{Key: k, FetchedAt: time.Now(), Body: body}); err != nil {
				t.Fatal(err)
			}
		}
		c := &Client{F: &Fetcher{HTTP: &http.Client{Transport: noNetwork{}}, Cache: db, TTL: time.Hour, now: time.Now}}
		advs, stale, err := c.ubuntuAdvisories(ctx, src)
		if err != nil || stale {
			t.Fatalf("%s: %v stale=%v (fixture incomplete?)", src, err, stale)
		}
		info := &Info{Ubuntu: advs, UbuntuFetched: true}
		for _, a := range advs {
			if a.ID[:7] != "UBUNTU-" {
				t.Errorf("%s: %s kept — USN notices duplicate the CVE records", src, a.ID)
			}
			for eco := range a.Releases {
				if len(eco) > 11 && eco[:11] == "Ubuntu:Pro:" {
					t.Errorf("%s: %s keeps Ubuntu Pro data (%s)", src, a.ID, eco)
				}
			}
		}
		for _, tc := range ubuntuCases {
			if tc.source != src {
				continue
			}
			name := tc.source + " " + tc.ecosystem + " " + tc.version + " " + tc.cve
			var got *Match
			for _, m := range UbuntuAdvisoriesFor(info, tc.ecosystem, tc.version) {
				if slices.Contains(m.Aliases, tc.cve) {
					got = &m
				}
			}
			switch {
			case !tc.affected && got != nil:
				t.Errorf("%s: want not affected, got %+v", name, *got)
			case !tc.affected:
			case got == nil:
				t.Errorf("%s: want affected, not matched", name)
			case got.Severity != tc.severity:
				t.Errorf("%s: severity %q, want %q (Ubuntu's priority)", name, got.Severity, tc.severity)
			case tc.fix == "" && !got.NoFix:
				t.Errorf("%s: want no fix, got %q", name, got.RelevantFix)
			case tc.fix != "" && (got.NoFix || got.RelevantFix != tc.fix):
				t.Errorf("%s: fix %q, want %q", name, got.RelevantFix, tc.fix)
			case got.URL != "https://ubuntu.com/security/"+tc.cve || got.Source != "ubuntu" || !got.Certain:
				t.Errorf("%s: %+v", name, *got)
			}
		}
	}
}

// TestRecordUbuntuFixtures fetches Ubuntu's OSV records once and keeps only the CVEs in ubuntuCases
// (plus their USN notices, so the test proves they're skipped).
func TestRecordUbuntuFixtures(t *testing.T) {
	if os.Getenv("OWL_RECORD_CVES") == "" {
		t.Skip("set OWL_RECORD_CVES=1 to re-record (network)")
	}
	ctx := context.Background()
	for _, src := range ubuntuSources() {
		var cves []string
		for _, tc := range ubuntuCases {
			if tc.source == src && !slices.Contains(cves, tc.cve) {
				cves = append(cves, tc.cve)
			}
		}
		db := openCache(t)
		c := &Client{F: &Fetcher{HTTP: &http.Client{Timeout: 60 * time.Second}, Cache: db, TTL: time.Hour, UserAgent: "owl-tests", now: time.Now}}
		if _, _, err := c.ubuntuAdvisories(ctx, src); err != nil {
			t.Fatal(err)
		}
		key := "osv-all:Ubuntu:" + src
		e, err := db.GetCache(ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		var all []json.RawMessage
		if err := json.Unmarshal(e.Body, &all); err != nil {
			t.Fatal(err)
		}
		kept := []json.RawMessage{}
		for _, v := range all {
			var x struct {
				ID       string   `json:"id"`
				Upstream []string `json:"upstream"`
			}
			_ = json.Unmarshal(v, &x)
			for _, cve := range cves {
				if x.ID == "UBUNTU-"+cve || slices.Contains(x.Upstream, cve) {
					kept = append(kept, v)
					break
				}
			}
		}
		body, _ := json.Marshal(kept)
		b, _ := json.MarshalIndent(map[string]json.RawMessage{key: body}, "", " ")
		if err := os.WriteFile(filepath.Join(cveDir, "ubuntu-"+src+".json"), append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("%s: %d of %d records, %d bytes", src, len(kept), len(all), len(b))
	}
}
