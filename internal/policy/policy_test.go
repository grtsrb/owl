package policy

import (
	"strings"
	"testing"
	"time"

	"owl/internal/upstream"
)

var k8sLines = []upstream.ReleaseLine{
	{Name: "1.37", Latest: "1.37.2"}, {Name: "1.36", Latest: "1.36.6"}, {Name: "1.35", Latest: "1.35.10"},
	{Name: "1.34", Latest: "1.34.13", EOL: true},
}
var haproxyLines = []upstream.ReleaseLine{
	{Name: "3.4", Latest: "3.4.7", LTS: true}, {Name: "3.3", Latest: "3.3.17"}, {Name: "3.2", Latest: "3.2.26", LTS: true},
}
var pgLines = []upstream.ReleaseLine{{Name: "18", Latest: "18.7"}, {Name: "17", Latest: "17.12"}, {Name: "16", Latest: "16.16"}}

var now = time.Date(2026, 11, 15, 0, 0, 0, 0, time.UTC)

func TestResolveSkipsLTSPastEOLDate(t *testing.T) {
	past := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)
	lines := []upstream.ReleaseLine{
		{Name: "3.3", Latest: "3.3.17"},
		{Name: "3.2", Latest: "3.2.26", LTS: true, EOLDate: &past}, // flag not flipped yet in cached data
		{Name: "3.1", Latest: "3.1.17"},
	}
	sp, _ := Parse("lts-or-n-1")
	got, _ := Resolve(sp, lines, now)
	// 3.2 is no longer a *supported* LTS, so the policy falls back to n-1 — which happens to be 3.2, EOL
	// too: a policy never targets an end-of-life line (2026-11-29), so it's 3.3, and the note says why.
	if got.Line != "3.3" || !strings.Contains(got.Note, "no supported LTS") || !strings.Contains(got.Note, "n-1 (3.2) is end-of-life, using 3.3") {
		t.Errorf("got %+v", got)
	}
	sp, _ = Parse("lts")
	lines[0].LTS = true // a supported LTS exists -> chosen over the expired one
	if got, _ := Resolve(sp, lines, now); got.Line != "3.3" {
		t.Errorf("supported LTS not chosen: %+v", got)
	}
}

func TestResolve(t *testing.T) {
	cases := []struct {
		spec  string
		lines []upstream.ReleaseLine
		want  string
	}{
		{"lts-or-n-1", k8sLines, "1.36.6"},    // no LTS -> n-1
		{"lts-or-n-1", haproxyLines, "3.4.7"}, // newest LTS
		{"lts", k8sLines, "1.36.6"},           // lts falls back to n-1
		{"latest", k8sLines, "1.37.2"},
		{"n-2", k8sLines, "1.35.10"},
		{"n-9", k8sLines, "1.35.10"},  // clamps to oldest known (1.34) — EOL, so the oldest supported one
		{"pin:16", pgLines, "16.16"},  // pin a line -> its latest patch
		{"pin:17.2", pgLines, "17.2"}, // exact pin
	}
	for _, c := range cases {
		sp, err := Parse(c.spec)
		if err != nil {
			t.Fatalf("%s: %v", c.spec, err)
		}
		got, ok := Resolve(sp, c.lines, now)
		if !ok || got.Version != c.want {
			t.Errorf("%s: got %+v want %s", c.spec, got, c.want)
		}
	}
	for _, bad := range []string{"", "newest", "n-x", "pin:", "pin:abc", "n-99"} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("Parse(%q) should fail", bad)
		}
	}
}

func TestResolveKeepsLTSNote(t *testing.T) {
	sp, _ := Parse("lts")
	tg, ok := Resolve(sp, []upstream.ReleaseLine{{Name: "2.0", Latest: "2.0.3"}}, time.Now())
	if !ok || !strings.Contains(tg.Note, "no supported LTS line") || !strings.Contains(tg.Note, "only 1 release lines known") {
		t.Fatalf("note: %+v", tg)
	}
}

// Docker supports only its newest major: n-1 is EOL, so the target is the newest line, not an EOL one
// (DESIGN.md "Priority", 2026-11-29). If every line is EOL, the choice stays (with the EOL note).
func TestResolveNeverTargetsEOL(t *testing.T) {
	past := time.Date(2026, 5, 13, 0, 0, 0, 0, time.UTC)
	docker := []upstream.ReleaseLine{{Name: "29", Latest: "29.10.1"}, {Name: "28", Latest: "28.5.2", EOLDate: &past}, {Name: "27", Latest: "27.5.1", EOL: true}}
	for _, spec := range []string{"lts-or-n-1", "n-1", "n-2"} {
		sp, _ := Parse(spec)
		if got, _ := Resolve(sp, docker, now); got.Version != "29.10.1" || !strings.Contains(got.Note, "is end-of-life, using 29") {
			t.Errorf("%s: %+v", spec, got)
		}
	}
	// n-2 with n-1 still supported: the closest newer supported line, not the newest.
	lines := []upstream.ReleaseLine{{Name: "1.3", Latest: "1.3.1"}, {Name: "1.2", Latest: "1.2.9"}, {Name: "1.1", Latest: "1.1.9", EOL: true}}
	sp, _ := Parse("n-2")
	if got, _ := Resolve(sp, lines, now); got.Version != "1.2.9" {
		t.Errorf("n-2: %+v", got)
	}
	allEOL := []upstream.ReleaseLine{{Name: "2", Latest: "2.1", EOL: true}, {Name: "1", Latest: "1.9", EOL: true}}
	sp, _ = Parse("n-1")
	if got, _ := Resolve(sp, allEOL, now); got.Version != "1.9" || !strings.Contains(got.Note, "target line 1 is end-of-life") {
		t.Errorf("all EOL: %+v", got)
	}
	// An explicit pin is the user's choice and isn't moved.
	sp, _ = Parse("pin:28")
	if got, _ := Resolve(sp, docker, now); got.Version != "28.5.2" {
		t.Errorf("pin: %+v", got)
	}
}
