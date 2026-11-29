package report

import (
	"strings"
	"testing"
	"time"

	"owl/internal/inventory"
	"owl/internal/policy"
	"owl/internal/upstream"
)

func ubuntuMatch(cve, sev, fix string) upstream.Match {
	m := upstream.Match{Advisory: upstream.Advisory{ID: "UBUNTU-" + cve, Aliases: []string{cve}, Severity: sev, Source: "ubuntu"}, Certain: true}
	if fix == "" {
		m.NoFix = true
	} else {
		m.FixedIn, m.RelevantFix = []string{fix}, fix
	}
	return m
}

// Ubuntu's build of a package is judged only by Ubuntu's security fixes (DESIGN.md milestone 17): never by
// upstream lines, EOL or the policy target — even when the component has them (rclone's GitHub lines).
func TestScoreUbuntu(t *testing.T) {
	now := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	in := inventory.Instance{Kind: inventory.KindPackage, Namespace: "apt", Workload: "openssh-server", Status: "identified",
		PackageBuild: inventory.BuildUbuntu, Distro: "Ubuntu:24.04:LTS", Version: "1:9.6p1-3ubuntu13.2"}
	fetched := &upstream.Info{UbuntuFetched: true,
		// Upstream lines that would make 1.60.1 look EOL / far behind: must not matter for Ubuntu's build.
		Lines: []upstream.ReleaseLine{{Name: "1.76", Latest: "1.76.0"}, {Name: "1.60", Latest: "1.60.1", EOL: true}}}
	target := &policy.Target{Line: "1.76", Version: "1.76.0", Policy: "lts-or-n-1"}

	for _, tc := range []struct {
		name      string
		in        inventory.Instance
		info      *upstream.Info
		matches   []upstream.Match
		level     Level
		reason    string // substring of the first reason ("" = none expected)
		note      string
		action    ActionKind
		actText   string
		actWhy    string
		actionNot string
	}{
		{"high with a fix = Critical, apt step to the newest fix", in, fetched,
			[]upstream.Match{ubuntuMatch("CVE-2025-26465", "medium", "1:9.6p1-3ubuntu13.8"), ubuntuMatch("CVE-2024-6387", "high", "1:9.6p1-3ubuntu13.3")}, // worst first in the why
			LevelCritical, "CVE-2024-6387 (high, Ubuntu), fixed in 1:9.6p1-3ubuntu13.3", "", ActionApt,
			"Update with apt: apt install --only-upgrade openssh-server", "fixes CVE-2024-6387 (high), CVE-2025-26465 (medium), in 1:9.6p1-3ubuntu13.8 — then restart the service", ""},
		{"medium", in, fetched, []upstream.Match{ubuntuMatch("CVE-2026-78123", "medium", "5.9.13-2ubuntu4.24.04.5")},
			LevelMedium, "(medium, Ubuntu)", "", ActionApt, "", "", ""},
		{"negligible counts as low", in, fetched, []upstream.Match{ubuntuMatch("CVE-2026-1", "low", "1:9.6p1-3ubuntu13.9")},
			LevelLow, "(low, Ubuntu)", "", ActionApt, "", "", ""},
		{"not rated yet = Medium", in, fetched, []upstream.Match{ubuntuMatch("CVE-2026-2", "", "1:9.6p1-3ubuntu13.9")},
			LevelMedium, "not yet rated by Ubuntu", "", ActionApt, "", "", ""},
		{"no fix from Ubuntu yet = a note, OK", in, fetched, []upstream.Match{ubuntuMatch("CVE-2026-110928", "high", "")},
			LevelOK, "", "Ubuntu hasn't released a fix yet", ActionNone, "Up to date", "has every fix Ubuntu released; 1 CVE Ubuntu hasn't fixed yet", ""}, // review fix #6
		{"nothing open at all", in, fetched, nil, LevelOK, "", "", ActionNone, "Up to date", "has Ubuntu's security fixes", ""},
		{"nothing affects it: OK, never 'EOL' or 'behind target'", in, fetched, nil,
			LevelOK, "", "", ActionNone, "Up to date", "", "Upgrade"},
		{"no Ubuntu data yet = Unknown", in, &upstream.Info{}, nil, LevelUnknown, "no Ubuntu security data yet", "", ActionCheck, "Check manually", "", ""},
		{"not an Ubuntu host = Unknown with the reason", func() inventory.Instance {
			x := in
			x.Distro, x.Reason = "", "only Ubuntu's packages are scored (this host reports Debian GNU/Linux 12 (bookworm))"
			return x
		}(), fetched, nil, LevelUnknown, "only Ubuntu's packages are scored", "", ActionCheck, "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sc := ScoreInstance(tc.in, tc.info, target, tc.matches, now)
			if sc.Level != tc.level {
				t.Fatalf("level %s, want %s: %+v", sc.Level, tc.level, sc.Reasons)
			}
			if tc.reason == "" && len(sc.Reasons) > 0 || tc.reason != "" && (len(sc.Reasons) == 0 || !strings.Contains(sc.Reasons[0].Text, tc.reason)) {
				t.Errorf("reasons %+v, want %q first", sc.Reasons, tc.reason)
			}
			if tc.note != "" && (len(sc.Notes) == 0 || !strings.Contains(sc.Notes[0], tc.note)) {
				t.Errorf("notes %v, want %q", sc.Notes, tc.note)
			}
			if sc.EOL != nil || sc.LinesBehind != 0 || sc.Line != "" {
				t.Errorf("upstream lines leaked into an Ubuntu build's score: %+v", sc)
			}
			a := ActionFor(tc.in, sc, target, tc.info)
			if a.Kind != tc.action || tc.actText != "" && a.Text != tc.actText || tc.actWhy != "" && !strings.Contains(a.Why, tc.actWhy) ||
				tc.actionNot != "" && strings.Contains(a.Text, tc.actionNot) {
				t.Errorf("action %+v, want %s %q %q", a, tc.action, tc.actText, tc.actWhy)
			}
		})
	}
}

func TestComponentActionApt(t *testing.T) {
	insts := []ScoredInstance{
		{Score: Score{Level: LevelCritical, Reasons: []Reason{{LevelCritical, "x"}}}, Action: Action{Kind: ActionApt, Text: "Update with apt: …", Why: "fixes CVE-2024-6387 (high)"}},
		{Score: Score{Level: LevelOK}, Action: Action{Kind: ActionNone, Text: "Up to date"}},
	}
	if a := ComponentAction(insts, nil); a.Kind != ActionApt || !strings.Contains(a.Why, "CVE-2024-6387") {
		t.Errorf("component action: %+v", a)
	}
}

// Review fix #5: a component with images and Ubuntu's apt package (rclone). The headline follows the worst
// instance's kind of step: an apt update can't be fixed by pulling an image, and an image step's why must
// not quote the apt package's CVEs.
func TestComponentActionMixed(t *testing.T) {
	image := ScoredInstance{Score: Score{Level: LevelLow, Reasons: []Reason{{LevelLow, "patch available: 1.68.2"}}},
		Action: Action{Kind: ActionPatch, Text: "Patch to 1.68.2", Why: "patch release", To: "1.68.2"}}
	aptCrit := ScoredInstance{Score: Score{Level: LevelCritical, Reasons: []Reason{{LevelCritical, "CVE-1 (high, Ubuntu)"}}},
		Action: Action{Kind: ActionApt, Text: "Update with apt: apt install --only-upgrade rclone", Why: "fixes CVE-1 (high), in 1.60.1+dfsg-3ubuntu0.24.04.6 — then restart the service"}}
	target := &policy.Target{Line: "1.68", Version: "1.68.2", Policy: "lts-or-n-1"}

	a := ComponentAction([]ScoredInstance{image, aptCrit}, target)
	if a.Kind != ActionApt || !strings.Contains(a.Why, "CVE-1") || !strings.Contains(a.Why, "images: patch to 1.68.2") {
		t.Errorf("apt worst: %+v", a)
	}
	aptLow := aptCrit
	aptLow.Score = Score{Level: LevelLow}
	imageHigh := image
	imageHigh.Score = Score{Level: LevelHigh, Reasons: []Reason{{LevelHigh, "2 release lines behind"}}}
	imageHigh.Action = Action{Kind: ActionUpgrade, Text: "Upgrade to 1.68.2", Why: "2 release lines behind", To: "1.68.2"}
	aptMed := aptCrit
	aptMed.Score = Score{Level: LevelMedium, Reasons: []Reason{{LevelMedium, "CVE-2"}, {LevelMedium, "CVE-3"}, {LevelMedium, "CVE-4"}}}
	a = ComponentAction([]ScoredInstance{aptMed, imageHigh, aptLow}, target)
	if a.Kind != ActionUpdate || strings.Contains(a.Why, "Ubuntu") || strings.Contains(a.Why, "CVE-1") {
		t.Errorf("image worst: the why must come from an image step: %+v", a)
	}
}
