package report

import (
	"strings"
	"testing"

	"owl/internal/inventory"
	"owl/internal/policy"
	"owl/internal/upstream"
)

// Real endoflife.date shapes (2026-11-29), trimmed.
func ubuntuInfo() *upstream.Info {
	return &upstream.Info{Lines: []upstream.ReleaseLine{
		{Name: "26.10", Latest: "26.10", EOLDate: day("2027-07-15")},
		{Name: "26.04", Latest: "26.04.1", LTS: true, EOLDate: day("2031-05-29")},
		{Name: "25.10", Latest: "25.10", EOLDate: day("2026-07-01")},
		{Name: "25.04", Latest: "25.04", EOLDate: day("2026-01-17")},
		{Name: "24.10", Latest: "24.10", EOLDate: day("2025-07-10")},
		{Name: "24.04", Latest: "24.04.3", LTS: true, EOLDate: day("2029-05-31")},
		{Name: "23.10", Latest: "23.10", EOLDate: day("2024-07-11")},
		{Name: "22.04", Latest: "22.04.5", LTS: true, EOLDate: day("2027-06-01")},
		{Name: "20.04", Latest: "20.04.6", LTS: true, EOLDate: day("2025-05-31")},
	}}
}

func dockerInfo() *upstream.Info {
	return &upstream.Info{AdvisorySource: "github-repo", Lines: []upstream.ReleaseLine{
		{Name: "29", Latest: "29.10.1"}, {Name: "28", Latest: "28.5.2", EOLDate: day("2026-05-13")},
		{Name: "27", Latest: "27.5.1", EOLDate: day("2025-05-03")},
	}}
}

func hostScore(version string, info *upstream.Info, noPatch bool) (Score, Action) {
	sp, _ := policy.Parse(policy.Default)
	t, _ := policy.Resolve(sp, info.Lines, now)
	in := inventory.Instance{Version: version, Status: "identified", NoPatch: noPatch}
	s := ScoreInstance(in, info, &t, nil, now)
	return s, ActionFor(in, s, &t, info)
}

// The three rules agreed 2026-11-29 (DESIGN.md "Priority"), on the data that showed the problem.
func TestHostScoring(t *testing.T) {
	cases := []struct {
		name, version string
		info          *upstream.Info
		noPatch       bool
		level         Level
		reason, act   string
		notIn         string
	}{
		// OS: no "patch available" (VERSION_ID has no point release); LTS lines counted alone.
		{"ubuntu on the target LTS", "26.04", ubuntuInfo(), true, LevelOK, "", "Up to date", "Patch"},
		{"ubuntu one LTS behind", "24.04", ubuntuInfo(), true, LevelMedium, "1 LTS release behind target 26.04.1", "Upgrade to 26.04.1", "Patch to 24.04.3"},
		{"ubuntu two LTS behind, EOL soon-ish but supported", "22.04", ubuntuInfo(), true, LevelMedium, "2 LTS releases behind", "Plan the move to 26.04.1", "Patch"},
		{"ubuntu EOL", "20.04", ubuntuInfo(), true, LevelCritical, "end-of-life since 2025-05-31", "Upgrade to 26.04.1", "Patch"},
		{"ubuntu interim: lines count normally", "25.10", ubuntuInfo(), true, LevelCritical, "end-of-life", "", ""},
		// Docker: the policy targets 29 (28 is EOL), so the advice is usable.
		{"docker current", "29.10.1", dockerInfo(), false, LevelOK, "", "Up to date", ""},
		{"docker patch", "29.8.2", dockerInfo(), false, LevelLow, "patch available: 29.10.1", "Patch to 29.10.1", ""},
		{"docker 28", "28.5.2", dockerInfo(), false, LevelCritical, "release line 28 is end-of-life since 2026-05-13", "Upgrade to 29.10.1", "targets it"},
	}
	for _, c := range cases {
		s, a := hostScore(c.version, c.info, c.noPatch)
		all := a.Text + " | " + a.Why
		for _, r := range s.Reasons {
			all += " | " + r.Text
		}
		if s.Level != c.level || c.reason != "" && !has(s, c.reason) || c.act != "" && !strings.Contains(a.Text, c.act) ||
			c.notIn != "" && strings.Contains(all, c.notIn) {
			t.Errorf("%s (%s): %s %+v → %+v", c.name, c.version, s.Level, s.Reasons, a)
		}
	}
	// Without NoPatch (an image of the same shape), the patch rule still applies.
	if s, _ := hostScore("26.04", ubuntuInfo(), false); s.Level != LevelLow {
		t.Errorf("images keep the patch rule: %s", s.Level)
	}
}

// LTS counting is general: Prometheus 3.5 LTS vs target 3.13 LTS is 1 LTS release behind, not 8 lines;
// a non-LTS version counts every line as before.
func TestLTSCounting(t *testing.T) {
	info := &upstream.Info{AdvisorySource: "github-repo", Lines: []upstream.ReleaseLine{{Name: "3.16", Latest: "3.16.1"}, {Name: "3.15", Latest: "3.15.2"},
		{Name: "3.14", Latest: "3.14.3"}, {Name: "3.13", Latest: "3.13.4", LTS: true, EOLDate: day("2027-11-01")}, {Name: "3.12", Latest: "3.12.2"},
		{Name: "3.11", Latest: "3.11.3"}, {Name: "3.10", Latest: "3.10.1"}, {Name: "3.9", Latest: "3.9.1"}, {Name: "3.8", Latest: "3.8.1"},
		{Name: "3.7", Latest: "3.7.3"}, {Name: "3.6", Latest: "3.6.2"}, {Name: "3.5", Latest: "3.5.6", LTS: true, EOLDate: day("2027-07-31")}}}
	s, a := hostScore("3.5.6", info, false)
	if s.LinesBehind != 1 || !s.LTSLines || s.Level != LevelMedium || !has(s, "1 LTS release behind target 3.13.4") || !strings.Contains(a.Why, "1 LTS release behind") {
		t.Errorf("LTS: %+v %+v", s, a)
	}
	s, _ = hostScore("3.10.1", info, false)
	if s.LinesBehind != 3 || s.LTSLines || !has(s, "3 release lines behind") {
		t.Errorf("non-LTS: %+v", s)
	}
}
