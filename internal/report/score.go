// Package report scores every running component and builds the combined report (levels, reasons,
// targets, drift). Levels are rule-based and deterministic — see DESIGN.md "Priority". Claude may
// explain a level later, but never sets one.
package report

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"owl/internal/catalog"
	"owl/internal/inventory"
	"owl/internal/policy"
	"owl/internal/upstream"
)

type Level string

const (
	LevelCritical Level = "critical"
	LevelHigh     Level = "high"
	LevelMedium   Level = "medium"
	LevelLow      Level = "low"
	LevelUnknown  Level = "unknown" // no upstream data: never shown as OK
	LevelOK       Level = "ok"
)

// Rank orders levels by urgency.
func (l Level) Rank() int {
	switch l {
	case LevelCritical:
		return 5
	case LevelHigh:
		return 4
	case LevelMedium:
		return 3
	case LevelLow:
		return 2
	case LevelUnknown:
		return 1
	}
	return 0
}

// EOLSoon is how close an end-of-life date must be to raise the level to High.
const EOLSoon = 90 * 24 * time.Hour

type Reason struct {
	Level Level  `json:"level"`
	Text  string `json:"text"`
}

type Score struct {
	Level        Level    `json:"level"`
	Reasons      []Reason `json:"reasons"`         // what determined the level, worst first
	Notes        []string `json:"notes,omitempty"` // informational, don't change the level
	Line         string   `json:"line,omitempty"`  // release line the running version belongs to
	LinesBehind  int      `json:"linesBehind"`
	LatestInLine string   `json:"latestInLine,omitempty"`
	// Advisories that count (certain, with a fix) — the evidence behind security reasons.
	Advisories []upstream.Match `json:"advisories,omitempty"`
	// EOL is set when the running release line is past end-of-life (structured, so callers don't parse
	// reason text). Review counts advisories that need a human look (no clear fixed range).
	EOL    *EOLInfo `json:"eol,omitempty"`
	Review int      `json:"review,omitempty"`
	// EOLSoon is the end-of-life date of the running line when it's within EOLSoon (the High reason).
	EOLSoon *time.Time `json:"eolSoon,omitempty"`
	// Supported: 2+ lines behind, but upstream still supports this line ("8.19 supported until
	// 2027-07-15") — why the level is Medium, not High. The action then patches within the line first.
	Supported string `json:"supported,omitempty"`
	// StillRunning: an older version the pods still run that scores worse than the template's version
	// and so decided the level (see WithRunning). Empty when the template's version decides.
	StillRunning string `json:"stillRunning,omitempty"`
	// TemplateLevel is the template version's own level when StillRunning raised it (what the action for
	// the template is derived from).
	TemplateLevel Level `json:"templateLevel,omitempty"`
	// LTSLines: LinesBehind counts LTS releases only (target and running line are both LTS).
	LTSLines bool `json:"ltsLines,omitempty"`
	// UbuntuNoFix: Ubuntu's build of a package is affected by CVEs Ubuntu hasn't fixed yet (a note, not a level).
	UbuntuNoFix int `json:"ubuntuNoFix,omitempty"`
}

// LinesText: "2 release lines" / "1 LTS release" — how LinesBehind is counted.
func (s Score) LinesText() string {
	if s.LTSLines {
		return Plural(s.LinesBehind, "LTS release")
	}
	return Plural(s.LinesBehind, "release line")
}

// RunningScore is the score of a version the pods still run (Instance.RunningVersions).
type RunningScore struct {
	Version string
	Score   Score
}

// WithRunning raises an instance's score to the worst version its pods actually run: a vulnerable or
// EOL version that still serves traffic must not look fixed because the template changed. The other
// fields keep describing the template's version (what the workload is configured to run); only the
// level and the reasons change. A running version counts only when it is strictly worse, and its reasons
// that are worse than the template's level are added as "pods still run <v>: …".
func WithRunning(s Score, running []RunningScore) Score {
	worst := -1
	for i, r := range running {
		if r.Score.Level.Rank() > s.Level.Rank() && (worst < 0 || r.Score.Level.Rank() > running[worst].Score.Level.Rank()) {
			worst = i
		}
	}
	if worst < 0 {
		return s
	}
	r := running[worst]
	out := s
	out.Reasons = append([]Reason{}, s.Reasons...)
	for _, x := range r.Score.Reasons {
		if x.Level.Rank() > s.Level.Rank() {
			out.Reasons = append(out.Reasons, Reason{x.Level, "pods still run " + r.Version + ": " + x.Text})
		}
	}
	sort.SliceStable(out.Reasons, func(i, j int) bool { return out.Reasons[i].Level.Rank() > out.Reasons[j].Level.Rank() })
	out.Level, out.StillRunning, out.TemplateLevel = r.Score.Level, r.Version, s.Level
	return out
}

type EOLInfo struct {
	Line  string     `json:"line"`
	Since *time.Time `json:"since,omitempty"`
}

func (s *Score) add(l Level, format string, args ...any) {
	s.Reasons = append(s.Reasons, Reason{l, fmt.Sprintf(format, args...)})
	if l.Rank() > s.Level.Rank() {
		s.Level = l
	}
}

// ScoreInstance applies the priority rules to one running instance. matches are the advisories for
// its version (nil when not evaluated, e.g. unpinned). target is nil when no policy target could be
// resolved. Reasons come back worst first.
func ScoreInstance(in inventory.Instance, info *upstream.Info, target *policy.Target, matches []upstream.Match, now time.Time) Score {
	s := Score{Level: LevelOK, Reasons: []Reason{}}
	defer func() {
		sort.SliceStable(s.Reasons, func(i, j int) bool { return s.Reasons[i].Level.Rank() > s.Reasons[j].Level.Rank() })
	}()
	if in.PackageBuild == inventory.BuildUbuntu {
		scoreUbuntu(&s, in, info, matches)
		return s
	}

	// Unpinned is Medium regardless of upstream data: the fix (pin a version) doesn't depend on it.
	if in.Status == string(catalog.StatusUnpinned) {
		s.add(LevelMedium, "unpinned image tag (%s): exact version unknown — pin a version", in.Image)
	}
	var lines []upstream.ReleaseLine
	if info != nil {
		lines = policy.UsableLines(info.Lines)
	}
	if len(lines) == 0 {
		s.add(LevelUnknown, "no upstream release data")
		return s
	}

	// Lifecycle of the whole project.
	if info.Retired {
		last := "never"
		if info.LastReleaseAt != nil {
			last = info.LastReleaseAt.Format(time.DateOnly)
		}
		s.add(LevelCritical, "upstream project retired (repository archived, last release %s) — plan a replacement", last)
	} else if info.Archived {
		s.Notes = append(s.Notes, "upstream repository is archived but still releasing — check where development moved")
	}
	if in.Status == string(catalog.StatusUnpinned) {
		return s // version-based rules can't be applied to an unknown version
	}
	v, ok := catalog.ParseVersion(in.Version, "")
	if !ok {
		s.add(LevelUnknown, "version %q not understood", in.Version)
		return s
	}

	// Security.
	review, noFix := 0, 0
	for _, m := range matches {
		switch {
		case !m.Certain:
			review++
			continue
		case m.NoFix:
			noFix++
			continue
		}
		s.Advisories = append(s.Advisories, m)
		fixed := ""
		if m.RelevantFix != "" {
			fixed = ", fixed in " + m.RelevantFix
		} else if len(m.FixedIn) > 0 {
			fixed = ", fixed in " + strings.Join(m.FixedIn, " / ")
		}
		id := advisoryLabel(m.Advisory)
		switch m.Severity {
		case "critical", "high":
			s.add(LevelCritical, "%s (%s)%s", id, m.Severity, fixed)
		case "moderate", "medium":
			s.add(LevelMedium, "%s (%s)%s", id, m.Severity, fixed)
		case "low":
			s.add(LevelLow, "%s (low)%s", id, fixed)
		default:
			s.add(LevelMedium, "%s (severity unknown)%s", id, fixed)
		}
	}
	if noFix > 0 {
		s.Notes = append(s.Notes, fmt.Sprintf("%d advisories affect this version with no fixed version listed", noFix))
	}
	s.Review = review
	if review > 0 {
		s.Notes = append(s.Notes, fmt.Sprintf("%d advisories need review (upstream data doesn't say which versions are fixed)", review))
	}
	if info.AdvisorySource == "" {
		s.Notes = append(s.Notes, "no advisory data for this component — vulnerability status unknown")
	}

	// Release line: EOL. A version whose line isn't listed sits between known lines (or below all of
	// them); it's EOL if the next older listed line is EOL — a version older than an EOL line is EOL.
	pos, exact := policy.Position(v, lines)
	if exact {
		l := lines[pos]
		s.Line, s.LatestInLine = l.Name, l.Latest
		switch {
		case policy.IsEOL(l, now):
			when := ""
			if l.EOLDate != nil {
				when = " since " + l.EOLDate.Format(time.DateOnly)
			}
			s.add(LevelCritical, "release line %s is end-of-life%s", l.Name, when)
			s.EOL = &EOLInfo{Line: l.Name, Since: l.EOLDate}
		case l.EOLDate != nil && l.EOLDate.Sub(now) <= EOLSoon:
			s.add(LevelHigh, "release line %s reaches end-of-life on %s", l.Name, l.EOLDate.Format(time.DateOnly))
			s.EOLSoon = l.EOLDate
		}
	} else {
		// lines[pos] is the next older listed line (pos == len: older than all of them, judged by the
		// oldest). Lines further down don't matter: a 1.35 nobody lists yet isn't EOL because 1.29 is.
		olderEOL := pos < len(lines) && policy.IsEOL(lines[pos], now)
		switch {
		case olderEOL || pos == len(lines) && len(lines) > 0 && policy.IsEOL(lines[len(lines)-1], now):
			s.add(LevelCritical, "version %s is older than end-of-life release lines (not tracked upstream any more)", in.Version)
			s.EOL = &EOLInfo{Line: in.Version}
		case pos == len(lines):
			s.Notes = append(s.Notes, "version is older than every release line upstream data covers")
		}
	}

	// Position vs target.
	if target == nil {
		s.add(LevelUnknown, "no version target could be resolved for the policy")
		return s
	}
	tv, ok := catalog.ParseVersion(target.Version, "")
	if !ok {
		s.add(LevelUnknown, "target version %q not understood", target.Version)
		return s
	}
	if v.Compare(tv) >= 0 {
		if s.LatestInLine != "" && !in.NoPatch {
			if lv, ok := catalog.ParseVersion(s.LatestInLine, ""); ok && v.Compare(lv) < 0 {
				s.add(LevelLow, "patch available: %s", s.LatestInLine)
			}
		}
		return s
	}
	targetPos, targetListed := policy.Position(tv, lines)
	s.LinesBehind = pos - targetPos
	if exact && targetListed && lines[pos].LTS && lines[targetPos].LTS {
		// Both LTS: interim releases in between (Ubuntu 24.10, 25.04, 25.10) don't count — "1 LTS release
		// behind", not "4 release lines" (DESIGN.md "Priority", 2026-11-29).
		n := 0
		for _, l := range lines[targetPos+1 : pos+1] {
			if l.LTS {
				n++
			}
		}
		s.LinesBehind, s.LTSLines = n, true
	}
	if !targetListed {
		// The target's line isn't in upstream data (e.g. an exact pin beyond it): positions can't count
		// lines we don't know, so use the version distance itself.
		s.LinesBehind = max(s.LinesBehind, lineDistance(v, tv, lines))
	}
	sup := ""
	if exact {
		sup = supported(lines[pos], now)
	}
	switch {
	case s.LinesBehind >= 2 && sup != "":
		// Far behind, but upstream still supports this line (endoflife.date says so, and it doesn't end
		// within EOLSoon): planning work, like one line behind — not the "probably unsupported" High.
		s.add(LevelMedium, "%s behind target %s (%s); %s", s.LinesText(), target.Version, target.Policy, sup)
		s.Supported = sup
	case s.LinesBehind >= 2:
		s.add(LevelHigh, "%s behind target %s (%s)", s.LinesText(), target.Version, target.Policy)
	case s.LinesBehind == 1:
		s.add(LevelMedium, "%s behind target %s (%s)", s.LinesText(), target.Version, target.Policy)
	case in.NoPatch:
		// A host OS on the target's line: the point release is apt's/dnf's job and Owl can't see it.
	default:
		s.add(LevelLow, "patch available: %s", target.Version)
	}
	return s
}

// scoreUbuntu: an Ubuntu build of a package is judged only by Ubuntu's security fixes for the host's
// release (DESIGN.md milestone 17): Ubuntu backports fixes, so upstream lines, EOL and targets would be
// false alarms. Levels from Ubuntu's priority — critical/high with a fix → Critical, medium → Medium,
// low/negligible → Low; not fixed yet → a note. Support itself is the OS component's job.
func scoreUbuntu(s *Score, in inventory.Instance, info *upstream.Info, matches []upstream.Match) {
	switch {
	case in.Distro == "":
		s.add(LevelUnknown, "%s", nonEmpty(in.Reason, "not an Ubuntu release Owl knows"))
		return
	case info == nil || !info.UbuntuFetched:
		s.add(LevelUnknown, "no Ubuntu security data yet")
		return
	}
	noFix := 0
	for _, m := range matches {
		if m.NoFix {
			noFix++
			continue
		}
		s.Advisories = append(s.Advisories, m)
		id := advisoryLabel(m.Advisory)
		switch m.Severity {
		case "critical", "high":
			s.add(LevelCritical, "%s (%s, Ubuntu), fixed in %s", id, m.Severity, m.RelevantFix)
		case "medium":
			s.add(LevelMedium, "%s (medium, Ubuntu), fixed in %s", id, m.RelevantFix)
		case "low":
			s.add(LevelLow, "%s (low, Ubuntu), fixed in %s", id, m.RelevantFix)
		default:
			s.add(LevelMedium, "%s (not yet rated by Ubuntu), fixed in %s", id, m.RelevantFix)
		}
	}
	s.UbuntuNoFix = noFix
	if noFix > 0 {
		note := fmt.Sprintf("%d advisories affect this version and Ubuntu hasn't released a fix yet", noFix)
		if noFix == 1 {
			note = "1 advisory affects this version and Ubuntu hasn't released a fix yet"
		}
		s.Notes = append(s.Notes, note)
	}
}

func nonEmpty(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// supported says why a release line is still supported upstream ("8.19 supported until 2027-07-15"), or
// "" when Owl can't tell or it isn't: EOL, ending within EOLSoon, or a line without lifecycle data
// (GitHub-derived lines have no end date and no maintained flag).
func supported(l upstream.ReleaseLine, now time.Time) string {
	switch {
	case policy.IsEOL(l, now), l.Maintained != nil && !*l.Maintained: // ended, or no longer maintained
		return ""
	case l.EOLDate != nil:
		if l.EOLDate.Sub(now) <= EOLSoon {
			return ""
		}
		return l.Name + " supported until " + l.EOLDate.Format(time.DateOnly)
	case l.Maintained != nil && *l.Maintained:
		return l.Name + " still maintained upstream"
	}
	return ""
}

// lineDistance counts release lines between v and t from the versions: majors for products whose
// lines are majors (Postgres "17"), otherwise minors; a major jump counts as at least 2 lines.
func lineDistance(v, t catalog.Version, lines []upstream.ReleaseLine) int {
	majorLines := false
	if lv, ok := catalog.ParseVersion(lines[0].Name, ""); ok && lv.Parts == 1 {
		majorLines = true
	}
	switch {
	case majorLines:
		return t.Major - v.Major
	case t.Major != v.Major:
		return max(2, t.Major-v.Major)
	}
	return t.Minor - v.Minor
}

// advisoryLabel prefers a CVE ID (what people search for), falling back to the advisory ID.
func advisoryLabel(a upstream.Advisory) string {
	for _, id := range append([]string{a.ID}, a.Aliases...) {
		if strings.HasPrefix(id, "CVE-") {
			return id
		}
	}
	return a.ID
}
