package upstream

import (
	"context"
	"encoding/json"
	"net/url"
	"sort"
	"strings"

	"owl/internal/dpkg"
)

// Ubuntu's own builds of a component (milestone 17): Ubuntu backports fixes, so the package version
// (5.9.13-2ubuntu4.24.04.5) is judged by Ubuntu's security data, not upstream releases — DESIGN.md
// "Software installed without Docker". OSV carries it per source package with fixed versions in Ubuntu's
// numbering, one record per CVE (UBUNTU-CVE-…, with Ubuntu's priority) plus the matching security notices
// (USN-…, no priority: skipped as duplicates).

// UbuntuAdvisory is one CVE as Ubuntu tracks it for a source package.
type UbuntuAdvisory struct {
	ID       string `json:"id"`  // UBUNTU-CVE-2024-6387
	CVE      string `json:"cve"` // CVE-2024-6387
	Severity string `json:"severity"`
	Summary  string `json:"summary,omitempty"`
	URL      string `json:"url"`
	// Releases: OSV ecosystem ("Ubuntu:24.04:LTS") -> affected ranges there. Ubuntu Pro (ESM) releases are
	// left out: no Pro in use, and an LTS out of standard support makes the OS itself Critical.
	Releases map[string][]UbuntuRange `json:"releases"`
}

// UbuntuRange: affected from Introduced ("0" = always) up to Fixed ("" = no fix yet), Debian versions.
type UbuntuRange struct {
	Introduced string `json:"introduced"`
	Fixed      string `json:"fixed,omitempty"`
}

// ubuntuSeverities: Ubuntu's priorities, mapped onto the levels' words (ScoreInstance); "negligible"
// counts as low, "untriaged" / missing as unknown.
var ubuntuSeverities = map[string]string{"critical": "critical", "high": "high", "medium": "medium", "low": "low", "negligible": "low"}

// ubuntuAdvisories fetches Ubuntu's records for a source package: one OSV query for the whole "Ubuntu"
// ecosystem (every release), matched per host release locally.
func (c *Client) ubuntuAdvisories(ctx context.Context, source string) ([]UbuntuAdvisory, bool, error) {
	body, stale, err := c.osvQuery(ctx, "Ubuntu", source)
	if err != nil {
		return nil, false, err
	}
	var vulns []struct {
		ID       string   `json:"id"`
		Upstream []string `json:"upstream"`
		Summary  string   `json:"summary"`
		Details  string   `json:"details"`
		Severity []struct {
			Type  string `json:"type"`
			Score string `json:"score"`
		} `json:"severity"`
		Affected []struct {
			Package struct {
				Name      string `json:"name"`
				Ecosystem string `json:"ecosystem"`
			} `json:"package"`
			Ranges []struct {
				Type   string              `json:"type"`
				Events []map[string]string `json:"events"`
			} `json:"ranges"`
		} `json:"affected"`
	}
	if err := json.Unmarshal(body, &vulns); err != nil {
		return nil, stale, err
	}
	var out []UbuntuAdvisory
	for _, v := range vulns {
		if !strings.HasPrefix(v.ID, "UBUNTU-CVE-") {
			continue // USN-… notices repeat the CVE records without a priority
		}
		a := UbuntuAdvisory{ID: v.ID, CVE: strings.TrimPrefix(v.ID, "UBUNTU-"), Releases: map[string][]UbuntuRange{}}
		for _, u := range v.Upstream {
			if strings.HasPrefix(u, "CVE-") {
				a.CVE = u
				break
			}
		}
		a.URL = "https://ubuntu.com/security/" + url.PathEscape(a.CVE)
		for _, s := range v.Severity {
			if s.Type == "Ubuntu" {
				a.Severity = ubuntuSeverities[strings.ToLower(s.Score)]
			}
		}
		a.Summary = v.Summary
		if a.Summary == "" {
			a.Summary = firstSentence(v.Details)
		}
		for _, af := range v.Affected {
			eco := af.Package.Ecosystem
			if af.Package.Name != source || !strings.HasPrefix(eco, "Ubuntu:") || strings.HasPrefix(eco, "Ubuntu:Pro:") {
				continue
			}
			for _, rg := range af.Ranges {
				if rg.Type == "ECOSYSTEM" {
					a.Releases[eco] = append(a.Releases[eco], ubuntuRanges(rg.Events)...)
				}
			}
		}
		if len(a.Releases) > 0 {
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, stale, nil
}

func ubuntuRanges(events []map[string]string) []UbuntuRange {
	var out []UbuntuRange
	var cur *UbuntuRange
	for _, ev := range events {
		switch {
		case ev["introduced"] != "":
			cur = &UbuntuRange{Introduced: ev["introduced"]}
		case ev["fixed"] != "" && cur != nil:
			cur.Fixed = ev["fixed"]
			out = append(out, *cur)
			cur = nil
		}
	}
	if cur != nil { // no fix yet
		out = append(out, *cur)
	}
	return out
}

func firstSentence(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if i := strings.Index(s, ". "); i > 0 && i < 300 {
		return s[:i+1]
	}
	if len(s) > 300 {
		return s[:300] + "…"
	}
	return s
}

// UbuntuAdvisoriesFor returns Ubuntu's advisories that affect a package version on one release
// (ecosystem from catalog.UbuntuEcosystem), compared as Debian versions. A fixed one has FixedIn and
// RelevantFix set to Ubuntu's fixed version; one Ubuntu hasn't fixed yet is NoFix. No data for the
// release = none (the scorer says when Owl has no Ubuntu data at all).
func UbuntuAdvisoriesFor(info *Info, ecosystem, version string) []Match {
	out := []Match{}
	if info == nil || ecosystem == "" {
		return out
	}
	if _, ok := dpkg.ParseVersion(version); !ok {
		return out
	}
	for _, a := range info.Ubuntu {
		affected, fixed := false, ""
		for _, r := range a.Releases[ecosystem] {
			if r.Introduced != "0" && dpkg.Compare(version, r.Introduced) < 0 {
				continue
			}
			if r.Fixed != "" && dpkg.Compare(version, r.Fixed) >= 0 {
				continue
			}
			affected = true
			if r.Fixed != "" && (fixed == "" || dpkg.Compare(r.Fixed, fixed) > 0) {
				fixed = r.Fixed // several open ranges: the newest fix covers them all
			}
		}
		if !affected {
			continue
		}
		m := Match{Advisory: Advisory{ID: a.ID, Aliases: []string{a.CVE}, Severity: a.Severity, Summary: a.Summary,
			URL: a.URL, Source: "ubuntu"}, Certain: true, NoFix: fixed == ""}
		if fixed != "" {
			m.FixedIn, m.RelevantFix = []string{fixed}, fixed
		}
		out = append(out, m)
	}
	return out
}
