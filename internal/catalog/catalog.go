// Package catalog identifies which upstream component (and version) a container image is.
package catalog

import (
	_ "embed"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"sigs.k8s.io/yaml"

	"owl/internal/dpkg"
)

//go:embed catalog.yaml
var builtin []byte

type Component struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Images       []string `json:"images"`
	GitHub       string   `json:"github,omitempty"`
	EOL          string   `json:"eol,omitempty"`
	VersionParts int      `json:"versionParts,omitempty"`
	TagPrefix    string   `json:"tagPrefix,omitempty"`
	// Source: "cluster" = version from the cluster's nodes (Kubernetes, RKE2, k3s), "host" = from a Docker
	// host's engine or OS (milestone 16) — not from an image.
	Source string `json:"source,omitempty"`
	// ReleaseTagPrefix filters GitHub release tags to this component's own releases.
	ReleaseTagPrefix string      `json:"releaseTagPrefix,omitempty"`
	OSV              *OSVPackage `json:"osv,omitempty"`
	Notes            string      `json:"notes,omitempty"`
	// ReleaseNotes names where upgrade summaries read release notes when the GitHub releases don't
	// carry them (see ReleaseNoteSources). Empty = GitHub release bodies.
	ReleaseNotes string `json:"releaseNotes,omitempty"`
	// VersionPattern (custom components): a regexp whose groups, joined with ".", are the version in an
	// image tag — for tags ParseVersion can't read, like 9.7_p1-r4-ls163.
	VersionPattern string `json:"versionPattern,omitempty"`
	// BundledWith (built-in only): image name -> what ships and upgrades that image itself: a distribution
	// ("rke2" | "k3s", e.g. rancher/hardened-coredns -> rke2; applies in clusters of that distribution) or
	// another built-in component's id (quay.io/cilium/cilium-envoy -> cilium; applies everywhere). The
	// recommended action is then "upgrade RKE2/Cilium", not "upgrade CoreDNS/Envoy"; levels are unchanged.
	BundledWith map[string]string `json:"bundledWith,omitempty"`
	// Packages (milestone 17): installed dpkg package names that are this component on a Docker host
	// (strongswan, strongswan-swanctl, charon-systemd). Agents report only names some component lists.
	Packages []string `json:"packages,omitempty"`
	// Ubuntu: the component's source package in Ubuntu (openssh for openssh-server) — set when Ubuntu
	// itself builds it: those packages are scored by Ubuntu's security fixes (OSV), not upstream releases.
	// Empty = only vendor .debs exist (OpenZiti), scored like the component's images.
	Ubuntu string `json:"ubuntu,omitempty"`
	// Custom: added in the UI (stored in the database), not part of the built-in catalog.
	Custom bool `json:"custom,omitempty"`

	refs      []Ref             // parsed Images, built once in prepare()
	bundled   map[string]string // BundledWith keyed by normalized image name
	versionRe *regexp.Regexp
}

type OSVPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

// checkPackages: valid Debian names (they go to agents), a package belongs to one component only, and
// a package-only component without Ubuntu builds needs GitHub (vendor builds are scored by its releases).
func checkPackages(comp *Component) error {
	for _, p := range comp.Packages {
		if !dpkg.ValidName(p) {
			return fmt.Errorf("package %q is not a valid Debian package name", p)
		}
	}
	if comp.Ubuntu != "" && (len(comp.Packages) == 0 || !dpkg.ValidName(comp.Ubuntu)) {
		return fmt.Errorf("ubuntu %q needs packages and a valid source package name", comp.Ubuntu)
	}
	if len(comp.Packages) > 0 && comp.Ubuntu == "" && comp.GitHub == "" {
		return errors.New("packages need ubuntu (Ubuntu builds them) or github (vendor builds)")
	}
	return nil
}

// ByPackage returns the component that lists the installed package name, or nil.
func (c *Catalog) ByPackage(name string) *Component {
	for i := range c.Components {
		if slices.Contains(c.Components[i].Packages, name) {
			return &c.Components[i]
		}
	}
	return nil
}

// WatchedPackages is every package name some component lists, sorted and unique: what host agents report.
func (c *Catalog) WatchedPackages() []string {
	seen := map[string]bool{}
	out := []string{}
	for i := range c.Components {
		for _, p := range c.Components[i].Packages {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	sort.Strings(out)
	return out
}

// ByID returns the component with the given ID, or nil.
func (c *Catalog) ByID(id string) *Component {
	for i := range c.Components {
		if c.Components[i].ID == id {
			return &c.Components[i]
		}
	}
	return nil
}

type Catalog struct {
	Components []Component `json:"components"`
	// InternalRegistries mark in-house images (inventory only, no upstream checks), e.g.
	// registry.gitlab.example.com.
	InternalRegistries []string `json:"-"`
}

// Builtin returns the embedded catalog.
// ReleaseNoteSources are the valid values of Component.ReleaseNotes (implemented in internal/upstream).
var ReleaseNoteSources = []string{"kubernetes-changelog", "redis-releasenotes", "haproxy-changelog", "postgres-release-notes"}

func Builtin() (*Catalog, error) {
	var c Catalog
	if err := yaml.UnmarshalStrict(builtin, &c); err != nil {
		return nil, fmt.Errorf("builtin catalog: %w", err)
	}
	seen := map[string]bool{}
	for i := range c.Components {
		comp := &c.Components[i]
		fromSource := comp.Source == "cluster" || comp.Source == "host"
		matched := len(comp.Images) > 0 || len(comp.Packages) > 0 // by image or by apt package (milestone 17)
		if comp.ID == "" || seen[comp.ID] || matched == fromSource || comp.Source != "" && !fromSource {
			return nil, fmt.Errorf("builtin catalog: invalid or duplicate component %q", comp.ID)
		}
		if err := checkPackages(comp); err != nil {
			return nil, fmt.Errorf("builtin catalog: %s: %w", comp.ID, err)
		}
		seen[comp.ID] = true
		if comp.ReleaseNotes != "" && !slices.Contains(ReleaseNoteSources, comp.ReleaseNotes) {
			return nil, fmt.Errorf("builtin catalog: %s: unknown releaseNotes %q", comp.ID, comp.ReleaseNotes)
		}
		if comp.Custom {
			return nil, fmt.Errorf("builtin catalog: %s: custom is only for components added in the UI", comp.ID)
		}
		for img := range comp.BundledWith {
			if !slices.Contains(comp.Images, img) {
				return nil, fmt.Errorf("builtin catalog: %s: bundledWith %s must be one of its images", comp.ID, img)
			}
		}
		if err := comp.prepare(); err != nil {
			return nil, fmt.Errorf("builtin catalog: %s: %w", comp.ID, err)
		}
	}
	owner := map[string]string{}
	for _, comp := range c.Components {
		for _, p := range comp.Packages {
			if o, dup := owner[p]; dup {
				return nil, fmt.Errorf("builtin catalog: package %s is listed by both %s and %s", p, o, comp.ID)
			}
			owner[p] = comp.ID
		}
	}
	for _, comp := range c.Components { // a distribution or another built-in component
		for img, by := range comp.BundledWith {
			if by == comp.ID || !slices.Contains(Distributions, by) && !seen[by] {
				return nil, fmt.Errorf("builtin catalog: %s: bundledWith %s: %q is neither rke2/k3s nor another component", comp.ID, img, by)
			}
		}
	}
	return &c, nil
}

type Status string

const (
	StatusIdentified   Status = "identified"   // known component with a pinned version
	StatusUnpinned     Status = "unpinned"     // known component, but tag doesn't pin a version
	StatusInHouse      Status = "in_house"     // from an internal registry: inventory only
	StatusUnrecognized Status = "unrecognized" // not in the catalog
	StatusIgnored      Status = "ignored"      // unrecognized, and the user chose to ignore it
)

// Identification is the result of matching one image against the catalog.
type Identification struct {
	Ref       Ref
	Component *Component // nil unless identified/unpinned
	Status    Status
	Version   *Version // parsed upstream version; nil if unpinned/unknown
	Reason    string   // why unpinned/unrecognized, human readable
	// BundledWith: what ships this image (a distribution or a component id), from the catalog entry that
	// matched. For a distribution, whether it applies depends on the cluster (the inventory checks).
	BundledWith string
	// NoPatch: the version has no patch level Owl can see (a host OS's VERSION_ID: "24.04", "12") — the
	// scorer never says "patch available" within its line (DESIGN.md "Priority", 2026-11-29).
	NoPatch bool
}

// Distributions are the Kubernetes distributions Owl reads from node versions (source: cluster).
var Distributions = []string{"rke2", "k3s"}

func (c *Catalog) Identify(image string) Identification {
	ref := ParseRef(image)
	id := Identification{Ref: ref}
	for _, reg := range c.InternalRegistries {
		if reg != "" && (ref.Registry == reg || strings.HasSuffix(ref.Registry, "."+reg)) {
			id.Status = StatusInHouse
			if v, ok := ParseVersion(ref.Tag, ""); ok {
				id.Version = &v
			}
			return id
		}
	}
	comp, pat := c.match(ref)
	if comp == nil {
		id.Status, id.Reason = StatusUnrecognized, "image not in catalog"
		return id
	}
	id.BundledWith = comp.bundled[pat.Name()]
	return identifyAs(id, comp)
}

// IdentifyAs identifies image as the given component regardless of the catalog's image patterns
// (a user mapped an unrecognized repository to it). The version rules are the component's own.
func (c *Catalog) IdentifyAs(image string, comp *Component) Identification {
	return identifyAs(Identification{Ref: ParseRef(image)}, comp)
}

func identifyAs(id Identification, comp *Component) Identification {
	ref := id.Ref
	id.Component = comp
	if ref.Tag == "" { // digest-only
		id.Status, id.Reason = StatusUnpinned, "pinned by digest only — version unknown"
		return id
	}
	tag, prefix := ref.Tag, comp.TagPrefix
	if comp.versionRe != nil {
		if comp.TagPrefix != "" && !strings.HasPrefix(ref.Tag, comp.TagPrefix) {
			id.Status, id.Reason = StatusUnpinned, fmt.Sprintf("tag %q doesn't start with %q", ref.Tag, comp.TagPrefix)
			return id
		}
		t, ok := comp.versionFromTag(strings.TrimPrefix(ref.Tag, comp.TagPrefix))
		if !ok {
			id.Status, id.Reason = StatusUnpinned, fmt.Sprintf("tag %q doesn't match the component's version pattern", ref.Tag)
			return id
		}
		tag, prefix = t, ""
	}
	v, ok := ParseVersion(tag, prefix)
	switch {
	case !ok:
		id.Status, id.Reason = StatusUnpinned, fmt.Sprintf("tag %q is not a version", ref.Tag)
	case v.Parts < comp.VersionParts:
		id.Status, id.Reason = StatusUnpinned, fmt.Sprintf("floating tag %q (moves with new releases)", ref.Tag)
		id.Version = &v
	default:
		id.Status, id.Version = StatusIdentified, &v
	}
	return id
}

// match returns the component that claims ref and the image pattern that matched.
func (c *Catalog) match(ref Ref) (*Component, Ref) {
	// Exact name match wins over a mirror-suffix match, so e.g. bitnami/redis is never claimed by a
	// shorter pattern of another component.
	for i := range c.Components {
		for _, p := range c.Components[i].refs {
			if p.Registry == ref.Registry && p.Repository == ref.Repository {
				return &c.Components[i], p
			}
		}
	}
	if publicRegistries[ref.Registry] {
		// On public registries a longer path is someone else's image (ghcr.io/myorg/bitnami/redis is a
		// fork), not a mirror. Mirrors/pull-through caches live on private registries.
		return nil, Ref{}
	}
	for i := range c.Components {
		for _, p := range c.Components[i].refs {
			if ref.mirrorOf(p) {
				return &c.Components[i], p
			}
		}
	}
	return nil, Ref{}
}

// ClusterVersions identifies the Kubernetes version and distribution from a version string like
// "v1.30.4+rke2r1" or "v1.33.6+k3s1". The distribution's own version is the full string (RKE2/k3s
// release names are "v1.30.4+rke2r1").
func (c *Catalog) ClusterVersions(gitVersion string) []Identification {
	var out []Identification
	v, ok := ParseVersion(gitVersion, "")
	byID := c.ByID
	if k := byID("kubernetes"); k != nil {
		id := Identification{Component: k, Ref: Ref{Raw: gitVersion}}
		if ok {
			kv := v
			kv.Build = "" // the Kubernetes version itself; the distro revision belongs to rke2/k3s
			id.Status, id.Version = StatusIdentified, &kv
		} else {
			id.Status, id.Reason = StatusUnpinned, "unparseable Kubernetes version "+gitVersion
		}
		out = append(out, id)
	}
	for _, distro := range Distributions {
		if i := strings.Index(gitVersion, "+"+distro); i >= 0 {
			if d := byID(distro); d != nil && ok {
				dv := v
				dv.Build = gitVersion[i+1:] // keep the distro revision: v1.30.4+rke2r2 != +rke2r1
				out = append(out, Identification{Component: d, Ref: Ref{Raw: gitVersion}, Status: StatusIdentified, Version: &dv})
			}
		}
	}
	return out
}

// Version is a parsed numeric version. Parts says how many numbers the tag actually had (a floating
// tag like "16" has Parts=1).
type Version struct {
	Major, Minor, Patch int
	Parts               int
	Prerelease          string // e.g. rc1, beta.2 — empty for stable
	// Build is distribution build metadata, e.g. "rke2r1" in v1.30.4+rke2r1. Unlike semver it does
	// order releases (rke2r2 is a newer RKE2 release of the same Kubernetes version).
	Build    string
	Original string // the tag as found
}

func (v Version) String() string {
	s := strconv.Itoa(v.Major)
	if v.Parts >= 2 {
		s += "." + strconv.Itoa(v.Minor)
	}
	if v.Parts >= 3 {
		s += "." + strconv.Itoa(v.Patch)
	}
	if v.Prerelease != "" {
		s += "-" + v.Prerelease
	}
	if v.Build != "" {
		s += "+" + v.Build
	}
	return s
}

// Compare returns -1, 0, 1. Pre-releases sort before the release they precede.
func (v Version) Compare(o Version) int {
	for _, d := range [3]int{v.Major - o.Major, v.Minor - o.Minor, v.Patch - o.Patch} {
		if d < 0 {
			return -1
		} else if d > 0 {
			return 1
		}
	}
	switch {
	case v.Prerelease == o.Prerelease:
		return naturalCompare(v.Build, o.Build)
	case v.Prerelease == "":
		return 1
	case o.Prerelease == "":
		return -1
	}
	return naturalCompare(v.Prerelease, o.Prerelease)
}

// naturalCompare compares strings with embedded numbers numerically: rc.2 < rc.10, rke2r1 < rke2r2.
func naturalCompare(a, b string) int {
	for a != "" && b != "" {
		ai, bi := chunk(a), chunk(b)
		ca, cb := a[:ai], b[:bi]
		a, b = a[ai:], b[bi:]
		na, errA := strconv.Atoi(ca)
		nb, errB := strconv.Atoi(cb)
		switch {
		case errA == nil && errB == nil:
			if na != nb {
				if na < nb {
					return -1
				}
				return 1
			}
		case ca != cb:
			return strings.Compare(ca, cb)
		}
	}
	return strings.Compare(a, b) // the longer remainder sorts later
}

// chunk returns the length of the leading run of digits or non-digits.
func chunk(s string) int {
	digit := s[0] >= '0' && s[0] <= '9'
	i := 1
	for i < len(s) && (s[i] >= '0' && s[i] <= '9') == digit {
		i++
	}
	return i
}

var (
	versionRe = regexp.MustCompile(`^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(.*)$`)
	// prereleaseRe recognises real pre-releases in the suffix; anything else (hardened3, build2024…,
	// debian-12-r20, alpine, k3s1) is a vendor build suffix and ignored.
	// Pre-releases, including Elastic's SNAPSHOT and OpenTelemetry's nightly builds (0.166.0-nightly.c02ef6a
	// comes before the 0.166.0 release, it isn't one).
	prereleaseRe = regexp.MustCompile(`^[-.]?((?:alpha|beta|rc|pre|dev|snapshot|nightly)(?:[.-]?\d+)?)`)
)

// ParseVersion extracts the upstream version from an image tag, ignoring vendor build suffixes.
func ParseVersion(tag, prefix string) (Version, bool) {
	t := strings.TrimPrefix(tag, prefix)
	m := versionRe.FindStringSubmatch(t)
	if m == nil {
		return Version{}, false
	}
	v := Version{Original: tag, Parts: 1}
	v.Major, _ = strconv.Atoi(m[1])
	if m[2] != "" {
		v.Minor, _ = strconv.Atoi(m[2])
		v.Parts = 2
	}
	if m[3] != "" {
		v.Patch, _ = strconv.Atoi(m[3])
		v.Parts = 3
	}
	suffix := strings.ToLower(m[4])
	// A digit or letter glued to the number (e.g. "1.2.3a", "20240305") means this isn't a semver-ish tag.
	if suffix != "" && !strings.ContainsAny(suffix[:1], "-._+") {
		return Version{}, false
	}
	if i := strings.Index(m[4], "+"); i >= 0 {
		v.Build = m[4][i+1:] // e.g. rke2r1 in v1.30.4+rke2r1
		suffix = strings.ToLower(m[4][:i])
	}
	if pm := prereleaseRe.FindStringSubmatch(suffix); pm != nil {
		v.Prerelease = pm[1]
	}
	// Date-like single numbers (e.g. tag "20240305") are not versions.
	if v.Parts == 1 && v.Major > 10000 {
		return Version{}, false
	}
	return v, true
}
