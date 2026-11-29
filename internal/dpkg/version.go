// Package dpkg reads Debian/Ubuntu package data (milestone 17): the agent parses the status file it
// is shown read-only, the server compares versions against Ubuntu's fixed versions. Stdlib only — the
// slim agent build imports it (cmd/owl TestBuildDeps).
package dpkg

import (
	"strconv"
	"strings"
)

// Version is a Debian version split into its parts: [epoch:]upstream[-revision].
type Version struct {
	Epoch    int
	Upstream string
	Revision string // "" when the version has none (native or vendor packages)
}

// ParseVersion splits v as dpkg does: the epoch is everything before the first ':', the revision
// everything after the last '-'. It reports false for what dpkg would refuse (empty, a non-numeric
// epoch, an upstream part not starting with a digit, characters outside the allowed set).
func ParseVersion(v string) (Version, bool) {
	var out Version
	v = strings.TrimSpace(v)
	if i := strings.IndexByte(v, ':'); i >= 0 {
		e, err := strconv.Atoi(v[:i])
		if err != nil || e < 0 {
			return Version{}, false
		}
		out.Epoch, v = e, v[i+1:]
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		out.Upstream, out.Revision = v[:i], v[i+1:]
		if out.Revision == "" {
			return Version{}, false
		}
	} else {
		out.Upstream = v
	}
	if out.Upstream == "" || out.Upstream[0] < '0' || out.Upstream[0] > '9' {
		return Version{}, false
	}
	for _, s := range []string{out.Upstream, out.Revision} {
		for i := 0; i < len(s); i++ {
			if c := s[i]; !isAlnum(c) && !strings.ContainsRune(".+-~:", rune(c)) {
				return Version{}, false
			}
		}
	}
	if strings.ContainsRune(out.Revision, ':') || strings.ContainsRune(out.Revision, '-') {
		return Version{}, false
	}
	return out, true
}

// HasRevision says whether v carries a Debian revision. Distribution builds always do
// (1.60.1+dfsg-3ubuntu0.24.04.6); vendors' own .debs often don't (rclone.org 1.76.0, OpenZiti 2.0.8) —
// the catalog's "no revision = vendor build" rule (DESIGN.md milestone 17).
func HasRevision(v string) bool {
	p, ok := ParseVersion(v)
	return ok && p.Revision != ""
}

// Compare orders two Debian versions like `dpkg --compare-versions`: -1, 0 or 1. Versions that don't
// parse sort before every valid one (and equal to each other), so a broken value never looks newer
// than a fixed version.
func Compare(a, b string) int {
	va, oka := ParseVersion(a)
	vb, okb := ParseVersion(b)
	switch {
	case !oka && !okb:
		return 0
	case !oka:
		return -1
	case !okb:
		return 1
	}
	if va.Epoch != vb.Epoch {
		if va.Epoch < vb.Epoch {
			return -1
		}
		return 1
	}
	if c := compareFragment(va.Upstream, vb.Upstream); c != 0 {
		return c
	}
	return compareFragment(va.Revision, vb.Revision)
}

// compareFragment is dpkg's verrevcmp: alternating non-digit and digit runs; non-digits compare by
// order() (letters before other characters, '~' before everything including the end), digit runs
// numerically (without overflow: leading zeros stripped, then by length, then lexically).
func compareFragment(a, b string) int {
	for a != "" || b != "" {
		for (a != "" && !isDigit(a[0])) || (b != "" && !isDigit(b[0])) {
			ac, bc := 0, 0
			if a != "" && !isDigit(a[0]) {
				ac = order(a[0])
			}
			if b != "" && !isDigit(b[0]) {
				bc = order(b[0])
			}
			if ac != bc {
				if ac < bc {
					return -1
				}
				return 1
			}
			if a != "" && !isDigit(a[0]) {
				a = a[1:]
			}
			if b != "" && !isDigit(b[0]) {
				b = b[1:]
			}
		}
		var da, db string
		da, a = digits(a)
		db, b = digits(b)
		da, db = strings.TrimLeft(da, "0"), strings.TrimLeft(db, "0")
		if len(da) != len(db) {
			if len(da) < len(db) {
				return -1
			}
			return 1
		}
		if c := strings.Compare(da, db); c != 0 {
			return c
		}
	}
	return 0
}

func digits(s string) (run, rest string) {
	i := 0
	for i < len(s) && isDigit(s[i]) {
		i++
	}
	return s[:i], s[i:]
}

// order is dpkg's character weight: '~' < end of string (0) < letters < everything else.
func order(c byte) int {
	switch {
	case c == '~':
		return -1
	case isAlpha(c):
		return int(c)
	default:
		return int(c) + 256
	}
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }
func isAlnum(c byte) bool { return isDigit(c) || isAlpha(c) }
