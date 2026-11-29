package dpkg

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

// compareCases: every pair was checked against `dpkg --compare-versions` in ubuntu:24.04 (2026-11-29).
var compareCases = []struct {
	a, b string
	want int
}{
	{"1.0", "1.0", 0},
	{"1.0", "1.1", -1},
	{"1.10", "1.9", 1},
	{"1.0~rc1", "1.0", -1},     // ~ before the end of string
	{"1.0~rc1", "1.0~rc2", -1}, //
	{"1.0~~", "1.0~", -1},      // Debian policy 5.6.12 example: ~~ < ~~a < ~ < (empty) < a
	{"1.0~~a", "1.0~", -1},
	{"1.0~", "1.0", -1},
	{"1.0", "1.0a", -1},
	{"1.0a", "1.0+", -1}, // letters before other characters
	{"1.0+", "1.0.", -1}, // '+' (43) < '.' (46)
	{"1:1.0", "2.0", 1},  // epoch wins
	{"0:1.0", "1.0", 0},  // missing epoch = 0
	{"1.0-1", "1.0-2", -1},
	{"1.0-1", "1.0", 1},     // a revision sorts after none
	{"1.0-0", "1.0", 0},     // "0" and "" compare equal (leading zeros, empty digit run)
	{"1.01", "1.1", 0},      // numeric runs: leading zeros ignored
	{"1.0-10", "1.0-9", 1},  //
	{"2.0-1-1", "2.0-1", 1}, // revision = after the LAST '-': upstream "2.0-1" vs "2.0"
	{"18446744073709551616", "18446744073709551615", 1}, // no integer overflow
	// Real Ubuntu fixed versions (OSV Ubuntu:24.04:LTS) against installed ones.
	{"5.9.13-2ubuntu4.24.04.5", "5.9.13-2ubuntu4.24.04.3", 1},
	{"5.9.13-2ubuntu4", "5.9.13-2ubuntu4.24.04.1", -1},
	{"1:9.6p1-3ubuntu13.20", "1:9.6p1-3ubuntu13.3", 1}, // 13.20 > 13.3, not lexical
	{"1:9.6p1-3ubuntu13.3", "1:9.6p1-3ubuntu13.16", -1},
	{"9.6p1-3ubuntu13.20", "1:9.6p1-3ubuntu1", -1}, // the epoch matters: without it any 1: is newer
	{"1.60.1+dfsg-3ubuntu0.24.04.6", "1.60.1+dfsg-3ubuntu0.24.04.10", -1},
	{"1.60.1+dfsg-3build1", "1.60.1+dfsg-3ubuntu0.24.04.1", -1}, // 'b' < 'u'
	{"2.39.3-9ubuntu6.6", "2.39.3-9ubuntu6.6~", 1},
	{"1.2.3+really1.2.2-1", "1.2.3-1", 1},
}

func TestCompare(t *testing.T) {
	for _, c := range compareCases {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := Compare(c.b, c.a); got != -c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d (antisymmetric)", c.b, c.a, got, -c.want)
		}
	}
}

func TestCompareInvalidSortsFirst(t *testing.T) {
	for _, bad := range []string{"", "abc", "x:1.0", "1.0-", "1.0 beta", "-1:1.0", ":1.0"} {
		if _, ok := ParseVersion(bad); ok {
			t.Errorf("ParseVersion(%q) accepted", bad)
		}
		if Compare(bad, "0.1") != -1 || Compare("0.1", bad) != 1 {
			t.Errorf("invalid %q must sort before any valid version", bad)
		}
	}
	if Compare("", "abc") != 0 {
		t.Error("two invalid versions compare equal")
	}
}

func TestHasRevision(t *testing.T) {
	for v, want := range map[string]bool{
		"1.60.1+dfsg-3ubuntu0.24.04.6": true,  // Ubuntu's rclone
		"1:9.6p1-3ubuntu13.20":         true,  // Ubuntu's openssh
		"1.76.0":                       false, // rclone.org .deb
		"2.0.8":                        false, // OpenZiti
		"1:2.0":                        false,
		"garbage":                      false,
	} {
		if got := HasRevision(v); got != want {
			t.Errorf("HasRevision(%q) = %v, want %v", v, got, want)
		}
	}
}

func TestValidName(t *testing.T) {
	for n, want := range map[string]bool{
		"openssh-server": true, "libstdc++6": true, "g++": true, "python3.12": true,
		"a": false, "": false, "Openssh": false, "-foo": false, "foo bar": false, "foo_bar": false,
		"foo:amd64": false, strings.Repeat("a", 129): false,
	} {
		if got := ValidName(n); got != want {
			t.Errorf("ValidName(%q) = %v, want %v", n, got, want)
		}
	}
}

// The fixture is a real Ubuntu 24.04 status file with strongswan, strongswan-swanctl, charon-systemd,
// openssh-server and rclone installed (docker run ubuntu:24.04 + apt-get install, 2026-11-29).
func TestParseStatusReal(t *testing.T) {
	f, err := os.Open("testdata/status-ubuntu-24.04")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	watched := map[string]bool{"openssh-server": true, "strongswan-swanctl": true, "rclone": true,
		"bsdutils": true, "not-installed": true}
	got, err := ParseStatus(f, watched)
	if err != nil {
		t.Fatal(err)
	}
	want := []Package{
		{"bsdutils", "util-linux", "1:2.39.3-9ubuntu6.6"}, // "Source: util-linux (2.39.3-9ubuntu6.6)"
		{"openssh-server", "openssh", "1:9.6p1-3ubuntu13.20"},
		{"rclone", "rclone", "1.60.1+dfsg-3ubuntu0.24.04.6"}, // no Source: line = the package name
		{"strongswan-swanctl", "strongswan", "5.9.13-2ubuntu4.24.04.5"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

func TestParseStatusEdgeCases(t *testing.T) {
	const status = `Package: removed
Status: deinstall ok config-files
Version: 1.0-1

Package: half
Status: install ok half-configured
Version: 1.0-1

Package: multi
Status: install ok installed
Architecture: amd64
Version: 2.0-1
Description: first line
 continuation: Package: fake
 .

Package: multi
Status: install ok installed
Architecture: i386
Version: 2.0-1

Package: crlf
Status:  install  ok  installed
Version: 3.0-1
Package: unwatched
Status: install ok installed
Version: 1.0

Package: held
Status: hold ok installed
Version: 4.0-1

Package: purge-pending
Status: purge ok installed
Version: 5.0-1`
	got, err := ParseStatus(strings.NewReader(status), map[string]bool{"removed": true, "half": true,
		"multi": true, "crlf": true, "fake": true, "held": true, "purge-pending": true})
	if err != nil {
		t.Fatal(err)
	}
	// "crlf" has odd spacing and no blank line before the next paragraph (dpkg always writes one):
	// still read, and its fields don't leak into "unwatched". The continuation line's "Package: fake"
	// is part of a description, not a package.
	// "held" (apt-mark hold) is installed — the package most likely to miss fixes; "purge-pending" is selected
	// for removal but still installed (and running) until apt gets to it.
	want := []Package{{"crlf", "crlf", "3.0-1"}, {"held", "held", "4.0-1"}, {"multi", "multi", "2.0-1"},
		{"purge-pending", "purge-pending", "5.0-1"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestParseStatusNothingWatched(t *testing.T) {
	got, err := ParseStatus(strings.NewReader("Package: a\nStatus: install ok installed\nVersion: 1\n"), nil)
	if err != nil || got != nil {
		t.Errorf("got %v, %v", got, err)
	}
}

func TestParseStatusTooLarge(t *testing.T) {
	big := strings.Repeat("Description: x\n", MaxStatusSize/15+10)
	if _, err := ParseStatus(strings.NewReader(big), map[string]bool{"a": true}); err != ErrTooLarge {
		t.Errorf("err = %v, want ErrTooLarge", err)
	}
}
