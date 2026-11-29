package dpkg

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
)

// Package is what the agent reports for one installed package — nothing else from the status file
// (no descriptions, maintainers, file lists; DESIGN.md milestone 17).
type Package struct {
	Name    string `json:"name"`
	Source  string `json:"source"` // source package: OSV keys Ubuntu advisories on it (openssh-server → openssh)
	Version string `json:"version"`
}

// MaxStatusSize bounds how much of a status file the agent reads (a full Ubuntu server's is a few MB).
const MaxStatusSize = 64 << 20

// ErrTooLarge: the status file is larger than MaxStatusSize.
var ErrTooLarge = errors.New("dpkg status file too large")

// nameRE is Debian policy 5.6.1: lowercase letters, digits, + - . ; at least two characters, starting
// alphanumeric. Used for the watched list too (custom components send names to agents).
var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]+$`)

// ValidName says whether s is a valid Debian package name.
func ValidName(s string) bool { return len(s) <= 128 && nameRE.MatchString(s) }

// installed: dpkg's Status is "<selection> <flag> <state>". What's on disk is the state; the selection is
// only what apt wants next. A package held with `apt-mark hold` ("hold ok installed") is installed — and the
// one most likely to fall behind on fixes; one selected for removal but not removed yet still runs.
func installed(status string) bool {
	f := strings.Fields(status)
	return len(f) == 3 && f[1] == "ok" && f[2] == "installed"
}

// ParseStatus reads a dpkg status file and returns the installed packages whose name is in watched,
// sorted by name. Only installed ones count, whatever their selection (a removed package whose config files
// remain is "deinstall ok config-files"; a broken half-install isn't "ok"). dpkg omits Source when it equals the package name and writes
// "Source: name (version)" when the binary's version differs — both are handled. Duplicates (one
// package for several architectures) are reported once per version.
func ParseStatus(r io.Reader, watched map[string]bool) ([]Package, error) {
	if len(watched) == 0 {
		return nil, nil
	}
	lr := &io.LimitedReader{R: r, N: MaxStatusSize + 1}
	sc := bufio.NewScanner(lr)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	seen := map[Package]bool{}
	var out []Package
	var name, source, version, status string
	flush := func() {
		if name != "" && watched[name] && installed(status) && version != "" {
			if source == "" {
				source = name
			}
			p := Package{Name: name, Source: source, Version: version}
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
		name, source, version, status = "", "", "", ""
	}
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if line[0] == ' ' || line[0] == '\t' { // continuation of a multi-line field
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "Package":
			flush() // dpkg always separates paragraphs with a blank line; don't depend on it
			name = v
		case "Status":
			status = strings.Join(strings.Fields(v), " ")
		case "Version":
			version = v
		case "Source":
			source, _, _ = strings.Cut(v, " ")
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("reading dpkg status: %w", err)
	}
	if lr.N <= 0 {
		return nil, ErrTooLarge
	}
	flush()
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out, nil
}
