package catalog

import "strings"

// UpstreamEngine is how Docker's own builds (docker-ce) name their platform in /version. Distro packages
// (Ubuntu's docker.io, …) get security fixes backported by the distribution, so their version says
// little about support: they follow the OS instead and aren't scored as Docker Engine.
const UpstreamEngine = "Docker Engine - Community"

// hostOS maps Docker's /info OperatingSystem to a source: host component; the version is /info OSVersion
// (the os-release VERSION_ID: "24.04", "12", "9.4", "2023", "3.24.4"). Only OSes whose endoflife.date
// entry was checked to be that OS.
var hostOS = []struct{ prefix, id string }{
	{"Ubuntu ", "ubuntu"},
	{"Debian GNU/Linux ", "debian"},
	{"Red Hat Enterprise Linux", "rhel"},
	{"Rocky Linux ", "rocky-linux"},
	{"AlmaLinux ", "almalinux"},
	{"Amazon Linux", "amazon-linux"},
	{"Alpine Linux ", "alpine-linux"},
}

// HostPlatform is what Owl makes of a Docker host's engine and OS: the components it scores, and why it
// doesn't score one (shown on the host).
type HostPlatform struct {
	Versions   []Identification
	EngineNote string // "" = the engine is scored
	OSNote     string // "" = the OS is scored
}

// HostVersions identifies a host's Docker Engine and OS (like ClusterVersions for a cluster's nodes).
func (c *Catalog) HostVersions(engineVersion, enginePlatform, operatingSystem, osVersion string) HostPlatform {
	var hp HostPlatform
	osName := operatingSystem
	desktop := ""
	switch {
	case strings.HasPrefix(operatingSystem, "Docker Desktop"):
		desktop = "Docker Desktop"
	case strings.HasPrefix(operatingSystem, "OrbStack"):
		desktop = "OrbStack"
	}
	var osComp *Component
	if desktop == "" && !strings.Contains(operatingSystem, "(containerized)") {
		for _, o := range hostOS {
			if strings.HasPrefix(operatingSystem, o.prefix) {
				osComp = c.ByID(o.id)
				break
			}
		}
	}

	switch {
	case desktop != "":
		hp.EngineNote = "comes with " + desktop + " — upgrade " + desktop
	case enginePlatform != UpstreamEngine:
		hp.EngineNote = "Docker from the OS's packages — follows the OS's support (not Docker's)"
		if osComp != nil {
			hp.EngineNote = "Docker from " + osComp.Name + "'s packages — follows " + osComp.Name + "'s support (not Docker's)"
		}
	default:
		if e := c.ByID("docker-engine"); e != nil {
			hp.Versions = append(hp.Versions, hostIdentification(e, engineVersion, "Docker Engine "+engineVersion))
		}
	}

	switch {
	case desktop != "":
		hp.OSNote = desktop + " (a development machine) — not scored"
	case strings.Contains(operatingSystem, "(containerized)"):
		hp.OSNote = "Docker runs in a container: this is the container's OS, not the machine's — not scored"
	case osComp == nil:
		hp.OSNote = "Owl doesn't track this OS's support yet — not scored"
		if osName == "" {
			hp.OSNote = "the engine didn't report its OS — not scored"
		}
	default:
		id := hostIdentification(osComp, osVersion, operatingSystem)
		// VERSION_ID has no point release on Ubuntu (24.04), Debian (12), RHEL-likes (9.4 — the minor is a
		// support channel, not a patch) and Amazon Linux (2023): apt/dnf patch within the line. Alpine's does
		// (3.24.4, raised by apk upgrade), so the patch rule applies there.
		id.NoPatch = osComp.ID != "alpine-linux"
		hp.Versions = append(hp.Versions, id)
	}
	return hp
}

func hostIdentification(comp *Component, version, raw string) Identification {
	id := Identification{Component: comp, Ref: Ref{Raw: raw}}
	if v, ok := ParseVersion(version, ""); ok {
		id.Status, id.Version = StatusIdentified, &v
	} else {
		id.Status, id.Reason = StatusUnpinned, "version not reported ("+raw+")"
	}
	return id
}

// UbuntuEcosystem is OSV's ecosystem for a host's Ubuntu release ("Ubuntu:24.04:LTS", "Ubuntu:25.10"), or
// "" when the host isn't Ubuntu (Owl scores only Ubuntu's packages — DESIGN.md milestone 17). LTS releases
// are the April releases of even years. Docker in a container reports the container's OS — so do its
// packages (the mounted dpkg is that container's), which keeps the pair consistent.
func UbuntuEcosystem(operatingSystem, osVersion string) string {
	if !strings.HasPrefix(operatingSystem, "Ubuntu ") || len(osVersion) != 5 || osVersion[2] != '.' {
		return ""
	}
	yy, mm := osVersion[:2], osVersion[3:]
	if yy[0] < '0' || yy[0] > '9' || yy[1] < '0' || yy[1] > '9' || mm != "04" && mm != "10" {
		return ""
	}
	if mm == "04" && (yy[1]-'0')%2 == 0 {
		return "Ubuntu:" + osVersion + ":LTS"
	}
	return "Ubuntu:" + osVersion
}
