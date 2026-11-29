package catalog

import (
	"strings"
	"testing"
)

func TestHostVersions(t *testing.T) {
	c, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	type want struct {
		ids        string // "docker-engine=29.10.1,ubuntu=24.4.0"
		engineNote string
		osNote     string
	}
	cases := []struct {
		name                    string
		engine, platform, os, v string
		want                    want
	}{
		{"upstream docker on ubuntu", "29.10.1", UpstreamEngine, "Ubuntu 24.04.1 LTS", "24.04", want{"docker-engine=29.10.1,ubuntu=24.4", "", ""}},
		{"distro docker on ubuntu", "24.0.7", "", "Ubuntu 22.04.5 LTS", "22.04", want{"ubuntu=22.4", "Docker from Ubuntu's packages", ""}},
		{"debian", "28.5.2", UpstreamEngine, "Debian GNU/Linux 12 (bookworm)", "12", want{"docker-engine=28.5.2,debian=12", "", ""}},
		{"rhel", "29.1.0", UpstreamEngine, "Red Hat Enterprise Linux 9.4 (Plow)", "9.4", want{"docker-engine=29.1.0,rhel=9.4", "", ""}},
		{"amazon linux 2023", "25.0.8", "", "Amazon Linux 2023.6.20241010", "2023", want{"amazon-linux=2023", "Docker from Amazon Linux's packages", ""}},
		{"orbstack (reports an upstream build)", "29.8.2", UpstreamEngine, "OrbStack", "", want{"", "comes with OrbStack", "development machine"}},
		{"docker desktop", "29.1.0", "Docker Desktop 4.50.0 (209931)", "Docker Desktop", "", want{"", "comes with Docker Desktop", "development machine"}},
		{"dind", "29.10.1", UpstreamEngine, "Alpine Linux v3.24 (containerized)", "3.24.4", want{"docker-engine=29.10.1", "", "the container's OS"}},
		{"alpine", "29.10.1", UpstreamEngine, "Alpine Linux v3.24", "3.24.1", want{"docker-engine=29.10.1,alpine-linux=3.24.1", "", ""}},
		{"unknown os", "29.10.1", UpstreamEngine, "Fedora Linux 41 (Server Edition)", "41", want{"docker-engine=29.10.1", "", "doesn't track this OS"}},
	}
	for _, tc := range cases {
		hp := c.HostVersions(tc.engine, tc.platform, tc.os, tc.v)
		var ids []string
		for _, id := range hp.Versions {
			if id.Status != StatusIdentified || id.Version == nil {
				t.Errorf("%s: %s not identified: %+v", tc.name, id.Component.ID, id)
				continue
			}
			if id.NoPatch != (id.Component.ID != "docker-engine" && id.Component.ID != "alpine-linux") {
				t.Errorf("%s: %s NoPatch = %v (only OS versions lack a patch level)", tc.name, id.Component.ID, id.NoPatch)
			}
			v := id.Version
			s := id.Component.ID + "=" + v.String()
			ids = append(ids, s)
		}
		got := strings.Join(ids, ",")
		if !strings.HasPrefix(got, tc.want.ids) || (tc.want.ids == "") != (got == "") ||
			!strings.Contains(hp.EngineNote, tc.want.engineNote) || (tc.want.engineNote == "") != (hp.EngineNote == "") ||
			!strings.Contains(hp.OSNote, tc.want.osNote) || (tc.want.osNote == "") != (hp.OSNote == "") {
			t.Errorf("%s: got %q engine=%q os=%q, want %+v", tc.name, got, hp.EngineNote, hp.OSNote, tc.want)
		}
	}
	for _, id := range []string{"docker-engine", "ubuntu", "debian", "rhel", "rocky-linux", "almalinux", "amazon-linux", "alpine-linux"} {
		if comp := c.ByID(id); comp == nil || comp.Source != "host" || comp.EOL == "" {
			t.Errorf("%s: %+v", id, comp)
		}
	}
}

// Images of the team's Docker hosts are identified with their versions.
func TestHostImages(t *testing.T) {
	c, _ := Builtin()
	for img, want := range map[string]string{
		"gitlab/gitlab-ce:19.4.11-ce.0":   "gitlab 19.4.11",
		"gitlab/gitlab-ee:18.11.15-ee.0":  "gitlab 18.11.15",
		"ghcr.io/getsentry/relay:26.11.0": "sentry 26.11.0",
		"getsentry/snuba:26.2.1":          "sentry 26.2.1",
		"rclone/rclone:1.68.2":            "rclone 1.68.2",
		"docker.io/wollomatic/socket-proxy:1.13.2@sha256:ff95d6ff6c27853005ef85eb8f4ab5923dc3d2f1e055f98fb6aeeaceec3fe848": "socket-proxy 1.13.2",
	} {
		id := c.Identify(img)
		got := ""
		if id.Component != nil && id.Version != nil {
			got = id.Component.ID + " " + id.Version.String()
		}
		if got != want || id.Status != StatusIdentified {
			t.Errorf("%s: %q (%s %s), want %q", img, got, id.Status, id.Reason, want)
		}
	}
}

func TestUbuntuEcosystem(t *testing.T) {
	for _, c := range []struct{ os, ver, want string }{
		{"Ubuntu 24.04.1 LTS", "24.04", "Ubuntu:24.04:LTS"},
		{"Ubuntu 22.04.5 LTS", "22.04", "Ubuntu:22.04:LTS"},
		{"Ubuntu 25.10", "25.10", "Ubuntu:25.10"},
		{"Ubuntu 25.04", "25.04", "Ubuntu:25.04"}, // odd year: interim
		{"Ubuntu 26.10", "26.10", "Ubuntu:26.10"}, // October: interim
		{"Debian GNU/Linux 12 (bookworm)", "12", ""},
		{"Ubuntu 24.04.1 LTS", "24.4", ""},
		{"Ubuntu 24.04.1 LTS", "", ""},
		{"Docker Desktop", "24.04", ""},
	} {
		if got := UbuntuEcosystem(c.os, c.ver); got != c.want {
			t.Errorf("UbuntuEcosystem(%q, %q) = %q, want %q", c.os, c.ver, got, c.want)
		}
	}
}
