package inventory

import (
	"testing"

	"owl/internal/catalog"
	"owl/internal/snapshot"
)

func pkg(name, source, version string) snapshot.Package {
	return snapshot.Package{Name: name, Source: source, Version: version}
}

func TestHostPackages(t *testing.T) {
	cat, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	const ubuntu, ubuntuVer = "Ubuntu 24.04.1 LTS", "24.04"
	type want struct {
		comp, build, distro, version, reason, workload string
	}
	for _, tc := range []struct {
		name   string
		pkgs   []snapshot.Package
		os, v  string
		expect []want
	}{
		{"Ubuntu's openssh", []snapshot.Package{pkg("openssh-server", "openssh", "1:9.6p1-3ubuntu13.20")}, ubuntu, ubuntuVer,
			[]want{{"openssh", "ubuntu", "Ubuntu:24.04:LTS", "1:9.6p1-3ubuntu13.20", "", "openssh-server"}}},
		{"strongSwan's packages are one instance at the lowest version (half-done upgrade)", []snapshot.Package{
			pkg("strongswan-swanctl", "strongswan", "5.9.13-2ubuntu4.24.04.5"),
			pkg("charon-systemd", "strongswan", "5.9.13-2ubuntu4.24.04.3"),
			pkg("strongswan", "strongswan", "5.9.13-2ubuntu4.24.04.5")}, ubuntu, ubuntuVer,
			[]want{{"strongswan", "ubuntu", "Ubuntu:24.04:LTS", "5.9.13-2ubuntu4.24.04.3", "", "charon-systemd, strongswan, strongswan-swanctl"}}},
		{"rclone from Ubuntu (revision) vs rclone.org's .deb (none)", []snapshot.Package{pkg("rclone", "rclone", "1.60.1+dfsg-3ubuntu0.24.04.6")}, ubuntu, ubuntuVer,
			[]want{{"rclone", "ubuntu", "Ubuntu:24.04:LTS", "1.60.1+dfsg-3ubuntu0.24.04.6", "", "rclone"}}},
		{"rclone.org's .deb is scored like the image", []snapshot.Package{pkg("rclone", "rclone", "1.76.0")}, ubuntu, ubuntuVer,
			[]want{{"rclone", "vendor", "", "1.76.0", "", "rclone"}}},
		{"OpenZiti's repo (router + controller = one instance)", []snapshot.Package{
			pkg("openziti-router", "openziti-router", "2.0.8"), pkg("openziti-controller", "openziti-controller", "2.0.8")}, ubuntu, ubuntuVer,
			[]want{{"openziti", "vendor", "", "2.0.8", "", "openziti-controller, openziti-router"}}},
		{"interim release", []snapshot.Package{pkg("openssh-server", "openssh", "1:10.0p1-5ubuntu5")}, "Ubuntu 25.10", "25.10",
			[]want{{"openssh", "ubuntu", "Ubuntu:25.10", "1:10.0p1-5ubuntu5", "", "openssh-server"}}},
		{"Debian host: shown, not scored", []snapshot.Package{pkg("openssh-server", "openssh", "1:9.2p1-2+deb12u3")}, "Debian GNU/Linux 12 (bookworm)", "12",
			[]want{{"openssh", "ubuntu", "", "1:9.2p1-2+deb12u3", "only Ubuntu's packages are scored (this host reports Debian GNU/Linux 12 (bookworm))", "openssh-server"}}},
		{"another source package: no Ubuntu data for it", []snapshot.Package{pkg("openssh-server", "openssh-hpn", "1:9.6p1-3ubuntu13.20")}, ubuntu, ubuntuVer,
			[]want{{"openssh", "ubuntu", "", "1:9.6p1-3ubuntu13.20", "built from source package openssh-hpn, not openssh — Owl has no Ubuntu data for it", "openssh-server"}}},
		{"unknown packages are ignored", []snapshot.Package{pkg("secret-tool", "secret-tool", "1.0-1")}, ubuntu, ubuntuVer, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := HostPackages(cat, tc.pkgs, tc.os, tc.v)
			if len(got) != len(tc.expect) {
				t.Fatalf("got %d instances, want %d: %+v", len(got), len(tc.expect), got)
			}
			for i, w := range tc.expect {
				g := got[i]
				in := g.Instance
				version := in.Version
				if g.ID.Version != nil {
					version = g.ID.Version.String()
				}
				if g.Component.ID != w.comp || in.PackageBuild != w.build || in.Distro != w.distro || version != w.version ||
					g.ID.Reason != w.reason || in.Workload != w.workload || in.Kind != KindPackage || in.Namespace != "apt" ||
					g.ID.Status != catalog.StatusIdentified {
					t.Errorf("got %s %+v id=%+v\nwant %+v", g.Component.ID, in, g.ID, w)
				}
			}
		})
	}
}
