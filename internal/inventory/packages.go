package inventory

import (
	"sort"
	"strings"

	"owl/internal/catalog"
	"owl/internal/dpkg"
	"owl/internal/snapshot"
)

// Package builds (Instance.PackageBuild, milestone 17).
const (
	// BuildUbuntu: Ubuntu builds it and backports fixes — scored by Ubuntu's security data only.
	BuildUbuntu = "ubuntu"
	// BuildVendor: the vendor's own .deb (OpenZiti, rclone.org) — scored like the component's images.
	BuildVendor = "vendor"
)

// KindPackage is the workload kind of an apt package on a Docker host; its "namespace" is "apt".
const KindPackage = "package"

// PackageInstance is one component's packages on a host, decided (pure: table-tested).
type PackageInstance struct {
	Component *catalog.Component
	Instance  Instance // Kind, Namespace, Workload, Image, Version, Status, Reason, Package*
	ID        catalog.Identification
}

// HostPackages groups a host's reported packages by catalog component (several packages of one component
// are one instance) and decides how each is scored:
//   - a version with a Debian revision on a component Ubuntu builds (catalog `ubuntu`) = Ubuntu's build;
//     on a host that isn't Ubuntu it isn't scored (only Ubuntu's security data is used);
//   - a version without a revision on a component with GitHub data = the vendor's .deb (1.76.0, 2.0.8),
//     whose upstream version is scored like an image tag;
//   - without a revision and without GitHub, on a component Ubuntu builds = an Ubuntu native package.
//
// The version shown is the lowest of the component's packages (a half-finished apt upgrade counts as
// the older one); packages from another source package than the catalog's are left out of Ubuntu's data.
func HostPackages(cat *catalog.Catalog, pkgs []snapshot.Package, operatingSystem, osVersion string) []PackageInstance {
	byComp := map[string][]snapshot.Package{}
	var order []string
	for _, p := range pkgs {
		c := cat.ByPackage(p.Name)
		if c == nil {
			continue
		}
		if byComp[c.ID] == nil {
			order = append(order, c.ID)
		}
		byComp[c.ID] = append(byComp[c.ID], p)
	}
	sort.Strings(order)
	eco := catalog.UbuntuEcosystem(operatingSystem, osVersion)
	var out []PackageInstance
	for _, id := range order {
		comp := cat.ByID(id)
		ps := byComp[id]
		low := ps[0]
		names := make([]string, 0, len(ps))
		for _, p := range ps {
			if dpkg.Compare(p.Version, low.Version) < 0 {
				low = p
			}
			if !contains(names, p.Name) {
				names = append(names, p.Name)
			}
		}
		sort.Strings(names)
		in := Instance{Kind: KindPackage, Namespace: "apt", Workload: strings.Join(names, ", "),
			Image: low.Name + " " + low.Version, Version: low.Version, PackageSource: low.Source}
		pi := PackageInstance{Component: comp, ID: catalog.Identification{Component: comp, Status: catalog.StatusIdentified}}
		pv, _ := dpkg.ParseVersion(low.Version)
		ubuntuBuild := comp.Ubuntu != "" && (pv.Revision != "" || comp.GitHub == "")
		// Always "identified": a package pins its version. One Owl can't score gets Distro "" and a Reason —
		// the scorer then says Unknown with it (never "pin a version", which is about image tags).
		switch {
		case ubuntuBuild && eco == "":
			in.PackageBuild = BuildUbuntu
			pi.ID.Reason = "only Ubuntu's packages are scored (this host reports " + nonEmpty(operatingSystem, "no OS") + ")"
		case ubuntuBuild && low.Source != comp.Ubuntu:
			in.PackageBuild = BuildUbuntu
			pi.ID.Reason = "built from source package " + low.Source + ", not " + comp.Ubuntu + " — Owl has no Ubuntu data for it"
		case ubuntuBuild:
			in.PackageBuild, in.Distro = BuildUbuntu, eco
		default: // the vendor's .deb (catalog validation: a component without `ubuntu` has GitHub)
			in.PackageBuild = BuildVendor
			if v, ok := catalog.ParseVersion(pv.Upstream, comp.TagPrefix); ok {
				pi.ID.Version = &v
				in.Version = "" // add() sets it from the parsed version
			} // else the scorer says "version … not understood"
		}
		pi.Instance = in
		out = append(out, pi)
	}
	return out
}

func nonEmpty(s, def string) string {
	if s == "" {
		return def
	}
	return s
}
