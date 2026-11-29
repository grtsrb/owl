// Package inventory combines the stored cluster state with the catalog into a per-component view.
// It's computed on read, so catalog changes apply immediately without re-ingesting.
package inventory

import (
	"context"
	"slices"
	"sort"

	"owl/internal/catalog"
	"owl/internal/snapshot"
	"owl/internal/store"
)

// Instance is one place a component runs.
type Instance struct {
	Cluster   string `json:"cluster"`
	Stage     string `json:"stage"`
	Tenant    string `json:"tenant"`
	Namespace string `json:"namespace,omitempty"`
	Kind      string `json:"kind,omitempty"`
	Workload  string `json:"workload,omitempty"`
	Container string `json:"container,omitempty"`
	Image     string `json:"image"`
	Version   string `json:"version,omitempty"`
	Status    string `json:"status"`
	Reason    string `json:"reason,omitempty"`
	// Repository is registry/repository of the image (what catalog overrides key on).
	Repository string `json:"repository,omitempty"`
	// Override is set when a catalog override decided this instance (map, inhouse, ignore).
	Override string `json:"override,omitempty"`
	// BundledWith: what ships and upgrades this image itself — the cluster's distribution ("rke2" | "k3s")
	// or a component ("cilium" for Cilium's Envoy build). BundledName is its display name ("RKE2", "Cilium").
	BundledWith string `json:"bundledWith,omitempty"`
	BundledName string `json:"bundledName,omitempty"`
	// Replicas / running pods, so scaled-to-0 and half-done rollouts are visible.
	DesiredReplicas int32                   `json:"desiredReplicas"`
	Running         []snapshot.RunningImage `json:"running,omitempty"`
	// RunningVersions: other versions of the same component the pods still run (left over from a
	// rollout), oldest first — the report scores them too, so an old version that still serves traffic
	// isn't hidden by a newer template. NotRolledOut: pods exist, but none runs the template's image
	// (OnDelete update strategy, paused or stuck rollout).
	RunningVersions []string `json:"runningVersions,omitempty"`
	NotRolledOut    bool     `json:"notRolledOut,omitempty"`
	// NoPatch: a host OS — its version has no patch level, so "patch available" never applies (see
	// catalog.Identification.NoPatch).
	NoPatch bool `json:"noPatch,omitempty"`
	// Apt packages on a Docker host (Kind "package", milestone 17): PackageBuild says how it's scored
	// (BuildUbuntu: Ubuntu's security data for Distro — the OSV ecosystem "Ubuntu:24.04:LTS"; BuildVendor:
	// like an image), PackageSource is the reported source package. Version is the full Debian version for
	// Ubuntu builds (1:9.6p1-3ubuntu13.20), the upstream version for vendor builds.
	PackageBuild  string `json:"packageBuild,omitempty"`
	PackageSource string `json:"packageSource,omitempty"`
	Distro        string `json:"distro,omitempty"`
}

type ComponentView struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	GitHub    string     `json:"github,omitempty"`
	EOL       string     `json:"eol,omitempty"`
	Notes     string     `json:"notes,omitempty"`
	Instances []Instance `json:"instances"`
	// VersionsByCluster: cluster -> distinct versions there (several = mixed versions in one cluster).
	VersionsByCluster map[string][]string `json:"versionsByCluster"`
}

type Inventory struct {
	Components   []ComponentView `json:"components"`
	Unpinned     []Instance      `json:"unpinned"`
	InHouse      []Instance      `json:"inHouse"`
	Unrecognized []Unrecognized  `json:"unrecognized"`
	// Ignored: unrecognized images the user chose to ignore (kept so the UI can show and undo it).
	Ignored []Instance `json:"ignored"`
}

// All lists every instance: unpinned, in-house, ignored, unrecognized, then recognized components.
func (inv *Inventory) All() []Instance {
	all := append(append(append([]Instance{}, inv.Unpinned...), inv.InHouse...), inv.Ignored...)
	for _, u := range inv.Unrecognized {
		all = append(all, u.Instances...)
	}
	for _, cv := range inv.Components {
		all = append(all, cv.Instances...)
	}
	return all
}

// Unrecognized groups unknown images by repository, so the user maps each once.
type Unrecognized struct {
	Repository string     `json:"repository"` // registry/repository
	Instances  []Instance `json:"instances"`
}

func Build(ctx context.Context, st store.Store, cat *catalog.Catalog) (*Inventory, error) {
	clusters, err := st.ListClusters(ctx)
	if err != nil {
		return nil, err
	}
	ovList, err := st.ListOverrides(ctx)
	if err != nil {
		return nil, err
	}
	comps := map[string]*ComponentView{}
	unknown := map[string]*Unrecognized{}
	inv := &Inventory{Components: []ComponentView{}, Unpinned: []Instance{}, InHouse: []Instance{}, Ignored: []Instance{}}
	identify := Identifier(cat, ovList)

	add := func(id catalog.Identification, override string, in Instance) {
		in.Status, in.Reason, in.Override, in.NoPatch = string(id.Status), id.Reason, override, id.NoPatch
		if id.Ref.Repository != "" {
			in.Repository = id.Ref.Name()
		}
		if id.Version != nil {
			in.Version = id.Version.String()
			if id.NoPatch && id.Version.Original != "" {
				in.Version = id.Version.Original // an OS release as named: "24.04", not "24.4"
			}
		}
		switch id.Status {
		case catalog.StatusInHouse:
			inv.InHouse = append(inv.InHouse, in)
			return
		case catalog.StatusIgnored:
			inv.Ignored = append(inv.Ignored, in)
			return
		case catalog.StatusUnrecognized:
			name := id.Ref.Name()
			u := unknown[name]
			if u == nil {
				u = &Unrecognized{Repository: name}
				unknown[name] = u
			}
			u.Instances = append(u.Instances, in)
			return
		case catalog.StatusUnpinned:
			inv.Unpinned = append(inv.Unpinned, in)
		}
		c := comps[id.Component.ID]
		if c == nil {
			c = &ComponentView{ID: id.Component.ID, Name: id.Component.Name, GitHub: id.Component.GitHub,
				EOL: id.Component.EOL, Notes: id.Component.Notes, VersionsByCluster: map[string][]string{}}
			comps[id.Component.ID] = c
		}
		c.Instances = append(c.Instances, in)
		if in.Version != "" && !contains(c.VersionsByCluster[in.Cluster], in.Version) {
			c.VersionsByCluster[in.Cluster] = append(c.VersionsByCluster[in.Cluster], in.Version)
		}
	}

	for _, cl := range clusters {
		base := Instance{Cluster: cl.Name, Stage: string(cl.Stage), Tenant: cl.Tenant}
		distro := ""
		if cl.KubernetesVersion != "" {
			for _, id := range cat.ClusterVersions(cl.KubernetesVersion) {
				if slices.Contains(catalog.Distributions, id.Component.ID) {
					distro = id.Component.ID
				}
				in := base
				in.Image = cl.KubernetesVersion
				add(id, "", in)
			}
		}
		if h := cl.Host; h != nil {
			for _, id := range cat.HostVersions(h.EngineVersion, h.EnginePlatform, h.OperatingSystem, h.OSVersion).Versions {
				in := base
				in.Image = id.Ref.Raw
				add(id, "", in)
			}
			for _, pi := range HostPackages(cat, h.Packages, h.OperatingSystem, h.OSVersion) {
				in := pi.Instance
				in.Cluster, in.Stage, in.Tenant = base.Cluster, base.Stage, base.Tenant
				add(pi.ID, "", in)
			}
		}
		rows, err := st.CurrentImages(ctx, cl.ID)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			in := base
			in.Namespace, in.Kind, in.Workload, in.Container = r.Namespace, r.Kind, r.Workload, r.Container
			in.Image, in.DesiredReplicas, in.Running = r.Image, r.DesiredReplicas, r.Running
			id, override := identify(r.Image)
			in.RunningVersions, in.NotRolledOut = runningState(r.Image, r.Running, id, identify)
			if by := id.BundledWith; by != "" && (by == distro || !slices.Contains(catalog.Distributions, by)) {
				in.BundledWith = by
				in.BundledName = by
				if c := cat.ByID(by); c != nil {
					in.BundledName = c.Name
				}
			}
			add(id, override, in)
		}
	}

	for _, c := range comps {
		for _, vs := range c.VersionsByCluster {
			sort.Slice(vs, func(i, j int) bool { return versionLess(vs[i], vs[j]) })
		}
		inv.Components = append(inv.Components, *c)
	}
	sort.Slice(inv.Components, func(i, j int) bool { return inv.Components[i].Name < inv.Components[j].Name })
	for _, u := range unknown {
		inv.Unrecognized = append(inv.Unrecognized, *u)
	}
	sort.Slice(inv.Unrecognized, func(i, j int) bool { return inv.Unrecognized[i].Repository < inv.Unrecognized[j].Repository })
	if inv.Unrecognized == nil {
		inv.Unrecognized = []Unrecognized{}
	}
	return inv, nil
}

// runningState compares what the pods run with the template's image: the other versions of the same
// component they run (only for an identified template version; a running image Owl can't place as the
// same component at a known version is left out), and whether no pod runs the template's image at all.
func runningState(image string, running []snapshot.RunningImage, id catalog.Identification,
	identify func(string) (catalog.Identification, string)) ([]string, bool) {
	if len(running) == 0 {
		return nil, false // scaled to 0 or not scheduled yet: nothing runs, nothing to compare
	}
	rolledOut := false
	var vs []string
	for _, r := range running {
		if r.Image == image {
			rolledOut = true
			continue
		}
		if id.Status != catalog.StatusIdentified || id.Component == nil || id.Version == nil {
			continue
		}
		rid, _ := identify(r.Image)
		if rid.Status != catalog.StatusIdentified || rid.Component == nil || rid.Component.ID != id.Component.ID || rid.Version == nil {
			continue
		}
		if v := rid.Version.String(); v != id.Version.String() && !contains(vs, v) {
			vs = append(vs, v)
		}
	}
	sort.Slice(vs, func(i, j int) bool { return versionLess(vs[i], vs[j]) })
	return vs, !rolledOut
}

// versionLess orders version strings by version (1.9.0 < 1.10.0), falling back to text.
func versionLess(a, b string) bool {
	va, okA := catalog.ParseVersion(a, "")
	vb, okB := catalog.ParseVersion(b, "")
	if okA && okB {
		if c := va.Compare(vb); c != 0 {
			return c < 0
		}
	}
	return a < b
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// Identifier identifies images like the inventory does. `ignore` and `inhouse` overrides are explicit
// choices about a repository and win over the built-in catalog — a catalog upgrade that learns the image
// must not undo them. A custom component claiming the repository wins over them: adding it was the
// later, more specific choice.
// A `map` override only applies to images the catalog doesn't recognize (once the catalog learns an
// image, its own verified mapping wins). The second result is the override kind applied, if any.
func Identifier(cat *catalog.Catalog, ovList []store.CatalogOverride) func(image string) (catalog.Identification, string) {
	overrides := map[string]store.CatalogOverride{}
	for _, o := range ovList {
		overrides[o.Repository] = o
	}
	return func(image string) (catalog.Identification, string) {
		id := cat.Identify(image)
		o, ok := overrides[id.Ref.Name()]
		if !ok || o.Kind == store.OverrideMap && id.Status != catalog.StatusUnrecognized || id.Component != nil && id.Component.Custom {
			return id, ""
		}
		if id.Status != catalog.StatusUnrecognized && id.Status != catalog.StatusInHouse {
			// Recognized by the catalog, but the user decided about this repository: start from scratch.
			id = catalog.Identification{Ref: id.Ref}
		}
		switch o.Kind {
		case store.OverrideMap:
			if comp := cat.ByID(o.Component); comp != nil {
				return cat.IdentifyAs(image, comp), string(o.Kind)
			}
		case store.OverrideInHouse:
			id.Status, id.Reason = catalog.StatusInHouse, "marked in-house"
			if v, ok := catalog.ParseVersion(id.Ref.Tag, ""); ok {
				id.Version = &v
			}
			return id, string(o.Kind)
		case store.OverrideIgnore:
			id.Status, id.Reason = catalog.StatusIgnored, "ignored"
			return id, string(o.Kind)
		}
		return id, ""
	}
}
