// Package snapshot defines the wire format the agent sends to the server.
//
// It is the contract between agent and server: keep it backwards compatible and bump
// SchemaVersion on breaking changes. The cluster's identity is NOT part of the payload —
// the server derives it from the agent's token.
package snapshot

import "time"

const SchemaVersion = 1

// IngestPath is the server endpoint agents POST snapshots to.
const IngestPath = "/api/v1/snapshots"

type Snapshot struct {
	SchemaVersion int        `json:"schemaVersion"`
	AgentVersion  string     `json:"agentVersion"`
	CollectedAt   time.Time  `json:"collectedAt"`
	Cluster       Cluster    `json:"cluster"`
	Workloads     []Workload `json:"workloads"`
	// Host is set only by a Docker host's agent (`owl agent --docker`, milestone 16); Cluster stays empty
	// then. The server refuses a snapshot whose shape doesn't match the kind of the token's source.
	Host *Host `json:"host,omitempty"`
	// Events: the agent watches for changes and pushes on them (the regular push is then a heartbeat);
	// false = it only polls (an old agent, or the event stream is down).
	Events bool `json:"events,omitempty"`
}

// Workload kinds of a Docker host: a Compose service (Namespace = the Compose project) or a container
// started without Compose (no namespace).
const (
	KindCompose   = "compose"
	KindContainer = "container"
)

// Host describes a Docker host's engine and OS, from the Docker API's /version and /info.
type Host struct {
	EngineVersion string `json:"engineVersion"` // e.g. "29.10.1"
	// EnginePlatform: "Docker Engine - Community" for upstream builds; distro packages and Docker Desktop
	// report something else (or nothing).
	EnginePlatform  string `json:"enginePlatform,omitempty"`
	APIVersion      string `json:"apiVersion,omitempty"`
	OperatingSystem string `json:"operatingSystem"` // e.g. "Ubuntu 24.04.1 LTS"
	OSVersion       string `json:"osVersion,omitempty"`
	OSType          string `json:"osType,omitempty"`
	KernelVersion   string `json:"kernelVersion,omitempty"`
	Architecture    string `json:"architecture"` // as Docker reports it: x86_64, aarch64
	// EngineID is the engine's stable ID (/info ID): the server notices one token used by two engines.
	EngineID string `json:"engineID"`
	// PackageDB is "dpkg" when the agent could read the host's package database (milestone 17: the
	// Compose file mounts /var/lib/dpkg read-only); "" = not mounted, not a dpkg system, or an older agent.
	PackageDB string `json:"packageDB,omitempty"`
	// Packages: the installed packages the server asked for (IngestReply.WatchPackages) — never the whole
	// list (DESIGN.md milestone 17).
	Packages []Package `json:"packages,omitempty"`
	// PackagesPending: the agent can read the package database but hasn't been told what to report yet (the
	// first push after it starts). The server keeps the host's last known packages instead of storing none —
	// otherwise every agent restart would drop them for a minute (report flap, History noise).
	PackagesPending bool `json:"packagesPending,omitempty"`
	// Watched: the package names the agent looked for (the list from the server's last reply). History only
	// compares packages watched on both pushes, so a catalog change isn't recorded as installs or removals.
	Watched []string `json:"watched,omitempty"`
}

// Package is one installed dpkg package: name, source package (OSV keys Ubuntu advisories on it) and
// version — nothing else from the status file.
type Package struct {
	Name    string `json:"name"`
	Source  string `json:"source"`
	Version string `json:"version"`
}

// IngestReply is the server's answer to an accepted push.
type IngestReply struct {
	Cluster string `json:"cluster"`
	Changes int    `json:"changes"`
	// WatchPackages (Docker hosts, milestone 17): the package names the catalog knows; the agent reports
	// only these from its next push on. Absent from older servers (the agent then reports none).
	WatchPackages *[]string `json:"watchPackages,omitempty"`
}

type Cluster struct {
	// KubernetesVersion is the API server's gitVersion, e.g. "v1.30.4+rke2r1".
	KubernetesVersion string `json:"kubernetesVersion"`
	Nodes             []Node `json:"nodes"`
	// ID identifies the cluster for the "one token, one cluster" check: the kube-system namespace's UID
	// (fixed for the cluster's life). Empty from agents before milestone 16.1 (not checked).
	ID string `json:"id,omitempty"`
}

type Node struct {
	Name             string `json:"name"`
	KubeletVersion   string `json:"kubeletVersion"`
	OSImage          string `json:"osImage"`
	KernelVersion    string `json:"kernelVersion"`
	ContainerRuntime string `json:"containerRuntime"`
	Architecture     string `json:"architecture"`
}

// Workload is a top-level controller (Deployment, StatefulSet, DaemonSet, CronJob), a Job without
// a CronJob owner, or a bare Pod without any owner — or, on a Docker host, a Compose service or a
// container (KindCompose / KindContainer; "pods" are then containers).
type Workload struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	// DesiredReplicas is the spec's replica count (DaemonSet: desired scheduled pods; CronJob/Job/Pod: 0/1).
	DesiredReplicas int32 `json:"desiredReplicas"`
	// Containers come from the workload's pod template: what *should* run.
	Containers []Container `json:"containers"`
	// Running aggregates what pods owned by this workload actually run right now.
	Running []RunningImage `json:"running,omitempty"`
}

type Container struct {
	Name  string `json:"name"`
	Image string `json:"image"`
	Init  bool   `json:"init,omitempty"`
}

// RunningImage is one distinct image observed in this workload's pods.
// Several entries with different images for the same container = rollout in progress.
type RunningImage struct {
	Container string `json:"container"`
	Image     string `json:"image"`
	// ImageID is the resolved digest reference reported by the kubelet (may be empty while pulling).
	ImageID string `json:"imageID,omitempty"`
	Pods    int    `json:"pods"`
	Ready   int    `json:"ready"`
}

// GoArch maps Docker's architecture name (uname -m) to the GOARCH-style name nodes report ("" = unknown).
func (h *Host) GoArch() string {
	switch h.Architecture {
	case "x86_64", "amd64":
		return "amd64"
	case "aarch64", "arm64":
		return "arm64"
	case "armv7l", "armhf", "arm":
		return "arm"
	case "ppc64le", "s390x", "riscv64":
		return h.Architecture
	}
	return ""
}
