package deploy

import (
	"regexp"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

type composeFile struct {
	Services map[string]struct {
		Image       string            `json:"image"`
		Command     []string          `json:"command"`
		User        string            `json:"user"`
		Volumes     []string          `json:"volumes"`
		Networks    []string          `json:"networks"`
		ReadOnly    bool              `json:"read_only"`
		CapDrop     []string          `json:"cap_drop"`
		SecurityOpt []string          `json:"security_opt"`
		Privileged  bool              `json:"privileged"`
		Environment map[string]string `json:"environment"`
		EnvFile     string            `json:"env_file"`
		Ports       []string          `json:"ports"`
	} `json:"services"`
	Networks map[string]struct {
		Internal bool `json:"internal"`
	} `json:"networks"`
}

// The host Compose file is the security boundary of a Docker host: only the proxy sees the socket, it
// answers only the agent's read-only requests, and it can't reach anything.
func TestHostCompose(t *testing.T) {
	var c composeFile
	if err := yaml.Unmarshal([]byte(HostCompose), &c); err != nil {
		t.Fatal(err)
	}
	proxy, agent := c.Services["socket-proxy"], c.Services["owl-agent"]
	if len(c.Services) != 2 || proxy.Image == "" || agent.Image == "" {
		t.Fatalf("services: %+v", c.Services)
	}
	if !regexp.MustCompile(`^docker\.io/wollomatic/socket-proxy:[0-9.]+@sha256:[0-9a-f]{64}$`).MatchString(proxy.Image) {
		t.Errorf("socket-proxy must be pinned by digest: %s", proxy.Image)
	}
	if !strings.Contains(HostCompose, AgentImagePlaceholder) {
		t.Error("the agent image line must be the placeholder the server replaces")
	}
	for name, s := range c.Services {
		for _, v := range s.Volumes {
			if strings.Contains(v, "docker.sock") && name != "socket-proxy" {
				t.Errorf("%s mounts the Docker socket", name)
			}
		}
		if s.Privileged || !s.ReadOnly || len(s.CapDrop) != 1 || s.CapDrop[0] != "ALL" || len(s.SecurityOpt) == 0 || len(s.Ports) > 0 {
			t.Errorf("%s: must be unprivileged, read-only, cap_drop ALL, no-new-privileges, no published ports: %+v", name, s)
		}
	}
	if agent.Environment["DOCKER_HOST"] != "tcp://socket-proxy:2375" || agent.EnvFile != ".env" || strings.Contains(HostCompose, "OWL_TOKEN=") {
		t.Errorf("agent env: %+v (the token belongs in .env only)", agent.Environment)
	}
	if !c.Networks["docker-api"].Internal || len(proxy.Networks) != 1 || proxy.Networks[0] != "docker-api" {
		t.Errorf("the proxy must sit only on the internal network: %+v %+v", proxy.Networks, c.Networks)
	}
	// The agent's only mount is the package database, read-only (milestone 17).
	if len(agent.Volumes) != 1 || agent.Volumes[0] != "${DPKG_DIR:-/var/lib/dpkg}:/host/dpkg:ro" {
		t.Errorf("agent volumes: %v (only the package database, read-only)", agent.Volumes)
	}
	if !strings.HasPrefix(proxy.User, "65534:") {
		t.Errorf("proxy user: %q", proxy.User)
	}

	// The allowlist, as the proxy applies it (Go regexp, anchored with ^…$).
	var allow []*regexp.Regexp
	for _, a := range proxy.Command {
		if rest, ok := strings.CutPrefix(a, "-allow"); ok && !strings.HasPrefix(rest, "from=") {
			method, re, _ := strings.Cut(rest, "=")
			if method != "GET" {
				t.Errorf("proxy allows %s: only GET is needed", method)
			}
			allow = append(allow, regexp.MustCompile("^"+re+"$"))
		}
		if strings.HasPrefix(a, "-proxycontainername") {
			t.Error("per-container allowlists (labels) would let any container widen its own access")
		}
	}
	allowed := func(p string) bool {
		for _, re := range allow {
			if re.MatchString(p) {
				return true
			}
		}
		return false
	}
	for _, p := range []string{"/version", "/v1.41/info", "/v1.57/containers/json", "/v1.57/images/json", "/v1.47/events"} {
		if !allowed(p) {
			t.Errorf("%s refused: the agent needs it", p)
		}
	}
	for _, p := range []string{"/v1.57/containers/abc/json", "/v1.57/containers/abc/logs", "/v1.57/containers/json/x", "/v1.57/images/abc/json",
		"/v1.57/images/get", "/v1.57/exec/abc/json", "/_ping", "/v1.57/info/../containers/abc/json", "/v1.57/version/x", "/info", "/v1.57/secrets",
		"/v1.57/eventsx", "x/version"} {
		if allowed(p) {
			t.Errorf("%s allowed: only the agent's read-only requests may pass", p)
		}
	}
}

// The agent's ClusterRole is what the Kubernetes agent may do: read only (get/list/watch), never Secrets,
// and the namespaces rule only for kube-system's UID (milestone 16.1).
func TestAgentRBAC(t *testing.T) {
	type rule struct {
		APIGroups     []string `json:"apiGroups"`
		Resources     []string `json:"resources"`
		ResourceNames []string `json:"resourceNames"`
		Verbs         []string `json:"verbs"`
	}
	type object struct {
		Kind  string `json:"kind"`
		Rules []rule `json:"rules"`
	}
	var rules []rule
	roles := 0
	for _, doc := range strings.Split(AgentManifest, "\n---") {
		var o object // a fresh one per document: every Role / ClusterRole is checked, not only the last
		if err := yaml.Unmarshal([]byte(doc), &o); err != nil {
			t.Fatal(err)
		}
		if o.Kind == "ClusterRole" || o.Kind == "Role" {
			roles++
			rules = append(rules, o.Rules...)
		}
	}
	if roles != 1 || len(rules) == 0 {
		t.Fatalf("%d roles in agent.yaml, want exactly the one ClusterRole", roles)
	}
	allowed := map[string]bool{"get": true, "list": true, "watch": true}
	got := map[string]string{}
	for _, r := range rules {
		for _, v := range r.Verbs {
			if !allowed[v] {
				t.Errorf("verb %q on %v: the agent is read-only", v, r.Resources)
			}
		}
		for _, res := range r.Resources {
			switch res {
			case "secrets", "configmaps", "*":
				t.Errorf("the agent must not read %q", res)
			case "namespaces":
				if strings.Join(r.ResourceNames, ",") != "kube-system" || strings.Join(r.Verbs, ",") != "get" {
					t.Errorf("namespaces: only get on kube-system, got %+v", r)
				}
			}
			got[res] = strings.Join(r.Verbs, ",")
		}
	}
	// What the collector lists and the watcher follows (internal/agent collector.go, kwatch.go).
	want := map[string]string{
		"pods": "get,list", "jobs": "get,list", "namespaces": "get",
		"nodes": "get,list,watch", "deployments": "get,list,watch", "statefulsets": "get,list,watch",
		"daemonsets": "get,list,watch", "replicasets": "get,list,watch", "cronjobs": "get,list,watch",
	}
	for res, verbs := range want {
		if got[res] != verbs {
			t.Errorf("%s: verbs %q, want %q", res, got[res], verbs)
		}
	}
	if len(got) != len(want) {
		t.Errorf("resources %v, want exactly %v", got, want)
	}
}
