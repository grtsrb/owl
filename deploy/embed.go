// Package deploy embeds deployment manifests so the server can hand them out (Settings → Clusters →
// Download agent.yaml). The repo file stays the single definition of the agent's RBAC.
package deploy

import _ "embed"

// AgentManifest is deploy/agent/agent.yaml: namespace, read-only RBAC and the agent Deployment. It
// contains no token; the token goes into the owl-agent Secret separately.
//
//go:embed agent/agent.yaml
var AgentManifest string

// HostCompose is deploy/host/compose.yaml: the Docker host agent (milestone 16) behind socket-proxy. No
// token inside: that goes into the .env file next to it (made in the browser).
//
//go:embed host/compose.yaml
var HostCompose string

// AgentImagePlaceholder is the image line in AgentManifest (and HostCompose) that the server replaces with the
// configured agent image.
const AgentImagePlaceholder = "image: owl-agent:dev # replace with your registry image"
