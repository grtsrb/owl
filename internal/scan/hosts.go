package scan

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
)

// The server pulls whatever registry an agent's image ID names. A leaked agent token must not turn that into
// requests to the server's own network (the cloud metadata service, internal hosts): registry hosts that are
// IP literals, localhost or metadata names are refused unless an admin configured them
// (OWL_INTERNAL_REGISTRIES or a prefix in OWL_REGISTRY_AUTH_FILE). Names that resolve to private addresses
// are allowed — in-house registries usually do.

var metadataHosts = []string{"metadata", "metadata.google.internal", "metadata.azure.com", "instance-data", "instance-data.ec2.internal"}

// RegistryAllowed reports whether images from host (as in a reference: may carry a port) may be pulled;
// reason says why not. allowed are configured registry hosts (port optional).
func RegistryAllowed(host string, allowed []string) (ok bool, reason string) {
	if HostListed(host, allowed) {
		return true, ""
	}
	h := strings.ToLower(host)
	name := strings.TrimSuffix(hostOnly(h), ".")
	if name == "localhost" || strings.HasSuffix(name, ".localhost") || slices.Contains(metadataHosts, name) {
		return false, "registry host " + host + " is local or a metadata service — add it to OWL_INTERNAL_REGISTRIES if it's really a registry"
	}
	if _, err := netip.ParseAddr(strings.Trim(name, "[]")); err == nil {
		return false, "registry host " + host + " is an IP address — add it to OWL_INTERNAL_REGISTRIES if it's really a registry"
	}
	return true, ""
}

// metadataIPs are cloud metadata / host-agent services outside the link-local range: AWS IPv6 IMDS,
// Alibaba Cloud, Azure WireServer, Oracle Cloud.
var metadataIPs = []netip.Addr{netip.MustParseAddr("fd00:ec2::254"), netip.MustParseAddr("100.100.100.200"),
	netip.MustParseAddr("168.63.129.16"), netip.MustParseAddr("192.0.0.192")}

// NeverRegistry says why host (may carry a port) can never be a registry an admin configures in the UI
// ("" = it can be): localhost and metadata names, loopback, link-local, unspecified and multicast
// addresses, and known metadata IPs. Allowing them would let a leaked agent token point scans at the
// server's own network.
func NeverRegistry(host string) string {
	name := strings.TrimSuffix(hostOnly(strings.ToLower(strings.TrimSpace(host))), ".")
	if name == "localhost" || strings.HasSuffix(name, ".localhost") || slices.Contains(metadataHosts, name) {
		return "localhost and metadata names are never a registry"
	}
	if ip, err := netip.ParseAddr(strings.Trim(name, "[]")); err == nil && neverIP(ip) {
		return "a local, link-local or metadata address is never a registry"
	}
	return ""
}

// neverIP: an address no registry has — loopback, link-local, unspecified, multicast, known metadata IPs.
// Private ranges (in-house registries) and 100.64.0.0/10 (carrier-grade NAT, OpenZiti/Tailscale) stay allowed.
func neverIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if v4, ok := embeddedV4(ip); ok { // NAT64 / 6to4 translate to the IPv4 inside
		return neverIP(v4)
	}
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() ||
		ip.IsMulticast() || slices.Contains(metadataIPs, ip)
}

var (
	nat64     = netip.MustParsePrefix("64:ff9b::/96")
	nat64Loc  = netip.MustParsePrefix("64:ff9b:1::/48")
	sixToFour = netip.MustParsePrefix("2002::/16")
)

// embeddedV4 is the IPv4 address a NAT64 (64:ff9b::/96, last 32 bits) or 6to4 (2002::/16, bits 16–47)
// address stands for. Local-use NAT64 (64:ff9b:1::/48) places it variably: treated as 0.0.0.0 (refused).
func embeddedV4(ip netip.Addr) (netip.Addr, bool) {
	if !ip.Is6() {
		return netip.Addr{}, false
	}
	b := ip.As16()
	switch {
	case nat64.Contains(ip):
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
	case nat64Loc.Contains(ip):
		return netip.IPv4Unspecified(), true
	case sixToFour.Contains(ip):
		return netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}), true
	}
	return netip.Addr{}, false
}

// LookupFunc resolves a host name (net.DefaultResolver.LookupNetIP; a fake in tests).
type LookupFunc func(ctx context.Context, network, host string) ([]netip.Addr, error)

// CheckResolved says why a registry host (may carry a port) must not be pulled from because of what its
// name resolves to ("" = fine): any address neverIP would accept is refused, so a public name pointing at
// 169.254.169.254 (e.g. *.nip.io) or 127.0.0.1 can't turn a scan into a request to the server's own network.
// A lookup error returns "" — the pull then fails and reports it. lookup nil = the system resolver.
//
// This is only the pre-check that gives the reason before Trivy starts; Egress enforces the same rule on
// every connection Trivy makes (and dials the checked address, so rebinding gets nowhere).
func CheckResolved(ctx context.Context, host string, lookup LookupFunc) string {
	name := strings.Trim(strings.TrimSuffix(hostOnly(strings.ToLower(strings.TrimSpace(host))), "."), "[]")
	if name == "" {
		return ""
	}
	if lookup == nil {
		lookup = net.DefaultResolver.LookupNetIP
	}
	ips, err := lookup(ctx, "ip", name)
	if err != nil {
		return ""
	}
	for _, ip := range ips {
		if neverIP(ip) {
			return "registry host " + hostOnly(host) + " resolves to " + ip.String() +
				", a local, link-local or metadata address — never pulled from"
		}
	}
	return ""
}

// HostListed: host (as in a reference: may carry a port) is one of the configured registry hosts (port
// optional there: "registry.local" covers "registry.local:5000"). Case, spaces and a trailing dot don't matter.
func HostListed(host string, list []string) bool {
	norm := func(s string) string {
		s = strings.ToLower(strings.TrimSpace(s))
		if h := hostOnly(s); strings.HasSuffix(h, ".") {
			s = strings.TrimSuffix(h, ".") + strings.TrimPrefix(s, h)
		}
		return s
	}
	h := norm(host)
	for _, a := range list {
		if a = norm(a); a != "" && (h == a || hostOnly(h) == a) {
			return true
		}
	}
	return false
}

func hostOnly(h string) string {
	if strings.HasPrefix(h, "[") {
		if i := strings.Index(h, "]"); i > 0 {
			return h[:i+1]
		}
	}
	if i := strings.LastIndex(h, ":"); i > 0 && !strings.Contains(h[:i], ":") {
		return h[:i]
	}
	return h
}

// knownArch: the architectures a platform flag may name (anything else from an agent is ignored).
var knownArch = []string{"amd64", "arm64", "arm", "386", "ppc64le", "s390x", "riscv64"}
