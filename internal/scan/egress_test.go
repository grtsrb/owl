package scan

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Trivy reaches the network only through Egress: a name resolving to a local or metadata address is refused
// for every connection (registry, token realm, redirect) — with a reason classify turns into a plain scan
// error, not a login problem. Trusted hosts and normal addresses are tunnelled; plain HTTP is refused.
func TestEgress(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); io.WriteString(w, "registry") }))
	t.Cleanup(target.Close)
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(target.URL, "https://"))
	// Every test name points at the test server on 127.0.0.1; "public.test" pretends to be a public address
	// (the check is skipped for it by marking 127.0.0.1 as fine only there).
	lookup := func(_ context.Context, _, host string) ([]netip.Addr, error) {
		if host == "nowhere.test" {
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	e := &Egress{Lookup: lookup, Trusted: func(h string) bool { return HostListed(h, []string{"trusted.test:" + port}) }}
	proxy, err := e.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)
	pu, _ := url.Parse(proxy)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(pu),
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}

	if resp, err := client.Get("https://trusted.test:" + port + "/v2/"); err != nil || resp.StatusCode != 200 {
		t.Fatalf("trusted host: %v %v", resp, err)
	}
	_, err = client.Get("https://meta.nip.io:" + port + "/latest/meta-data/")
	if err == nil || !strings.Contains(err.Error(), refusedPrefix+"meta.nip.io resolves to a local") {
		t.Fatalf("local address: %v", err)
	}
	if got := classify("FATAL "+err.Error(), errors.New("exit status 1")); errors.Is(got, ErrAuth) || !strings.Contains(got.Error(), "refused by Owl: meta.nip.io resolves to a local") {
		t.Fatalf("classified as %v", got)
	}
	if _, err := client.Get("https://nowhere.test:" + port + "/"); err == nil || !strings.Contains(err.Error(), "can't resolve nowhere.test") {
		t.Fatalf("unresolvable: %v", err)
	}
	// Without the per-start secret the proxy refuses (other local processes can't use it).
	anon := *pu
	anon.User = nil
	plainClient := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(&anon), TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	if _, err := plainClient.Get("https://trusted.test:" + port + "/v2/"); err == nil {
		t.Fatal("proxy used without its secret")
	}
	if hits.Load() != 1 {
		t.Fatalf("requests reached the target: %d, want 1 (only the trusted one)", hits.Load())
	}
	// Plain HTTP through the proxy (an http:// token realm, say) is refused.
	resp, err := client.Get("http://trusted.test:" + port + "/")
	if err != nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("plain http: %v %v", resp, err)
	}
}

// Trivy gets Owl's proxy unless the operator configured one.
func TestTrivyEnvProxy(t *testing.T) {
	for _, k := range []string{"HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"} {
		t.Setenv(k, "")
	}
	tr := &Trivy{CacheDir: t.TempDir(), Proxy: "http://127.0.0.1:4321"}
	env := strings.Join(tr.env(nil), "\n")
	if !strings.Contains(env, "HTTPS_PROXY=http://127.0.0.1:4321") || !strings.Contains(env, "HTTP_PROXY=http://127.0.0.1:4321") {
		t.Fatalf("no scan proxy: %s", env)
	}
	// An HTTP_PROXY alone doesn't cover HTTPS registries: Owl's proxy stays, the operator's isn't passed on.
	t.Setenv("HTTP_PROXY", "http://only-http.corp:3128")
	if env = strings.Join(tr.env(nil), "\n"); !strings.Contains(env, "HTTPS_PROXY=http://127.0.0.1:4321") || strings.Contains(env, "only-http") {
		t.Fatalf("HTTP_PROXY alone turned Owl's proxy off: %s", env)
	}
	t.Setenv("NO_PROXY", "*")
	if env = strings.Join(tr.env(nil), "\n"); strings.Contains(env, "NO_PROXY") {
		t.Fatalf("NO_PROXY reached Trivy with Owl's proxy: %s", env)
	}
	t.Setenv("HTTPS_PROXY", "proxy.corp:3128")
	env = strings.Join(tr.env(nil), "\n")
	if strings.Contains(env, "4321") || !strings.Contains(env, "HTTPS_PROXY=proxy.corp:3128") {
		t.Fatalf("operator proxy not used: %s", env)
	}
}

func TestHostListed(t *testing.T) {
	list := []string{" Registry.Local ", "reg.example.com:5000", "trailing.example.com."}
	for host, want := range map[string]bool{
		"registry.local": true, "registry.local:5000": true, "REGISTRY.LOCAL.": true, "reg.example.com:5000": true,
		"reg.example.com:6000": false, "reg.example.com": false, "trailing.example.com": true, "other.local": false,
	} {
		if got := HostListed(host, list); got != want {
			t.Errorf("%s: %v, want %v", host, got, want)
		}
	}
}

// Review: a registry echoing the refusal text can't hide a real login failure.
func TestClassifyRefusalSpoof(t *testing.T) {
	err := classify("GET https://evil/v2/: UNAUTHORIZED: authentication required; Owl refused: fake", errors.New("exit 1"))
	if !errors.Is(err, ErrAuth) {
		t.Fatalf("got %v, want ErrAuth", err)
	}
}

// Review: NAT64 / 6to4 addresses carry the IPv4 they translate to.
func TestNeverIPEmbedded(t *testing.T) {
	for ip, want := range map[string]bool{
		"64:ff9b::a9fe:a9fe": true, "64:ff9b::7f00:1": true, "2002:a9fe:a9fe::1": true, "64:ff9b:1::1": true,
		"64:ff9b::808:808": false, "2002:808:808::1": false, "2001:db8::1": false,
	} {
		if got := neverIP(netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s: %v, want %v", ip, got, want)
		}
	}
}
