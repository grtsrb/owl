package scan

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// Egress is the only way Trivy reaches the network when the operator configured no proxy of their own: a
// CONNECT-only proxy on 127.0.0.1. For each tunnel it resolves the host once, refuses it if any address is
// one no registry has (neverIP: loopback, link-local, metadata, …) unless the host is trusted, and connects
// to an address it checked. That covers everything Trivy follows — the registry named by an agent, the token
// realm the registry sends, blob redirects — and a name can't answer differently in between (DNS
// rebinding). TLS stays end to end: the proxy never sees requests, credentials or images.
//
// Plain HTTP (no CONNECT) is refused: Owl pulls over HTTPS only.
type Egress struct {
	// Trusted hosts (host:port of the tunnel) skip the address check: the operator configured them (OWL_INTERNAL_REGISTRIES,
	// OWL_REGISTRY_AUTH_FILE) and may run a registry on the host network.
	Trusted func(host string) bool
	Lookup  LookupFunc // nil = the system resolver

	ln    net.Listener
	token string // per start: the proxy URL's password, so other local processes can't use the proxy
	srv   *http.Server
	once  sync.Once
}

// Start listens on a random loopback port and returns the proxy URL for Trivy's environment.
func (e *Egress) Start() (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		ln.Close()
		return "", err
	}
	e.ln, e.token = ln, hex.EncodeToString(b)
	e.srv = &http.Server{Handler: e, ReadHeaderTimeout: 10 * time.Second}
	go e.srv.Serve(ln)
	return "http://owl:" + e.token + "@" + ln.Addr().String(), nil
}

func (e *Egress) Close() {
	e.once.Do(func() {
		if e.srv != nil {
			e.srv.Close()
		}
	})
}

// refusedPrefix starts the status text of a refusal; Go's transport turns that text into Trivy's error, and
// classify recognizes it (a 403 would otherwise read as a login problem).
const refusedPrefix = "Owl refused: "

func (e *Egress) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if want := "Basic " + base64.StdEncoding.EncodeToString([]byte("owl:"+e.token)); e.token != "" &&
		subtle.ConstantTimeCompare([]byte(r.Header.Get("Proxy-Authorization")), []byte(want)) != 1 {
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	}
	if r.Method != http.MethodConnect {
		http.Error(w, "only HTTPS (CONNECT) goes through Owl's scan proxy", http.StatusMethodNotAllowed)
		return
	}
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		http.Error(w, "bad CONNECT target", http.StatusBadRequest)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "no hijacking", http.StatusInternalServerError)
		return
	}
	client, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	refuse := func(why string) {
		io.WriteString(client, "HTTP/1.1 403 "+refusedPrefix+why+"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	var check func(netip.Addr) bool
	if e.Trusted == nil || !e.Trusted(r.Host) { // with the port: "registry.local:5000" may be configured as such
		check = neverIP
	}
	upstream, err := dialChecked(ctx, e.Lookup, check, host, port)
	switch {
	case errors.Is(err, errLocalAddress):
		refuse(host + " resolves to a local, link-local or metadata address")
		return
	case err != nil:
		var dns *net.DNSError
		if errors.As(err, &dns) {
			refuse("can't resolve " + host)
		} else {
			refuse("can't connect to " + host)
		}
		return
	}
	defer upstream.Close()
	// No tunnel outlives a scan (10 minutes by default): a silent upstream can't hold it open forever.
	deadline := time.Now().Add(20 * time.Minute)
	client.SetDeadline(deadline)
	upstream.SetDeadline(deadline)
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { // anything the client sent after the CONNECT line is in buf
		io.Copy(upstream, buf)
		if c, ok := upstream.(*net.TCPConn); ok {
			c.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		io.Copy(client, upstream)
		if c, ok := client.(*net.TCPConn); ok {
			c.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done // one side is done (Trivy finished or was killed, or the registry closed): end the tunnel
	client.Close()
	upstream.Close()
	<-done
}

// dialChecked resolves host once, refuses it if check rejects any address (check nil = no check), and dials
// the addresses in turn — IPv4 first, a few seconds each, so a dead IPv6 route doesn't eat the whole
// timeout. Errors: errLocalAddress (wrapped), the *net.DNSError of the lookup, or the last dial error.
func dialChecked(ctx context.Context, lookup LookupFunc, check func(netip.Addr) bool, host, port string) (net.Conn, error) {
	if lookup == nil {
		lookup = net.DefaultResolver.LookupNetIP
	}
	ips, err := lookup(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		if check != nil && check(ip) {
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errLocalAddressFor(host)}
		}
	}
	ips = slices.Clone(ips)
	slices.SortStableFunc(ips, func(a, b netip.Addr) int { // IPv4 first
		switch {
		case a.Unmap().Is4() && !b.Unmap().Is4():
			return -1
		case !a.Unmap().Is4() && b.Unmap().Is4():
			return 1
		}
		return 0
	})
	d := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}
	var last error = errors.New("no address for " + host)
	for _, ip := range ips {
		c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.Unmap().String(), port))
		if err == nil {
			return c, nil
		}
		last = err
	}
	return nil, last
}
