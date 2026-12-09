package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"agentcage/internal/events"
	"agentcage/internal/pipe"
)

// tlsPort is the only destination port the proxy tunnels to.
const tlsPort = "443"

// dialTimeout bounds connecting to an upstream host.
const dialTimeout = 10 * time.Second

// proxy is an allowlisting CONNECT proxy.
type proxy struct {
	allow    []string // lower-case names; a leading dot allows subdomains
	maxPerIP int
	evs      *events.Log
	dial     func(ctx context.Context, network, addr string) (net.Conn, error)

	mu      sync.Mutex
	tunnels map[string]int // open tunnels per client IP
}

func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	client, _, _ := net.SplitHostPort(r.RemoteAddr)
	if err := p.check(r); err != nil {
		p.evs.Add("deny", client, fmt.Sprintf("%s %s: %v", r.Method, r.Host, err))
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	if !p.acquire(client) {
		p.evs.Add("deny", client, r.Host+": too many tunnels")
		http.Error(w, "too many tunnels", http.StatusTooManyRequests)
		return
	}
	defer p.release(client)
	p.tunnel(w, r, client)
}

// check returns why r may not be tunneled, or nil.
func (p *proxy) check(r *http.Request) error {
	if r.Method != http.MethodConnect {
		return errors.New("only CONNECT is supported")
	}
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		return err
	}
	if port != tlsPort {
		return fmt.Errorf("port %s is not %s", port, tlsPort)
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return errors.New("IP literals are not allowed")
	}
	if !p.allowed(host) {
		return fmt.Errorf("%s is not on the allowlist", host)
	}
	return nil
}

// allowed reports whether host matches the allowlist.
func (p *proxy) allowed(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	for _, a := range p.allow {
		if sub, ok := strings.CutPrefix(a, "."); ok {
			if host == sub || strings.HasSuffix(host, a) {
				return true
			}
		} else if host == a {
			return true
		}
	}
	return false
}

func (p *proxy) tunnel(w http.ResponseWriter, r *http.Request, client string) {
	ctx, cancel := context.WithTimeout(r.Context(), dialTimeout)
	upstream, err := p.dial(ctx, "tcp", r.Host)
	cancel()
	if err != nil {
		p.evs.Add("dial-error", client, fmt.Sprintf("%s: %v", r.Host, err))
		http.Error(w, "upstream unreachable", http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	conn, _, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		return
	}
	p.evs.Add("tunnel", client, r.Host)
	pipe.Join(conn, upstream)
}

func (p *proxy) acquire(client string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.tunnels[client] >= p.maxPerIP {
		return false
	}
	p.tunnels[client]++
	return true
}

func (p *proxy) release(client string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tunnels[client]--
	if p.tunnels[client] <= 0 {
		delete(p.tunnels, client)
	}
}

// cgnat is the shared address range that Tailscale assigns from.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// publicDialer returns a dialer that refuses to connect to non-public
// addresses after name resolution.
func publicDialer() *net.Dialer {
	return &net.Dialer{Timeout: dialTimeout, Control: refuseNonPublic}
}

// refuseNonPublic is a net.Dialer Control function that fails the dial
// if the resolved address is not a public unicast address.
func refuseNonPublic(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	if !isPublic(ap.Addr()) {
		return fmt.Errorf("%v is not a public address", ap.Addr())
	}
	return nil
}

// isPublic reports whether ip is a global unicast address outside the
// private, shared (CGNAT) and unique-local ranges.
func isPublic(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !cgnat.Contains(ip)
}
