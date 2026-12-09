package main

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"agentcage/internal/events"
)

func testProxy(dial func(ctx context.Context, network, addr string) (net.Conn, error)) *proxy {
	return &proxy{
		allow:    []string{".tailscale.com", "exact.example"},
		maxPerIP: 2,
		evs:      events.New("egress", new(bytes.Buffer)),
		dial:     dial,
		tunnels:  make(map[string]int),
	}
}

func TestCheck(t *testing.T) {
	tests := []struct {
		method, host string
		ok           bool
	}{
		{"CONNECT", "controlplane.tailscale.com:443", true},
		{"CONNECT", "derp1.tailscale.com:443", true},
		{"CONNECT", "TAILSCALE.COM.:443", true},
		{"CONNECT", "exact.example:443", true},
		{"CONNECT", "sub.exact.example:443", false},
		{"CONNECT", "eviltailscale.com:443", false},
		{"CONNECT", "tailscale.com.evil.example:443", false},
		{"CONNECT", "controlplane.tailscale.com:80", false},
		{"CONNECT", "1.1.1.1:443", false},
		{"CONNECT", "[2606:4700::1111]:443", false},
		{"CONNECT", "no-port.tailscale.com", false},
		{"GET", "controlplane.tailscale.com:443", false},
	}
	p := testProxy(nil)
	for _, tt := range tests {
		r := &http.Request{Method: tt.method, Host: tt.host}
		if err := p.check(r); (err == nil) != tt.ok {
			t.Errorf("check(%s %s) = %v, want ok=%v", tt.method, tt.host, err, tt.ok)
		}
	}
}

func TestIsPublic(t *testing.T) {
	tests := map[string]bool{
		"1.1.1.1":           true,
		"2606:4700::1111":   true,
		"10.0.0.1":          false,
		"192.168.1.1":       false,
		"127.0.0.1":         false,
		"169.254.169.254":   false,
		"100.100.100.100":   false,
		"fd7a:115c:a1e0::1": false,
		"::ffff:10.0.0.1":   false,
		"0.0.0.0":           false,
	}
	for s, want := range tests {
		if got := isPublic(netip.MustParseAddr(s)); got != want {
			t.Errorf("isPublic(%s) = %v, want %v", s, got, want)
		}
	}
}

func TestPerClientLimit(t *testing.T) {
	p := testProxy(nil)
	if !p.acquire("10.0.0.5") || !p.acquire("10.0.0.5") {
		t.Fatal("first two tunnels refused")
	}
	if p.acquire("10.0.0.5") {
		t.Error("third tunnel allowed; limit is 2")
	}
	if !p.acquire("10.0.0.6") {
		t.Error("another client was limited by the first one's tunnels")
	}
	p.release("10.0.0.5")
	if !p.acquire("10.0.0.5") {
		t.Error("tunnel refused after a release")
	}
}

// TestTunnel runs a CONNECT through the proxy to an echo server that
// the test dialer stands in for.
func TestTunnel(t *testing.T) {
	echoClient, echoServer := net.Pipe()
	go func() {
		defer echoServer.Close()
		io.Copy(echoServer, echoServer)
	}()
	var dialedAddr string
	p := testProxy(func(_ context.Context, _, addr string) (net.Conn, error) {
		dialedAddr = addr
		return echoClient, nil
	})
	srv := httptest.NewServer(p)
	defer srv.Close()

	c, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	io.WriteString(c, "CONNECT controlplane.tailscale.com:443 HTTP/1.1\r\nHost: controlplane.tailscale.com:443\r\n\r\n")
	br := bufio.NewReader(c)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, " 200 ") {
		t.Fatalf("CONNECT status %q, %v", status, err)
	}
	br.ReadString('\n') // blank line ending the response
	io.WriteString(c, "ping")
	got := make([]byte, 4)
	if _, err := io.ReadFull(br, got); err != nil || string(got) != "ping" {
		t.Fatalf("tunnel echo = %q, %v", got, err)
	}
	if dialedAddr != "controlplane.tailscale.com:443" {
		t.Errorf("dialed %q", dialedAddr)
	}
}
