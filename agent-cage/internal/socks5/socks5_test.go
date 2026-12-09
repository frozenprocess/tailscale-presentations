package socks5

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/proxy"
)

// startServer runs a Server whose dialer connects every allowed request
// to target, and returns a SOCKS5 client dialer for it.
func startServer(t *testing.T, dial Dialer) proxy.Dialer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s := &Server{Dial: dial, Logf: t.Logf}
	go s.Serve(ln)

	client, err := proxy.SOCKS5("tcp", ln.Addr().String(), nil, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// startEcho runs a TCP server that echoes its input and returns its address.
func startEcho(t *testing.T) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()
	return netip.MustParseAddrPort(ln.Addr().String())
}

func dialTCP(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", dst.String())
}

func TestConnectRelaysData(t *testing.T) {
	echo := startEcho(t)
	client := startServer(t, dialTCP)

	c, err := client.Dial("tcp", echo.String())
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer c.Close()
	const msg = "hello through the gate"
	if _, err := io.WriteString(c, msg); err != nil {
		t.Fatal(err)
	}
	c.(interface{ CloseWrite() error }).CloseWrite()
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != msg {
		t.Errorf("echo = %q, want %q", got, msg)
	}
}

func TestDomainIsRefusedWithoutDialing(t *testing.T) {
	dialed := false
	client := startServer(t, func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
		dialed = true
		return nil, errors.New("unreachable")
	})

	if _, err := client.Dial("tcp", "exfil.example:80"); err == nil {
		t.Fatal("Dial of a domain succeeded; want refusal")
	}
	if dialed {
		t.Error("dialer was called for a domain request")
	}
}

func TestDialerErrors(t *testing.T) {
	tests := []struct {
		name    string
		dialErr error
	}{
		{"not-allowed", ErrNotAllowed},
		{"unreachable", errors.New("no route")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := startServer(t, func(context.Context, netip.AddrPort) (net.Conn, error) {
				return nil, tt.dialErr
			})
			if _, err := client.Dial("tcp", "192.0.2.1:443"); err == nil {
				t.Fatal("Dial succeeded; want error")
			}
		})
	}
}

func TestReplyForDialError(t *testing.T) {
	if got := replyForDialError(ErrNotAllowed); got != replyNotAllowed {
		t.Errorf("ErrNotAllowed: got %#x, want %#x", got, replyNotAllowed)
	}
	wrapped := errors.Join(errors.New("gate"), ErrNotAllowed)
	if got := replyForDialError(wrapped); got != replyNotAllowed {
		t.Errorf("wrapped ErrNotAllowed: got %#x, want %#x", got, replyNotAllowed)
	}
	if got := replyForDialError(io.EOF); got != replyHostUnreachable {
		t.Errorf("other error: got %#x, want %#x", got, replyHostUnreachable)
	}
}

func TestRejectsBadGreetings(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
	}{
		{"socks4", []byte{0x04, 0x01, 0x00, 0x50, 127, 0, 0, 1, 0}},
		{"no-acceptable-method", []byte{version5, 1, 0x02}},
		{"bind-command", []byte{version5, 1, authNone, version5, 0x02, 0x00, atypIPv4, 127, 0, 0, 1, 0, 80}},
		{"unknown-atyp", []byte{version5, 1, authNone, version5, cmdConnect, 0x00, 0x09}},
		{"truncated", []byte{version5}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, server := net.Pipe()
			s := &Server{
				Dial: func(context.Context, netip.AddrPort) (net.Conn, error) {
					t.Error("dialer called for a malformed request")
					return nil, errors.New("unreachable")
				},
				HandshakeTimeout: 200 * time.Millisecond,
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				s.ServeConn(server)
			}()
			go func() {
				client.Write(tt.input)
				io.Copy(io.Discard, client)
			}()
			<-done
			client.Close()
		})
	}
}
