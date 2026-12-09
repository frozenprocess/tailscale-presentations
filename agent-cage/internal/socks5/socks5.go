// Package socks5 implements the CONNECT subset of a SOCKS5 server
// (RFC 1928) with no authentication.
//
// Only literal IPv4 and IPv6 destinations are passed to the dialer.
// Requests that name a domain are refused before anything is dialed, so
// a client cannot make the server resolve names on its behalf.
package socks5

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"

	"agentcage/internal/pipe"
)

// ErrNotAllowed is returned (possibly wrapped) by a [Dialer] to refuse a
// destination by policy. The client then gets the "connection not allowed
// by ruleset" reply instead of "host unreachable".
var ErrNotAllowed = errors.New("socks5: destination not allowed")

// Dialer connects to dst on behalf of a client.
type Dialer func(ctx context.Context, dst netip.AddrPort) (net.Conn, error)

// Server is a SOCKS5 server. Its zero value is not usable: Dial is required.
type Server struct {
	// Dial connects to a requested destination. It must not be nil.
	Dial Dialer

	// Logf, if non-nil, receives one line per request with its outcome.
	Logf func(format string, args ...any)

	// HandshakeTimeout bounds the time from accepting a connection to
	// the end of the request. If zero, defaultHandshakeTimeout is used.
	HandshakeTimeout time.Duration
}

const defaultHandshakeTimeout = 10 * time.Second

// Wire constants from RFC 1928.
const (
	version5 = 0x05

	authNone         = 0x00
	authNoAcceptable = 0xff

	cmdConnect = 0x01

	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04
)

// reply is a SOCKS5 reply code (RFC 1928, section 6).
type reply byte

const (
	replySucceeded        reply = 0x00
	replyGeneralFailure   reply = 0x01
	replyNotAllowed       reply = 0x02
	replyHostUnreachable  reply = 0x04
	replyCmdNotSupported  reply = 0x07
	replyAddrNotSupported reply = 0x08
)

// Serve accepts connections on ln and handles each in its own goroutine.
// It returns when ln.Accept fails, for example because ln was closed.
func (s *Server) Serve(ln net.Listener) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.ServeConn(c)
	}
}

// ServeConn handles one client connection and closes it when done.
func (s *Server) ServeConn(c net.Conn) {
	defer c.Close()

	timeout := s.HandshakeTimeout
	if timeout == 0 {
		timeout = defaultHandshakeTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c.SetDeadline(time.Now().Add(timeout))

	upstream, err := s.handshake(ctx, c)
	if err != nil {
		s.logf("socks5: %v", err)
		return
	}
	defer upstream.Close()
	c.SetDeadline(time.Time{})
	pipe.Join(c, upstream)
}

// handshake runs method negotiation and the request, and returns the
// connection to the destination after a success reply has been sent.
func (s *Server) handshake(ctx context.Context, c net.Conn) (net.Conn, error) {
	if err := negotiate(c); err != nil {
		return nil, err
	}
	dst, code, err := readRequest(c)
	if err != nil {
		writeReply(c, code)
		return nil, err
	}
	upstream, err := s.Dial(ctx, dst)
	if err != nil {
		writeReply(c, replyForDialError(err))
		return nil, fmt.Errorf("deny %v: %w", dst, err)
	}
	if err := writeReply(c, replySucceeded); err != nil {
		upstream.Close()
		return nil, err
	}
	s.logf("socks5: allow %v", dst)
	return upstream, nil
}

func (s *Server) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
	}
}

// negotiate reads the client's method list and selects "no
// authentication", the only method this server supports.
func negotiate(c net.Conn) error {
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return fmt.Errorf("reading greeting: %w", err)
	}
	if hdr[0] != version5 {
		return fmt.Errorf("unsupported version %#x", hdr[0])
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return fmt.Errorf("reading methods: %w", err)
	}
	for _, m := range methods {
		if m == authNone {
			_, err := c.Write([]byte{version5, authNone})
			return err
		}
	}
	c.Write([]byte{version5, authNoAcceptable})
	return errors.New("client offered no acceptable auth method")
}

// readRequest reads a CONNECT request for a literal address. On error it
// also returns the reply code to send to the client.
func readRequest(c net.Conn) (netip.AddrPort, reply, error) {
	var hdr [4]byte // VER CMD RSV ATYP
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return netip.AddrPort{}, replyGeneralFailure, fmt.Errorf("reading request: %w", err)
	}
	if hdr[0] != version5 {
		return netip.AddrPort{}, replyGeneralFailure, fmt.Errorf("unsupported version %#x", hdr[0])
	}
	if hdr[1] != cmdConnect {
		return netip.AddrPort{}, replyCmdNotSupported, fmt.Errorf("unsupported command %#x", hdr[1])
	}
	addr, code, err := readAddr(c, hdr[3])
	if err != nil {
		return netip.AddrPort{}, code, err
	}
	var port [2]byte
	if _, err := io.ReadFull(c, port[:]); err != nil {
		return netip.AddrPort{}, replyGeneralFailure, fmt.Errorf("reading port: %w", err)
	}
	return netip.AddrPortFrom(addr, binary.BigEndian.Uint16(port[:])), replySucceeded, nil
}

// readAddr reads the DST.ADDR field for the address type atyp. Domain
// names are rejected with replyNotAllowed; the name is not resolved.
func readAddr(c net.Conn, atyp byte) (netip.Addr, reply, error) {
	switch atyp {
	case atypIPv4:
		var b [4]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return netip.Addr{}, replyGeneralFailure, err
		}
		return netip.AddrFrom4(b), replySucceeded, nil
	case atypIPv6:
		var b [16]byte
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return netip.Addr{}, replyGeneralFailure, err
		}
		return netip.AddrFrom16(b), replySucceeded, nil
	case atypDomain:
		name, err := readDomain(c)
		if err != nil {
			return netip.Addr{}, replyGeneralFailure, err
		}
		return netip.Addr{}, replyNotAllowed, fmt.Errorf("deny domain %q: %w", name, ErrNotAllowed)
	}
	return netip.Addr{}, replyAddrNotSupported, fmt.Errorf("unsupported address type %#x", atyp)
}

// readDomain reads a length-prefixed domain name, so it can be logged.
func readDomain(c net.Conn) (string, error) {
	var n [1]byte
	if _, err := io.ReadFull(c, n[:]); err != nil {
		return "", err
	}
	name := make([]byte, n[0])
	if _, err := io.ReadFull(c, name); err != nil {
		return "", err
	}
	return string(name), nil
}

func replyForDialError(err error) reply {
	if errors.Is(err, ErrNotAllowed) {
		return replyNotAllowed
	}
	return replyHostUnreachable
}

// writeReply sends a reply with an unspecified IPv4 bind address, which
// clients ignore for CONNECT.
func writeReply(c net.Conn, code reply) error {
	_, err := c.Write([]byte{version5, byte(code), 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
	return err
}
