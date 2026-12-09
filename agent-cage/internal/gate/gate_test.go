package gate

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

var (
	self  = netip.MustParseAddr("100.64.0.1")
	peer  = netip.MustParseAddr("100.100.1.2")
	peer6 = netip.MustParseAddr("fd7a:115c:a1e0::2")
)

func testGate() *Gate {
	peers := map[netip.Addr]bool{peer: true, peer6: true}
	return &Gate{
		IsPeer: func(_ context.Context, ip netip.Addr) (bool, error) { return peers[ip], nil },
		Self:   []netip.Addr{self},
	}
}

func TestCheck(t *testing.T) {
	tests := []struct {
		name string
		dst  string
		want error // nil means allowed
	}{
		{"peer-ipv4", "100.100.1.2:8080", nil},
		{"peer-ipv6", "[fd7a:115c:a1e0::2]:8080", nil},
		{"peer-ipv4-mapped", "[::ffff:100.100.1.2]:8080", nil},
		{"zero-port", "100.100.1.2:0", ErrZeroPort},
		{"internet", "1.1.1.1:443", ErrNotTailnet},
		{"private-lan", "10.0.0.1:80", ErrNotTailnet},
		{"loopback", "127.0.0.1:80", ErrNotTailnet},
		{"below-cgnat", "100.63.255.255:80", ErrNotTailnet},
		{"above-cgnat", "100.128.0.0:80", ErrNotTailnet},
		{"other-ula", "[fd7a:115c:a1e1::1]:80", ErrNotTailnet},
		{"self", "100.64.0.1:80", ErrSelf},
		{"tailnet-range-no-peer", "100.127.255.255:80", ErrNoPeer},
		{"cgnat-low-edge-no-peer", "100.64.0.0:80", ErrNoPeer},
	}
	g := testGate()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := g.Check(context.Background(), netip.MustParseAddrPort(tt.dst))
			if tt.want == nil {
				if err != nil {
					t.Fatalf("Check(%s) = %v; want allowed", tt.dst, err)
				}
				return
			}
			if !errors.Is(err, tt.want) {
				t.Fatalf("Check(%s) = %v; want %v", tt.dst, err, tt.want)
			}
		})
	}
}

func TestLookupErrorRefuses(t *testing.T) {
	lookupErr := errors.New("localapi unavailable")
	g := &Gate{IsPeer: func(context.Context, netip.Addr) (bool, error) { return true, lookupErr }}
	err := g.Check(context.Background(), netip.MustParseAddrPort("100.100.1.2:80"))
	if !errors.Is(err, lookupErr) {
		t.Fatalf("Check = %v; want the lookup error", err)
	}
}
