// Package gate decides which destinations an agent's broker may dial.
//
// A destination is allowed only if it is a tailnet address that belongs to
// a peer currently in the broker's netmap. Address range alone is not
// enough: a userspace Tailscale dialer sends a tailnet-range address with
// no peer to the host's network stack, which is the path an exit-node or
// peer removal would otherwise leak through.
package gate

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

// Tailnet address ranges, from Tailscale's tsaddr package.
var (
	tailnetIPv4 = netip.MustParsePrefix("100.64.0.0/10")
	tailnetIPv6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

// Reasons a destination is refused.
var (
	ErrNotTailnet = errors.New("not a tailnet address")
	ErrSelf       = errors.New("broker's own address")
	ErrNoPeer     = errors.New("no peer in the netmap has this address")
	ErrZeroPort   = errors.New("port 0")
)

// PeerLookup reports whether ip is the address of a peer in the current
// netmap.
type PeerLookup func(ctx context.Context, ip netip.Addr) (bool, error)

// Gate checks destinations. Its zero value is not usable: IsPeer is required.
type Gate struct {
	// IsPeer looks up destination addresses in the netmap.
	IsPeer PeerLookup

	// Self holds the broker's own tailnet addresses, which are refused.
	Self []netip.Addr
}

// Check returns nil if dst may be dialed, or an error wrapping one of the
// Err values in this package explaining why not. An error from IsPeer is
// returned as is, so a failed lookup never allows a destination.
func (g *Gate) Check(ctx context.Context, dst netip.AddrPort) error {
	ip := dst.Addr().Unmap()
	if dst.Port() == 0 {
		return ErrZeroPort
	}
	if !IsTailnetAddr(ip) {
		return fmt.Errorf("%v: %w", ip, ErrNotTailnet)
	}
	if slices.Contains(g.Self, ip) {
		return fmt.Errorf("%v: %w", ip, ErrSelf)
	}
	ok, err := g.IsPeer(ctx, ip)
	if err != nil {
		return fmt.Errorf("looking up %v: %w", ip, err)
	}
	if !ok {
		return fmt.Errorf("%v: %w", ip, ErrNoPeer)
	}
	return nil
}

// IsTailnetAddr reports whether ip is in a range Tailscale assigns to
// nodes.
func IsTailnetAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	return tailnetIPv4.Contains(ip) || tailnetIPv6.Contains(ip)
}
