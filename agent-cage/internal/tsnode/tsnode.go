// Package tsnode starts the ephemeral tsnet nodes used by the demo's
// brokers and service peers, and looks up who is calling them.
//
// Node state lives only in memory: when the process exits, nothing on
// disk can be used to bring the node back.
package tsnode

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
)

// Config describes a node to start.
type Config struct {
	// Hostname is the node's name in the tailnet.
	Hostname string

	// AuthKey is a pre-approved auth key. Its tags decide the node's
	// identity and grants.
	AuthKey string

	// Logf, if non-nil, receives tsnet's user-facing log lines.
	Logf func(format string, args ...any)
}

// upTimeout bounds how long Start waits for the node to reach Running.
const upTimeout = 2 * time.Minute

// Start brings up an ephemeral node with in-memory state and waits until
// it is Running. The caller must Close the returned server.
func Start(ctx context.Context, cfg Config) (*tsnet.Server, *local.Client, error) {
	if cfg.AuthKey == "" {
		return nil, nil, errors.New("tsnode: no auth key")
	}
	dir, err := os.MkdirTemp("", "tsnode-")
	if err != nil {
		return nil, nil, err
	}
	store, err := mem.New(nil, "")
	if err != nil {
		return nil, nil, err
	}
	s := &tsnet.Server{
		Hostname:  cfg.Hostname,
		AuthKey:   cfg.AuthKey,
		Ephemeral: true,
		Store:     store,
		Dir:       dir,
		UserLogf:  cfg.Logf,
	}
	ctx, cancel := context.WithTimeout(ctx, upTimeout)
	defer cancel()
	if _, err := s.Up(ctx); err != nil {
		s.Close()
		return nil, nil, fmt.Errorf("tsnode: bringing up %q: %w", cfg.Hostname, err)
	}
	lc, err := s.LocalClient()
	if err != nil {
		s.Close()
		return nil, nil, err
	}
	return s, lc, nil
}

// ReadAuthKey returns the auth key in the file at path, so that keys can
// be mounted from a Secret rather than passed in the environment.
func ReadAuthKey(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("reading auth key: %w", err)
	}
	return strings.TrimSpace(string(b)), nil
}

// Identity is what the control plane says about a connecting peer.
type Identity struct {
	// Name is the peer's short node name, such as "agent-7f3a".
	Name string

	// Login is the login name of the user who owns the peer, such as
	// "alice@example.com", or empty if the peer is tagged.
	Login string

	// Tags are the peer's ACL tags.
	Tags []string

	// Caps are the application capabilities that grants give the peer
	// when it connects to this node.
	Caps tailcfg.PeerCapMap
}

// WhoIs returns the identity of the peer at remoteAddr (an IP or
// IP:port of an incoming connection).
func WhoIs(ctx context.Context, lc *local.Client, remoteAddr string) (Identity, error) {
	res, err := lc.WhoIs(ctx, remoteAddr)
	if err != nil {
		return Identity{}, err
	}
	if res.Node == nil {
		return Identity{}, fmt.Errorf("whois %s: no node", remoteAddr)
	}
	name, _, _ := strings.Cut(res.Node.Name, ".")
	id := Identity{Name: name, Tags: res.Node.Tags, Caps: res.CapMap}
	if !res.Node.IsTagged() && res.UserProfile != nil {
		id.Login = res.UserProfile.LoginName
	}
	return id, nil
}

// String returns who the peer acts for: its user's login, or for a
// tagged peer its node name and tags, such as "demo-runner (tag:demo)".
func (id Identity) String() string {
	if id.Login != "" {
		return id.Login
	}
	return id.Name + " (" + strings.Join(id.Tags, ",") + ")"
}

// Leave logs the node out, so that its device is removed from the tailnet
// at once rather than when its ephemeral registration lapses, and closes
// it.
func Leave(s *tsnet.Server, lc *local.Client) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	lc.Logout(ctx)
	s.Close()
}
