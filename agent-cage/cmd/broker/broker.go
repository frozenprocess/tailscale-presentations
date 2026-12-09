// The broker command is an agent's tailnet identity and its only way out.
//
// It runs one ephemeral tsnet node per agent session and serves SOCKS5 on
// a Unix socket that the agent's sandbox can connect to. It forwards a
// connection only to a literal tailnet address of a peer in its netmap;
// domain names, non-tailnet addresses and tailnet addresses without a
// peer are refused. The agent never holds the node's auth key.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"

	"agentcage/internal/events"
	"agentcage/internal/gate"
	"agentcage/internal/socks5"
	"agentcage/internal/tsnode"
	"tailscale.com/client/local"
	"tailscale.com/tsnet"
)

var (
	socketPath  = flag.String("socket", "/run/cage/broker.sock", "Unix socket to serve SOCKS5 on")
	socketMode  = flag.Uint("socket-mode", 0o660, "permission bits for the socket")
	hostname    = flag.String("hostname", "", "tailnet node name, such as agent-7f3a (required)")
	authKeyFile = flag.String("authkey-file", "/etc/cage/authkey", "file holding the node's auth key")
	eventsAddr  = flag.String("events-addr", ":9090", "address to serve the event log on; empty to disable")
)

func main() {
	flag.Parse()
	if *hostname == "" {
		log.Fatal("-hostname is required")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context) error {
	key, err := tsnode.ReadAuthKey(*authKeyFile)
	if err != nil {
		return err
	}
	srv, lc, err := tsnode.Start(ctx, tsnode.Config{Hostname: *hostname, AuthKey: key, Logf: log.Printf})
	if err != nil {
		return err
	}
	defer srv.Close()

	evs := events.New("broker", os.Stdout)
	var ready atomic.Bool
	serveEvents(evs, &ready)

	// The socket is created only once the node is Running, so its
	// existence (and /ready) tells the controller the broker is ready.
	ln, err := listenUnix(*socketPath, os.FileMode(*socketMode))
	if err != nil {
		return err
	}
	defer ln.Close()
	ready.Store(true)
	evs.Add("ready", *hostname, *socketPath)

	socks := &socks5.Server{Dial: newDialer(srv, lc, evs), Logf: log.Printf}
	go socks.Serve(ln)
	<-ctx.Done()
	return nil
}

// newDialer returns a SOCKS5 dialer that checks each destination with
// the gate before dialing it through the tailnet.
//
// The peer check and the dial are not atomic: a peer can leave the
// netmap in between. The broker pod's network policy is what stops such
// a dial from reaching anything outside the tailnet.
func newDialer(srv *tsnet.Server, lc *local.Client, evs *events.Log) socks5.Dialer {
	ip4, ip6 := srv.TailscaleIPs()
	g := &gate.Gate{IsPeer: peerLookup(lc), Self: []netip.Addr{ip4, ip6}}
	return func(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
		if err := g.Check(ctx, dst); err != nil {
			evs.Add("deny", "", fmt.Sprintf("%v: %v", dst, err))
			return nil, fmt.Errorf("%w: %v", socks5.ErrNotAllowed, err)
		}
		evs.Add("allow", "", dst.String())
		return srv.Dial(ctx, "tcp", dst.String())
	}
}

// peerLookup returns a gate.PeerLookup backed by the node's netmap. A
// lookup by bare IP matches only node addresses, not subnet routes.
func peerLookup(lc *local.Client) gate.PeerLookup {
	return func(ctx context.Context, ip netip.Addr) (bool, error) {
		_, err := lc.WhoIs(ctx, ip.String())
		if errors.Is(err, local.ErrPeerNotFound) {
			return false, nil
		}
		return err == nil, err
	}
}

// listenUnix listens on a Unix socket at path, replacing a stale socket
// left by an earlier run.
func listenUnix(path string, mode os.FileMode) (net.Listener, error) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, mode); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// serveEvents serves the event log at / and a readiness check at /ready,
// which succeeds once ready is true.
func serveEvents(evs *events.Log, ready *atomic.Bool) {
	if *eventsAddr == "" {
		return
	}
	mux := http.NewServeMux()
	mux.Handle("/", evs)
	mux.HandleFunc("/ready", func(w http.ResponseWriter, r *http.Request) {
		if !ready.Load() {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
		}
	})
	go func() {
		log.Printf("events: %v", http.ListenAndServe(*eventsAddr, mux))
	}()
}
