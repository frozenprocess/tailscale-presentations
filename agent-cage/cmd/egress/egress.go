// The egress command is the cluster's only way to the internet: an HTTP
// CONNECT proxy that tunnels TLS to an allowlist of host names.
//
// Brokers, service peers and the Tailscale operator's proxies use it to
// reach the Tailscale control plane and DERP relays. It never decrypts
// traffic and sees only the host name a client asks for. Requests for a
// literal IP address are refused, because an address cannot be matched
// against a name allowlist; names that resolve to a private, loopback or
// tailnet address are refused so an allowed name cannot be pointed back
// into the cluster.
package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"agentcage/internal/events"
)

var (
	listenAddr = flag.String("listen", ":3128", "address to serve CONNECT on")
	eventsAddr = flag.String("events-addr", ":9090", "address to serve the event log on; empty to disable")
	allowList  = flag.String("allow", ".tailscale.com", "comma-separated host names; a leading dot also allows every subdomain")
	maxPerIP   = flag.Int("max-per-client", 100, "maximum concurrent tunnels per client IP")
)

func main() {
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	evs := events.New("egress", os.Stdout)
	p := &proxy{
		allow:    splitList(*allowList),
		maxPerIP: *maxPerIP,
		evs:      evs,
		dial:     publicDialer().DialContext,
		tunnels:  make(map[string]int),
	}
	if *eventsAddr != "" {
		go func() { log.Printf("events: %v", http.ListenAndServe(*eventsAddr, evs)) }()
	}
	hs := &http.Server{Addr: *listenAddr, Handler: p, ReadHeaderTimeout: 10 * time.Second}
	go func() { log.Fatal(hs.ListenAndServe()) }()
	<-ctx.Done()
	hs.Close()
}

func splitList(s string) []string {
	var out []string
	for v := range strings.SplitSeq(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, strings.ToLower(v))
		}
	}
	return out
}
