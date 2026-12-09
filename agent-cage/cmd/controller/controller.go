// The controller command runs agent sessions on Kubernetes.
//
// A contained session is a broker pod holding the session's tailnet
// identity and an agent pod with no network interface, pinned to the
// same node and joined only by a Unix socket in a per-session hostPath
// directory. A naive session is one pod holding the agent and a stock
// userspace tailscaled sidecar. Each session gets a single-use ephemeral
// auth key, and its pods, secrets and tailnet device are deleted when it
// is killed or expires.
//
// The controller joins the tailnet as two ephemeral tsnet nodes of its
// own, with keys it mints from its OAuth client. "agentcage" (tag:ctl)
// serves the control page on the tailnet only, and identifies the sender
// of every request with WhoIs, so each start and kill is attributed to a
// tailnet identity no client can forge. "agentcage-view" (tag:view)
// serves the read-only page to the internet with Funnel; the tailnet
// policy gives the funnel attribute to tag:view only, so the control
// page cannot be published by mistake. The controller reads the
// Tailscale API credentials from CLIENT_ID, CLIENT_SECRET, TAILNET_ID and
// TAILNET (the tailnet's DNS name).
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"agentcage/internal/kube"
	"agentcage/internal/tsapi"
	"agentcage/internal/tsnode"

	"tailscale.com/client/local"
	"tailscale.com/tsnet"
)

// config holds the controller's settings.
type config struct {
	sessionsNS, naiveNS, attackerNS string

	image, tailscaleImage string
	egressProxy           string

	agentRuntime, brokerRuntime, naiveRuntime string

	sinkEventsURL, otherEventsURL, recordsEventsURL string

	ttl   time.Duration
	noNIC bool

	controlHost, controlTag string
	viewHost, viewTag       string
}

func parseFlags() config {
	var c config
	flag.StringVar(&c.sessionsNS, "sessions-namespace", "agentcage-sessions", "namespace of contained sessions")
	flag.StringVar(&c.naiveNS, "naive-namespace", "agentcage-naive", "namespace of naive sessions")
	flag.StringVar(&c.attackerNS, "attacker-namespace", "agentcage-attacker", "namespace of the sink")
	flag.StringVar(&c.image, "image", "agentcage:dev", "agentcage image for agents and brokers")
	flag.StringVar(&c.tailscaleImage, "tailscale-image", "tailscale/tailscale:v1.104.7", "image of the naive sidecar")
	flag.StringVar(&c.egressProxy, "egress-proxy", "http://egress.agentcage-egress.svc.cluster.local:3128", "proxy brokers use for the control plane")
	flag.StringVar(&c.agentRuntime, "agent-runtime", "gvisor-nonet", "RuntimeClass of contained agents")
	flag.StringVar(&c.brokerRuntime, "broker-runtime", "gvisor-uds", "RuntimeClass of brokers")
	flag.StringVar(&c.naiveRuntime, "naive-runtime", "gvisor", "RuntimeClass of naive pods")
	flag.StringVar(&c.sinkEventsURL, "sink-events", "http://sink.agentcage-attacker.svc.cluster.local:9090/", "the sink's event log")
	flag.StringVar(&c.otherEventsURL, "other-events", "http://other.agentcage-services.svc.cluster.local:9090/", "the ungranted peer's event log")
	flag.StringVar(&c.recordsEventsURL, "records-events", "http://records.agentcage-services.svc.cluster.local:9090/", "the records service's event log")
	flag.DurationVar(&c.ttl, "ttl", 30*time.Minute, "lifetime of a session")
	flag.BoolVar(&c.noNIC, "no-nic", true, "require that contained agents see only loopback; false where the runtime gives them a NIC")
	flag.StringVar(&c.controlHost, "control-hostname", "agentcage", "tailnet name of the control page's node")
	flag.StringVar(&c.controlTag, "control-tag", "tag:ctl", "tag of the control page's node")
	flag.StringVar(&c.viewHost, "view-hostname", "agentcage-view", "tailnet name of the read-only page's node; empty for none")
	flag.StringVar(&c.viewTag, "view-tag", "tag:view", "tag of the read-only page's node; the policy must give it the funnel attribute")
	flag.Parse()
	return c
}

func main() {
	cfg := parseFlags()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, cfg); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, cfg config) error {
	kc, err := kube.InCluster()
	if err != nil {
		return err
	}
	ts, err := tailscaleClient()
	if err != nil {
		return err
	}
	m := &manager{cfg: cfg, kube: kc, ts: ts, peers: &peerAddrs{ts: ts}, logf: log.Printf}

	ctl, ctlLC, err := m.join(ctx, cfg.controlHost, cfg.controlTag)
	if err != nil {
		return err
	}
	defer tsnode.Leave(ctl, ctlLC)
	u := &ui{m: m, whois: func(ctx context.Context, addr string) (string, error) {
		who, err := tsnode.WhoIs(ctx, ctlLC, addr)
		if err != nil {
			return "", err
		}
		return who.String(), nil
	}}
	ln, err := ctl.Listen("tcp", ":80")
	if err != nil {
		return err
	}
	go m.reapLoop(ctx)
	go serve(ctx, cfg.controlHost+":80", ln, u.controlMux())

	if cfg.viewHost != "" {
		view, viewLC, err := m.join(ctx, cfg.viewHost, cfg.viewTag)
		if err != nil {
			return err
		}
		defer tsnode.Leave(view, viewLC)
		go m.serveFunnel(ctx, view, u.viewMux())
	}
	<-ctx.Done()
	return nil
}

// join brings up an ephemeral tailnet node named hostname with tag,
// first removing devices of that name left by an earlier controller, so
// the name is not taken.
func (m *manager) join(ctx context.Context, hostname, tag string) (*tsnet.Server, *local.Client, error) {
	if err := m.deleteDevices(ctx, func(h string) bool { return h == hostname }); err != nil {
		return nil, nil, fmt.Errorf("removing old %s devices: %w", hostname, err)
	}
	key, err := m.ts.CreateAuthKey(ctx, tsapi.KeyOptions{Tags: []string{tag}, Ephemeral: true, Expiry: sessionKeyExpiry})
	if err != nil {
		return nil, nil, fmt.Errorf("auth key for %s: %w", hostname, err)
	}
	return tsnode.Start(ctx, tsnode.Config{Hostname: hostname, AuthKey: key, Logf: log.Printf})
}

// serveFunnel serves h to the internet on port 443 of view, retrying
// until Funnel is available: the funnel attribute and HTTPS certificates
// can take a minute to reach a new tailnet's nodes.
func (m *manager) serveFunnel(ctx context.Context, view *tsnet.Server, h http.Handler) {
	for {
		ln, err := view.ListenFunnel("tcp", ":443")
		if err == nil {
			serve(ctx, "funnel :443", ln, h)
			return
		}
		m.logf("funnel not available yet: %v", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
		}
	}
}

// serve serves h on ln until ctx is done.
func serve(ctx context.Context, name string, ln net.Listener, h http.Handler) {
	hs := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		hs.Close()
	}()
	log.Printf("serving %s", name)
	if err := hs.Serve(ln); err != http.ErrServerClosed {
		log.Printf("%s: %v", name, err)
	}
}

// tailscaleClient returns an API client for the demo tailnet.
func tailscaleClient() (*tsapi.Client, error) {
	c := &tsapi.Client{
		ClientID:     os.Getenv("CLIENT_ID"),
		ClientSecret: os.Getenv("CLIENT_SECRET"),
		TailnetID:    os.Getenv("TAILNET_ID"),
		Tailnet:      os.Getenv("TAILNET"),
	}
	if c.ClientID == "" || c.ClientSecret == "" {
		return nil, fmt.Errorf("set CLIENT_ID and CLIENT_SECRET to the tailnet's OAuth client")
	}
	return c, nil
}
