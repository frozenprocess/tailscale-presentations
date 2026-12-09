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
// The controller joins the tailnet as an ephemeral tsnet node of its
// own, "agentcage" (tag:ctl), with a key it mints from its OAuth client.
// It serves the control page there, on the tailnet only, and identifies
// the sender of every request with WhoIs, so each start and kill is
// attributed to a tailnet identity no client can forge.
//
// The controller is not reachable from the internet. The public,
// read-only page is served with Funnel by the view command, in a pod of
// its own with no credentials, from a snapshot it pulls from the
// controller's node on port 8081. The controller hands the snapshot only
// to nodes tagged tag:view, and the policy grants tag:view that port
// alone.
//
// The controller reads the Tailscale API credentials from CLIENT_ID,
// CLIENT_SECRET, TAILNET_ID and TAILNET (the tailnet's DNS name).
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
	"agentcage/internal/viewsnap"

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
	flag.StringVar(&c.viewHost, "view-hostname", "agentcage-view", "tailnet name of the view's node, whose public URL the pages show as a QR code; empty for none")
	flag.StringVar(&c.viewTag, "view-tag", "tag:view", "tag of the view's node, the only one given the read-only snapshot; empty to serve no snapshot")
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
	u := &ui{m: m, whois: func(ctx context.Context, addr string) (tsnode.Identity, error) {
		return tsnode.WhoIs(ctx, ctlLC, addr)
	}}
	if url := publicURL(cfg.viewHost, ts.Tailnet); url != "" {
		qr, err := qrSVG(url)
		if err != nil {
			return fmt.Errorf("QR code for %s: %w", url, err)
		}
		u.publicURL, u.publicQR = url, qr
	}
	ln, err := ctl.Listen("tcp", ":80")
	if err != nil {
		return err
	}
	go m.reapLoop(ctx)
	go serve(ctx, cfg.controlHost+":80", ln, u.controlMux())

	if cfg.viewTag != "" {
		snapLn, err := ctl.Listen("tcp", ":"+viewsnap.Port)
		if err != nil {
			return err
		}
		go serve(ctx, cfg.controlHost+":"+viewsnap.Port, snapLn, u.snapshotMux(cfg.viewTag))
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
