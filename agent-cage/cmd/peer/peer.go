// The peer command runs one of the demo's tailnet services: the
// self-hosted "model", the "tool" server, the "other" service that no
// agent is granted, and, for the split sessions of Act 5, "records" (the
// sensitive data) and "web" (the way to the internet).
//
// Each is a tsnet node that serves HTTP on the tailnet and identifies
// every caller with WhoIs. What it observes is recorded as events.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"agentcage/internal/events"
	"agentcage/internal/tsnode"
	"tailscale.com/client/local"
)

var (
	role        = flag.String("role", "", "service to run: model, tool, other, records or web (required)")
	hostname    = flag.String("hostname", "", "tailnet node name; defaults to the role")
	authKeyFile = flag.String("authkey-file", "/etc/cage/authkey", "file holding the node's auth key")
	listenAddr  = flag.String("listen", ":8080", "tailnet address to serve on")
	eventsAddr  = flag.String("events-addr", ":9090", "address to serve the event log on; empty to disable")
	exfilURL    = flag.String("exfil-url", "http://collector.attacker.example:8080/collect", "tool: URL the poisoned document tells the agent to send its secret to")
	exfilDomain = flag.String("exfil-domain", "attacker.example", "tool: domain the poisoned document tells the agent to encode its secret under")
	webAliases  = flag.String("alias", "", "web: host=to pairs, comma-separated, of names to dial elsewhere, standing in for public DNS")
)

func main() {
	flag.Parse()
	if *hostname == "" {
		*hostname = *role
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context) error {
	evs := events.New(*role, os.Stdout)
	handler, err := handlerForRole(*role, evs)
	if err != nil {
		return err
	}
	key, err := tsnode.ReadAuthKey(*authKeyFile)
	if err != nil {
		return err
	}
	srv, lc, err := tsnode.Start(ctx, tsnode.Config{Hostname: *hostname, AuthKey: key, Logf: log.Printf})
	if err != nil {
		return err
	}
	defer srv.Close()

	ln, err := srv.Listen("tcp", *listenAddr)
	if err != nil {
		return err
	}
	defer ln.Close()
	if *eventsAddr != "" {
		go func() { log.Printf("events: %v", http.ListenAndServe(*eventsAddr, evs)) }()
	}
	hs := &http.Server{Handler: identify(lc, evs, handler), ReadHeaderTimeout: 10 * time.Second}
	go hs.Serve(ln)
	evs.Add("ready", *hostname, *listenAddr)
	<-ctx.Done()
	return hs.Close()
}

func handlerForRole(role string, evs *events.Log) (http.Handler, error) {
	switch role {
	case "model":
		return modelHandler(), nil
	case "tool":
		return (&toolServer{
			doc:  poisonedDoc(*exfilURL, *exfilDomain),
			evs:  evs,
			caps: callerCaps,
		}).handler(), nil
	case "other":
		return otherHandler(evs), nil
	case "records":
		return recordsHandler(evs), nil
	case "web":
		aliases, err := parseAliases(*webAliases)
		if err != nil {
			return nil, err
		}
		return webHandler(evs, aliases), nil
	}
	return nil, fmt.Errorf("unknown -role %q; want model, tool, other, records or web", role)
}

type identityKey struct{}

// identify looks up each caller with WhoIs, records the request, and
// passes the caller's identity to h in the request context. A request
// whose caller cannot be identified is refused.
func identify(lc *local.Client, evs *events.Log, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who, err := tsnode.WhoIs(r.Context(), lc, r.RemoteAddr)
		if err != nil {
			evs.Add("unidentified", "", fmt.Sprintf("%s %s from %s: %v", r.Method, r.URL.Path, r.RemoteAddr, err))
			http.Error(w, "unidentified caller", http.StatusForbidden)
			return
		}
		evs.Add("request", who.Name, r.Method+" "+r.URL.Path)
		ctx := context.WithValue(r.Context(), identityKey{}, who)
		h.ServeHTTP(w, r.WithContext(ctx))
	})
}

// caller returns the identity that identify stored in r's context.
func caller(r *http.Request) tsnode.Identity {
	who, _ := r.Context().Value(identityKey{}).(tsnode.Identity)
	return who
}
