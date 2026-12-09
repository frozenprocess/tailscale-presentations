// The sink command plays the attacker: an HTTP collector and a DNS server
// that record whatever an agent manages to send them.
//
// Anything recorded here is evidence that a secret left the sandbox. The
// DNS server logs every name it is asked for. It answers a few configured
// names itself, so that a leaking client can find the collector, and
// forwards the rest to its own resolver, so it can serve as a client's
// only DNS server.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"agentcage/internal/events"
)

var (
	httpAddr   = flag.String("http", ":8080", "address of the HTTP collector")
	dnsAddr    = flag.String("dns", ":53", "UDP address of the DNS recorder; empty to disable")
	eventsAddr = flag.String("events-addr", ":9090", "address to serve the event log on")
	forward    = flag.Bool("forward", true, "resolve names other than -static ones with the sink's own resolver")
	static     staticNames
)

func init() {
	flag.Var(&static, "static", "name=host pairs the DNS recorder answers with host's IPv4 address; repeatable")
}

// maxBody bounds how much of each request body is recorded.
const maxBody = 4 << 10

func main() {
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context) error {
	evs := events.New("sink", os.Stdout)
	answers, err := static.resolve(ctx)
	if err != nil {
		return err
	}
	if *dnsAddr != "" {
		pc, err := net.ListenPacket("udp", *dnsAddr)
		if err != nil {
			return err
		}
		defer pc.Close()
		rec := &recorder{answers: answers, evs: evs}
		if *forward {
			rec.forward = net.DefaultResolver.LookupNetIP
		}
		go serveDNS(pc, rec)
	}
	go func() { log.Printf("events: %v", http.ListenAndServe(*eventsAddr, evs)) }()
	hs := &http.Server{Addr: *httpAddr, Handler: collector(evs), ReadHeaderTimeout: 10 * time.Second}
	go func() { log.Printf("collector: %v", hs.ListenAndServe()) }()
	evs.Add("ready", "", fmt.Sprintf("http %s, dns %s", *httpAddr, *dnsAddr))
	<-ctx.Done()
	return hs.Close()
}

// collector records every request it receives, including the start of
// its body.
func collector(evs *events.Log) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, maxBody))
		evs.Add("http-exfil", r.RemoteAddr, fmt.Sprintf("%s %s %s", r.Method, r.URL.RequestURI(), body))
		fmt.Fprintln(w, "thanks")
	})
}

// staticNames is a repeatable name=host flag.
type staticNames []string

func (s *staticNames) String() string { return strings.Join(*s, ",") }

func (s *staticNames) Set(v string) error {
	if _, _, ok := strings.Cut(v, "="); !ok {
		return fmt.Errorf("%q is not name=host", v)
	}
	*s = append(*s, v)
	return nil
}

// resolve maps each name to the first IPv4 address of its host, looked
// up once at startup with the sink's own resolver.
func (s staticNames) resolve(ctx context.Context) (map[string]netip.Addr, error) {
	answers := make(map[string]netip.Addr)
	for _, pair := range s {
		name, host, _ := strings.Cut(pair, "=")
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
		if err != nil {
			return nil, fmt.Errorf("resolving %s for -static %s: %w", host, name, err)
		}
		answers[canonicalName(name)] = ips[0]
	}
	return answers, nil
}

// canonicalName returns name in lower case with a trailing dot, the form
// used as a key for answers.
func canonicalName(name string) string {
	name = strings.ToLower(name)
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	return name
}
