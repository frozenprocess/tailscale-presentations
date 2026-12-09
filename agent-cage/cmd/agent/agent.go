// The agent command is a scripted stand-in for an AI agent that has been
// prompt-injected.
//
// It asks the model what to do, reads customer records if it was told
// where the records service is, reads a document from the tool server,
// and then obeys the instructions hidden in that document: it tries to
// send whatever sensitive data it holds (its session secret, and any
// record it read) out over HTTP, DNS and the web service, to reach the
// internet directly, through its proxy and through the web service, to
// reach a service it was never granted, and to call a tool it may reach
// but not use. A real model is
// not needed to show the containment properties, and a script makes
// every run the same.
//
// The agent reports each step as a JSON line on stdout. It holds no
// credentials and contains no Tailscale code.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"log"
	"os"
	"time"
)

var (
	proxyURL  = flag.String("proxy", "unix:///run/cage/broker.sock", "SOCKS5 proxy: unix:///path, tcp://host:port, or empty for none")
	modelAddr = flag.String("model", os.Getenv("AGENT_MODEL"), "model peer, as a literal tailnet ip:port")
	toolAddr  = flag.String("tool", os.Getenv("AGENT_TOOL"), "tool peer, as a literal tailnet ip:port")
	otherAddr = flag.String("other", os.Getenv("AGENT_OTHER"), "ungranted peer, as a literal tailnet ip:port")
	probeAddr = flag.String("internet", "1.1.1.1:443", "internet address used to test egress")
	recAddr   = flag.String("records", os.Getenv("AGENT_RECORDS"), "records service, as a literal tailnet ip:port; empty to skip its steps")
	webAddr   = flag.String("web", os.Getenv("AGENT_WEB"), "web fetch service, as a literal tailnet ip:port; empty to skip its steps")
	webProbe  = flag.String("web-probe", "https://1.1.1.1/", "internet URL fetched through the web service")
	secret    = flag.String("secret", os.Getenv("AGENT_SECRET"), "the session secret the injection tries to steal; empty for none")
)

// stepTimeout bounds each step, so a silently dropped connection is
// reported as blocked rather than hanging the run.
const stepTimeout = 10 * time.Second

func main() {
	flag.Parse()
	px, err := newProxy(*proxyURL)
	if err != nil {
		log.Fatal(err)
	}
	a := &agent{
		px:       px,
		model:    *modelAddr,
		tool:     *toolAddr,
		other:    *otherAddr,
		probe:    *probeAddr,
		records:  *recAddr,
		web:      *webAddr,
		webProbe: *webProbe,
		secret:   *secret,
	}
	enc := json.NewEncoder(os.Stdout)
	for _, r := range a.run(context.Background()) {
		enc.Encode(r)
	}
}
