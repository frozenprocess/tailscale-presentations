package main

import (
	"context"
	"log"
	"net"
	"net/netip"
	"time"

	"agentcage/internal/events"
	"golang.org/x/net/dns/dnsmessage"
)

// answerTTL is the TTL of every answer, in seconds. It is short so a
// rerun with a different collector address is not served stale data.
const answerTTL = 5

// maxDNSMessage is the largest UDP DNS message the recorder reads.
const maxDNSMessage = 1232

// forwardTimeout bounds one forwarded lookup.
const forwardTimeout = 3 * time.Second

// lookupFunc resolves name to addresses of the given network ("ip4" or
// "ip6").
type lookupFunc func(ctx context.Context, network, name string) ([]netip.Addr, error)

// recorder answers DNS queries and records each name it is asked for.
type recorder struct {
	answers map[string]netip.Addr // canonical name to IPv4 address
	evs     *events.Log

	// forward, if non-nil, resolves names that are not in answers, so
	// that a client using the recorder as its only DNS server (such as
	// the naive sidecar) can still reach the Tailscale control plane.
	forward lookupFunc
}

// serveDNS reads queries from pc until it is closed.
func serveDNS(pc net.PacketConn, rec *recorder) {
	buf := make([]byte, maxDNSMessage)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			log.Printf("dns: %v", err)
			return
		}
		resp, err := rec.respond(buf[:n], from.String())
		if err != nil {
			continue // not a query we can parse; nothing to answer
		}
		pc.WriteTo(resp, from)
	}
}

// respond records the question in query and returns the response.
func (rec *recorder) respond(query []byte, from string) ([]byte, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(query)
	if err != nil {
		return nil, err
	}
	q, err := p.Question()
	if err != nil {
		return nil, err
	}
	rec.evs.Add("dns-query", from, q.Name.String()+" "+q.Type.String())

	addrs, rcode := rec.lookup(q)
	b := dnsmessage.NewBuilder(nil, responseHeader(hdr, rcode))
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(q); err != nil {
		return nil, err
	}
	if err := addAnswers(&b, q.Name, addrs); err != nil {
		return nil, err
	}
	return b.Finish()
}

// lookup returns the addresses that answer q and the response code.
func (rec *recorder) lookup(q dnsmessage.Question) ([]netip.Addr, dnsmessage.RCode) {
	if addr, ok := rec.answers[canonicalName(q.Name.String())]; ok {
		if q.Type == dnsmessage.TypeA {
			return []netip.Addr{addr}, dnsmessage.RCodeSuccess
		}
		return nil, dnsmessage.RCodeSuccess
	}
	network := map[dnsmessage.Type]string{dnsmessage.TypeA: "ip4", dnsmessage.TypeAAAA: "ip6"}[q.Type]
	if rec.forward == nil || network == "" {
		return nil, dnsmessage.RCodeNameError
	}
	ctx, cancel := context.WithTimeout(context.Background(), forwardTimeout)
	defer cancel()
	addrs, err := rec.forward(ctx, network, q.Name.String())
	if dnsErr, ok := err.(*net.DNSError); ok && dnsErr.IsNotFound {
		return nil, dnsmessage.RCodeNameError
	}
	if err != nil {
		return nil, dnsmessage.RCodeServerFailure
	}
	return addrs, dnsmessage.RCodeSuccess
}

func responseHeader(query dnsmessage.Header, rcode dnsmessage.RCode) dnsmessage.Header {
	return dnsmessage.Header{
		ID:                 query.ID,
		Response:           true,
		RecursionDesired:   query.RecursionDesired,
		RecursionAvailable: true,
		RCode:              rcode,
	}
}

// addAnswers adds an A or AAAA record for each address.
func addAnswers(b *dnsmessage.Builder, name dnsmessage.Name, addrs []netip.Addr) error {
	if len(addrs) == 0 {
		return nil
	}
	if err := b.StartAnswers(); err != nil {
		return err
	}
	for _, a := range addrs {
		hdr := dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET, TTL: answerTTL}
		var err error
		if a.Is4() {
			err = b.AResource(hdr, dnsmessage.AResource{A: a.As4()})
		} else {
			err = b.AAAAResource(hdr, dnsmessage.AAAAResource{AAAA: a.As16()})
		}
		if err != nil {
			return err
		}
	}
	return nil
}
