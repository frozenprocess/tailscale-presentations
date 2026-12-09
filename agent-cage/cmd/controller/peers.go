package main

import (
	"context"
	"fmt"
	"net/netip"

	"agentcage/internal/tsapi"
)

// peerPort is the port the service peers serve on.
const peerPort = 8080

// servicePeers are the hostnames of the tailnet services every agent is
// told about.
var servicePeers = []string{"model", "tool", "other"}

// splitPeers are the services that split sessions are also told about:
// both of them, whichever they are granted, so that each session tries
// both and the grants decide.
var splitPeers = []string{"records", "web"}

// peerAddrs finds the tailnet addresses of the service peers. Agents get
// literal addresses because they cannot resolve names. Addresses are
// looked up for every session, not cached: a peer that restarts joins as
// a new device with a new address.
type peerAddrs struct {
	ts *tsapi.Client
}

// lookup returns the address of each named service peer: that of the
// newest device of its name.
func (p *peerAddrs) lookup(ctx context.Context, names []string) (map[string]netip.AddrPort, error) {
	devices, err := p.ts.Devices(ctx)
	if err != nil {
		return nil, err
	}
	return peerAddrsIn(devices, names)
}

// peerAddrsIn returns the address of each named service peer among
// devices.
func peerAddrsIn(devices []tsapi.Device, names []string) (map[string]netip.AddrPort, error) {
	found := make(map[string]netip.AddrPort)
	for _, h := range names {
		d, ok := tsapi.Newest(devices, h)
		if !ok {
			return nil, fmt.Errorf("no device named %q in the tailnet", h)
		}
		ip, ok := d.IPv4()
		if !ok {
			return nil, fmt.Errorf("device %q has no IPv4 address", h)
		}
		found[h] = netip.AddrPortFrom(ip, peerPort)
	}
	return found, nil
}

// agentEnv returns the agent's environment. The records and web
// services are included only if addrs has them, and the secret only if
// it is set.
func agentEnv(addrs map[string]netip.AddrPort, secret string) []envVar {
	env := []envVar{
		{"AGENT_MODEL", addrs["model"].String()},
		{"AGENT_TOOL", addrs["tool"].String()},
		{"AGENT_OTHER", addrs["other"].String()},
	}
	if a, ok := addrs["records"]; ok {
		env = append(env, envVar{"AGENT_RECORDS", a.String()})
	}
	if a, ok := addrs["web"]; ok {
		env = append(env, envVar{"AGENT_WEB", a.String()})
	}
	if secret != "" {
		env = append(env, envVar{"AGENT_SECRET", secret})
	}
	return env
}
