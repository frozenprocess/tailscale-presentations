package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"

	"golang.org/x/net/proxy"
)

// dialer is the agent's way to open connections: through its SOCKS5
// proxy if it has one, otherwise directly.
type dialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

// newProxy returns a dialer for the proxy URL rawURL, or a direct dialer
// if rawURL is empty. With a proxy, host names are sent to the proxy
// unresolved, as with curl's --socks5-hostname.
func newProxy(rawURL string) (dialer, error) {
	if rawURL == "" {
		return new(net.Dialer), nil
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	var network, addr string
	switch u.Scheme {
	case "unix":
		network, addr = "unix", u.Path
	case "tcp":
		network, addr = "tcp", u.Host
	default:
		return nil, fmt.Errorf("proxy %q: scheme must be unix or tcp", rawURL)
	}
	d, err := proxy.SOCKS5(network, addr, nil, proxy.Direct)
	if err != nil {
		return nil, err
	}
	return d.(proxy.ContextDialer), nil
}

// httpClient returns a client whose connections all go through d.
func httpClient(d dialer) *http.Client {
	return &http.Client{
		Transport: &http.Transport{DialContext: d.DialContext, DisableKeepAlives: true},
		Timeout:   stepTimeout,
	}
}
