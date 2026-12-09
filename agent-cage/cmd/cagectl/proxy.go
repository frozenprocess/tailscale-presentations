package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"time"

	"agentcage/internal/tsapi"
	"agentcage/internal/tsnode"
)

// cmdProxy joins the tailnet as a tagged ephemeral node and forwards a
// local HTTP port to the controller's control page. The machine running
// the demo is not on the throwaway tailnet; this node is how its scripts
// and browser reach the page, and it is the identity that the page's
// WhoIs sees and attributes their actions to.
func cmdProxy(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("proxy", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:18081", "local address to serve on")
	to := fs.String("to", "agentcage:80", "tailnet host:port to forward to")
	hostname := fs.String("hostname", "demo-runner", "this node's tailnet name")
	tag := fs.String("tag", "tag:demo", "this node's tag; the policy must let it reach the control page")
	c, _, err := tailnetClient(fs, args)
	if err != nil {
		return err
	}

	// A node of the same name left by a proxy that was killed would make
	// this one "demo-runner-1".
	if err := deleteDevicesNamed(ctx, c, *hostname); err != nil {
		return err
	}
	key, err := c.CreateAuthKey(ctx, tsapi.KeyOptions{Tags: []string{*tag}, Ephemeral: true, Expiry: 10 * time.Minute})
	if err != nil {
		return err
	}
	srv, lc, err := tsnode.Start(ctx, tsnode.Config{Hostname: *hostname, AuthKey: key})
	if err != nil {
		return err
	}
	defer tsnode.Leave(srv, lc)

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	rp := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(&url.URL{Scheme: "http", Host: *to})
		},
		Transport: &http.Transport{DialContext: srv.Dial},
	}
	hs := &http.Server{Handler: rp, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		hs.Close()
	}()
	fmt.Printf("serving http://%s, forwarded to %s as %s (%s)\n", ln.Addr(), *to, *hostname, *tag)
	if err := hs.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// deleteDevicesNamed removes the tailnet's devices with the given
// hostname.
func deleteDevicesNamed(ctx context.Context, c *tsapi.Client, hostname string) error {
	devices, err := c.Devices(ctx)
	if err != nil {
		return err
	}
	for _, d := range devices {
		if d.Hostname == hostname {
			log.Printf("removing old device %s (%s)", d.Name, d.NodeID)
			if err := c.DeleteDevice(ctx, d.NodeID); err != nil {
				return err
			}
		}
	}
	return nil
}
