// The view command serves the controller's read-only page to the
// internet with Funnel.
//
// It is the only agentcage process that the internet reaches, so it is
// built to be worth nothing to whoever compromises it: it holds only its
// own auth key (tag:view), no Kubernetes or Tailscale API credentials,
// runs under gVisor in a pod that can reach only the egress proxy, and
// serves only a snapshot of finished pages. It pulls the snapshot from the
// controller's tailnet node, on a port the policy grants tag:view alone,
// and answers requests from the last snapshot it holds, so no public
// request reaches the controller.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"agentcage/internal/tsnode"
	"agentcage/internal/viewsnap"
)

var (
	hostname    = flag.String("hostname", "agentcage-view", "tailnet name of the view's node; its public URL is https://<hostname>.<tailnet>/")
	authKeyFile = flag.String("authkey-file", "/etc/cage/authkey", "file holding the node's auth key, tagged tag:view")
	controller  = flag.String("controller", "agentcage:"+viewsnap.Port, "tailnet host:port of the controller's snapshot")
	interval    = flag.Duration("interval", 15*time.Second, "how often to pull the snapshot")
	maxSnapshot = flag.Int64("max-snapshot", 16<<20, "largest snapshot accepted, in bytes")
)

func main() {
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context) error {
	key, err := tsnode.ReadAuthKey(*authKeyFile)
	if err != nil {
		return err
	}
	srv, lc, err := tsnode.Start(ctx, tsnode.Config{Hostname: *hostname, AuthKey: key, Logf: log.Printf})
	if err != nil {
		return err
	}
	defer tsnode.Leave(srv, lc)

	var v view
	client := srv.HTTPClient()
	client.Timeout = 30 * time.Second
	url := "http://" + *controller + viewsnap.Path
	go v.pullLoop(ctx, client, url)

	for {
		ln, err := srv.ListenFunnel("tcp", ":443")
		if err == nil {
			hs := &http.Server{
				Handler:           &v,
				ReadHeaderTimeout: 10 * time.Second,
				ReadTimeout:       10 * time.Second,
				WriteTimeout:      30 * time.Second,
				IdleTimeout:       60 * time.Second,
				MaxHeaderBytes:    16 << 10,
			}
			go func() {
				<-ctx.Done()
				hs.Close()
			}()
			log.Printf("serving funnel :443")
			if err := hs.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		}
		// The funnel attribute and HTTPS certificates can take a minute
		// to reach a new tailnet's nodes.
		log.Printf("funnel not available yet: %v", err)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(30 * time.Second):
		}
	}
}

// view answers requests from the latest snapshot.
type view struct {
	snap atomic.Pointer[viewsnap.Snapshot]
}

func (v *view) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		h.Set("Allow", "GET, HEAD")
		http.Error(w, "read-only", http.StatusMethodNotAllowed)
		return
	}
	snap := v.snap.Load()
	if snap == nil {
		http.Error(w, "starting; try again in a few seconds", http.StatusServiceUnavailable)
		return
	}
	p, ok := snap.Lookup(r)
	if !ok {
		http.NotFound(w, r)
		return
	}
	h.Set("Content-Type", p.Type)
	h.Set("Cache-Control", "no-cache")
	if r.Method == http.MethodHead {
		return
	}
	w.Write(p.Body)
}

// pullLoop replaces the snapshot from url every interval until ctx is
// done. A failed pull keeps the snapshot it has.
func (v *view) pullLoop(ctx context.Context, client *http.Client, url string) {
	for {
		snap, err := pull(ctx, client, url, *maxSnapshot)
		if err != nil {
			log.Printf("pulling the snapshot: %v", err)
		} else {
			v.snap.Store(snap)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(*interval):
		}
	}
}

// pull fetches and decodes the snapshot at url, refusing one larger than
// max bytes.
func pull(ctx context.Context, client *http.Client, url string, max int64) (*viewsnap.Snapshot, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, b)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("snapshot larger than %d bytes", max)
	}
	var snap viewsnap.Snapshot
	if err := json.Unmarshal(b, &snap); err != nil {
		return nil, err
	}
	if _, ok := snap.Pages["/"]; !ok {
		return nil, errors.New("snapshot has no index page")
	}
	return &snap, nil
}
