// The janitor command removes session socket directories that no broker
// uses any more.
//
// Each contained session has a directory under /run/cage on its node,
// created by the kubelet for the broker's hostPath volume. Kubernetes
// does not remove hostPath directories, so the janitor runs on every
// node as a DaemonSet and deletes a directory once no broker pod for its
// session exists and it is older than a grace period that covers a
// broker still being created.
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"agentcage/internal/kube"
)

var (
	root      = flag.String("root", "/run/cage", "directory holding one subdirectory per session")
	namespace = flag.String("namespace", "agentcage-sessions", "namespace of the broker pods")
	interval  = flag.Duration("interval", time.Minute, "time between sweeps")
	grace     = flag.Duration("grace", 2*time.Minute, "minimum age of a directory before it is removed")
)

func main() {
	flag.Parse()
	kc, err := kube.InCluster()
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	t := time.NewTicker(*interval)
	defer t.Stop()
	for {
		if err := sweep(ctx, kc); err != nil {
			log.Printf("sweep: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// sweep removes the stale session directories under root.
func sweep(ctx context.Context, kc *kube.Client) error {
	live, err := liveSessions(ctx, kc)
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(*root)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !stale(e, live, time.Now()) {
			continue
		}
		path := filepath.Join(*root, e.Name())
		if err := os.RemoveAll(path); err != nil {
			log.Printf("removing %s: %v", path, err)
			continue
		}
		log.Printf("removed %s", path)
	}
	return nil
}

// stale reports whether the directory entry e belongs to no live
// session and is older than the grace period at now.
func stale(e os.DirEntry, live map[string]bool, now time.Time) bool {
	if !e.IsDir() || live[e.Name()] {
		return false
	}
	info, err := e.Info()
	return err == nil && now.Sub(info.ModTime()) > *grace
}

// liveSessions returns the IDs of the sessions that have a broker pod.
func liveSessions(ctx context.Context, kc *kube.Client) (map[string]bool, error) {
	var pods struct {
		Items []struct {
			Metadata struct {
				Labels map[string]string `json:"labels"`
			} `json:"metadata"`
		} `json:"items"`
	}
	path := "/api/v1/namespaces/" + *namespace + "/pods"
	if err := kc.List(ctx, path, "cage/role=broker", &pods); err != nil {
		return nil, err
	}
	live := make(map[string]bool)
	for _, p := range pods.Items {
		live[p.Metadata.Labels["cage/session"]] = true
	}
	return live, nil
}
