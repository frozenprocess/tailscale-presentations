package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"

	"agentcage/internal/viewsnap"
)

// The public page is not served by the controller. A separate "view"
// pod, which holds no credentials, serves it to the internet with Funnel
// and pulls a snapshot of the read-only pages from here. The snapshot is
// rendered by the controller, so the view pod parses nothing it serves
// and never reaches the Kubernetes API or the event logs; and the cost
// of rendering is one snapshot per poll, however much the public page is
// requested.

// snapshotMux serves the snapshot on the controller's tailnet node, to
// nodes tagged with viewTag only.
func (u *ui) snapshotMux(viewTag string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+viewsnap.Path, func(w http.ResponseWriter, r *http.Request) {
		id, err := u.whois(r.Context(), r.RemoteAddr)
		if err != nil || id.Login != "" || !slices.Contains(id.Tags, viewTag) {
			u.m.logf("snapshot refused to %s (%v): %v", r.RemoteAddr, id, err)
			http.Error(w, "for "+viewTag+" only", http.StatusForbidden)
			return
		}
		snap, err := u.snapshot(r.Context())
		if err != nil {
			u.m.logf("snapshot: %v", err)
			http.Error(w, "snapshot unavailable", http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(snap)
	})
	return mux
}

// snapshot renders every page of the view mux: the index, and each
// session's verdict as HTML and as JSON. A session page that fails to
// render is left out (the view answers 404 for it) rather than published
// with an error that may describe the cluster.
func (u *ui) snapshot(ctx context.Context) (*viewsnap.Snapshot, error) {
	sessions, err := u.m.list(ctx)
	if err != nil {
		return nil, err
	}
	view := u.viewMux()
	snap := &viewsnap.Snapshot{Pages: make(map[string]viewsnap.Page)}
	render := func(target string) bool {
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		rec := httptest.NewRecorder()
		view.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			u.m.logf("snapshot: GET %s: HTTP %d", target, rec.Code)
			return false
		}
		snap.Pages[target] = viewsnap.Page{Type: rec.Header().Get("Content-Type"), Body: rec.Body.Bytes()}
		return true
	}
	if !render("/") {
		return nil, errors.New("rendering the index failed")
	}
	for _, s := range sessions {
		if p := "/sessions/" + s.ID; render(p) {
			render(p + "?format=json")
		}
	}
	return snap, nil
}
