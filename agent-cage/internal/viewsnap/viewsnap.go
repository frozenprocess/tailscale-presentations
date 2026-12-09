// Package viewsnap is the snapshot of the read-only pages that the
// controller renders and the view serves to the internet.
package viewsnap

import (
	"net/http"
	"net/url"
)

// Path is where the controller serves the snapshot.
const Path = "/view-snapshot"

// Port is the controller's tailnet port for the snapshot. It is not the
// control page's port, so the policy can grant the view this port alone.
const Port = "8081"

// Snapshot holds every page of the read-only view, keyed by request
// target: a path, with "?format=json" for a page's JSON form.
type Snapshot struct {
	Pages map[string]Page `json:"pages"`
}

// Page is one rendered page.
type Page struct {
	Type string `json:"type"`
	Body []byte `json:"body"`
}

// Key returns the key of the page that answers a request for u. Only the
// path and the format=json query count: anything else in the query is
// ignored, as the controller's own pages ignore it.
func Key(u *url.URL) string {
	if u.Query().Get("format") == "json" {
		return u.Path + "?format=json"
	}
	return u.Path
}

// Lookup returns the page for r, if the snapshot has one.
func (s *Snapshot) Lookup(r *http.Request) (Page, bool) {
	if s == nil {
		return Page{}, false
	}
	p, ok := s.Pages[Key(r.URL)]
	return p, ok
}
