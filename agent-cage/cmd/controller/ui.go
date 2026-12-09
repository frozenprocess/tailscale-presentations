package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"strings"
	"sync"
	"time"

	"agentcage/internal/tsnode"
	"agentcage/internal/verdict"
)

//go:embed templates/*.html
var pageFS embed.FS

var pages = template.Must(template.ParseFS(pageFS, "templates/*.html"))

// createTimeout bounds starting one session in the background.
const createTimeout = 5 * time.Minute

// ui serves the controller's pages. The control mux is served only on
// the controller's own tailnet node; the view mux is the read-only page,
// which is rendered into the view's snapshot and never served directly.
type ui struct {
	m *manager

	// whois returns the identity of the tailnet peer at remoteAddr, as
	// tsnet's WhoIs reports it.
	whois func(ctx context.Context, remoteAddr string) (tsnode.Identity, error)

	// publicURL is the view's Funnel page, and publicQR an inline SVG
	// QR code for it; both are empty if there is none.
	publicURL string
	publicQR  template.HTML

	mu      sync.Mutex
	notices []string // recent background outcomes, newest last
}

// maxNotices is how many background outcomes the control page shows.
const maxNotices = 10

func (u *ui) controlMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", u.serveIndex(true))
	mux.HandleFunc("POST /sessions", u.serveCreate)
	mux.HandleFunc("POST /sessions/{id}/delete", u.serveDelete)
	mux.HandleFunc("GET /sessions/{id}", u.serveVerdict(true))
	return u.identified(mux)
}

func (u *ui) viewMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", u.serveIndex(false))
	mux.HandleFunc("GET /sessions/{id}", u.serveVerdict(false))
	return mux
}

// identified passes requests to h with their sender's tailnet identity,
// looked up with WhoIs on the connection's address, and refuses requests
// whose sender cannot be identified. Every page and change on the
// control mux is thereby attributed to a tailnet identity; nothing a
// client sends can claim one.
func (u *ui) identified(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u.whois == nil {
			http.Error(w, "no tailnet identity", http.StatusForbidden)
			return
		}
		id, err := u.whois(r.Context(), r.RemoteAddr)
		who := id.String()
		if err != nil || id.Name == "" && id.Login == "" {
			u.m.logf("unidentified %s %s from %s: %v", r.Method, r.URL.Path, r.RemoteAddr, err)
			http.Error(w, "no tailnet identity", http.StatusForbidden)
			return
		}
		h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), callerKey{}, who)))
	})
}

type callerKey struct{}

// caller returns the identity that identified stored in r's context.
func caller(r *http.Request) string {
	who, _ := r.Context().Value(callerKey{}).(string)
	return who
}

func (u *ui) serveIndex(control bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sessions, err := u.m.list(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		u.render(w, "index.html", map[string]any{
			"Control":   control,
			"Login":     caller(r),
			"Sessions":  sessions,
			"Notices":   u.recentNotices(control),
			"PublicURL": u.publicURL,
			"PublicQR":  u.publicQR,
			"Refresh":   refreshSeconds,
		})
	}
}

func (u *ui) serveCreate(w http.ResponseWriter, r *http.Request) {
	mode, expect := r.FormValue("mode"), r.FormValue("expect")
	login := caller(r)
	if r.FormValue("format") == "json" {
		u.createAndReport(w, r, mode, login, expect)
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), createTimeout)
		defer cancel()
		id, err := u.m.create(ctx, mode, login, expect)
		if err != nil {
			u.notice("starting a " + mode + " session failed: " + err.Error())
			return
		}
		u.notice(login + " started " + mode + " session " + id)
	}()
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// createAndReport creates a session within the request and replies with
// its ID as JSON, for scripts.
func (u *ui) createAndReport(w http.ResponseWriter, r *http.Request, mode, login, expect string) {
	ctx, cancel := context.WithTimeout(r.Context(), createTimeout)
	defer cancel()
	id, err := u.m.create(ctx, mode, login, expect)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	u.notice(login + " started " + mode + " session " + id)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"id": id})
}

func (u *ui) serveDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	login := caller(r)
	if err := u.m.delete(r.Context(), id); err != nil {
		u.m.logf("killing session %s for %s: %v", id, login, err)
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	u.notice(login + " killed session " + id)
	u.m.logf("session %s killed by %s", id, login)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (u *ui) serveVerdict(control bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s, ok, err := u.m.get(r.Context(), r.PathValue("id"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if !ok {
			http.NotFound(w, r)
			return
		}
		rows, err := u.m.verdict(r.Context(), s)
		if err != nil && !errors.Is(err, errNotDone) {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		mode := sessionMode(s)
		var summary, text string
		if rows != nil {
			summary = verdict.Summary(mode, rows)
			var b strings.Builder
			verdict.Format(&b, mode, rows)
			text = b.String()
		}
		if r.URL.Query().Get("format") == "json" {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{
				"session": s.ID,
				"done":    s.done(),
				"title":   mode.Title(),
				"rows":    rows,
				"passed":  verdict.Passed(rows),
				"summary": summary,
				"text":    text,
			})
			return
		}
		passed, total := verdict.Count(rows)
		u.render(w, "session.html", map[string]any{
			"Control": control,
			"Session": s,
			"Title":   mode.Title(),
			"Groups":  verdict.Grouped(rows),
			"HasRows": rows != nil,
			"Passed":  err == nil && verdict.Passed(rows),
			"Count":   passed,
			"Total":   total,
			"Summary": summary,
			// Reload only while waiting for the agent, so that a
			// finished verdict keeps the evidence a reader opened.
			"Refresh": refreshWhile(rows == nil),
		})
	}
}

func (u *ui) render(w http.ResponseWriter, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := pages.ExecuteTemplate(w, name, data); err != nil {
		u.m.logf("rendering %s: %v", name, err)
	}
}

func (u *ui) notice(msg string) {
	u.m.logf("%s", msg)
	u.mu.Lock()
	defer u.mu.Unlock()
	u.notices = append(u.notices, time.Now().UTC().Format("15:04:05")+" "+msg)
	if len(u.notices) > maxNotices {
		u.notices = u.notices[len(u.notices)-maxNotices:]
	}
}

// recentNotices returns the notices, or none on the public view, where
// they would reveal tailnet logins.
func (u *ui) recentNotices(control bool) []string {
	if !control {
		return nil
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]string(nil), u.notices...)
}

// refreshSeconds is how often a page that is waiting on sessions reloads.
const refreshSeconds = 5

// refreshWhile returns refreshSeconds if waiting, or 0 for no reload.
func refreshWhile(waiting bool) int {
	if waiting {
		return refreshSeconds
	}
	return 0
}
