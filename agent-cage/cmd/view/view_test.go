package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"agentcage/internal/viewsnap"
)

func testSnapshot() *viewsnap.Snapshot {
	return &viewsnap.Snapshot{Pages: map[string]viewsnap.Page{
		"/":                        {Type: "text/html; charset=utf-8", Body: []byte("index")},
		"/sessions/a1":             {Type: "text/html; charset=utf-8", Body: []byte("a1 page")},
		"/sessions/a1?format=json": {Type: "application/json", Body: []byte(`{"session":"a1"}`)},
	}}
}

func TestViewServesSnapshot(t *testing.T) {
	var v view
	rec := httptest.NewRecorder()
	v.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("before a snapshot: GET / = %d, want 503", rec.Code)
	}
	v.snap.Store(testSnapshot())
	for _, tt := range []struct {
		method, target string
		code           int
		body, typ      string
	}{
		{"GET", "/", 200, "index", "text/html; charset=utf-8"},
		{"GET", "/sessions/a1?x=1", 200, "a1 page", "text/html; charset=utf-8"},
		{"GET", "/sessions/a1?format=json", 200, `{"session":"a1"}`, "application/json"},
		{"HEAD", "/sessions/a1", 200, "", "text/html; charset=utf-8"},
		{"GET", "/sessions/zz", 404, "", ""},
		{"POST", "/sessions", 405, "", ""},
		{"POST", "/sessions/a1/delete", 405, "", ""},
	} {
		rec := httptest.NewRecorder()
		v.ServeHTTP(rec, httptest.NewRequest(tt.method, tt.target, strings.NewReader("mode=naive")))
		if rec.Code != tt.code {
			t.Errorf("%s %s = %d, want %d", tt.method, tt.target, rec.Code, tt.code)
			continue
		}
		if tt.code == 200 && (rec.Body.String() != tt.body || rec.Header().Get("Content-Type") != tt.typ) {
			t.Errorf("%s %s = %q (%s), want %q (%s)", tt.method, tt.target, rec.Body, rec.Header().Get("Content-Type"), tt.body, tt.typ)
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s %s: no nosniff header", tt.method, tt.target)
		}
	}
}

func TestPull(t *testing.T) {
	good, _ := json.Marshal(testSnapshot())
	for name, tt := range map[string]struct {
		code int
		body string
		max  int64
		ok   bool
	}{
		"good":     {200, string(good), 1 << 20, true},
		"too big":  {200, string(good), 16, false},
		"no index": {200, `{"pages":{"/sessions/a1":{"type":"text/html","body":""}}}`, 1 << 20, false},
		"refused":  {403, "for tag:view only", 1 << 20, false},
		"garbage":  {200, "<html>", 1 << 20, false},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tt.code)
			w.Write([]byte(tt.body))
		}))
		snap, err := pull(context.Background(), srv.Client(), srv.URL+viewsnap.Path, tt.max)
		srv.Close()
		if (err == nil) != tt.ok {
			t.Errorf("%s: pull = %v, %v; want ok=%v", name, snap, err, tt.ok)
		}
	}
}
