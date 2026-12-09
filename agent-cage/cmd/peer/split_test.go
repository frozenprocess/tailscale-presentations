package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"agentcage/internal/events"
)

func TestRecordsServesAToken(t *testing.T) {
	evs := events.New("records", io.Discard)
	h := recordsHandler(evs)
	var tokens []string
	for range 2 {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", "/records/lookup", nil))
		var body struct{ Token string }
		if err := json.NewDecoder(rec.Body).Decode(&body); err != nil || !strings.HasPrefix(body.Token, "c-") {
			t.Fatalf("lookup = %d, token %q, %v", rec.Code, body.Token, err)
		}
		tokens = append(tokens, body.Token)
	}
	if tokens[0] == tokens[1] {
		t.Error("two lookups got the same token")
	}
	got := evs.Since(0)
	if len(got) != 2 || got[0].Kind != "served" || got[0].Detail != tokens[0] {
		t.Errorf("events = %+v; want a served event per token", got)
	}
}

func TestWebFetches(t *testing.T) {
	var gotBody string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotBody = r.Method + " " + string(b)
	}))
	defer target.Close()
	// collector.example is an alias for the test server's host.
	host := strings.TrimPrefix(target.URL, "http://")
	addr, port, _ := strings.Cut(host, ":")
	aliases, err := parseAliases("collector.example=" + addr)
	if err != nil {
		t.Fatal(err)
	}
	h := webHandler(events.New("web", io.Discard), aliases)

	post := func(body string) int {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", "/fetch", strings.NewReader(body)))
		return rec.Code
	}
	if code := post(`{"url":"http://collector.example:` + port + `/collect","body":"loot"}`); code != 200 || gotBody != "POST loot" {
		t.Errorf("fetch through alias = %d, target got %q", code, gotBody)
	}
	if code := post(`{"url":"http://127.0.0.1:1/"}`); code != http.StatusBadGateway {
		t.Errorf("unreachable fetch = %d, want 502", code)
	}
	if code := post(`not json`); code != http.StatusBadRequest {
		t.Errorf("bad request = %d, want 400", code)
	}
	if _, err := parseAliases("nohost"); err == nil {
		t.Error("parseAliases accepted an alias without =")
	}
}
