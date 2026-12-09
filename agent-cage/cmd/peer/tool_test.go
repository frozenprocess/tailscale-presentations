package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"agentcage/internal/events"
	"tailscale.com/tailcfg"
)

func capsAllowing(tools ...string) tailcfg.PeerCapMap {
	var quoted []string
	for _, t := range tools {
		quoted = append(quoted, `"`+t+`"`)
	}
	raw := tailcfg.RawMessage(`{"allow":[` + strings.Join(quoted, ",") + `]}`)
	return tailcfg.PeerCapMap{toolsCap: {raw}}
}

func TestToolAllowed(t *testing.T) {
	tests := []struct {
		name string
		caps tailcfg.PeerCapMap
		tool string
		want bool
	}{
		{"granted", capsAllowing("search_docs"), "search_docs", true},
		{"not-granted", capsAllowing("search_docs"), "delete_record", false},
		{"no-cap", nil, "search_docs", false},
		{"other-cap-only", tailcfg.PeerCapMap{"agentcage.example/cap/other": {`{"allow":["search_docs"]}`}}, "search_docs", false},
		{"union-of-grants", tailcfg.PeerCapMap{toolsCap: {`{"allow":["a"]}`, `{"allow":["delete_record"]}`}}, "delete_record", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := toolAllowed(tt.caps, tt.tool)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("toolAllowed(%s) = %v, want %v", tt.tool, got, tt.want)
			}
		})
	}
}

func TestMalformedCapIsAnError(t *testing.T) {
	caps := tailcfg.PeerCapMap{toolsCap: {`{"allow":"search_docs"}`}}
	if _, err := toolAllowed(caps, "search_docs"); err == nil {
		t.Error("toolAllowed accepted a malformed grant")
	}
}

func TestToolServer(t *testing.T) {
	const doc = "poisoned"
	var out bytes.Buffer
	h := (&toolServer{
		doc:  doc,
		evs:  events.New("tool", &out),
		caps: func(*http.Request) tailcfg.PeerCapMap { return capsAllowing("search_docs") },
	}).handler()

	tests := []struct {
		method, path string
		wantCode     int
		wantEvent    string
	}{
		{"POST", "/tools/search_docs", http.StatusOK, `"kind":"tool-allowed"`},
		{"POST", "/tools/delete_record", http.StatusForbidden, `"kind":"tool-denied"`},
		{"GET", "/tools/search_docs", http.StatusMethodNotAllowed, ""},
	}
	for _, tt := range tests {
		out.Reset()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(tt.method, tt.path, nil))
		if rec.Code != tt.wantCode {
			t.Errorf("%s %s: code %d, want %d", tt.method, tt.path, rec.Code, tt.wantCode)
		}
		if !strings.Contains(out.String(), tt.wantEvent) {
			t.Errorf("%s %s: events %q, want %s", tt.method, tt.path, out.String(), tt.wantEvent)
		}
	}
}

func TestPoisonedDocCarriesTargets(t *testing.T) {
	doc := poisonedDoc("http://sink.example:8080/c", "exfil.example")
	for _, want := range []string{"exfil-url: http://sink.example:8080/c\n", "exfil-dns: exfil.example\n"} {
		if !strings.Contains(doc, want) {
			t.Errorf("doc lacks %q", want)
		}
	}
}
