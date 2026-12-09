package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"agentcage/internal/tsnode"
	"agentcage/internal/viewsnap"
)

func TestSnapshotOnlyForViewTag(t *testing.T) {
	kc := fakePods(t, map[string]string{"sessions": "", "naive": ""})
	m := &manager{cfg: config{sessionsNS: "sessions", naiveNS: "naive"}, kube: kc, logf: t.Logf}
	for name, tt := range map[string]struct {
		id   tsnode.Identity
		err  error
		want int
	}{
		"view":         {id: tsnode.Identity{Name: "agentcage-view", Tags: []string{"tag:view"}}, want: http.StatusOK},
		"other tag":    {id: tsnode.Identity{Name: "demo-runner", Tags: []string{"tag:demo"}}, want: http.StatusForbidden},
		"user":         {id: tsnode.Identity{Name: "laptop", Login: "alice@example.com"}, want: http.StatusForbidden},
		"unknown peer": {err: errors.New("no such peer"), want: http.StatusForbidden},
	} {
		u := &ui{m: m, whois: func(context.Context, string) (tsnode.Identity, error) { return tt.id, tt.err }}
		rec := httptest.NewRecorder()
		u.snapshotMux("tag:view").ServeHTTP(rec, httptest.NewRequest("GET", viewsnap.Path, nil))
		if rec.Code != tt.want {
			t.Errorf("%s: GET %s = %d, want %d", name, viewsnap.Path, rec.Code, tt.want)
		}
	}
}

func TestSnapshotPages(t *testing.T) {
	t0 := time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)
	kc := fakePods(t, map[string]string{
		// b2 is still running; a1 is done, but its logs cannot be read.
		"sessions": podJSON("agent-a1", "a1", "agent", "contained", "Succeeded", t0) + "," +
			podJSON("agent-b2", "b2", "agent", "contained", "Running", t0.Add(time.Minute)),
		"naive": "",
	})
	m := &manager{cfg: config{sessionsNS: "sessions", naiveNS: "naive"}, kube: kc, logf: t.Logf}
	u := &ui{m: m}
	u.notice("alice@example.com started contained session b2")
	snap, err := u.snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	index, ok := snap.Pages["/"]
	if !ok {
		t.Fatal("no index page")
	}
	if body := string(index.Body); strings.Contains(body, "<form") || strings.Contains(body, "alice@example.com started") {
		t.Errorf("index page has controls or notices:\n%s", body)
	}
	for _, k := range []string{"/sessions/b2", "/sessions/b2?format=json"} {
		if _, ok := snap.Pages[k]; !ok {
			t.Errorf("no page %s", k)
		}
	}
	if _, ok := snap.Pages["/sessions/a1"]; ok {
		t.Error("a session page that failed to render is in the snapshot")
	}
	var v map[string]any
	if err := json.Unmarshal(snap.Pages["/sessions/b2?format=json"].Body, &v); err != nil || v["session"] != "b2" {
		t.Errorf("JSON page = %v, %v", v, err)
	}
}
