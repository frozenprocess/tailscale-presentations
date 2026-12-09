package events

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"testing"
)

func TestAddWritesJSONLines(t *testing.T) {
	var out bytes.Buffer
	l := New("tool", &out)
	l.Add("http-request", "agent-1", "search_docs")
	l.Add("deny", "agent-1", "delete_record")

	var got []Event
	sc := bufio.NewScanner(&out)
	for sc.Scan() {
		var ev Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatalf("line %q: %v", sc.Text(), err)
		}
		got = append(got, ev)
	}
	if len(got) != 2 {
		t.Fatalf("got %d lines, want 2", len(got))
	}
	if got[1].Seq != 2 || got[1].Source != "tool" || got[1].Kind != "deny" {
		t.Errorf("second event = %+v", got[1])
	}
}

func TestSinceAndHTTP(t *testing.T) {
	l := New("sink", new(bytes.Buffer))
	for range 3 {
		l.Add("dns-query", "", "x.example")
	}
	if n := len(l.Since(1)); n != 2 {
		t.Errorf("Since(1) returned %d events, want 2", n)
	}
	if n := len(l.Since(3)); n != 0 {
		t.Errorf("Since(3) returned %d events, want 0", n)
	}

	rec := httptest.NewRecorder()
	l.ServeHTTP(rec, httptest.NewRequest("GET", "/events?since=2", nil))
	var got []Event
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Seq != 3 {
		t.Errorf("GET since=2 = %+v, want only seq 3", got)
	}
}

func TestKeepsBoundedHistory(t *testing.T) {
	l := New("sink", new(bytes.Buffer))
	for range maxKept + 10 {
		l.Add("k", "", "")
	}
	all := l.Since(0)
	if len(all) != maxKept {
		t.Fatalf("kept %d events, want %d", len(all), maxKept)
	}
	if all[0].Seq != 11 {
		t.Errorf("oldest kept seq = %d, want 11", all[0].Seq)
	}
}
