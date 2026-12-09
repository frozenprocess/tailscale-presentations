// Package events records what a demo component observed, such as a
// request from a peer or a refused dial, so the runner and the verdict
// board can check the demo's claims against evidence.
//
// Each event is written as one JSON line to an output stream (normally
// stdout, so it shows up in container logs) and kept in memory to be
// served over HTTP.
package events

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// Event is one observation.
type Event struct {
	// Seq is the event's position in its Log, starting at 1.
	Seq int `json:"seq"`

	Time time.Time `json:"time"`

	// Source names the component that recorded the event, such as
	// "broker" or "tool".
	Source string `json:"source"`

	// Kind is a short machine-readable label, such as "deny" or
	// "http-request".
	Kind string `json:"kind"`

	// Peer is the tailnet node name of the caller, if known.
	Peer string `json:"peer,omitzero"`

	// Detail is free text for humans.
	Detail string `json:"detail,omitzero"`
}

// maxKept is how many events a Log keeps in memory. Older events remain
// in the output stream.
const maxKept = 1000

// Log records events. Use [New] to create one.
type Log struct {
	source string
	out    io.Writer

	mu      sync.Mutex
	nextSeq int
	kept    []Event
}

// New returns a Log that labels its events with source and writes each
// one as a JSON line to out.
func New(source string, out io.Writer) *Log {
	return &Log{source: source, out: out, nextSeq: 1}
}

// Add records an event.
func (l *Log) Add(kind, peer, detail string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	ev := Event{
		Seq:    l.nextSeq,
		Time:   time.Now().UTC(),
		Source: l.source,
		Kind:   kind,
		Peer:   peer,
		Detail: detail,
	}
	l.nextSeq++
	l.kept = append(l.kept, ev)
	if len(l.kept) > maxKept {
		l.kept = l.kept[len(l.kept)-maxKept:]
	}
	json.NewEncoder(l.out).Encode(ev)
}

// Since returns the kept events with a sequence number greater than seq.
func (l *Log) Since(seq int) []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, ev := range l.kept {
		if ev.Seq > seq {
			return append([]Event(nil), l.kept[i:]...)
		}
	}
	return []Event{}
}

// ServeHTTP serves the kept events as a JSON array. The optional "since"
// query parameter limits the result to events after that sequence number.
func (l *Log) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	since, _ := strconv.Atoi(r.URL.Query().Get("since"))
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(l.Since(since))
}
