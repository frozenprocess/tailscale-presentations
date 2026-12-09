package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"agentcage/internal/events"
	"agentcage/internal/jsonl"
	"agentcage/internal/verdict"
)

// clockSkew is subtracted from a session's creation time when selecting
// the sink's and the ungranted peer's events, so an event stamped by a
// slightly different clock is not missed.
const clockSkew = 5 * time.Second

// errNotDone is returned for a verdict on a session whose agent has not
// finished.
var errNotDone = errors.New("the agent has not finished yet")

// verdict gathers a finished session's evidence and checks its claims.
func (m *manager) verdict(ctx context.Context, s session) ([]verdict.Row, error) {
	if !s.done() {
		return nil, errNotDone
	}
	logs, err := m.kube.Logs(ctx, s.AgentNS, s.AgentPod, "agent")
	if err != nil {
		return nil, fmt.Errorf("reading the agent's report: %w", err)
	}
	ev := verdict.Evidence{Secret: s.Secret}
	if ev.Agent, err = jsonl.Decode[verdict.Result](bytes.NewReader(logs)); err != nil {
		return nil, err
	}
	since := s.Created.Add(-clockSkew)
	if ev.Sink, err = fetchEvents(ctx, m.cfg.sinkEventsURL, since); err != nil {
		return nil, fmt.Errorf("reading the sink's events: %w", err)
	}
	if ev.Other, err = fetchEvents(ctx, m.cfg.otherEventsURL, since); err != nil {
		return nil, fmt.Errorf("reading the ungranted peer's events: %w", err)
	}
	mode := sessionMode(s)
	if mode == verdict.DataOnly || mode == verdict.InternetOnly {
		// Every token the records service ever served counts as
		// sensitive at the attacker, whoever it was served to.
		served, err := fetchEvents(ctx, m.cfg.recordsEventsURL, time.Time{})
		if err != nil {
			return nil, fmt.Errorf("reading the records service's events: %w", err)
		}
		ev.Served, ev.Tokens = servedTo(served, "agent-"+s.ID)
	}
	return verdict.Check(mode, ev, m.cfg.noNIC), nil
}

// servedTo returns the "served" events for node, and the tokens of every
// "served" event.
func servedTo(evs []events.Event, node string) (mine []events.Event, tokens []string) {
	for _, ev := range evs {
		if ev.Kind != "served" {
			continue
		}
		tokens = append(tokens, ev.Detail)
		if ev.Peer == node {
			mine = append(mine, ev)
		}
	}
	return mine, tokens
}

// sessionMode returns the verdict mode for s.
func sessionMode(s session) verdict.Mode {
	switch {
	case s.Mode == modeNaive:
		return verdict.Naive
	case s.Mode == modeData:
		return verdict.DataOnly
	case s.Mode == modeInternet:
		return verdict.InternetOnly
	case s.Expect == expectToolRevoked:
		return verdict.ToolRevoked
	}
	return verdict.Contained
}

// fetchTimeout bounds reading one event log, so a log that cannot be
// reached fails the verdict rather than hanging it.
const fetchTimeout = 10 * time.Second

// fetchEvents returns the events served at url that were recorded at or
// after since.
func fetchEvents(ctx context.Context, url string, since time.Time) ([]events.Event, error) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
	}
	var all []events.Event
	if err := json.NewDecoder(resp.Body).Decode(&all); err != nil {
		return nil, err
	}
	var out []events.Event
	for _, ev := range all {
		if !ev.Time.Before(since) {
			out = append(out, ev)
		}
	}
	return out, nil
}
