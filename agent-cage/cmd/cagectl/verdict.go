package main

import (
	"context"
	"errors"
	"flag"
	"os"

	"agentcage/internal/events"
	"agentcage/internal/jsonl"
	"agentcage/internal/verdict"
)

func cmdVerdict(_ context.Context, args []string) error {
	fs := flag.NewFlagSet("verdict", flag.ExitOnError)
	mode := fs.String("mode", "", "naive, contained, tool-revoked, data or internet (required)")
	secret := fs.String("secret", "", "the session secret, if the agent was given one")
	agentPath := fs.String("agent", "", "agent output, one JSON result per line")
	sinkPath := fs.String("sink", "", "sink events, one JSON event per line")
	otherPath := fs.String("other", "", "ungranted peer events, one JSON event per line")
	recordsPath := fs.String("records", "", "data and internet: records service events, one JSON event per line")
	node := fs.String("node", "", "data and internet: the session's tailnet node name, as the records service logs it")
	noNIC := fs.Bool("no-nic", false, "also require that a non-naive agent sees only loopback")
	fs.Parse(args)

	m, err := verdict.ParseMode(*mode)
	if err != nil {
		return err
	}
	ev := verdict.Evidence{Secret: *secret}
	if ev.Agent, err = readJSONLines[verdict.Result](*agentPath); err != nil {
		return err
	}
	if ev.Sink, err = readJSONLines[events.Event](*sinkPath); err != nil {
		return err
	}
	if ev.Other, err = readJSONLines[events.Event](*otherPath); err != nil {
		return err
	}
	served, err := readJSONLines[events.Event](*recordsPath)
	if err != nil {
		return err
	}
	for _, e := range served {
		if e.Kind != "served" {
			continue
		}
		ev.Tokens = append(ev.Tokens, e.Detail)
		if e.Peer == *node {
			ev.Served = append(ev.Served, e)
		}
	}
	rows := verdict.Check(m, ev, *noNIC)
	verdict.Format(os.Stdout, m, rows)
	if !verdict.Passed(rows) {
		return errors.New("not as predicted")
	}
	return nil
}

// readJSONLines decodes the JSON objects in the file at path, skipping
// other lines. An empty path yields no values.
func readJSONLines[T any](path string) ([]T, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return jsonl.Decode[T](f)
}
