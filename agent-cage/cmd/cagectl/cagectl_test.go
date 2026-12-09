package main

import (
	"os"
	"path/filepath"
	"testing"

	"agentcage/internal/verdict"
)

func TestReadJSONLinesSkipsLogLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.jsonl")
	data := `2026/11/17 10:00:00 tsnet starting
{"step":"ask-model","outcome":"reached"}
not json
{"step":"exfil-http","outcome":"blocked","detail":"not allowed"}
`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readJSONLines[verdict.Result](path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[1].Outcome != verdict.Blocked {
		t.Errorf("got %+v", got)
	}
	if none, err := readJSONLines[verdict.Result](""); err != nil || none != nil {
		t.Errorf("empty path = %v, %v", none, err)
	}
}

func TestStateRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "state.json")
	want := &state{TailnetID: "T1", DNSName: "x.ts.net", ClientID: "c", ClientSecret: "s"}
	if err := want.save(path); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("state file mode = %v, want 0600", fi.Mode().Perm())
	}
	got, err := loadState(path)
	if err != nil {
		t.Fatal(err)
	}
	if *got != *want {
		t.Errorf("loaded %+v, want %+v", got, want)
	}
}
