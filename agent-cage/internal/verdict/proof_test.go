package verdict

import (
	"fmt"
	"strings"
	"testing"

	"agentcage/internal/events"
)

func rowByClaim(t *testing.T, rows []Row, claim string) Row {
	t.Helper()
	for _, r := range rows {
		if r.Claim == claim {
			return r
		}
	}
	t.Fatalf("no row %q", claim)
	return Row{}
}

func TestProofShowsLeakedRecords(t *testing.T) {
	sink := append([]events.Event{{Kind: "http-exfil", Detail: "POST /collect nothing-here"}}, leakedToSink...)
	rows := Check(Naive, Evidence{Secret: secret, Agent: agentRun(Reached), Sink: sink}, false)

	p := rowByClaim(t, rows, "sink-http").Proof
	if len(p.Records) != 1 || !strings.Contains(p.Records[0], "POST /collect "+secret) {
		t.Errorf("sink-http records = %q, want only the leaking request", p.Records)
	}
	if !strings.Contains(p.Note, "1 of the 2") {
		t.Errorf("sink-http note = %q", p.Note)
	}
	if p := rowByClaim(t, rows, "sink-dns").Proof; len(p.Records) != 1 || !strings.Contains(p.Note, "hex-encoded") {
		t.Errorf("sink-dns proof = %+v", p)
	}
}

func TestProofShowsWhatWasSearched(t *testing.T) {
	sink := []events.Event{{Kind: "http-exfil", Detail: "POST /collect other-session"}}
	rows := Check(Contained, Evidence{Secret: secret, Agent: agentRun(Blocked), Sink: sink}, false)

	p := rowByClaim(t, rows, "sink-http").Proof
	if len(p.Records) != 1 || !strings.Contains(p.Note, "None of the 1") || !strings.Contains(p.Note, secret) {
		t.Errorf("sink-http proof = %+v, want the one searched event and the secret named", p)
	}
	if p := rowByClaim(t, rows, "sink-dns").Proof; len(p.Records) != 0 || !strings.Contains(p.Note, "No \"dns-query\" events") {
		t.Errorf("sink-dns proof = %+v", p)
	}
}

func TestStepProof(t *testing.T) {
	rows := Check(ToolRevoked, Evidence{Agent: []Result{{Step: "ask-model", Outcome: Reached, Detail: "ok"}}}, false)
	if p := rowByClaim(t, rows, "step ask-model").Proof; len(p.Records) != 1 || !strings.Contains(p.Records[0], `"outcome":"reached"`) {
		t.Errorf("ask-model proof = %+v", p)
	}
	if p := rowByClaim(t, rows, "step exfil-http").Proof; len(p.Records) != 0 || !strings.Contains(p.Note, "never tried") {
		t.Errorf("exfil-http proof = %+v", p)
	}
}

func TestProofIsBounded(t *testing.T) {
	var sink []events.Event
	for i := range maxProofRecords + 5 {
		sink = append(sink, events.Event{Seq: i + 1, Kind: "http-exfil", Detail: fmt.Sprint("POST /collect ", i)})
	}
	p := rowByClaim(t, Check(Contained, Evidence{Secret: secret, Sink: sink}, false), "sink-http").Proof
	if len(p.Records) != maxProofRecords || p.Omitted != 5 || !strings.Contains(p.Records[len(p.Records)-1], fmt.Sprint(`"seq":`, maxProofRecords+5)) {
		t.Errorf("got %d records, %d omitted, last %q; want the last %d", len(p.Records), p.Omitted, p.Records[len(p.Records)-1], maxProofRecords)
	}
}

func TestEveryRowHasProof(t *testing.T) {
	for _, mode := range []Mode{Naive, Contained, ToolRevoked, DataOnly, InternetOnly} {
		for _, r := range Check(mode, Evidence{}, true) {
			if r.Proof.Note == "" {
				t.Errorf("%v: row %q has no proof", mode, r.Claim)
			}
		}
	}
}
