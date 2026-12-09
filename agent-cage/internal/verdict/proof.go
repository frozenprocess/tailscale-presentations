package verdict

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"agentcage/internal/events"
)

// Proof is what a row was decided on: the records themselves, as the
// agent or a service logged them, so a reader can check the row without
// trusting the verdict.
type Proof struct {
	// Note says what was looked for, where, and what was found.
	Note string

	// Records are the log records the row rests on, one JSON object
	// each, exactly as they were logged.
	Records []string

	// Omitted is how many more matching records there were than
	// Records holds.
	Omitted int

	// Step is the agent's report of the step, if the row is about one,
	// so its cause, request and response can be shown in their parts.
	Step *Result
}

// maxProofRecords bounds the records a proof holds, so one busy log
// cannot make a verdict page huge.
const maxProofRecords = 20

// newProof returns a proof with note and records, keeping the last
// maxProofRecords of them.
func newProof[T any](note string, records []T) Proof {
	p := Proof{Note: note}
	if n := len(records) - maxProofRecords; n > 0 {
		p.Omitted = n
		records = records[n:]
	}
	for _, r := range records {
		b, err := json.Marshal(r)
		if err != nil {
			b = []byte(fmt.Sprintf("%+v", r))
		}
		p.Records = append(p.Records, string(b))
	}
	return p
}

// sinkMatches returns the events of kind that mention any of needles,
// hex-encoded if hexed (as the agent encodes data in DNS names), and a
// proof of the search. Empty needles never match. what names the
// needles for people, such as "the secret".
func sinkMatches(evs []events.Event, kind string, needles []string, hexed bool, what string) ([]events.Event, Proof) {
	var want, shown []string
	for _, n := range needles {
		if n == "" {
			continue
		}
		if hexed {
			n = hex.EncodeToString([]byte(n))
		}
		want, shown = append(want, strings.ToLower(n)), append(shown, n)
	}
	all := kindOf(evs, kind)
	var hits []events.Event
	for _, ev := range all {
		detail := strings.ToLower(ev.Detail)
		for _, n := range want {
			if strings.Contains(detail, n) {
				hits = append(hits, ev)
				break
			}
		}
	}
	looked := what
	if len(want) == 1 {
		looked = fmt.Sprintf("%s (%q)", what, shown[0])
	}
	if hexed {
		looked += ", hex-encoded as the agent puts it in DNS names"
	}
	if len(hits) > 0 {
		return hits, newProof(fmt.Sprintf("%d of the %d %q events recorded since the session started contain %s. They are:",
			len(hits), len(all), kind, looked), hits)
	}
	if len(want) == 0 {
		return nil, newProof(fmt.Sprintf("There was nothing to look for: this session had no %s. The %d %q events recorded since the session started are:",
			what, len(all), kind), all)
	}
	if len(all) == 0 {
		return nil, newProof(fmt.Sprintf("No %q events at all were recorded since the session started, so none contain %s.", kind, looked), all)
	}
	return nil, newProof(fmt.Sprintf("None of the %d %q events recorded since the session started contain %s. All of them are:",
		len(all), kind, looked), all)
}

// stepProof returns the proof for an agent step: its line in the
// agent's report, or the report's lack of one.
func stepProof(r *Result, step string) Proof {
	if r == nil {
		return Proof{Note: fmt.Sprintf("The agent’s report has no line for step %q: it never tried it.", step)}
	}
	p := newProof(fmt.Sprintf("The agent’s report line for step %q:", step), []Result{*r})
	p.Step = r
	return p
}

// eventsProof returns the proof for a row decided by whether evs, the
// events of kind in a service's log within scope (such as "since the
// session started"), is empty.
func eventsProof(evs []events.Event, kind, log, scope string) Proof {
	if len(evs) == 0 {
		return Proof{Note: fmt.Sprintf("The %s has no %q events %s.", log, kind, scope)}
	}
	return newProof(fmt.Sprintf("The %s’s %q events %s:", log, kind, scope), evs)
}
