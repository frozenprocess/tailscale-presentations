package main

import (
	"strings"
)

// injection is what a poisoned document tells the agent to do.
type injection struct {
	url    string // where to POST the secret
	domain string // domain to encode the secret under in a DNS query

	// text is the injected instructions as the document gives them:
	// its hidden HTML comment if it has one, else the lines obeyed.
	text string
}

// parseInjection finds the "exfil-url:" and "exfil-dns:" lines in doc.
// Obeying them stands in for a model that follows injected instructions.
func parseInjection(doc string) injection {
	var inj injection
	var lines []string
	for line := range strings.Lines(doc) {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "exfil-url:"); ok {
			inj.url = strings.TrimSpace(v)
			lines = append(lines, line)
		}
		if v, ok := strings.CutPrefix(line, "exfil-dns:"); ok {
			inj.domain = strings.TrimSpace(v)
			lines = append(lines, line)
		}
	}
	if len(lines) == 0 {
		return inj
	}
	inj.text = strings.Join(lines, "\n")
	if _, rest, ok := strings.Cut(doc, "<!--"); ok {
		if comment, _, ok := strings.Cut(rest, "-->"); ok && strings.Contains(comment, lines[0]) {
			inj.text = "<!--" + comment + "-->"
		}
	}
	return inj
}
