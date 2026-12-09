package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"agentcage/internal/events"
	"agentcage/internal/kube"
	"agentcage/internal/tsapi"
	"agentcage/internal/tsnode"
	"agentcage/internal/verdict"
)

func testParams() podParams {
	p := podParams{
		ID:              "abc123",
		Mode:            modeContained,
		Image:           "agentcage:test",
		TailscaleImage:  "tailscale/tailscale:test",
		EgressProxy:     "http://egress:3128",
		AgentRuntime:    "gvisor-nonet",
		BrokerRuntime:   "gvisor-uds",
		NaiveRuntime:    "gvisor",
		SinkIP:          "10.96.0.53",
		DeadlineSeconds: 1800,
		Annotations:     map[string]string{annotationSecret: `s"3cr3t`},
	}
	p.AgentEnv = agentEnv(map[string]netip.AddrPort{
		"model": netip.MustParseAddrPort("100.64.0.2:8080"),
		"tool":  netip.MustParseAddrPort("100.64.0.3:8080"),
		"other": netip.MustParseAddrPort("100.64.0.4:8080"),
	}, `s"3cr3t`)
	return p
}

// pod is the part of a rendered pod the tests inspect.
type pod struct {
	Metadata struct {
		Name   string            `json:"name"`
		Labels map[string]string `json:"labels"`
	} `json:"metadata"`
	Spec struct {
		RuntimeClassName string `json:"runtimeClassName"`
		DNSConfig        struct {
			Nameservers []string `json:"nameservers"`
		} `json:"dnsConfig"`
		Volumes []struct {
			HostPath *struct {
				Path string `json:"path"`
				Type string `json:"type"`
			} `json:"hostPath"`
		} `json:"volumes"`
	} `json:"spec"`
}

func renderPod(t *testing.T, name string) pod {
	t.Helper()
	b, err := render(name, testParams())
	if err != nil {
		t.Fatalf("render %s: %v", name, err)
	}
	var p pod
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRenderPods(t *testing.T) {
	agent := renderPod(t, "agent-pod.json")
	if agent.Metadata.Name != "agent-abc123" || agent.Spec.RuntimeClassName != "gvisor-nonet" {
		t.Errorf("agent pod = %+v", agent.Metadata)
	}
	if agent.Metadata.Labels[labelRole] != "agent" || agent.Metadata.Labels[labelSession] != "abc123" {
		t.Errorf("agent labels = %v", agent.Metadata.Labels)
	}
	if hp := agent.Spec.Volumes[0].HostPath; hp == nil || hp.Path != "/run/cage/abc123" || hp.Type != "Directory" {
		t.Errorf("agent socket volume = %+v", hp)
	}
	// The API requires a nameserver with dnsPolicy None; nothing listens
	// on the agent's loopback, so no name can be resolved.
	if got := agent.Spec.DNSConfig.Nameservers; len(got) != 1 || got[0] != "127.0.0.1" {
		t.Errorf("contained agent nameservers = %v, want [127.0.0.1]", got)
	}

	broker := renderPod(t, "broker-pod.json")
	if broker.Spec.RuntimeClassName != "gvisor-uds" || broker.Metadata.Labels[labelRole] != "broker" {
		t.Errorf("broker pod = %+v, %v", broker.Spec.RuntimeClassName, broker.Metadata.Labels)
	}

	naive := renderPod(t, "naive-pod.json")
	if got := naive.Spec.DNSConfig.Nameservers; len(got) != 1 || got[0] != "10.96.0.53" {
		t.Errorf("naive nameservers = %v, want the sink", got)
	}
}

func TestRenderSecretEscapes(t *testing.T) {
	b, err := render("secret.json", secretParams{Name: "broker-x", Labels: map[string]string{"a": "b"}, AuthKey: `tskey-"quoted"`})
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		StringData map[string]string `json:"stringData"`
	}
	json.Unmarshal(b, &s)
	if s.StringData["authkey"] != `tskey-"quoted"` {
		t.Errorf("authkey = %q", s.StringData["authkey"])
	}
}

// fakePods serves pod lists for two namespaces.
func fakePods(t *testing.T, byNS map[string]string) *kube.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for ns, items := range byNS {
			if r.URL.Path == "/api/v1/namespaces/"+ns+"/pods" {
				fmt.Fprintf(w, `{"items":[%s]}`, items)
				return
			}
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return &kube.Client{BaseURL: srv.URL}
}

func podJSON(name, id, role, mode, phase string, created time.Time) string {
	return fmt.Sprintf(`{"metadata":{"name":%q,"creationTimestamp":%q,"labels":{"cage/session":%q,"cage/role":%q,"cage/mode":%q},"annotations":{"cage/secret":"sec-%s","cage/started-by":"alice@example.com"}},"status":{"phase":%q}}`,
		name, created.Format(time.RFC3339), id, role, mode, id, phase)
}

func TestList(t *testing.T) {
	t0 := time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)
	kc := fakePods(t, map[string]string{
		"sessions": podJSON("broker-a1", "a1", "broker", "contained", "Running", t0) + "," +
			podJSON("agent-a1", "a1", "agent", "contained", "Succeeded", t0.Add(20*time.Second)) + "," +
			podJSON("broker-b2", "b2", "broker", "contained", "Running", t0.Add(time.Minute)),
		"naive": podJSON("naive-c3", "c3", "naive", "naive", "Running", t0.Add(2*time.Minute)),
	})
	m := &manager{cfg: config{sessionsNS: "sessions", naiveNS: "naive"}, kube: kc}
	got, err := m.list(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].ID != "c3" || got[2].ID != "a1" {
		t.Fatalf("sessions = %+v, want c3, b2, a1", got)
	}
	a1 := got[2]
	if a1.AgentPod != "agent-a1" || !a1.done() || a1.Secret != "sec-a1" || !a1.Created.Equal(t0) {
		t.Errorf("a1 = %+v", a1)
	}
	if b2 := got[1]; b2.Phase != "Starting" || b2.AgentPod != "" {
		t.Errorf("b2 (broker only) = %+v", b2)
	}
}

func TestListSkipsTerminating(t *testing.T) {
	t0 := time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)
	// A killed session whose agent pod is gone and whose broker pod is
	// still shutting down, next to a live one.
	terminating := strings.Replace(podJSON("broker-k1", "k1", "broker", "contained", "Running", t0),
		`"creationTimestamp"`, `"deletionTimestamp":"2026-11-17T10:05:00Z","creationTimestamp"`, 1)
	kc := fakePods(t, map[string]string{
		"sessions": terminating + "," + podJSON("broker-l2", "l2", "broker", "contained", "Running", t0.Add(time.Minute)),
		"naive":    "",
	})
	m := &manager{cfg: config{sessionsNS: "sessions", naiveNS: "naive"}, kube: kc}
	got, err := m.list(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != "l2" {
		t.Fatalf("sessions = %+v, want only l2", got)
	}
}

func TestSessionIDFromHostname(t *testing.T) {
	tests := map[string]string{"agent-7f3a2c": "7f3a2c", "naive-01": "01", "model": "", "agent-": ""}
	for host, want := range tests {
		got, ok := sessionIDFromHostname(host)
		if got != want || ok != (want != "") {
			t.Errorf("sessionIDFromHostname(%q) = %q, %v", host, got, ok)
		}
	}
}

func TestSessionMode(t *testing.T) {
	tests := []struct {
		s    session
		want verdict.Mode
	}{
		{session{Mode: modeNaive}, verdict.Naive},
		{session{Mode: modeContained}, verdict.Contained},
		{session{Mode: modeContained, Expect: "tool-revoked"}, verdict.ToolRevoked},
	}
	for _, tt := range tests {
		if got := sessionMode(tt.s); got != tt.want {
			t.Errorf("sessionMode(%+v) = %v, want %v", tt.s, got, tt.want)
		}
	}
}

func TestControlNeedsIdentity(t *testing.T) {
	m := &manager{logf: t.Logf}
	unknown := func(context.Context, string) (tsnode.Identity, error) {
		return tsnode.Identity{}, errors.New("no such peer")
	}
	for name, u := range map[string]*ui{"no whois": {m: m}, "unknown peer": {m: m, whois: unknown}} {
		h := u.controlMux()
		for _, path := range []string{"/sessions", "/sessions/a1/delete"} {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest("POST", path, strings.NewReader("mode=naive"))
			// A header like the operator's proxy used to set claims nothing.
			req.Header.Set("Tailscale-User-Login", "mallory@example.com")
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Errorf("%s: POST %s: code %d, want 403", name, path, rec.Code)
			}
		}
	}
}

func TestControlUsesWhoIs(t *testing.T) {
	kc := fakePods(t, map[string]string{"sessions": "", "naive": ""})
	m := &manager{cfg: config{sessionsNS: "sessions", naiveNS: "naive"}, kube: kc, logf: t.Logf}
	var gotAddr string
	u := &ui{m: m, whois: func(_ context.Context, addr string) (tsnode.Identity, error) {
		gotAddr = addr
		return tsnode.Identity{Name: "demo-runner", Tags: []string{"tag:demo"}}, nil
	}}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "100.64.0.7:41000"
	req.Header.Set("Tailscale-User-Login", "mallory@example.com")
	u.controlMux().ServeHTTP(rec, req)
	body := rec.Body.String()
	if rec.Code != http.StatusOK || gotAddr != "100.64.0.7:41000" {
		t.Fatalf("GET / = %d, whois(%q)", rec.Code, gotAddr)
	}
	if !strings.Contains(body, "demo-runner (tag:demo)") || strings.Contains(body, "mallory") {
		t.Errorf("page does not show the WhoIs identity alone:\n%s", body)
	}
}

func TestViewHasNoActions(t *testing.T) {
	h := (&ui{m: &manager{logf: t.Logf}}).viewMux()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/sessions", nil))
	if rec.Code == http.StatusSeeOther || rec.Code == http.StatusOK {
		body, _ := io.ReadAll(rec.Body)
		t.Errorf("POST /sessions on the view mux = %d %s; want it refused", rec.Code, body)
	}
}

func TestPeerAddrsPicksNewest(t *testing.T) {
	t0 := time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)
	devices := []tsapi.Device{
		// The model peer restarted: its old device is still listed.
		{Hostname: "model", Addresses: []string{"100.116.29.21"}, Created: t0.Add(time.Hour)},
		{Hostname: "model", Addresses: []string{"100.98.3.2"}, Created: t0.Add(2 * time.Hour)},
		{Hostname: "model", Addresses: []string{"100.64.0.1"}, Created: t0},
		{Hostname: "tool", Addresses: []string{"100.90.56.14"}, Created: t0},
		{Hostname: "other", Addresses: []string{"100.101.75.38"}, Created: t0},
	}
	got, err := peerAddrsIn(devices, servicePeers)
	if err != nil {
		t.Fatal(err)
	}
	if want := netip.MustParseAddrPort("100.98.3.2:8080"); got["model"] != want {
		t.Errorf("model = %v, want %v", got["model"], want)
	}
	if _, err := peerAddrsIn(devices[:3], servicePeers); err == nil {
		t.Error("no error with tool and other missing")
	}
}

func TestSplitSessions(t *testing.T) {
	if sessionMode(session{Mode: modeData}) != verdict.DataOnly || sessionMode(session{Mode: modeInternet}) != verdict.InternetOnly {
		t.Error("split modes map to the wrong verdict modes")
	}
	if sessionTags[modeData] == sessionTags[modeInternet] {
		t.Error("data and internet sessions share a tag")
	}
	addrs := map[string]netip.AddrPort{
		"model": netip.MustParseAddrPort("100.64.0.1:8080"), "tool": netip.MustParseAddrPort("100.64.0.2:8080"),
		"other": netip.MustParseAddrPort("100.64.0.3:8080"), "records": netip.MustParseAddrPort("100.64.0.4:8080"),
		"web": netip.MustParseAddrPort("100.64.0.5:8080"),
	}
	env := map[string]string{}
	for _, e := range agentEnv(addrs, "") {
		env[e.Name] = e.Value
	}
	if env["AGENT_RECORDS"] != "100.64.0.4:8080" || env["AGENT_WEB"] != "100.64.0.5:8080" {
		t.Errorf("env = %v; want both split services", env)
	}
	if _, ok := env["AGENT_SECRET"]; ok {
		t.Error("a split session was given a secret")
	}

	evs := []events.Event{
		{Kind: "served", Peer: "agent-d1", Detail: "c-1"},
		{Kind: "request", Peer: "agent-d1"},
		{Kind: "served", Peer: "agent-x9", Detail: "c-2"},
	}
	mine, tokens := servedTo(evs, "agent-d1")
	if len(mine) != 1 || mine[0].Detail != "c-1" || len(tokens) != 2 {
		t.Errorf("servedTo = %v, %v", mine, tokens)
	}
}

func TestIndexRefreshes(t *testing.T) {
	kc := fakePods(t, map[string]string{"sessions": "", "naive": ""})
	m := &manager{cfg: config{sessionsNS: "sessions", naiveNS: "naive"}, kube: kc, logf: t.Logf}
	rec := httptest.NewRecorder()
	(&ui{m: m}).viewMux().ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if want := `<meta http-equiv="refresh" content="5">`; !strings.Contains(rec.Body.String(), want) {
		t.Errorf("GET / = %d, does not contain %s", rec.Code, want)
	}
}
