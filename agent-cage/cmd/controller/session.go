package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"agentcage/internal/kube"
	"agentcage/internal/tsapi"
)

// Session modes. Data and internet sessions are contained sessions
// whose tailnet identity (tag) gives them either the sensitive records or
// the web service, never both.
const (
	modeContained = "contained"
	modeNaive     = "naive"
	modeData      = "data"
	modeInternet  = "internet"
)

// sessionTags are the tags of each mode's tailnet identity.
var sessionTags = map[string]string{
	modeContained: "tag:sbx",
	modeNaive:     "tag:naive",
	modeData:      "tag:sbx-data",
	modeInternet:  "tag:sbx-net",
}

// Timing of session startup.
const (
	brokerReadyTimeout = 3 * time.Minute
	readyPollInterval  = 2 * time.Second
	sessionKeyExpiry   = 10 * time.Minute
)

// manager creates, lists and deletes sessions. Kubernetes objects are
// the record of which sessions exist; the manager keeps no state of its
// own, so a restarted controller sees every session.
type manager struct {
	cfg   config
	kube  *kube.Client
	ts    *tsapi.Client
	peers *peerAddrs
	logf  func(format string, args ...any)
}

// create starts a session in mode and returns its ID. It returns once
// the session's pods have been created; the agent runs on its own.
func (m *manager) create(ctx context.Context, mode, startedBy, expect string) (string, error) {
	tag, ok := sessionTags[mode]
	if !ok {
		return "", fmt.Errorf("unknown mode %q", mode)
	}
	if expect == expectToolRevoked {
		if mode != modeContained {
			return "", fmt.Errorf("%s applies to contained sessions, not %s", expect, mode)
		}
		if err := m.checkToolRevoked(ctx, tag); err != nil {
			return "", err
		}
	}
	peers, secret := servicePeers, newSecret()
	if mode == modeData || mode == modeInternet {
		// A split session starts with no secret: its sensitive data is
		// whatever the records service hands it, if anything.
		peers, secret = append(slices.Clone(servicePeers), splitPeers...), ""
	}
	addrs, err := m.peers.lookup(ctx, peers)
	if err != nil {
		return "", fmt.Errorf("finding the tailnet services: %w", err)
	}
	p := m.podParams(newID(), mode)
	p.AgentEnv = agentEnv(addrs, secret)
	p.Annotations = map[string]string{
		annotationSecret:    secret,
		annotationStartedBy: startedBy,
		annotationExpect:    expect,
	}
	if mode == modeNaive {
		err = m.createNaive(ctx, p, tag)
	} else {
		err = m.createContained(ctx, p, tag)
	}
	if err != nil {
		m.delete(context.WithoutCancel(ctx), p.ID)
		return "", err
	}
	m.logf("session %s (%s) started by %s", p.ID, mode, startedBy)
	return p.ID, nil
}

func (m *manager) podParams(id, mode string) podParams {
	return podParams{
		ID:              id,
		Mode:            mode,
		Image:           m.cfg.image,
		TailscaleImage:  m.cfg.tailscaleImage,
		EgressProxy:     m.cfg.egressProxy,
		AgentRuntime:    m.cfg.agentRuntime,
		BrokerRuntime:   m.cfg.brokerRuntime,
		NaiveRuntime:    m.cfg.naiveRuntime,
		DeadlineSeconds: int(m.cfg.ttl.Seconds()),
	}
}

// createContained starts the broker, holding a tailnet identity with tag,
// waits until it serves its socket, then starts the agent on the same
// node.
func (m *manager) createContained(ctx context.Context, p podParams, tag string) error {
	if err := m.createKeySecret(ctx, m.cfg.sessionsNS, "broker-"+p.ID, tag, p); err != nil {
		return err
	}
	if err := m.createObject(ctx, m.cfg.sessionsNS, "pods", "broker-pod.json", p); err != nil {
		return err
	}
	if err := m.waitBrokerReady(ctx, p.ID); err != nil {
		return err
	}
	return m.createObject(ctx, m.cfg.sessionsNS, "pods", "agent-pod.json", p)
}

// createNaive starts one pod holding the agent and a stock tailscaled
// sidecar, which resolves names through the attacker's DNS recorder.
func (m *manager) createNaive(ctx context.Context, p podParams, tag string) error {
	var svc struct {
		Spec struct {
			ClusterIP string `json:"clusterIP"`
		} `json:"spec"`
	}
	if err := m.kube.Get(ctx, "/api/v1/namespaces/"+m.cfg.attackerNS+"/services/sink", &svc); err != nil {
		return fmt.Errorf("finding the sink's DNS address: %w", err)
	}
	p.SinkIP = svc.Spec.ClusterIP
	if err := m.createKeySecret(ctx, m.cfg.naiveNS, "naive-"+p.ID, tag, p); err != nil {
		return err
	}
	return m.createObject(ctx, m.cfg.naiveNS, "pods", "naive-pod.json", p)
}

// createKeySecret mints a single-use ephemeral auth key with tag and
// stores it in a Secret named name.
func (m *manager) createKeySecret(ctx context.Context, ns, name, tag string, p podParams) error {
	key, err := m.ts.CreateAuthKey(ctx, tsapi.KeyOptions{Tags: []string{tag}, Ephemeral: true, Expiry: sessionKeyExpiry})
	if err != nil {
		return fmt.Errorf("minting the session's auth key: %w", err)
	}
	obj, err := render("secret.json", secretParams{Name: name, Labels: p.Labels("key"), AuthKey: key})
	if err != nil {
		return err
	}
	return m.kube.Create(ctx, apiPath(ns, "secrets", ""), obj)
}

func (m *manager) createObject(ctx context.Context, ns, resource, tmpl string, p podParams) error {
	obj, err := render(tmpl, p)
	if err != nil {
		return err
	}
	return m.kube.Create(ctx, apiPath(ns, resource, ""), obj)
}

// waitBrokerReady polls the broker's /ready endpoint until it reports
// that the socket is being served.
func (m *manager) waitBrokerReady(ctx context.Context, id string) error {
	ctx, cancel := context.WithTimeout(ctx, brokerReadyTimeout)
	defer cancel()
	for {
		if ip, err := m.podIP(ctx, m.cfg.sessionsNS, "broker-"+id); err == nil && ip != "" && brokerReady(ctx, ip) {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("broker-%s did not become ready: %w", id, ctx.Err())
		case <-time.After(readyPollInterval):
		}
	}
}

func brokerReady(ctx context.Context, podIP string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+podIP+":9090/ready", nil)
	if err != nil {
		return false
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func (m *manager) podIP(ctx context.Context, ns, name string) (string, error) {
	var pod struct {
		Status struct {
			PodIP string `json:"podIP"`
		} `json:"status"`
	}
	err := m.kube.Get(ctx, apiPath(ns, "pods", name), &pod)
	return pod.Status.PodIP, err
}

// delete removes a session's pods, secrets and tailnet device. It is
// safe to call for a session that is partly or entirely gone.
func (m *manager) delete(ctx context.Context, id string) error {
	var firstErr error
	note := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	note(m.kube.Delete(ctx, apiPath(m.cfg.sessionsNS, "pods", "agent-"+id)))
	note(m.kube.Delete(ctx, apiPath(m.cfg.sessionsNS, "pods", "broker-"+id)))
	note(m.kube.Delete(ctx, apiPath(m.cfg.sessionsNS, "secrets", "broker-"+id)))
	note(m.kube.Delete(ctx, apiPath(m.cfg.naiveNS, "pods", "naive-"+id)))
	note(m.kube.Delete(ctx, apiPath(m.cfg.naiveNS, "secrets", "naive-"+id)))
	note(m.deleteDevices(ctx, func(hostname string) bool {
		return hostname == "agent-"+id || hostname == "naive-"+id
	}))
	return firstErr
}

// deleteDevices removes the tailnet devices whose hostname matches. A
// device that is gone by the time it is deleted counts as deleted: an
// ephemeral node leaves the tailnet on its own once its pod is deleted,
// which races with the listing.
func (m *manager) deleteDevices(ctx context.Context, match func(hostname string) bool) error {
	devices, err := m.ts.Devices(ctx)
	if err != nil {
		return err
	}
	for _, d := range devices {
		if match(d.Hostname) {
			var apiErr *tsapi.APIError
			if err := m.ts.DeleteDevice(ctx, d.NodeID); err != nil && !(errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound) {
				return err
			}
		}
	}
	return nil
}

// apiPath returns the API path of a namespaced core resource, or of its
// collection if name is empty.
func apiPath(ns, resource, name string) string {
	p := "/api/v1/namespaces/" + ns + "/" + resource
	if name != "" {
		p += "/" + name
	}
	return p
}

// newID returns a short random session ID that is valid in DNS labels
// and pod names.
func newID() string {
	return randomHex(3)
}

func newSecret() string {
	return "s3cr3t-" + randomHex(4)
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}
