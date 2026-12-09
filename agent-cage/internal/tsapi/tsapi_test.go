package tsapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// fakeAPI serves the token endpoint and records the last API request.
type fakeAPI struct {
	tokens   atomic.Int32
	lastPath string
	lastBody map[string]any
	reply    any
	status   int
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/oauth/token" {
		f.tokens.Add(1)
		r.ParseForm()
		if r.Form.Get("client_secret") != "secret" {
			http.Error(w, "bad secret", http.StatusUnauthorized)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"access_token": "tok-" + r.Form.Get("tailnet"), "expires_in": 3600})
		return
	}
	if r.Header.Get("Authorization") == "" {
		http.Error(w, "no token", http.StatusUnauthorized)
		return
	}
	f.lastPath = r.Method + " " + r.URL.Path
	f.lastBody = nil
	if b, _ := io.ReadAll(r.Body); len(b) > 0 {
		json.Unmarshal(b, &f.lastBody)
	}
	if f.status != 0 {
		http.Error(w, "nope", f.status)
		return
	}
	json.NewEncoder(w).Encode(f.reply)
}

func newTestClient(t *testing.T, f *fakeAPI) *Client {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return &Client{BaseURL: srv.URL, ClientID: "id", ClientSecret: "secret", Tailnet: "demo.ts.net"}
}

func TestTokenIsCached(t *testing.T) {
	f := &fakeAPI{reply: map[string]any{"devices": []any{}}}
	c := newTestClient(t, f)
	ctx := context.Background()
	for range 3 {
		if _, err := c.Devices(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if n := f.tokens.Load(); n != 1 {
		t.Errorf("fetched %d tokens, want 1", n)
	}
}

func TestCreateAuthKeyBody(t *testing.T) {
	f := &fakeAPI{reply: map[string]string{"key": "tskey-auth-x"}}
	c := newTestClient(t, f)
	key, err := c.CreateAuthKey(context.Background(), KeyOptions{
		Tags:      []string{"tag:sbx"},
		Ephemeral: true,
		Expiry:    5 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	if key != "tskey-auth-x" {
		t.Errorf("key = %q", key)
	}
	if f.lastPath != "POST /tailnet/demo.ts.net/keys" {
		t.Errorf("path = %q", f.lastPath)
	}
	create := f.lastBody["capabilities"].(map[string]any)["devices"].(map[string]any)["create"].(map[string]any)
	if create["preauthorized"] != true || create["ephemeral"] != true || create["reusable"] != false {
		t.Errorf("create = %v", create)
	}
	if f.lastBody["expirySeconds"] != float64(300) {
		t.Errorf("expirySeconds = %v", f.lastBody["expirySeconds"])
	}
}

func TestAPIError(t *testing.T) {
	f := &fakeAPI{status: http.StatusForbidden}
	c := newTestClient(t, f)
	err := c.DeleteDevice(context.Background(), "n123")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusForbidden {
		t.Fatalf("err = %v, want APIError 403", err)
	}
	if f.lastPath != "DELETE /device/n123" {
		t.Errorf("path = %q", f.lastPath)
	}
}

func TestBadCredentials(t *testing.T) {
	c := newTestClient(t, &fakeAPI{})
	c.ClientSecret = "wrong"
	if _, err := c.Devices(context.Background()); err == nil {
		t.Error("Devices succeeded with a bad secret")
	}
}

func TestDefaultTailnetPath(t *testing.T) {
	f := &fakeAPI{}
	c := newTestClient(t, f)
	c.Tailnet = ""
	if err := c.SetPolicy(context.Background(), json.RawMessage(`{"grants":[]}`)); err != nil {
		t.Fatal(err)
	}
	if f.lastPath != "POST /tailnet/-/acl" {
		t.Errorf("path = %q", f.lastPath)
	}
}

func TestDeviceIPv4(t *testing.T) {
	d := Device{Addresses: []string{"fd7a:115c:a1e0::1", "100.101.102.103"}}
	if ip, ok := d.IPv4(); !ok || ip.String() != "100.101.102.103" {
		t.Errorf("IPv4 = %v, %v", ip, ok)
	}
	d.Addresses = d.Addresses[:1]
	if _, ok := d.IPv4(); ok {
		t.Error("IPv4 found an address in an IPv6-only list")
	}
}

func TestEnableHTTPS(t *testing.T) {
	f := &fakeAPI{}
	c := newTestClient(t, f)
	if err := c.EnableHTTPS(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.lastPath != "PATCH /tailnet/demo.ts.net/settings" || f.lastBody["httpsEnabled"] != true {
		t.Errorf("request = %s %v", f.lastPath, f.lastBody)
	}
}

func TestNewest(t *testing.T) {
	t0 := time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)
	devices := []Device{
		{NodeID: "old", Hostname: "model", Created: t0},
		{NodeID: "new", Hostname: "model", Created: t0.Add(time.Hour)},
		{NodeID: "mid", Hostname: "model", Created: t0.Add(time.Minute)},
		{NodeID: "tool", Hostname: "tool", Created: t0.Add(2 * time.Hour)},
	}
	if d, ok := Newest(devices, "model"); !ok || d.NodeID != "new" {
		t.Errorf("Newest(model) = %+v, %v; want new", d, ok)
	}
	if _, ok := Newest(devices, "other"); ok {
		t.Error("Newest(other) found a device")
	}
}

func TestPolicyAsksForJSON(t *testing.T) {
	var accept string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth/token" {
			json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 3600})
			return
		}
		accept = r.Header.Get("Accept")
		if r.Method != http.MethodGet || r.URL.Path != "/tailnet/demo.ts.net/acl" {
			http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusNotFound)
			return
		}
		w.Write([]byte(`{"grants":[]}`))
	}))
	t.Cleanup(srv.Close)
	c := &Client{BaseURL: srv.URL, ClientID: "id", ClientSecret: "secret", Tailnet: "demo.ts.net"}
	p, err := c.Policy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if string(p) != `{"grants":[]}` || accept != "application/json" {
		t.Errorf("Policy() = %s with Accept %q", p, accept)
	}
}
