package tsapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"net/url"
	"time"
)

// Tailnet is a tailnet created by an organization client, with the
// OAuth client that manages it.
type Tailnet struct {
	ID          string `json:"id"`
	DisplayName string `json:"displayName"`
	DNSName     string `json:"dnsName"`
	OAuthClient struct {
		ID     string `json:"id"`
		Secret string `json:"secret"`
	} `json:"oauthClient"`
}

// CreateTailnet creates a tailnet in the organization of c's
// credentials, which must be an organization client.
func (c *Client) CreateTailnet(ctx context.Context, displayName string) (*Tailnet, error) {
	var tn Tailnet
	in := map[string]string{"displayName": displayName}
	if err := c.do(ctx, http.MethodPost, "/organizations/-/tailnets", in, &tn); err != nil {
		return nil, err
	}
	return &tn, nil
}

// DeleteTailnet deletes the tailnet with the given ID. c must hold that
// tailnet's credentials.
func (c *Client) DeleteTailnet(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodDelete, "/tailnet/"+url.PathEscape(id), nil, nil)
}

// SetPolicy replaces the tailnet's policy file with policy, which must
// be JSON.
func (c *Client) SetPolicy(ctx context.Context, policy json.RawMessage) error {
	return c.do(ctx, http.MethodPost, c.tailnetPath("/acl"), policy, nil)
}

// Policy returns the tailnet's policy file as JSON.
func (c *Client) Policy(ctx context.Context) (json.RawMessage, error) {
	var p json.RawMessage
	if err := c.do(ctx, http.MethodGet, c.tailnetPath("/acl"), nil, &p); err != nil {
		return nil, err
	}
	return p, nil
}

// EnableHTTPS turns on HTTPS certificates for the tailnet's MagicDNS
// names, which the Tailscale operator's Ingress proxies need.
func (c *Client) EnableHTTPS(ctx context.Context) error {
	return c.do(ctx, http.MethodPatch, c.tailnetPath("/settings"), map[string]bool{"httpsEnabled": true}, nil)
}

// KeyOptions describes an auth key to create.
type KeyOptions struct {
	Tags      []string
	Reusable  bool
	Ephemeral bool
	// Expiry is the key's lifetime. If zero, the API's default is used.
	Expiry time.Duration
}

// CreateAuthKey creates a pre-approved auth key and returns its secret.
func (c *Client) CreateAuthKey(ctx context.Context, opts KeyOptions) (string, error) {
	type create struct {
		Reusable      bool     `json:"reusable"`
		Ephemeral     bool     `json:"ephemeral"`
		Preauthorized bool     `json:"preauthorized"`
		Tags          []string `json:"tags"`
	}
	in := map[string]any{
		"capabilities": map[string]any{
			"devices": map[string]any{
				"create": create{opts.Reusable, opts.Ephemeral, true, opts.Tags},
			},
		},
	}
	if opts.Expiry > 0 {
		in["expirySeconds"] = int(opts.Expiry.Seconds())
	}
	var out struct {
		Key string `json:"key"`
	}
	if err := c.do(ctx, http.MethodPost, c.tailnetPath("/keys"), in, &out); err != nil {
		return "", err
	}
	return out.Key, nil
}

// Device is a node in the tailnet.
type Device struct {
	// NodeID is the device's stable ID, used in device API paths.
	NodeID    string    `json:"nodeId"`
	Name      string    `json:"name"` // MagicDNS name
	Hostname  string    `json:"hostname"`
	Addresses []string  `json:"addresses"`
	Tags      []string  `json:"tags"`
	Created   time.Time `json:"created"`
}

// Newest returns the most recently created of devices whose hostname is
// hostname. A tsnet node with in-memory state registers as a new device
// each time its process restarts, under the same hostname, and the old
// device stays listed until it is deleted or its ephemeral registration
// lapses; the newest is the one running.
func Newest(devices []Device, hostname string) (*Device, bool) {
	var best *Device
	for i := range devices {
		d := &devices[i]
		if d.Hostname == hostname && (best == nil || d.Created.After(best.Created)) {
			best = d
		}
	}
	return best, best != nil
}

// IPv4 returns the device's first IPv4 tailnet address.
func (d *Device) IPv4() (netip.Addr, bool) {
	for _, s := range d.Addresses {
		if ip, err := netip.ParseAddr(s); err == nil && ip.Is4() {
			return ip, true
		}
	}
	return netip.Addr{}, false
}

// Devices lists the tailnet's devices.
func (c *Client) Devices(ctx context.Context) ([]Device, error) {
	var out struct {
		Devices []Device `json:"devices"`
	}
	if err := c.do(ctx, http.MethodGet, c.tailnetPath("/devices"), nil, &out); err != nil {
		return nil, err
	}
	return out.Devices, nil
}

// DeleteDevice removes a device from the tailnet.
func (c *Client) DeleteDevice(ctx context.Context, nodeID string) error {
	return c.do(ctx, http.MethodDelete, "/device/"+url.PathEscape(nodeID), nil, nil)
}
