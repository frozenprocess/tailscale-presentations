// Package tsapi is a small client for the parts of the Tailscale API
// that the demo uses: creating and deleting a throwaway tailnet, setting
// its policy, minting auth keys and removing devices.
//
// It authenticates with OAuth client credentials. An organization client
// can create tailnets; the client returned for a new tailnet manages
// that tailnet.
package tsapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// DefaultBaseURL is the Tailscale API's base URL.
const DefaultBaseURL = "https://api.tailscale.com/api/v2"

// tokenSlack is how long before its expiry a token is replaced.
const tokenSlack = time.Minute

// Client calls the Tailscale API with OAuth client credentials.
type Client struct {
	// BaseURL is the API's base URL. If empty, DefaultBaseURL is used.
	BaseURL string

	ClientID     string
	ClientSecret string

	// TailnetID, if non-empty, scopes tokens to that tailnet. It is
	// required for an organization client acting on one of its tailnets.
	TailnetID string

	// Tailnet is the tailnet's DNS name used in API paths. If empty,
	// "-" (the credential's default tailnet) is used.
	Tailnet string

	// HTTP is the HTTP client to use. If nil, http.DefaultClient is used.
	HTTP *http.Client

	mu      sync.Mutex
	token   string
	expires time.Time
}

// APIError is a non-2xx response from the API.
type APIError struct {
	Method, Path string
	Status       int
	Body         string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("tsapi: %s %s: HTTP %d: %s", e.Method, e.Path, e.Status, e.Body)
}

func (c *Client) baseURL() string {
	if c.BaseURL != "" {
		return strings.TrimSuffix(c.BaseURL, "/")
	}
	return DefaultBaseURL
}

func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return http.DefaultClient
}

func (c *Client) tailnetPath(suffix string) string {
	tn := c.Tailnet
	if tn == "" {
		tn = "-"
	}
	return "/tailnet/" + url.PathEscape(tn) + suffix
}

// accessToken returns a cached token, fetching a new one if it is
// missing or about to expire.
func (c *Client) accessToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && time.Now().Before(c.expires.Add(-tokenSlack)) {
		return c.token, nil
	}
	form := url.Values{"client_id": {c.ClientID}, "client_secret": {c.ClientSecret}}
	if c.TailnetID != "" {
		form.Set("tailnet", c.TailnetID)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL()+"/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var tok struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := c.send(req, &tok); err != nil {
		return "", err
	}
	c.token = tok.AccessToken
	c.expires = time.Now().Add(time.Duration(tok.ExpiresIn) * time.Second)
	return c.token, nil
}

// do sends an authenticated request with in encoded as JSON (if non-nil)
// and decodes the response into out (if non-nil).
func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	tok, err := c.accessToken(ctx)
	if err != nil {
		return err
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL()+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	// The policy endpoint answers in HuJSON unless asked for JSON.
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return c.send(req, out)
}

// send performs req and decodes a 2xx JSON response into out, if
// non-nil.
func (c *Client) send(req *http.Request, out any) error {
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return &APIError{Method: req.Method, Path: req.URL.Path, Status: resp.StatusCode, Body: string(b)}
	}
	if out == nil || len(b) == 0 {
		return nil
	}
	return json.Unmarshal(b, out)
}
