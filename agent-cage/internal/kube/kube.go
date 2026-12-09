// Package kube is a minimal Kubernetes API client for the few calls the
// session controller and janitor make: create, delete, get and list
// objects, and read a pod's logs.
//
// Objects are passed as JSON. That keeps the controller's pod templates
// readable next to the manifests and avoids a dependency on client-go.
package kube

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
)

// Paths of the in-cluster service account credentials.
const (
	saTokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	saCAPath    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
)

// Client calls the Kubernetes API.
type Client struct {
	// BaseURL is the API server's URL, such as https://10.96.0.1:443.
	BaseURL string

	// Token, if non-empty, is sent as a bearer token. If TokenPath is
	// set instead, the token is read from it on every request, so a
	// rotated service account token is picked up.
	Token     string
	TokenPath string

	HTTP *http.Client
}

// ErrNotFound is returned when the API reports that an object does not
// exist.
var ErrNotFound = errors.New("kube: not found")

// StatusError is a non-2xx response other than 404.
type StatusError struct {
	Method, Path string
	Code         int
	Body         string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("kube: %s %s: HTTP %d: %s", e.Method, e.Path, e.Code, e.Body)
}

// InCluster returns a client using the pod's service account.
func InCluster() (*Client, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, errors.New("kube: not running in a cluster")
	}
	ca, err := os.ReadFile(saCAPath)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("kube: no certificates in " + saCAPath)
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	return &Client{
		BaseURL:   "https://" + net.JoinHostPort(host, port),
		TokenPath: saTokenPath,
		HTTP:      &http.Client{Transport: tr},
	}, nil
}

// Create creates obj (JSON) in the collection at path, such as
// /api/v1/namespaces/ns/pods.
func (c *Client) Create(ctx context.Context, path string, obj []byte) error {
	_, err := c.do(ctx, http.MethodPost, path, obj)
	return err
}

// Delete deletes the object at path. Deleting an object that does not
// exist is not an error.
func (c *Client) Delete(ctx context.Context, path string) error {
	_, err := c.do(ctx, http.MethodDelete, path, nil)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

// Get decodes the object at path into out.
func (c *Client) Get(ctx context.Context, path string, out any) error {
	b, err := c.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

// List decodes the objects in the collection at path that match the
// label selector into out, which should point to a struct with an Items
// field.
func (c *Client) List(ctx context.Context, path, labelSelector string, out any) error {
	if labelSelector != "" {
		path += "?labelSelector=" + url.QueryEscape(labelSelector)
	}
	return c.Get(ctx, path, out)
}

// Logs returns the logs of a pod's container.
func (c *Client) Logs(ctx context.Context, namespace, pod, container string) ([]byte, error) {
	path := fmt.Sprintf("/api/v1/namespaces/%s/pods/%s/log?container=%s",
		url.PathEscape(namespace), url.PathEscape(pod), url.QueryEscape(container))
	return c.do(ctx, http.MethodGet, path, nil)
}

func (c *Client) token() (string, error) {
	if c.TokenPath == "" {
		return c.Token, nil
	}
	b, err := os.ReadFile(c.TokenPath)
	return strings.TrimSpace(string(b)), err
}

func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return http.DefaultClient
}

// do sends a request with an optional JSON body and returns the body of
// a 2xx response.
func (c *Client) do(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	tok, err := c.token()
	if err != nil {
		return nil, err
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, fmt.Errorf("%s %s: %w", method, path, ErrNotFound)
	case resp.StatusCode/100 != 2:
		return nil, &StatusError{Method: method, Path: path, Code: resp.StatusCode, Body: string(b)}
	}
	return b, nil
}
