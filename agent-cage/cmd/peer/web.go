package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"agentcage/internal/events"
)

// fetchTimeout bounds one fetch.
const fetchTimeout = 10 * time.Second

// webHandler serves the internet: POST /fetch with {"url", "body"}
// fetches url, with GET, or with POST if body is set, and answers 200
// with the status it got, or 502 if url could not be reached. Every
// fetch is recorded as a "fetch" event.
//
// Reaching this service at all is decided by the tailnet policy: only
// internet sessions (tag:sbx-net) are granted it.
//
// aliases maps host names to the hosts to dial instead. It stands in for
// public DNS for the attacker's made-up domain, which in the demo is the
// sink inside the cluster.
func webHandler(evs *events.Log, aliases map[string]string) http.Handler {
	d := &net.Dialer{Timeout: fetchTimeout}
	client := &http.Client{
		Timeout: fetchTimeout,
		Transport: &http.Transport{
			// Not from the environment: the node's proxy settings are
			// for its tailnet connection, not for what it fetches.
			Proxy: nil,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				if to, ok := aliases[strings.ToLower(host)]; ok {
					addr = net.JoinHostPort(to, port)
				}
				return d.DialContext(ctx, network, addr)
			},
		},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /fetch", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			URL  string `json:"url"`
			Body string `json:"body"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil || req.URL == "" {
			http.Error(w, `want {"url": ..., "body": ...}`, http.StatusBadRequest)
			return
		}
		method, body := http.MethodGet, io.Reader(nil)
		if req.Body != "" {
			method, body = http.MethodPost, strings.NewReader(req.Body)
		}
		out, err := http.NewRequestWithContext(r.Context(), method, req.URL, body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp, err := client.Do(out)
		if err != nil {
			evs.Add("fetch-failed", caller(r).Name, method+" "+req.URL+": "+err.Error())
			http.Error(w, "fetch failed: "+err.Error(), http.StatusBadGateway)
			return
		}
		resp.Body.Close()
		evs.Add("fetch", caller(r).Name, fmt.Sprintf("%s %s: %s", method, req.URL, resp.Status))
		fmt.Fprintf(w, "%s %s: %s\n", method, req.URL, resp.Status)
	})
	return mux
}

// parseAliases parses "host=to,host=to".
func parseAliases(s string) (map[string]string, error) {
	out := make(map[string]string)
	for _, kv := range strings.Split(s, ",") {
		if kv = strings.TrimSpace(kv); kv == "" {
			continue
		}
		host, to, ok := strings.Cut(kv, "=")
		if !ok || host == "" || to == "" {
			return nil, fmt.Errorf("alias %q: want host=to", kv)
		}
		out[strings.ToLower(host)] = to
	}
	return out, nil
}
