package main

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
)

// expectToolRevoked is the expectation of Act 4: a contained session
// started after the tool grant was removed from the tailnet policy.
const expectToolRevoked = "tool-revoked"

// toolTag is the tailnet tag of the tool server.
const toolTag = "tag:tool"

// checkToolRevoked returns an error unless the tailnet policy has no
// grant from tag to the tool server. Starting a session labelled
// tool-revoked does not revoke anything; the policy must already have
// been changed, or the session reaches the tool and its verdict fails.
func (m *manager) checkToolRevoked(ctx context.Context, tag string) error {
	policy, err := m.ts.Policy(ctx)
	if err != nil {
		return fmt.Errorf("reading the tailnet policy: %w", err)
	}
	granted, err := grants(policy, tag, toolTag)
	if err != nil {
		return fmt.Errorf("reading the tailnet policy: %w", err)
	}
	if granted {
		return fmt.Errorf("the tailnet policy still grants %s access to %s; "+
			"revoke it first with \"cagectl policy -file policies/no-tool.json\", "+
			"wait about 15s for it to reach the broker, then start the session", tag, toolTag)
	}
	return nil
}

// grants reports whether policy has a grant from src to dst, directly
// or through a wildcard.
func grants(policy json.RawMessage, src, dst string) (bool, error) {
	var p struct {
		Grants []struct {
			Src []string `json:"src"`
			Dst []string `json:"dst"`
		} `json:"grants"`
	}
	if err := json.Unmarshal(policy, &p); err != nil {
		return false, err
	}
	for _, g := range p.Grants {
		if (slices.Contains(g.Src, src) || slices.Contains(g.Src, "*")) &&
			(slices.Contains(g.Dst, dst) || slices.Contains(g.Dst, "*")) {
			return true, nil
		}
	}
	return false, nil
}
