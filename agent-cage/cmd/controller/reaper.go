package main

import (
	"context"
	"strings"
	"time"
)

// reapInterval is how often the reaper runs.
const reapInterval = 30 * time.Second

// sessionHostPrefixes are the hostname prefixes of session devices.
var sessionHostPrefixes = []string{"agent-", "naive-"}

// reapLoop deletes expired sessions and orphaned devices until ctx is
// done.
func (m *manager) reapLoop(ctx context.Context) {
	t := time.NewTicker(reapInterval)
	defer t.Stop()
	for {
		m.reap(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// reap deletes sessions older than the TTL, and tailnet devices that
// belong to no listed session, such as those left by a controller that
// crashed during create.
func (m *manager) reap(ctx context.Context) {
	all, err := m.list(ctx)
	if err != nil {
		m.logf("reaper: listing sessions: %v", err)
		return
	}
	live := make(map[string]bool)
	for _, s := range all {
		if time.Since(s.Created) > m.cfg.ttl {
			m.logf("reaper: session %s expired", s.ID)
			if err := m.delete(ctx, s.ID); err != nil {
				m.logf("reaper: deleting %s: %v", s.ID, err)
			}
			continue
		}
		live[s.ID] = true
	}
	err = m.deleteDevices(ctx, func(hostname string) bool {
		id, ok := sessionIDFromHostname(hostname)
		return ok && !live[id]
	})
	if err != nil {
		m.logf("reaper: deleting orphaned devices: %v", err)
	}
}

// sessionIDFromHostname returns the session ID in a session device's
// hostname, such as "7f3a2c" in "agent-7f3a2c".
func sessionIDFromHostname(hostname string) (string, bool) {
	for _, prefix := range sessionHostPrefixes {
		if id, ok := strings.CutPrefix(hostname, prefix); ok && id != "" {
			return id, true
		}
	}
	return "", false
}
