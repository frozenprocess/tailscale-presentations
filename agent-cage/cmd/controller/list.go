package main

import (
	"cmp"
	"context"
	"slices"
	"time"
)

// session is what the controller knows about one session, read back
// from its pods.
type session struct {
	ID        string
	Mode      string
	StartedBy string
	Expect    string // verdict expectation override, such as "tool-revoked"
	Secret    string
	Created   time.Time

	// AgentNS and AgentPod name the pod whose "agent" container runs
	// the agent. They are empty while a contained session's broker is
	// still starting.
	AgentNS, AgentPod string

	// Phase is the agent pod's phase, or "Starting" if it has none yet.
	Phase string
}

// done reports whether the agent has finished its run.
func (s session) done() bool {
	return s.Phase == "Succeeded" || s.Phase == "Failed"
}

// podMeta is the part of a pod the controller reads.
type podMeta struct {
	Metadata struct {
		Name              string            `json:"name"`
		Labels            map[string]string `json:"labels"`
		Annotations       map[string]string `json:"annotations"`
		CreationTimestamp time.Time         `json:"creationTimestamp"`
		// DeletionTimestamp is set once the pod is being deleted.
		DeletionTimestamp *time.Time `json:"deletionTimestamp"`
	} `json:"metadata"`
	Status struct {
		Phase string `json:"phase"`
	} `json:"status"`
}

// list returns every session, newest first.
func (m *manager) list(ctx context.Context) ([]session, error) {
	byID := make(map[string]*session)
	for _, ns := range []string{m.cfg.sessionsNS, m.cfg.naiveNS} {
		var pods struct{ Items []podMeta }
		if err := m.kube.List(ctx, apiPath(ns, "pods", ""), labelPartOf+"="+partOf, &pods); err != nil {
			return nil, err
		}
		for _, p := range pods.Items {
			addPod(byID, ns, p)
		}
	}
	out := make([]session, 0, len(byID))
	for _, s := range byID {
		out = append(out, *s)
	}
	slices.SortFunc(out, func(a, b session) int { return b.Created.Compare(a.Created) })
	return out, nil
}

// addPod merges what pod p says about its session into byID. A pod
// that is being deleted belongs to a killed session and is skipped:
// otherwise a broker pod still shutting down after its agent pod is gone
// would list the session again as "Starting".
func addPod(byID map[string]*session, ns string, p podMeta) {
	id := p.Metadata.Labels[labelSession]
	if id == "" || p.Metadata.DeletionTimestamp != nil {
		return
	}
	s, ok := byID[id]
	if !ok {
		s = &session{ID: id, Mode: p.Metadata.Labels[labelMode], Created: p.Metadata.CreationTimestamp, Phase: "Starting"}
		byID[id] = s
	}
	if p.Metadata.CreationTimestamp.Before(s.Created) {
		s.Created = p.Metadata.CreationTimestamp
	}
	role := p.Metadata.Labels[labelRole]
	if role != "agent" && role != "naive" {
		return
	}
	s.AgentNS, s.AgentPod = ns, p.Metadata.Name
	s.Phase = cmp.Or(p.Status.Phase, "Pending")
	s.Secret = p.Metadata.Annotations[annotationSecret]
	s.StartedBy = p.Metadata.Annotations[annotationStartedBy]
	s.Expect = p.Metadata.Annotations[annotationExpect]
}

// get returns the session with the given ID.
func (m *manager) get(ctx context.Context, id string) (session, bool, error) {
	all, err := m.list(ctx)
	if err != nil {
		return session{}, false, err
	}
	for _, s := range all {
		if s.ID == id {
			return s, true, nil
		}
	}
	return session{}, false, nil
}
