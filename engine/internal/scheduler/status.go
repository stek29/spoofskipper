// SPDX-License-Identifier: GPL-3.0-or-later

package scheduler

import (
	"maps"
	"slices"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/measure"
	"github.com/stek29/spoofskipper/engine/internal/policy"
	"github.com/stek29/spoofskipper/engine/internal/settings"
)

type Snapshot struct {
	CapturedAt          time.Time         `json:"captured_at"`
	InspectedAt         time.Time         `json:"inspected_at,omitzero"`
	Settings            map[string]any    `json:"settings"`
	Uplink              UplinkStatus      `json:"uplink"`
	ThroughputDeferrals uint64            `json:"throughput_deferrals"`
	Enabled             bool              `json:"enabled"`
	UplinkDown          bool              `json:"uplink_down"`
	Inflight            int               `json:"inflight"`
	Candidates          []CandidateStatus `json:"candidates"`
	Selectors           []SelectorStatus  `json:"selectors"`
}

type CandidateStatus struct {
	BaseWeight          float64                    `json:"base_weight"`
	HealthyAt           time.Time                  `json:"healthy_at,omitzero"`
	Failures            int                        `json:"failures"`
	FailedProbe         measure.Kind               `json:"failed_probe,omitempty"`
	Confirm             measure.Kind               `json:"confirm,omitempty"`
	Running             measure.Kind               `json:"running,omitempty"`
	Held                bool                       `json:"held"`
	PathAvailable       bool                       `json:"path_available"`
	Via                 []PathEdge                 `json:"via,omitempty"`
	ActiveSelectors     []string                   `json:"active_selectors"`
	Shortlisted         bool                       `json:"shortlisted"`
	RotationPool        bool                       `json:"rotation_pool"`
	Rotating            bool                       `json:"rotating"`
	RoutineDue          map[measure.Kind]time.Time `json:"routine_due"`
	Requested           []RequestedProbe           `json:"requested,omitempty"`
	PassiveReason       string                     `json:"passive_reason,omitempty"`
	DeferredUntil       time.Time                  `json:"throughput_deferred_until,omitzero"`
	ThroughputDeferrals uint64                     `json:"throughput_deferrals,omitempty"`
	Tag                 string                     `json:"tag"`
	ProviderGroups      []string                   `json:"provider_groups,omitempty"`
	ProbeGroup          string                     `json:"probe_group,omitempty"`
	Provider            string                     `json:"provider"`
	Health              policy.Health              `json:"health"`
	Score               *float64                   `json:"score,omitempty"`
	LatencyMS           *float64                   `json:"latency_ms,omitempty"`
	ThroughputAt        *time.Time                 `json:"throughput_at,omitempty"`
	Last                map[measure.Kind]time.Time `json:"last"`
	Outcomes            map[measure.Kind]string    `json:"outcomes"`
}

type SelectorStatus struct {
	Choice         string              `json:"choice"`
	Members        []string            `json:"members"`
	Unmeasured     []string            `json:"unmeasured"`
	Diagnostics    policy.Details      `json:"diagnostics"`
	DecisionTarget string              `json:"decision_target,omitempty"`
	DecisionAt     time.Time           `json:"decision_at,omitzero"`
	Candidates     []SelectorCandidate `json:"candidates"`
	Priorities     [][]string          `json:"priorities"`
	Tag            string              `json:"tag"`
	Selected       string              `json:"selected"`
	Managed        bool                `json:"managed"`
	Reason         string              `json:"reason,omitempty"`
}

func (s *Scheduler) Snapshot(now time.Time) Snapshot {
	out := Snapshot{
		CapturedAt: now, InspectedAt: s.inspectedAt, Settings: s.settingsStatus(),
		Uplink:              UplinkStatus{Enabled: len(s.cfg.UplinkURLs) > 0, Checking: s.uplink != nil, CheckedAt: s.uplinkChecked, HeldFailures: len(s.held)},
		ThroughputDeferrals: s.deferralsStarted,
		Enabled:             s.client != nil, UplinkDown: s.client != nil && s.uplinkDown, Inflight: len(s.jobs),
		Candidates: []CandidateStatus{}, Selectors: []SelectorStatus{},
	}
	if s.uplink != nil {
		out.Inflight++
	}
	active := map[string]bool{}
	for _, tag := range s.active {
		active[tag] = true
	}
	shortlisted, rotating := s.standbys(now, active)
	byKey := map[policy.Key]CandidateStatus{}
	for _, key := range s.order {
		sample := s.samples[key]
		entry := CandidateStatus{
			BaseWeight: s.candidates[key].Weight, HealthyAt: sample.HealthyAt, Failures: sample.Failures, FailedProbe: sample.FailedProbe, Confirm: sample.Confirm,
			Running: s.jobs[key].kind, PathAvailable: s.paths[key] != "", Via: s.pathEdges(key.Tag),
			Shortlisted: shortlisted[key], Rotating: rotating[key], RotationPool: s.paths[key] != "" && sample.Health == policy.Healthy && !active[key.Tag] && !shortlisted[key],
			RoutineDue: s.routineDue(key, now, active[key.Tag], shortlisted[key], rotating[key]), Requested: s.requestedStatus(key, now),
			ProviderGroups: slices.Clone(s.candidates[key].Groups), ProbeGroup: s.candidates[key].ProbeGroup,
			Tag: key.Tag, Provider: s.candidates[key].Provider, Health: sample.Health,
			Last: maps.Clone(sample.Last), Outcomes: maps.Clone(sample.Outcomes),
		}
		_, entry.Held = s.held[key]
		for selector, tag := range s.active {
			if tag == key.Tag {
				entry.ActiveSelectors = append(entry.ActiveSelectors, selector)
			}
		}
		slices.Sort(entry.ActiveSelectors)
		if d := s.passive[key]; d != nil {
			entry.PassiveReason, entry.DeferredUntil, entry.ThroughputDeferrals = d.reason, d.until, d.count
		}
		if sample.Latency != nil {
			latency := *sample.Latency
			entry.LatencyMS = &latency
		}
		if at := sample.ThroughputAt(); !at.IsZero() {
			entry.ThroughputAt = &at
		}
		if score, ok := s.score(key, now, settings.ScoreMaxAge); ok {
			entry.Score = &score
		}
		out.Candidates = append(out.Candidates, entry)
		byKey[key] = entry
	}
	selectors := maps.Clone(s.active)
	if selectors == nil {
		selectors = map[string]string{}
	}
	for selector := range s.selections {
		selectors[selector] = s.active[selector]
	}
	for _, selector := range s.managed {
		selectors[selector] = s.active[selector]
	}
	if s.graph != nil {
		for tag, entry := range s.graph.Entries {
			if group(entry) {
				selectors[tag] = s.active[tag]
			}
		}
	}
	for _, selector := range slices.Sorted(maps.Keys(selectors)) {
		entry := SelectorStatus{
			Tag: selector, Selected: s.active[selector], Managed: s.client != nil && slices.Contains(s.managed, selector),
			Choice: s.selections[selector], Reason: s.reasons[selector],
		}
		if s.graph != nil {
			entry.Members = slices.Clone(s.graph.Dependencies(selector, true))
		}
		if entry.Managed {
			entry.Diagnostics = s.policies[selector].Explain(selector, s.active[selector], s.candidates, s.samples, now, s.cfg, entry.Members)
			for _, tier := range s.cfg.SelectorPriorities[selector] {
				entry.Priorities = append(entry.Priorities, slices.Clone(tier))
			}
			represented := map[string]bool{}
			for _, details := range entry.Diagnostics.Candidates {
				entry.Candidates = append(entry.Candidates, SelectorCandidate{byKey[details.Key], details})
				represented[details.Key.Tag] = true
			}
			for _, tag := range entry.Members {
				if !represented[tag] {
					entry.Unmeasured = append(entry.Unmeasured, tag)
				}
			}
			if decision, ok := s.decisions[selector]; ok {
				entry.DecisionAt = decision.at
				if decision.decision.Target != nil {
					entry.DecisionTarget = decision.decision.Target.Tag
				}
			}
		}
		out.Selectors = append(out.Selectors, entry)
	}
	return out
}
