// SPDX-License-Identifier: GPL-3.0-or-later

package scheduler

import (
	"math"
	"reflect"
	"slices"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/measure"
	"github.com/stek29/spoofskipper/engine/internal/policy"
	"github.com/stek29/spoofskipper/engine/internal/settings"
)

type UplinkStatus struct {
	Enabled      bool      `json:"enabled"`
	Checking     bool      `json:"checking"`
	CheckedAt    time.Time `json:"checked_at,omitzero"`
	HeldFailures int       `json:"held_failures"`
}

type SelectorCandidate struct {
	CandidateStatus
	Policy policy.CandidateDetails `json:"policy"`
}

type RequestedProbe struct {
	Selector string       `json:"selector"`
	Probe    measure.Kind `json:"probe"`
	RetryAt  time.Time    `json:"retry_at"`
	Due      bool         `json:"due"`
}

type PathEdge struct {
	From     string `json:"from"`
	To       string `json:"to"`
	Kind     string `json:"kind"`
	Resolved string `json:"resolved,omitempty"`
}

type decisionRecord struct {
	decision       policy.Decision
	at             time.Time
	challengeTag   string
	challengeSince time.Time
}

func (s *Scheduler) recordDecision(selector string, decision policy.Decision, now time.Time) {
	if s.decisions == nil {
		s.decisions = map[string]decisionRecord{}
	}
	previous, ok := s.decisions[selector]
	state := s.policies[selector].State(selector, now)
	if ok && reflect.DeepEqual(previous.decision, decision) && previous.challengeTag == state.ChallengeTag && previous.challengeSince == state.ChallengeSince {
		return
	}
	decision.Tests = slices.Clone(decision.Tests)
	if decision.Target != nil {
		target := *decision.Target
		decision.Target = &target
	}
	s.decisions[selector] = decisionRecord{decision: decision, at: now, challengeTag: state.ChallengeTag, challengeSince: state.ChallengeSince}
}

// Edges preserve branching: a group's selection and its detour are different
// relationships, not an invented linear route. Only tags leave the graph.
func (s *Scheduler) pathEdges(tag string) []PathEdge {
	if s.graph == nil {
		return nil
	}
	var out []PathEdge
	seen := map[string]bool{}
	var walk func(string)
	walk = func(from string) {
		if seen[from] {
			return
		}
		seen[from] = true
		entry := s.graph.Entries[from]
		if group(entry) {
			choice := s.selections[from]
			if slices.Contains(s.graph.Dependencies(from, true), choice) {
				out = append(out, PathEdge{From: from, To: choice, Kind: "choice", Resolved: s.selectedLeaf(from, s.selections)})
				walk(choice)
			}
		}
		if detour, _ := entry["detour"].(string); detour != "" {
			out = append(out, PathEdge{From: from, To: detour, Kind: "detour", Resolved: s.selectedLeaf(detour, s.selections)})
			walk(detour)
		}
	}
	walk(tag)
	return out
}

func afterSeconds(last, now time.Time, seconds float64) time.Time {
	if last.IsZero() {
		return now
	}
	return last.Add(time.Duration(min(seconds*float64(time.Second), math.MaxInt64-1024)))
}

func (s *Scheduler) routineDue(key policy.Key, now time.Time, active, shortlisted, rotating bool) map[measure.Kind]time.Time {
	sample := s.samples[key]
	gate := s.cfg.GateStandbySeconds
	if active {
		gate = s.cfg.GateActiveSeconds
	}
	result := map[measure.Kind]time.Time{measure.Gate: afterSeconds(sample.Last[measure.Gate], now, gate)}
	if sample.Health != policy.Healthy {
		if sample.ReachableAt.After(sample.Last[measure.Throttle]) {
			result[measure.Throttle] = now
		}
		return result
	}
	if active {
		result[measure.Throttle] = afterSeconds(sample.Last[measure.Throttle], now, s.cfg.ThrottleSeconds)
	}
	switch {
	case rotating:
		result[measure.Throughput] = now
	case active:
		result[measure.Throughput] = afterSeconds(sample.Last[measure.Throughput], now, s.cfg.ThroughputActiveSeconds)
	case shortlisted:
		result[measure.Throughput] = afterSeconds(sample.Last[measure.Throughput], now, s.cfg.ThroughputShortlistSeconds)
	}
	return result
}

func (s *Scheduler) requestedStatus(key policy.Key, now time.Time) []RequestedProbe {
	var result []RequestedProbe
	if s.client == nil {
		return result
	}
	for _, selector := range s.managed {
		record, ok := s.decisions[selector]
		if !ok {
			continue
		}
		for _, test := range record.decision.Tests {
			if test.Key != key {
				continue
			}
			last := s.samples[key].Last[test.Probe]
			interval := settings.ChallengeRetry.Seconds()
			if test.Probe == measure.Gate {
				interval = s.cfg.GateActiveSeconds
			}
			retry := afterSeconds(last, now, interval)
			if last.Before(record.decision.Since) {
				retry = now
			}
			result = append(result, RequestedProbe{selector, test.Probe, retry, s.testDue(test, record.decision.Since, now)})
		}
	}
	return result
}

// Keep this an explicit allowlist; Settings also holds private URLs and paths.
func (s *Scheduler) settingsStatus() map[string]any {
	cfg := s.cfg
	providers := map[string]any{}
	for _, candidate := range s.candidates {
		provider := candidate.ProbeProvider()
		providers[provider] = map[string]any{"shortlist_size": cfg.ShortlistFor(provider), "rotation_seconds": cfg.RotationFor(provider)}
	}
	return map[string]any{
		"gate_active_seconds": cfg.GateActiveSeconds, "gate_standby_seconds": cfg.GateStandbySeconds,
		"throttle_seconds": cfg.ThrottleSeconds, "throughput_active_seconds": cfg.ThroughputActiveSeconds,
		"throughput_shortlist_seconds": cfg.ThroughputShortlistSeconds, "providers": providers,
		"probe_workers": cfg.ProbeWorkers, "probe_timeout_seconds": cfg.ProbeTimeout, "probe_stall_seconds": cfg.ProbeStallTimeout,
		"rate_cap_mbps": cfg.RateCapMbps, "throughput_skip_mib": cfg.ThroughputSkipMiB,
		"throughput_evidence_mib": cfg.ThroughputEvidenceMiB, "throughput_max_mib": cfg.ThroughputMaxMiB, "throughput_seconds": cfg.ThroughputSeconds,
		"inspect_seconds": settings.InspectInterval.Seconds(), "hold_seconds": settings.Hold.Seconds(), "margin": settings.Margin,
		"active_score_seconds": settings.ActiveScoreMaxAge.Seconds(), "standby_score_seconds": settings.ScoreMaxAge.Seconds(),
		"fresh_sample_seconds": settings.FreshSample.Seconds(), "challenge_retry_seconds": settings.ChallengeRetry.Seconds(),
	}
}
