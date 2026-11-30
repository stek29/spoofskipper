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
	Enabled    bool              `json:"enabled"`
	UplinkDown bool              `json:"uplink_down"`
	Inflight   int               `json:"inflight"`
	Candidates []CandidateStatus `json:"candidates"`
	Selectors  []SelectorStatus  `json:"selectors"`
}

type CandidateStatus struct {
	Tag          string                     `json:"tag"`
	Provider     string                     `json:"provider"`
	Health       policy.Health              `json:"health"`
	Score        *float64                   `json:"score,omitempty"`
	LatencyMS    *float64                   `json:"latency_ms,omitempty"`
	ThroughputAt *time.Time                 `json:"throughput_at,omitempty"`
	Last         map[measure.Kind]time.Time `json:"last"`
	Outcomes     map[measure.Kind]string    `json:"outcomes"`
}

type SelectorStatus struct {
	Tag      string `json:"tag"`
	Selected string `json:"selected"`
	Managed  bool   `json:"managed"`
	Reason   string `json:"reason,omitempty"`
}

func (s *Scheduler) Snapshot(now time.Time) Snapshot {
	out := Snapshot{
		Enabled: s.client != nil, UplinkDown: s.client != nil && s.uplinkDown, Inflight: len(s.jobs),
		Candidates: []CandidateStatus{}, Selectors: []SelectorStatus{},
	}
	if s.uplink != nil {
		out.Inflight++
	}
	for _, key := range s.order {
		sample := s.samples[key]
		entry := CandidateStatus{
			Tag: key.Tag, Provider: s.candidates[key].Provider, Health: sample.Health,
			Last: maps.Clone(sample.Last), Outcomes: maps.Clone(sample.Outcomes),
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
	}
	for _, selector := range slices.Sorted(maps.Keys(s.active)) {
		out.Selectors = append(out.Selectors, SelectorStatus{
			Tag: selector, Selected: s.active[selector], Managed: s.client != nil && slices.Contains(s.managed, selector),
			Reason: s.reasons[selector],
		})
	}
	return out
}
