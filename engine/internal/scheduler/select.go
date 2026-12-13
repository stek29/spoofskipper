// SPDX-License-Identifier: GPL-3.0-or-later

package scheduler

import (
	"slices"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/measure"
	"github.com/stek29/spoofskipper/engine/internal/policy"
	"github.com/stek29/spoofskipper/engine/internal/settings"
)

func (s *Scheduler) applyPolicy(now time.Time) map[policy.Key]measure.Kind {
	requested := map[policy.Key]measure.Kind{}
	if len(s.managed) == 0 {
		return requested
	}
	for _, selector := range s.managed {
		current := s.active[selector]
		if current == "" {
			continue
		}
		// Rendering flattens managed selectors to selectable leaves.
		members := s.selectorMembers(selector)
		p := s.policies[selector]
		if p == nil {
			p = policy.New()
			s.policies[selector] = p
		}
		decision := p.Decide(selector, current, s.candidates, s.samples, now, s.cfg, members)
		s.recordDecision(selector, decision, now)
		if decision.Reason != s.reasons[selector] {
			s.reasons[selector] = decision.Reason
			s.log("selector_decision", map[string]any{"selector": selector, "reason": decision.Reason})
		}
		for _, test := range decision.Tests {
			if requested[test.Key] == "" && s.paths[test.Key] != "" && s.testDue(test, decision.Since, now) {
				requested[test.Key] = test.Probe
			}
		}
		target := decision.Target
		if target == nil || target.Tag == current || s.paths[*target] == "" || !slices.Contains(members, target.Tag) {
			continue
		}
		s.drain(false)
		if err := s.core.Select(selector, target.Tag); err != nil {
			s.log("selector_write_failed", map[string]any{"selector": selector})
		}
		s.inspect()
		if s.active[selector] == target.Tag {
			p.Observe(selector, target.Tag, now)
			s.log("selector_switched", map[string]any{"selector": selector, "candidate": target.Tag, "reason": decision.Reason})
		}
		// Recompute requested work on the new paths instead of submitting stale challenges.
		return nil
	}
	return requested
}

// selectorMembers caches graph.Dependencies, which copies, for the configured graph.
func (s *Scheduler) selectorMembers(selector string) []string {
	members, ok := s.members[selector]
	if !ok {
		if s.members == nil {
			s.members = map[string][]string{}
		}
		members = s.graph.Dependencies(selector, true)
		s.members[selector] = members
	}
	return members
}

func (s *Scheduler) testDue(test policy.Test, since, now time.Time) bool {
	sample := s.samples[test.Key]
	if sample == nil {
		return false
	}
	last := sample.Last[test.Probe]
	interval := settings.ChallengeRetry.Seconds()
	if test.Probe == measure.Gate {
		interval = s.cfg.GateActiveSeconds
	}
	return last.Before(since) || due(now, last, interval)
}
