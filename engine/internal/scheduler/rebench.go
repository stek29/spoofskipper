// SPDX-License-Identifier: GPL-3.0-or-later

package scheduler

import (
	"slices"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/policy"
)

// ScopeError reports a rebench scope that does not match the running graph.
type ScopeError string

func (e ScopeError) Error() string { return string(e) }

// Rebench discards latency and throughput samples (in memory and in the
// checkpoint) for candidates matching provider and selector; empty means any.
// Running probes are cancelled and their results discarded. Selections and
// connections are untouched: the normal gate/throughput scheduling, with its
// worker and download limits, re-measures and policy then reselects.
func (s *Scheduler) Rebench(provider, selector string) (int, error) {
	if s.client == nil || s.graph == nil {
		return 0, ScopeError("probes are not running")
	}
	var members []string
	if selector != "" {
		if s.graph.Entries[selector]["type"] != "selector" {
			return 0, ScopeError("unknown selector")
		}
		members = s.graph.Dependencies(selector, true)
	}
	if provider != "" && !slices.ContainsFunc(s.order, func(k policy.Key) bool { return s.candidates[k].Provider == provider }) {
		return 0, ScopeError("unknown provider")
	}
	match := func(key policy.Key) bool {
		c, known := s.candidates[key]
		if !known {
			return provider == "" && selector == ""
		}
		return (provider == "" || c.Provider == provider) && (selector == "" || slices.Contains(members, key.Tag))
	}
	count := 0
	for _, key := range s.order {
		if !match(key) {
			continue
		}
		if j, running := s.jobs[key]; running {
			j.cancel()
			j.path = "" // collect discards the cancelled result
			s.jobs[key] = j
		}
		delete(s.held, key)
		delete(s.probeLogs, key)
		if d := s.passive[key]; d != nil && !d.until.IsZero() {
			d.stop("rebench")
		}
		*s.samples[key] = *policy.NewSample()
		count++
	}
	s.store.Forget(match)
	s.log("rebench", map[string]any{"candidates": count})
	s.checkpoint(time.Now(), true)
	return count, nil
}
