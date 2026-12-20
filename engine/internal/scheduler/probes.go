// SPDX-License-Identifier: GPL-3.0-or-later

package scheduler

import (
	"cmp"
	"context"
	"math"
	"slices"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/measure"
	"github.com/stek29/spoofskipper/engine/internal/policy"
	"github.com/stek29/spoofskipper/engine/internal/settings"
)

func (s *Scheduler) collect(now time.Time) {
	for _, key := range s.order {
		j, exists := s.jobs[key]
		if !exists {
			continue
		}
		select {
		case result := <-j.done:
			j.cancel()
			delete(s.jobs, key)
			if j.path == "" || j.path != s.paths[key] {
				s.log("probe_discarded", map[string]any{"candidate": key.Tag, "reason": "reload_or_upstream_change"})
				continue
			}
			s.samples[key].Last[j.kind] = now
			s.acceptOrHold(key, result, now)
		default:
		}
	}
}

func (s *Scheduler) acceptOrHold(key policy.Key, result measure.Result, now time.Time) {
	if !result.OK && len(s.cfg.UplinkURLs) != 0 {
		switch {
		case s.uplinkDown:
			s.samples[key].Outcomes[result.Probe] = "discarded (uplink down)"
			s.log("probe_discarded", map[string]any{"candidate": key.Tag, "reason": "uplink_down"})
			return
		case s.uplink != nil || s.uplinkChecked.IsZero() || now.Sub(s.uplinkChecked) >= settings.UplinkFresh:
			s.held[key] = result
			return
		}
	}
	at := result.CompletedAt
	if at.IsZero() || at.After(now) {
		at = now
	}
	s.samples[key].Record(result, at, max(policy.DefaultFailuresToFail, len(s.cfg.ProbeURLs)))
	fields := map[string]any{
		"candidate": key.Tag, "probe": result.Probe, "ok": result.OK, "bytes": result.Bytes,
		"latency_ms": result.LatencyMS, "mbps": result.Mbps, "endpoint": result.Endpoint, "status": result.Status,
		"seconds": result.Seconds, "skipped": result.Skipped, "early_stop": result.EarlyStop,
	}
	s.logProbeOutcome(key, result, now)
	s.log("probe_sample", fields)
}

const probeLogInterval = 5 * time.Minute

type probeLog struct {
	lastReport time.Time
	failures   uint64
}

// Keep initial failures and recovery visible, but summarize persistent failures
// at most once per five minutes per candidate/probe. Detailed samples are debug
// events. This state is bounded by the configured candidates and probe kinds.
func (s *Scheduler) logProbeOutcome(key policy.Key, result measure.Result, now time.Time) {
	state := s.probeLogs[key][result.Probe]
	if result.OK {
		if !state.lastReport.IsZero() {
			s.log("probe_recovered", map[string]any{"candidate": key.Tag, "probe": result.Probe, "failures_since_report": state.failures})
			delete(s.probeLogs[key], result.Probe)
		}
		return
	}
	state.failures++
	if state.lastReport.IsZero() || now.Sub(state.lastReport) >= probeLogInterval {
		s.log("probe_failed", map[string]any{"candidate": key.Tag, "probe": result.Probe, "bytes": result.Bytes, "failures_since_report": state.failures})
		state.lastReport, state.failures = now, 0
	}
	if s.probeLogs == nil {
		s.probeLogs = make(map[policy.Key]map[measure.Kind]probeLog)
	}
	if s.probeLogs[key] == nil {
		s.probeLogs[key] = make(map[measure.Kind]probeLog)
	}
	s.probeLogs[key][result.Probe] = state
}

func (s *Scheduler) checkUplink(now time.Time) {
	if len(s.cfg.UplinkURLs) == 0 {
		return
	}
	if s.uplink != nil {
		select {
		case up := <-s.uplink.done:
			s.uplink.cancel()
			s.uplink = nil
			s.uplinkChecked = now
			if s.uplinkDown == up {
				s.uplinkDown = !up
				event := "uplink_restored"
				if s.uplinkDown {
					event = "uplink_down"
				}
				s.log(event, nil)
			}
			for _, key := range s.order {
				if result, exists := s.held[key]; exists {
					delete(s.held, key)
					s.acceptOrHold(key, result, now)
				}
			}
		default:
		}
	}
	if s.uplink == nil && (len(s.held) > 0 || s.uplinkDown && now.Sub(s.uplinkChecked) >= settings.UplinkRetry) {
		ctx, cancel := context.WithCancel(s.ctx)
		done := make(chan bool, 1)
		client := s.client
		go func() { done <- client.UplinkUp(ctx) }()
		s.uplink = &uplinkJob{cancel, done}
	}
}

func due(now, last time.Time, interval float64) bool {
	return last.IsZero() || now.Sub(last).Seconds() >= interval
}

func (s *Scheduler) schedule(now time.Time, requested map[policy.Key]measure.Kind) {
	gates, downloading := 0, false
	for _, j := range s.jobs {
		if j.kind == measure.Gate {
			gates++
		} else {
			downloading = true
		}
	}
	active := map[string]bool{}
	for _, leaf := range s.active {
		active[leaf] = true
	}
	shortlisted, rotating := s.standbys(now, active)
	order := append(s.scheduleOrder[:0], s.order...)
	s.scheduleOrder = order
	slices.SortStableFunc(order, func(a, b policy.Key) int {
		if x, y := requested[a] != "", requested[b] != ""; x != y {
			if x {
				return -1
			}
			return 1
		}
		if x, y := active[a.Tag], active[b.Tag]; x != y {
			if x {
				return -1
			}
			return 1
		}
		return cmp.Compare(s.samples[a].LatencyOrInf(), s.samples[b].LatencyOrInf())
	})
	for _, key := range order {
		d := s.passive[key]
		if d != nil && !d.until.IsZero() {
			switch {
			case !active[key.Tag]:
				d.stop("standby")
			case requested[key] == measure.Throughput || s.samples[key].Confirm != "":
				d.stop("verification_due")
			case !now.Before(d.until):
				d.stop("deadline_reached")
			default:
				if reason := s.passiveIneligible(key, now); reason != "" {
					d.stop(reason)
				}
			}
		}
		if s.paths[key] == "" {
			continue
		}
		if _, running := s.jobs[key]; running {
			continue
		}
		if _, held := s.held[key]; held {
			continue
		}
		sample := s.samples[key]
		kind := sample.Confirm
		if kind == "" {
			kind = requested[key]
		}
		routine := kind == ""
		if routine {
			kind = s.nextTest(sample, now, active[key.Tag], shortlisted[key], rotating[key])
		}
		switch kind {
		case "":
			continue
		case measure.Gate:
			if gates >= s.cfg.ProbeWorkers {
				continue
			}
			gates++
		default:
			if downloading {
				continue
			}
			if routine && kind == measure.Throughput && active[key.Tag] && s.deferThroughput(key, now) {
				continue
			}
			downloading = true
		}
		s.submit(key, kind, now, kind == measure.Throughput && rotating[key])
	}
}

func (s *Scheduler) submit(key policy.Key, kind measure.Kind, now time.Time, rotate bool) {
	ctx, cancel := context.WithCancel(s.ctx)
	done := make(chan measure.Result, 1)
	sample := s.samples[key]
	sample.Last[kind] = now
	delete(sample.Outcomes, kind)
	if sample.Confirm == kind {
		sample.Confirm = ""
	}
	entry := job{kind: kind, path: s.paths[key], cancel: cancel, done: done, rotated: rotate}
	if rotate {
		provider := s.candidates[key].ProbeProvider()
		entry.previousRotation = s.rotation[provider]
		s.rotation[provider] = now
	}
	s.jobs[key] = entry
	client := s.client
	endpoint := sample.Failures % len(s.cfg.ProbeURLs)
	go func() {
		result := client.Run(ctx, key.Tag, kind, endpoint)
		result.Probe, result.Endpoint = kind, endpoint
		done <- result
	}()
}

func (s *Scheduler) nextTest(sample *policy.Sample, now time.Time, active, shortlisted, rotating bool) measure.Kind {
	gateInterval := s.cfg.GateStandbySeconds
	if active {
		gateInterval = s.cfg.GateActiveSeconds
	}
	if due(now, sample.Last[measure.Gate], gateInterval) {
		return measure.Gate
	}
	if sample.Health != policy.Healthy {
		if sample.ReachableAt.After(sample.Last[measure.Throttle]) {
			return measure.Throttle
		}
		return ""
	}
	if active && due(now, sample.Last[measure.Throttle], s.cfg.ThrottleSeconds) {
		return measure.Throttle
	}
	if rotating || active && due(now, sample.Last[measure.Throughput], s.cfg.ThroughputActiveSeconds) ||
		shortlisted && due(now, sample.Last[measure.Throughput], s.cfg.ThroughputShortlistSeconds) {
		return measure.Throughput
	}
	return ""
}

func (s *Scheduler) standbys(now time.Time, active map[string]bool) (shortlisted, rotating map[policy.Key]bool) {
	shortlisted, rotating = map[policy.Key]bool{}, map[policy.Key]bool{}
	// The per-provider buffers are reused across ticks; each candidate is scored once.
	if s.standbyGroups == nil {
		s.standbyGroups = map[string][]rankedKey{}
	}
	groups := s.standbyGroups
	for provider, keys := range groups {
		groups[provider] = keys[:0]
	}
	for _, key := range s.order {
		if s.paths[key] != "" && s.samples[key].Health == policy.Healthy && !active[key.Tag] {
			provider := s.candidates[key].ProbeProvider()
			value, scored := s.score(key, now, settings.ScoreMaxAge)
			groups[provider] = append(groups[provider], rankedKey{key, standbyRank{value, s.samples[key].LatencyOrInf(), scored}})
		}
	}
	for provider, keys := range groups {
		if len(keys) == 0 {
			delete(groups, provider)
			continue
		}
		slices.SortStableFunc(keys, func(a, b rankedKey) int { return compareStandby(a.standbyRank, b.standbyRank) })
		count := max(0, min(len(keys), s.cfg.ShortlistFor(provider)))
		for _, entry := range keys[:count] {
			shortlisted[entry.key] = true
		}
		if count < len(keys) && due(now, s.rotation[provider], s.cfg.RotationFor(provider)) {
			entry := slices.MinFunc(keys[count:], func(a, b rankedKey) int {
				if order := s.samples[a.key].Last[measure.Throughput].Compare(s.samples[b.key].Last[measure.Throughput]); order != 0 {
					return order
				}
				return cmp.Compare(a.latency, b.latency)
			})
			rotating[entry.key] = true
		}
	}
	return shortlisted, rotating
}

type rankedKey struct {
	key policy.Key
	standbyRank
}

// standbyRank is a candidate's standby ordering input, computed once per tick.
type standbyRank struct {
	value, latency float64
	scored         bool
}

// compareStandby orders scored candidates first, then by higher score, then lower latency.
func compareStandby(a, b standbyRank) int {
	switch {
	case a.scored && !b.scored:
		return -1
	case !a.scored && b.scored:
		return 1
	case a.value != b.value:
		return cmp.Compare(b.value, a.value)
	default:
		return cmp.Compare(a.latency, b.latency)
	}
}

func (s *Scheduler) score(key policy.Key, now time.Time, maxAge time.Duration) (float64, bool) {
	value, ok := policy.Score(s.samples[key], s.candidates[key].Weight, now, maxAge, s.cfg.RateCapMbps)
	return value, ok && !math.IsNaN(value) && !math.IsInf(value, 0)
}
