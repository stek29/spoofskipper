// SPDX-License-Identifier: GPL-3.0-or-later

package scheduler

import (
	"slices"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/measure"
	"github.com/stek29/spoofskipper/engine/internal/policy"
	"github.com/stek29/spoofskipper/engine/internal/settings"
)

// scoreAt stays consumed when a deferral ends, even if traffic resumes while
// a gate or another download occupies the worker.
type throughputDeferral struct {
	generation uint64
	since      time.Time
	scoreAt    time.Time
	until      time.Time
	reason     string
	count      uint64
}

// Only changes that affect the bulk test, its score, or its cadence start a
// new evidence epoch. Subscription refreshes may rebuild the probe client hourly.
func sameThroughputSettings(a, b settings.Settings) bool {
	return a.ThroughputActiveSeconds == b.ThroughputActiveSeconds &&
		a.ThroughputSeconds == b.ThroughputSeconds && a.RateCapMbps == b.RateCapMbps &&
		a.ThroughputSkipMiB == b.ThroughputSkipMiB && a.ThroughputEvidenceMiB == b.ThroughputEvidenceMiB &&
		a.ThroughputMaxMiB == b.ThroughputMaxMiB && a.ProbeTimeout == b.ProbeTimeout &&
		a.ProbeStallTimeout == b.ProbeStallTimeout && a.ProbeCABundle == b.ProbeCABundle &&
		slices.Equal(a.ProbeURLs, b.ProbeURLs)
}

func (d *throughputDeferral) stop(reason string) {
	if !d.until.IsZero() {
		d.until = time.Time{}
		d.reason = reason
	}
}

func (s *Scheduler) passiveIneligible(key policy.Key, now time.Time) string {
	sample := s.samples[key]
	if sample.Health != policy.Healthy || sample.Failures != 0 || sample.Confirm != "" {
		return "health_unconfirmed"
	}
	d := s.passive[key]
	at := sample.ThroughputAt()
	if !at.After(d.since) || at.After(now) || now.Sub(at) >= settings.ActiveScoreMaxAge {
		return "active_score_needed"
	}
	skip, evidence, _ := s.cfg.ThroughputBytes()
	minimum := uint64(max(measure.ThresholdBytes, skip+evidence))
	if !s.downloads.HasRecentDownload(key, s.paths[key], d.generation, d.since, minimum) {
		return "insufficient_recent_download"
	}
	return ""
}

// Called only for a routinely due throughput probe that has a download slot.
func (s *Scheduler) deferThroughput(key policy.Key, now time.Time) bool {
	d := s.passive[key]
	if d == nil {
		return false
	}
	if !d.until.IsZero() {
		return true // Rechecked at the start of this tick.
	}
	at := s.samples[key].ThroughputAt()
	if !d.scoreAt.IsZero() && d.scoreAt.Equal(at) {
		return false
	}
	if reason := s.passiveIneligible(key, now); reason != "" {
		d.reason = reason
		return false
	}
	interval := min(s.cfg.ThroughputActiveSeconds, settings.ActiveScoreMaxAge.Seconds())
	d.scoreAt, d.until = at, now.Add(time.Duration(interval*float64(time.Second)))
	if expires := at.Add(settings.ActiveScoreMaxAge); expires.Before(d.until) {
		d.until = expires
	}
	d.reason = "recent_download"
	d.count++
	s.deferralsStarted++
	return true
}

const (
	passiveFailureMin      = 5
	passiveConfirmCooldown = 5 * time.Minute
)

// passiveConfirm turns a burst of client connections that die without any
// download into an immediate gate probe. It never changes health itself:
// client traffic can fail for reasons that have nothing to do with the proxy.
func (s *Scheduler) passiveConfirm(now time.Time) {
	if s.downloads == nil {
		return
	}
	for key := range s.passiveConfirmAt {
		if _, ok := s.candidates[key]; !ok {
			delete(s.passiveConfirmAt, key)
		}
	}
	for _, key := range s.order {
		sample, d := s.samples[key], s.passive[key]
		if d == nil || sample.Health != policy.Healthy || sample.Failures != 0 || sample.Confirm != "" || s.paths[key] == "" {
			continue
		}
		if _, running := s.jobs[key]; running {
			continue
		}
		if at, ok := s.passiveConfirmAt[key]; ok && now.Sub(at) < passiveConfirmCooldown {
			continue
		}
		attempts, failures, download := s.downloads.PassiveFailures(key, s.paths[key], d.generation)
		if failures < passiveFailureMin || failures*2 < attempts || download != 0 {
			continue
		}
		if s.passiveConfirmAt == nil {
			s.passiveConfirmAt = map[policy.Key]time.Time{}
		}
		s.passiveConfirmAt[key] = now
		sample.Confirm = measure.Gate
		s.log("passive_confirm_triggered", map[string]any{"candidate": key.Tag, "failures": failures, "attempts": attempts})
	}
}
