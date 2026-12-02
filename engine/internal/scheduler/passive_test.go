// SPDX-License-Identifier: GPL-3.0-or-later

package scheduler

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/measure"
	"github.com/stek29/spoofskipper/engine/internal/policy"
	"github.com/stek29/spoofskipper/engine/internal/render"
	"github.com/stek29/spoofskipper/engine/internal/settings"
)

type downloadCore struct {
	fakeCore
	generation uint64
	check      func(policy.Key, string, time.Time, uint64) bool
	failures   func(policy.Key) (attempts, failures, download uint64)
}

func (c *downloadCore) DownloadGeneration(policy.Key, string) uint64 { return c.generation }

func (c *downloadCore) HasRecentDownload(key policy.Key, path string, generation uint64, since time.Time, minimum uint64) bool {
	return generation == c.generation && c.check(key, path, since, minimum)
}

func (c *downloadCore) PassiveFailures(key policy.Key, _ string, generation uint64) (uint64, uint64, uint64) {
	if c.failures == nil || generation != c.generation {
		return 0, 0, 0
	}
	return c.failures(key)
}

func activeFixture(t *testing.T) (*Scheduler, *downloadCore, policy.Key, time.Time) {
	t.Helper()
	core := &downloadCore{generation: 1, fakeCore: fakeCore{selections: map[string]string{"choice": "a"}}}
	client := &fakeClient{run: func(ctx context.Context, _ string, _ measure.Kind, _ int) measure.Result {
		<-ctx.Done()
		return measure.Result{}
	}}
	s, keys := start(t, core, client, settings.Defaults(), proxy("a"), groupEntry("choice", "a"))
	key := keys["a"]
	at := s.passive[key].since.Add(time.Second)
	now := at.Add(time.Hour)
	sample := s.samples[key]
	latency, rate := 20.0, 150.0
	sample.Record(measure.Result{Probe: measure.Throughput, OK: true, Bytes: measure.ThresholdBytes, LatencyMS: &latency, Mbps: &rate}, at, 2)
	sample.Last[measure.Throughput] = at
	sample.Last[measure.Gate], sample.HealthyAt, sample.Last[measure.Throttle] = now, now, now
	core.check = func(k policy.Key, path string, since time.Time, minimum uint64) bool {
		if k != key || path != s.paths[key] || since != s.passive[key].since || minimum != 20*1024*1024 {
			t.Fatal("scheduler requested evidence for the wrong identity, activation or threshold")
		}
		return true
	}
	return s, core, key, now
}

func TestPassiveDeferralExpiresWithoutRefreshingMeasurements(t *testing.T) {
	s, _, key, now := activeFixture(t)
	before := s.Snapshot(now).Candidates[0]
	s.Tick(now)
	s.Tick(now.Add(time.Second))
	after := s.Snapshot(now).Candidates[0]
	until := now.Add(time.Hour)
	if len(s.jobs) != 0 || !after.DeferredUntil.Equal(until) || after.ThroughputDeferrals != 1 ||
		after.PassiveReason != "recent_download" || s.Snapshot(now).ThroughputDeferrals != 1 {
		t.Fatalf("unexpected deferral: %+v", after)
	}
	if !reflect.DeepEqual(before.Last, after.Last) || !reflect.DeepEqual(before.Outcomes, after.Outcomes) ||
		*before.Score != *after.Score || *before.ThroughputAt != *after.ThroughputAt || s.samples[key].HealthyAt != now {
		t.Fatal("passive deferral changed active measurements")
	}
	s.samples[key].Last[measure.Gate], s.samples[key].Last[measure.Throttle] = until, until
	s.Tick(until)
	if s.jobs[key].kind != measure.Throughput || s.passive[key].reason != "deadline_reached" {
		t.Fatal("continuous traffic deferred a probe past active score expiry")
	}
}

func TestPassiveLossDuringGateConsumesAllowance(t *testing.T) {
	s, core, key, now := activeFixture(t)
	s.Tick(now)
	sample := s.samples[key]
	delete(sample.Last, measure.Gate)
	s.Tick(now.Add(time.Second))
	if s.jobs[key].kind != measure.Gate {
		t.Fatal("passive traffic blocked latency probe")
	}
	core.check = func(policy.Key, string, time.Time, uint64) bool { return false }
	s.Tick(now.Add(2 * time.Second))
	d := s.passive[key]
	if !d.until.IsZero() || d.reason != "insufficient_recent_download" {
		t.Fatal("deferral survived evidence loss during gate")
	}
	s.drain(false)
	core.check = func(policy.Key, string, time.Time, uint64) bool { return true }
	sample.Last[measure.Gate] = now
	s.Tick(now.Add(3 * time.Second))
	if s.jobs[key].kind != measure.Throughput || d.count != 1 {
		t.Fatal("traffic resumed an interrupted deferral on the same score")
	}
}

func TestPassiveThroughputPrecedence(t *testing.T) {
	for _, test := range []struct {
		name    string
		setup   func(*Scheduler, policy.Key, time.Time)
		request measure.Kind
		want    measure.Kind
	}{
		{"stale_score", func(s *Scheduler, k policy.Key, n time.Time) {
			s.samples[k].Successes[0].At = n.Add(-settings.ActiveScoreMaxAge)
		}, "", measure.Throughput},
		{"score_before_configure", func(s *Scheduler, k policy.Key, n time.Time) { s.passive[k].since = n }, "", measure.Throughput},
		{"missing_score", func(s *Scheduler, k policy.Key, n time.Time) { s.samples[k].Successes = nil }, "", measure.Throughput},
		{"failures", func(s *Scheduler, k policy.Key, n time.Time) { s.samples[k].Failures = 1 }, "", measure.Throughput},
		{"throttle", func(s *Scheduler, k policy.Key, n time.Time) { delete(s.samples[k].Last, measure.Throttle) }, "", measure.Throttle},
		{"confirmation", func(s *Scheduler, k policy.Key, n time.Time) { s.samples[k].Confirm = measure.Throughput }, "", measure.Throughput},
		{"recovery", func(s *Scheduler, k policy.Key, n time.Time) {
			s.samples[k].Health = policy.Failed
			s.samples[k].ReachableAt = n
			delete(s.samples[k].Last, measure.Throttle)
		}, "", measure.Throttle},
		{"challenger", func(*Scheduler, policy.Key, time.Time) {}, measure.Throughput, measure.Throughput},
		{"standby", func(s *Scheduler, k policy.Key, n time.Time) {
			clear(s.active)
			delete(s.samples[k].Last, measure.Throughput)
		}, "", measure.Throughput},
	} {
		t.Run(test.name, func(t *testing.T) {
			s, _, key, now := activeFixture(t)
			test.setup(s, key, now)
			s.schedule(now, map[policy.Key]measure.Kind{key: test.request})
			if s.jobs[key].kind != test.want || s.deferralsStarted != 0 {
				t.Fatalf("got %v, want %v", s.jobs[key].kind, test.want)
			}
		})
	}
}

func refreshFixture(t *testing.T, s *Scheduler, core *downloadCore, key policy.Key, cfg settings.Settings) {
	t.Helper()
	candidate := s.candidates[key]
	config := render.Config{"outbounds": []any{candidate.Outbound, groupEntry("choice", "a")}}
	client := &fakeClient{run: func(ctx context.Context, _ string, _ measure.Kind, _ int) measure.Result {
		<-ctx.Done()
		return measure.Result{}
	}}
	// The production manager quiesces before applyPrepared, even on a no-op.
	s.Invalidate()
	if err := s.Configure(t.Context(), core, client, config, []policy.Candidate{candidate}, cfg); err != nil {
		t.Fatal(err)
	}
}

// Put the original binding and scored measurement one interval before a real
// Configure call so a global reset to time.Now() would defeat a due deferral.
func hourlyFixture(t *testing.T) (*Scheduler, *downloadCore, policy.Key, time.Time) {
	t.Helper()
	s, core, key, _ := activeFixture(t)
	now := time.Now()
	at := now.Add(-time.Hour)
	s.passive[key].since = at.Add(-time.Minute)
	sample := s.samples[key]
	sample.Successes[0].At, sample.Last[measure.Throughput] = at, at
	sample.Last[measure.Gate], sample.HealthyAt, sample.Last[measure.Throttle] = now, now, now
	return s, core, key, now
}

func TestHourlyRefreshPreservesOneAllowancePerBinding(t *testing.T) {
	s, core, key, now := hourlyFixture(t)
	cfg := s.cfg
	cfg.RefreshSeconds = 3600 // A subscription setting cannot invalidate a bulk measurement.
	refreshFixture(t, s, core, key, cfg)
	s.Tick(now)
	until := now.Add(time.Hour)
	if len(s.jobs) != 0 || s.deferralsStarted != 1 || !s.passive[key].until.Equal(until) {
		t.Fatal("hourly refresh defeated the due deferral")
	}
	refreshFixture(t, s, core, key, cfg)
	s.Tick(now.Add(time.Second))
	if len(s.jobs) != 0 || s.deferralsStarted != 1 || !s.passive[key].until.Equal(until) {
		t.Fatal("refresh extended or discarded the in-progress allowance")
	}
	core.check = func(policy.Key, string, time.Time, uint64) bool { return false }
	s.Tick(now.Add(2 * time.Second))
	if s.jobs[key].kind != measure.Throughput {
		t.Fatal("probe did not resume after evidence lapsed")
	}
	refreshFixture(t, s, core, key, cfg) // Quiesce the resumed probe.
	core.check = func(policy.Key, string, time.Time, uint64) bool { return true }
	s.Tick(now.Add(3 * time.Second))
	if s.jobs[key].kind != measure.Throughput || s.deferralsStarted != 1 || s.passive[key].count != 1 {
		t.Fatal("refresh replayed a consumed allowance")
	}
}

func TestPassiveRefreshResetsChangedBindingOrProbeSettings(t *testing.T) {
	for _, change := range []string{"same_identity_replacement", "endpoint", "byte_budget", "cadence", "disable_enable"} {
		t.Run(change, func(t *testing.T) {
			s, core, key, now := hourlyFixture(t)
			s.Tick(now)
			cfg := s.cfg
			switch change {
			case "same_identity_replacement":
				core.generation++
			case "endpoint":
				cfg.ProbeURLs = []string{"https://test.invalid/new"}
			case "byte_budget":
				cfg.ThroughputEvidenceMiB++
			case "cadence":
				cfg.ThroughputActiveSeconds /= 2
			case "disable_enable":
				disabled := cfg
				disabled.ProbesEnabled = false
				s.Restrict(disabled)
			}
			refreshFixture(t, s, core, key, cfg)
			s.Tick(time.Now())
			if s.jobs[key].kind != measure.Throughput || s.passive[key].reason != "active_score_needed" || s.deferralsStarted != 1 {
				t.Fatal("previous measurement qualified after a new binding or measurement epoch")
			}
		})
	}
}

func TestPassiveDeferralLeavesSlotForStandby(t *testing.T) {
	core := &downloadCore{generation: 1, fakeCore: fakeCore{selections: map[string]string{"choice": "a"}}}
	core.check = func(key policy.Key, _ string, _ time.Time, _ uint64) bool { return key.Tag == "a" }
	client := &fakeClient{run: func(ctx context.Context, _ string, _ measure.Kind, _ int) measure.Result {
		<-ctx.Done()
		return measure.Result{}
	}}
	s, keys := start(t, core, client, settings.Defaults(), proxy("a"), proxy("b"), groupEntry("choice", "a", "b"))
	now := s.passive[keys["a"]].since.Add(90 * time.Minute)
	for _, key := range keys {
		sample := s.samples[key]
		sample.Health, sample.HealthyAt, sample.Last[measure.Gate], sample.Last[measure.Throttle] = policy.Healthy, now, now, now
	}
	at := now.Add(-time.Hour)
	sample := s.samples[keys["a"]]
	sample.Successes = []policy.ThroughputSample{{At: at, Mbps: 100, LatencyMS: 20}}
	sample.Last[measure.Throughput] = at
	s.Tick(now)
	if s.deferralsStarted != 1 || len(s.jobs) != 1 || s.jobs[keys["b"]].kind != measure.Throughput {
		t.Fatal("deferred active leaf consumed standby's bulk worker")
	}
}

func TestPassiveFailuresOnlyRequestConfirmation(t *testing.T) {
	s, core, key, now := activeFixture(t)
	counts := [3]uint64{}
	core.failures = func(policy.Key) (uint64, uint64, uint64) { return counts[0], counts[1], counts[2] }
	trigger := func(attempts, failures, download uint64) bool {
		counts = [3]uint64{attempts, failures, download}
		s.samples[key].Confirm = ""
		delete(s.passiveConfirmAt, key)
		s.passiveConfirm(now)
		return s.samples[key].Confirm != ""
	}
	for name, c := range map[string][3]uint64{"too few": {4, 4, 0}, "noise": {20, 5, 0}, "download": {6, 6, 1}} {
		if trigger(c[0], c[1], c[2]) {
			t.Fatalf("%s triggered a confirmation", name)
		}
	}
	if !trigger(10, 5, 0) || s.samples[key].Confirm != measure.Gate {
		t.Fatal("threshold did not request a gate confirmation")
	}
	sample := s.samples[key]
	if sample.Health != policy.Healthy || sample.Failures != 0 {
		t.Fatalf("passive failures changed health: %v %d", sample.Health, sample.Failures)
	}
	// Rate limit: the request was consumed, the same evidence must wait.
	sample.Confirm = ""
	s.passiveConfirm(now.Add(passiveConfirmCooldown - time.Second))
	if sample.Confirm != "" {
		t.Fatal("confirmation was not rate limited")
	}
	s.passiveConfirm(now.Add(passiveConfirmCooldown))
	if sample.Confirm != measure.Gate {
		t.Fatal("confirmation did not resume after the cooldown")
	}
	// Unhealthy candidates are handled by the active machinery.
	sample.Confirm = ""
	delete(s.passiveConfirmAt, key)
	sample.Failures = 1
	s.passiveConfirm(now)
	if sample.Confirm != "" {
		t.Fatal("failing candidate was confirmed passively")
	}
}
