// SPDX-License-Identifier: GPL-3.0-or-later

package policy

import (
	"testing"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/measure"
	"github.com/stek29/spoofskipper/engine/internal/settings"
)

func sampleAt(at time.Time, rate float64) *Sample {
	sample := NewSample()
	latency := 50.0
	sample.Record(measure.Result{Probe: measure.Throughput, OK: true, Bytes: measure.ThresholdBytes,
		LatencyMS: &latency, Mbps: &rate}, at, DefaultFailuresToFail)
	return sample
}

func TestGateFailureConfirmationAndFallback(t *testing.T) {
	now := time.Unix(1000, 0)
	s := NewSample()
	s.Record(measure.Result{Probe: measure.Gate, OK: true}, now, 2)
	if s.Health != Unknown || s.ReachableAt != now {
		t.Fatal("a gate should prove reachability only")
	}
	s.Record(measure.Result{Probe: measure.Throttle}, now, 2)
	if s.Confirm != measure.Throttle || s.Health == Failed {
		t.Fatal("first failure must request confirmation")
	}
	s.Record(measure.Result{Probe: measure.Gate, OK: true}, now, 2)
	if s.Failures != 1 {
		t.Fatal("a gate cleared an unconfirmed throttle failure")
	}
	s.Record(measure.Result{Probe: measure.Throttle}, now, 2)
	if s.Health != Failed || s.Confirm != "" || s.FailedAt != now {
		t.Fatal("confirmed failure was not recorded")
	}
	rate, latency := 40.0, 70.0
	s.Record(measure.Result{Probe: measure.Throughput, OK: true, Bytes: measure.ThresholdBytes,
		Mbps: &rate, LatencyMS: &latency, Endpoint: 1}, now, 2)
	if !s.IsHealthy(now, time.Minute) || !s.ThroughputAt().IsZero() || s.Latency != nil {
		t.Fatal("fallback success must prove health without changing performance evidence")
	}
}

func TestElectiveChallengeAndFailoverProof(t *testing.T) {
	now := time.Unix(1000, 0)
	a, b := Key{Tag: "a"}, Key{Tag: "b"}
	cs := map[Key]Candidate{a: {Key: a, Provider: "a", Weight: 1}, b: {Key: b, Provider: "b", Weight: 1}}
	ss := map[Key]*Sample{a: sampleAt(now, 10), b: sampleAt(now, 11)}
	cfg, p := settings.Defaults(), New()
	decide := func(at time.Time) Decision { return p.Decide("choice", "a", cs, ss, at, cfg, []string{"a", "b"}) }
	if got := decide(now); got.Reason != "margin_or_performance_unknown" {
		t.Fatalf("close scores must keep incumbent: %+v", got)
	}
	ss[b] = sampleAt(now, 40)
	if got := decide(now); got.Reason != "hold" {
		t.Fatalf("expected hold: %+v", got)
	}
	now = now.Add(settings.Hold)
	if got := decide(now); got.Reason != "challenger_test" || len(got.Tests) != 1 || got.Tests[0] != (Test{b, measure.Throughput}) {
		t.Fatalf("expected fresh challenger test: %+v", got)
	}
	now = now.Add(time.Second)
	ss[b] = sampleAt(now, 40)
	if got := decide(now); got.Target == nil || *got.Target != b || got.Reason != "score_improvement" {
		t.Fatalf("fresh challenger did not win: %+v", got)
	}
	now = now.Add(time.Second)
	ss[a].Health, ss[a].FailedAt = Failed, now
	if got := decide(now); got.Reason != "failover_verify" || len(got.Tests) != 1 || got.Tests[0] != (Test{b, measure.Throttle}) {
		t.Fatalf("expected post-failure threshold test: %+v", got)
	}
	ss[b].Record(measure.Result{Probe: measure.Throttle, OK: true, Bytes: measure.ThresholdBytes}, now, 2)
	if got := decide(now); got.Target == nil || *got.Target != b || got.Reason != "health_failover" {
		t.Fatalf("expected immediate verified failover: %+v", got)
	}
}

func TestPriorityReturnAcceptsFallbackProof(t *testing.T) {
	now := time.Unix(1000, 0)
	a, b := Key{Tag: "a"}, Key{Tag: "b"}
	cs := map[Key]Candidate{a: {Key: a, Provider: "a", Weight: 1}, b: {Key: b, Provider: "b", Weight: 1}}
	ss := map[Key]*Sample{a: sampleAt(now, 1), b: sampleAt(now, 90)}
	cfg, p := settings.Defaults(), New()
	cfg.SelectorPriorities["choice"] = [][]string{{"a"}, {"b"}}
	p.Observe("choice", "b", now)
	now = now.Add(settings.Hold)
	decide := func() Decision { return p.Decide("choice", "b", cs, ss, now, cfg, []string{"a", "b"}) }
	if got := decide(); got.Reason != "priority_return_test" || len(got.Tests) != 1 || got.Tests[0].Key != a {
		t.Fatalf("expected priority test: %+v", got)
	}
	ss[a].Record(measure.Result{Probe: measure.Throughput, OK: true, Bytes: measure.ThresholdBytes, Endpoint: 1}, now, 2)
	if got := decide(); got.Target == nil || *got.Target != a || got.Reason != "priority_return" {
		t.Fatalf("priority return did not use fallback proof: %+v", got)
	}
}
