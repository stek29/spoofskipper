// SPDX-License-Identifier: GPL-3.0-or-later

package scheduler

import (
	"context"
	"fmt"
	"maps"
	"testing"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/measure"
	"github.com/stek29/spoofskipper/engine/internal/policy"
	"github.com/stek29/spoofskipper/engine/internal/render"
	"github.com/stek29/spoofskipper/engine/internal/settings"
)

// steadyScheduler mirrors the router profile: 149 healthy candidates across four
// providers behind one managed selector, with every probe recently run so a Tick
// schedules nothing and only evaluates policy and standby ranking.
func steadyScheduler(tb testing.TB, count int) (*Scheduler, time.Time) {
	tb.Helper()
	return steadySchedulerWith(tb, count, &fakeCore{selections: map[string]string{"choice": "c000"}})
}

func steadySchedulerWith(tb testing.TB, count int, core Core) (*Scheduler, time.Time) {
	tb.Helper()
	providers := []string{"p0", "p1", "p2", "p3"}
	var outbounds []any
	var candidates []policy.Candidate
	members := make([]any, 0, count)
	for i := range count {
		entry := proxy(fmt.Sprintf("c%03d", i))
		candidate, err := policy.NewCandidate(entry, providers[i%len(providers)], 1+float64(i%3)/4)
		if err != nil {
			tb.Fatal(err)
		}
		outbounds = append(outbounds, entry)
		candidates = append(candidates, candidate)
		members = append(members, entry["tag"])
	}
	outbounds = append(outbounds, groupEntry("choice", members...))
	cfg := settings.Defaults()
	cfg.ProbesEnabled = true
	cfg.UplinkURLs = nil
	cfg.ManagedSelectors = []string{"choice"}
	client := &fakeClient{run: func(context.Context, string, measure.Kind, int) measure.Result {
		tb.Error("steady state submitted a probe")
		return measure.Result{}
	}}
	s := New("", nil)
	tb.Cleanup(s.Close)
	if err := s.Configure(context.Background(), core, client, render.Config{"outbounds": outbounds}, candidates, cfg); err != nil {
		tb.Fatal(err)
	}
	now := time.Now()
	fillSamples(s, now)
	for _, provider := range providers {
		s.rotation[provider] = now
	}
	for _, p := range s.policies {
		p.Observe("choice", "c000", now)
	}
	return s, now
}

// fillSamples gives every candidate deterministic but varied measurements,
// including ties in score and latency.
func fillSamples(s *Scheduler, now time.Time) {
	for i, key := range s.order {
		sample := s.samples[key]
		latency := float64(20 + (i*37)%180)
		if i%11 == 0 {
			latency = 50
		}
		sample.Latency = &latency
		sample.Health, sample.HealthyAt, sample.ThresholdAt, sample.ReachableAt = policy.Healthy, now, now, now
		for j := range 3 {
			mbps := float64(5 + (i*13+j*7)%90)
			if i%7 == 0 {
				mbps = 40
			}
			sample.Successes = append(sample.Successes, policy.ThroughputSample{
				At: now.Add(-time.Duration(3-j) * time.Hour), Mbps: mbps, LatencyMS: latency,
			})
		}
		for _, kind := range []measure.Kind{measure.Gate, measure.Throttle, measure.Throughput} {
			sample.Last[kind] = now
		}
	}
}

func BenchmarkTick(b *testing.B) {
	s, now := steadyScheduler(b, 149)
	s.Tick(now)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		s.Tick(now)
	}
}

func BenchmarkStandbys(b *testing.B) {
	s, now := steadyScheduler(b, 149)
	s.inspect()
	active := map[string]bool{}
	for _, leaf := range s.active {
		active[leaf] = true
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		s.standbys(now, active)
	}
}

func BenchmarkApplyPolicy(b *testing.B) {
	s, now := steadyScheduler(b, 149)
	s.inspect()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		s.applyPolicy(now)
	}
}

// copyingCore returns a fresh selections map per call, like engine.Instance.
type copyingCore struct {
	fakeCore
	calls int
}

func (c *copyingCore) Selections() map[string]string {
	c.calls++
	return maps.Clone(c.selections)
}

// comparingCore also confirms unchanged selections without a map, like engine.Instance.
type comparingCore struct{ copyingCore }

func (c *comparingCore) SelectionsEqual(previous map[string]string) bool {
	return maps.Equal(c.selections, previous)
}

func BenchmarkInspect(b *testing.B) {
	for _, bench := range []struct {
		name string
		core Core
	}{
		{"copying", &copyingCore{fakeCore: fakeCore{selections: map[string]string{"choice": "c000"}}}},
		{"comparing", &comparingCore{copyingCore{fakeCore: fakeCore{selections: map[string]string{"choice": "c000"}}}}},
	} {
		b.Run(bench.name, func(b *testing.B) {
			s, _ := steadySchedulerWith(b, 149, bench.core)
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				s.inspect()
			}
		})
	}
}
