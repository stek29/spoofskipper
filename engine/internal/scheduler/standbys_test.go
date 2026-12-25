// SPDX-License-Identifier: GPL-3.0-or-later

package scheduler

import (
	"cmp"
	"maps"
	"math"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/measure"
	"github.com/stek29/spoofskipper/engine/internal/policy"
	"github.com/stek29/spoofskipper/engine/internal/settings"
)

// referenceStandbys is standbys as it was before scores were cached: it
// re-scores both keys through the explanation on every comparison.
func referenceStandbys(s *Scheduler, now time.Time, active map[string]bool) (order map[string][]policy.Key, shortlisted, rotating map[policy.Key]bool) {
	score := func(key policy.Key) (float64, bool) {
		d := policy.ExplainScore(s.samples[key], s.candidates[key].Weight, now, settings.ScoreMaxAge, s.cfg.RateCapMbps)
		return d.Value, d.Scored && !math.IsNaN(d.Value) && !math.IsInf(d.Value, 0)
	}
	order, shortlisted, rotating = map[string][]policy.Key{}, map[policy.Key]bool{}, map[policy.Key]bool{}
	for _, key := range s.order {
		if s.paths[key] != "" && s.samples[key].Health == policy.Healthy && !active[key.Tag] {
			provider := s.candidates[key].Provider
			order[provider] = append(order[provider], key)
		}
	}
	for provider, keys := range order {
		slices.SortStableFunc(keys, func(a, b policy.Key) int {
			va, oka := score(a)
			vb, okb := score(b)
			switch {
			case oka && !okb:
				return -1
			case !oka && okb:
				return 1
			case va != vb:
				return cmp.Compare(vb, va)
			default:
				return cmp.Compare(s.samples[a].LatencyOrInf(), s.samples[b].LatencyOrInf())
			}
		})
		count := max(0, min(len(keys), s.cfg.ShortlistFor(provider)))
		for _, key := range keys[:count] {
			shortlisted[key] = true
		}
		if count < len(keys) && due(now, s.rotation[provider], s.cfg.RotationFor(provider)) {
			key := slices.MinFunc(keys[count:], func(a, b policy.Key) int {
				if order := s.samples[a].Last[measure.Throughput].Compare(s.samples[b].Last[measure.Throughput]); order != 0 {
					return order
				}
				return cmp.Compare(s.samples[a].LatencyOrInf(), s.samples[b].LatencyOrInf())
			})
			rotating[key] = true
		}
	}
	return order, shortlisted, rotating
}

var oddValues = []float64{math.NaN(), math.Inf(1), math.Inf(-1), 0, -1, 40, 40, 50}

func pick(r *rand.Rand, low, high float64) float64 {
	if r.IntN(6) == 0 {
		return oddValues[r.IntN(len(oddValues))]
	}
	// Coarse values make score and latency ties common.
	return low + float64(r.IntN(8))*(high-low)/8
}

func randomize(r *rand.Rand, s *Scheduler, now time.Time) {
	for _, key := range s.order {
		sample := policy.NewSample()
		sample.Health = []policy.Health{policy.Healthy, policy.Healthy, policy.Healthy, policy.Unknown, policy.Failed}[r.IntN(5)]
		if r.IntN(5) != 0 {
			latency := pick(r, 10, 300)
			sample.Latency = &latency
		}
		for range r.IntN(5) {
			at := now.Add(-time.Duration(r.IntN(60)) * time.Hour)
			sample.Successes = append(sample.Successes, policy.ThroughputSample{At: at, Mbps: pick(r, 0, 160), LatencyMS: pick(r, 10, 300)})
		}
		if r.IntN(2) == 0 {
			sample.Last[measure.Throughput] = now.Add(-time.Duration(r.IntN(4)) * time.Hour)
		}
		s.samples[key] = sample
		if r.IntN(10) == 0 {
			s.paths[key] = ""
		} else if s.paths[key] == "" {
			s.paths[key] = "path"
		}
		candidate := s.candidates[key]
		candidate.Weight = []float64{1, 1, 0.5, 2, 0, math.NaN()}[r.IntN(6)]
		s.candidates[key] = candidate
	}
	for _, provider := range []string{"p0", "p1", "p2", "p3"} {
		s.rotation[provider] = now.Add(-time.Duration(r.IntN(3)) * time.Duration(s.cfg.RotationFor(provider)) * time.Second)
	}
	s.cfg.ShortlistSize = r.IntN(6)
	s.cfg.RateCapMbps = []float64{100, 50, math.Inf(1)}[r.IntN(3)]
}

func TestStandbysMatchReferenceOrdering(t *testing.T) {
	s, now := steadyScheduler(t, 149)
	r := rand.New(rand.NewPCG(5, 6))
	for i := range 300 {
		randomize(r, s, now)
		active := map[string]bool{}
		for _, key := range s.order {
			if r.IntN(20) == 0 {
				active[key.Tag] = true
			}
		}
		wantOrder, wantShort, wantRotate := referenceStandbys(s, now, active)
		gotShort, gotRotate := s.standbys(now, active)
		if len(s.standbyGroups) != len(wantOrder) {
			t.Fatalf("case %d: %d provider groups, want %d", i, len(s.standbyGroups), len(wantOrder))
		}
		for provider, want := range wantOrder {
			got := make([]policy.Key, 0, len(want))
			for _, entry := range s.standbyGroups[provider] {
				got = append(got, entry.key)
			}
			if !slices.Equal(got, want) {
				t.Fatalf("case %d: provider %s ordered\n%v\nwant\n%v", i, provider, got, want)
			}
		}
		if !maps.Equal(gotShort, wantShort) || !maps.Equal(gotRotate, wantRotate) {
			t.Fatalf("case %d: shortlisted %v rotating %v, want %v %v", i, gotShort, gotRotate, wantShort, wantRotate)
		}
	}
}

func TestSteadyTickAllocations(t *testing.T) {
	s, now := steadyScheduler(t, 149)
	s.Tick(now)
	// Before scores were computed once per tick, a steady Tick made ~12.7k allocations.
	if allocs := testing.AllocsPerRun(20, func() { s.Tick(now) }); allocs > 50 {
		t.Fatalf("steady Tick allocated %v times", allocs)
	}
}

func TestInspectComparesBeforeCopyingSelections(t *testing.T) {
	core := &comparingCore{copyingCore{fakeCore: fakeCore{selections: map[string]string{"choice": "c000"}}}}
	s, _ := steadySchedulerWith(t, 8, core)
	calls := core.calls
	s.inspect()
	if core.calls != calls {
		t.Fatal("unchanged selections were copied")
	}
	core.selections["choice"] = "c001"
	s.inspect()
	if core.calls != calls+1 || s.active["choice"] != "c001" {
		t.Fatal("a selection change was not applied")
	}
}

func TestStandbysUseOneProbeGroupPerCandidate(t *testing.T) {
	s, now := steadyScheduler(t, 8)
	s.cfg.ProviderShortlistSizes = map[string]int{"first": 1, "second": 2}
	s.rotation["first"] = now
	for i, key := range s.order {
		c := s.candidates[key]
		c.Provider = "shared"
		c.ProbeGroup = []string{"first", "second"}[i%2]
		c.Groups = []string{"country", c.ProbeGroup}
		s.candidates[key] = c
	}
	snapshot := s.Snapshot(now)
	shortlisted := map[string]int{}
	rotating := map[string]int{}
	for _, c := range snapshot.Candidates {
		if c.Provider != "shared" || !slices.Equal(c.ProviderGroups, []string{"country", c.ProbeGroup}) {
			t.Fatal(c)
		}
		if c.Shortlisted {
			shortlisted[c.ProbeGroup]++
		}
		if c.Rotating {
			rotating[c.ProbeGroup]++
		}
	}
	if !maps.Equal(shortlisted, map[string]int{"first": 1, "second": 2}) || !maps.Equal(rotating, map[string]int{"second": 1}) {
		t.Fatalf("shortlisted %v rotating %v", shortlisted, rotating)
	}
	providers := snapshot.Settings["providers"].(map[string]any)
	if len(providers) != 2 || providers["first"] == nil || providers["second"] == nil {
		t.Fatalf("probe budgets %v", providers)
	}
}
