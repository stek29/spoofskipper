// SPDX-License-Identifier: GPL-3.0-or-later

package policy

import (
	"fmt"
	"maps"
	"math"
	"math/rand/v2"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/settings"
)

// referenceExplainScore is ExplainScore as it was before Score got its
// non-allocating path; it pins both functions to the original calculation.
func referenceExplainScore(sample *Sample, weight float64, now time.Time, maxAge time.Duration, capMbps float64) ScoreDetails {
	out := ScoreDetails{Weight: weight, WindowSeconds: maxAge.Seconds(), CapMbps: capMbps, Samples: []ScoreSample{}}
	var recent []ThroughputSample
	if sample != nil && sample.Health == Healthy {
		for _, entry := range sample.Successes {
			if fresh(entry.At, now, maxAge) {
				recent = append(recent, entry)
			}
		}
	}
	recent = recent[max(0, len(recent)-3):]
	if sample != nil {
		for _, entry := range sample.Successes {
			out.Samples = append(out.Samples, ScoreSample{entry.At, entry.Mbps, entry.LatencyMS, fresh(entry.At, now, maxAge), slices.Contains(recent, entry)})
		}
	}
	if len(recent) == 0 {
		return out
	}
	rates, latencies := make([]float64, len(recent)), make([]float64, len(recent))
	for i, entry := range recent {
		rates[i], latencies[i] = entry.Mbps, entry.LatencyMS
	}
	out.MedianMbps, out.MedianLatencyMS = median(rates), median(latencies)
	out.RateFactor = math.Pow(min(out.MedianMbps, capMbps)/10, .6)
	out.LatencyFactor = math.Pow(200/max(out.MedianLatencyMS, 20), .4)
	out.Value, out.Scored = weight*out.RateFactor*out.LatencyFactor, true
	return out
}

var oddFloats = []float64{math.NaN(), math.Inf(1), math.Inf(-1), 0, -1, 20, 20, 50}

func randomFloat(r *rand.Rand, low, high float64) float64 {
	if r.IntN(6) == 0 {
		return oddFloats[r.IntN(len(oddFloats))]
	}
	return low + r.Float64()*(high-low)
}

func randomSample(r *rand.Rand, now time.Time) *Sample {
	if r.IntN(20) == 0 {
		return nil
	}
	sample := NewSample()
	sample.Health = []Health{Healthy, Healthy, Healthy, Unknown, Failed, ""}[r.IntN(6)]
	for range r.IntN(6) {
		at := now.Add(-time.Duration(r.Int64N(int64(72 * time.Hour))))
		if r.IntN(8) == 0 {
			at = now.Add(time.Minute) // From the future: never fresh.
		}
		sample.Successes = append(sample.Successes, ThroughputSample{at, randomFloat(r, 0, 200), randomFloat(r, 1, 400)})
	}
	if len(sample.Successes) > 1 && r.IntN(5) == 0 {
		sample.Successes[1] = sample.Successes[0] // Duplicate entries.
	}
	return sample
}

func sameFloat(a, b float64) bool {
	return math.Float64bits(a) == math.Float64bits(b) || math.IsNaN(a) && math.IsNaN(b)
}

func TestScoreMatchesReferenceExplanation(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	now := time.Unix(1_000_000, 0)
	ages := []time.Duration{0, settings.FreshSample, settings.ActiveScoreMaxAge, settings.ScoreMaxAge, time.Duration(math.MaxInt64)}
	for i := range 20000 {
		sample := randomSample(r, now)
		weight, capMbps := randomFloat(r, 0, 3), randomFloat(r, 1, 300)
		age := ages[r.IntN(len(ages))]
		want := referenceExplainScore(sample, weight, now, age, capMbps)
		got := ExplainScore(sample, weight, now, age, capMbps)
		// %v prints NaN identically, unlike reflect.DeepEqual.
		if fmt.Sprintf("%v", got) != fmt.Sprintf("%v", want) {
			t.Fatalf("case %d: ExplainScore changed:\n got %v\nwant %v", i, got, want)
		}
		value, scored := Score(sample, weight, now, age, capMbps)
		if scored != want.Scored || !sameFloat(value, want.Value) {
			t.Fatalf("case %d: Score = %v, %v; want %v, %v", i, value, scored, want.Value, want.Scored)
		}
	}
}

func TestScoreDoesNotAllocate(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	sample := sampleAt(now.Add(-time.Hour), 40)
	sample.Successes = append(sample.Successes, ThroughputSample{now, 30, 60}, ThroughputSample{now, 50, 40})
	if allocs := testing.AllocsPerRun(100, func() {
		Score(sample, 1, now, settings.ScoreMaxAge, 100)
	}); allocs != 0 {
		t.Fatalf("Score allocated %v times", allocs)
	}
}

// TestDecideScratchReuse checks that a policy reusing its pool storage decides
// exactly like one starting fresh, across changing members, tiers and health.
func TestDecideScratchReuse(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	now := time.Unix(1_000_000, 0)
	providers := []string{"p0", "p1", "p2"}
	candidates, samples := map[Key]Candidate{}, map[Key]*Sample{}
	var tags []string
	for i := range 24 {
		key := Key{Tag: fmt.Sprintf("c%02d", i), Digest: fmt.Sprint(i % 2)}
		candidates[key] = Candidate{Key: key, Provider: providers[i%len(providers)], Weight: 1}
		tags = append(tags, key.Tag)
	}
	reused, current := New(), tags[0]
	for i := range 3000 {
		at := now.Add(time.Duration(i) * settings.Hold / 2)
		for key := range candidates {
			sample := randomSample(r, at)
			if sample != nil && r.IntN(2) == 0 {
				sample.HealthyAt, sample.ThresholdAt = at, at.Add(-time.Duration(r.IntN(3))*time.Hour)
				if r.IntN(3) == 0 {
					sample.Successes = append(sample.Successes, ThroughputSample{at, randomFloat(r, 0, 200), randomFloat(r, 1, 400)})
				}
			}
			samples[key] = sample
		}
		cfg := settings.Defaults()
		if r.IntN(2) == 0 {
			cfg.SelectorPriorities = map[string][][]string{"choice": {{"p2"}, {"p0", "p1"}}}
		}
		members := slices.Clone(tags[:4+r.IntN(len(tags)-4)])
		if r.IntN(5) == 0 {
			current = tags[r.IntN(len(tags))]
		}
		fresh := &Policy{choices: maps.Clone(reused.choices), pending: maps.Clone(reused.pending)}
		want := fresh.Decide("choice", current, candidates, samples, at, cfg, members)
		got := reused.Decide("choice", current, candidates, samples, at, cfg, members)
		if !reflect.DeepEqual(got, want) || !reflect.DeepEqual(reused.pending, fresh.pending) || !reflect.DeepEqual(reused.choices, fresh.choices) {
			t.Fatalf("case %d: reused scratch decided %+v, fresh policy %+v", i, got, want)
		}
	}
}
