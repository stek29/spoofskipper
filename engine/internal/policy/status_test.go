// SPDX-License-Identifier: GPL-3.0-or-later

package policy

import (
	"math"
	"reflect"
	"testing"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/settings"
)

func TestExplainScoreTermsAndSamples(t *testing.T) {
	now := time.Unix(1000000, 0)
	sample := &Sample{Health: Healthy, Successes: []ThroughputSample{
		{At: now.Add(-3 * time.Hour), Mbps: 100, LatencyMS: 100},
		{At: now.Add(-time.Hour), Mbps: 20, LatencyMS: 40},
		{At: now, Mbps: 60, LatencyMS: 80},
	}}
	details := ExplainScore(sample, 2, now, settings.ActiveScoreMaxAge, 30)
	expected := 2 * math.Pow(3, .6) * math.Pow(200.0/60, .4)
	if !details.Scored || details.MedianMbps != 40 || details.MedianLatencyMS != 60 || math.Abs(details.Value-expected) > 1e-12 {
		t.Fatalf("wrong terms: %+v", details)
	}
	if details.Samples[0].InWindow || details.Samples[0].Counted || !details.Samples[1].Counted {
		t.Fatal("incorrect window inclusion")
	}
	sample.Health = Failed
	details = ExplainScore(sample, 2, now, settings.ActiveScoreMaxAge, 30)
	if details.Scored || !details.Samples[1].InWindow || details.Samples[1].Counted {
		t.Fatal("window inclusion must not imply score contribution")
	}
	sample.Health = Healthy
	sample.Successes = []ThroughputSample{{At: now, Mbps: 0, LatencyMS: 0}}
	details = ExplainScore(sample, 1, now, settings.ActiveScoreMaxAge, 30)
	if !details.Scored || details.Value != 0 || math.IsNaN(details.LatencyFactor) {
		t.Fatal("zero score lost")
	}
}

func TestExplainUsesSelectorPoolWithoutMutation(t *testing.T) {
	now := time.Unix(1000000, 0)
	a, b, c := Key{Tag: "a"}, Key{Tag: "b"}, Key{Tag: "outside"}
	candidates := map[Key]Candidate{a: {Key: a, Provider: "one", Weight: 1}, b: {Key: b, Provider: "two", Weight: 2}, c: {Key: c, Provider: "one", Weight: 1}}
	samples := map[Key]*Sample{a: sampleAt(now.Add(-3*time.Hour), 10), b: sampleAt(now, 40), c: sampleAt(now, 100)}
	samples[a].HealthyAt = now
	cfg := settings.Defaults()
	cfg.SelectorProviderWeights["choice"] = map[string]float64{"two": 3}
	p := New()
	p.Observe("choice", "a", now.Add(-settings.Hold))
	before := p.Decide("choice", "a", candidates, samples, now, cfg, []string{"a", "b"})
	choice, pending := p.choices["choice"], p.pending["choice"]
	details := p.Explain("choice", "a", candidates, samples, now, cfg, []string{"a", "b"})
	if len(details.Candidates) != 2 || details.Candidates[0].Score.Scored || details.Candidates[1].Score.Weight != 3 || !details.Candidates[1].WeightOverride {
		t.Fatalf("membership/window/weight mismatch: %+v", details)
	}
	if details.IncumbentScore != nil || details.RequiredScore != nil || details.ChallengeTag != "b" || details.ChallengeSince != now {
		t.Fatalf("bad challenge diagnostics: %+v", details)
	}
	details.Candidates[1].Score.Samples[0].Mbps = 999
	after := p.Decide("choice", "a", candidates, samples, now, cfg, []string{"a", "b"})
	if !reflect.DeepEqual(before, after) || p.choices["choice"] != choice || p.pending["choice"] != pending || samples[b].Successes[0].Mbps != 40 {
		t.Fatal("explanation mutated policy or samples")
	}
	cfg.SelectorPriorities["choice"] = [][]string{{"one"}, {"two"}}
	samples[a].Health = Unknown
	details = p.Explain("choice", "b", candidates, samples, now, cfg, []string{"a", "b"})
	if details.Candidates[0].Eligibility != "unknown_blocks_lower_tiers" || details.Candidates[1].Eligibility != "higher_tier_preferred" {
		t.Fatalf("priority diagnostics disagree with pool: %+v", details.Candidates)
	}
	cfg.SelectorPriorities["choice"] = [][]string{{"one"}}
	details = p.Explain("choice", "a", candidates, samples, now, cfg, []string{"a", "b"})
	if details.Candidates[1].Eligibility != "excluded_provider" {
		t.Fatal("excluded provider appears eligible")
	}
}

func TestExplainDecisionStageScores(t *testing.T) {
	now := time.Unix(1000000, 0)
	a, b := Key{Tag: "a"}, Key{Tag: "b"}
	candidates := map[Key]Candidate{a: {Key: a, Weight: 1}, b: {Key: b, Weight: 1}}
	samples := map[Key]*Sample{a: sampleAt(now, 10), b: sampleAt(now, 1)}
	samples[b].Successes = []ThroughputSample{{At: now.Add(-time.Minute), Mbps: 100, LatencyMS: 50}, {At: now, Mbps: 1, LatencyMS: 50}}
	cfg, p := settings.Defaults(), New()
	p.Observe("choice", "a", now.Add(-settings.Hold))
	p.pending["choice"] = challenge{key: b, since: now.Add(-10 * time.Second)}
	decision := p.Decide("choice", "a", candidates, samples, now, cfg, []string{"a", "b"})
	if decision.Reason != "fresh_challenger_margin" {
		t.Fatalf("fixture did not exercise fresh margin: %+v", decision)
	}
	details := p.Explain("choice", "a", candidates, samples, now, cfg, []string{"a", "b"}).Candidates[1]
	if details.MarginPass == nil || !*details.MarginPass || details.FreshMarginPass == nil || *details.FreshMarginPass || details.FreshScore == nil || details.FreshScore.MedianMbps != 1 || details.FreshScore.WindowSeconds != 30 {
		t.Fatalf("fresh and ranking comparisons conflated: %+v", details)
	}
	samples[a].Health = Failed
	samples[b].Successes = []ThroughputSample{{At: now.Add(-72 * time.Hour), Mbps: 40, LatencyMS: 50}}
	for _, current := range []string{"a", "missing"} {
		details = p.Explain("choice", current, candidates, samples, now, cfg, []string{"a", "b"}).Candidates[1]
		if details.Score.Scored || details.RecoveryScore == nil || !details.RecoveryScore.Scored || details.RecoveryScore.MedianMbps != 40 || details.FreshScore != nil {
			t.Fatalf("missing unbounded recovery score for %s: %+v", current, details)
		}
	}
}
