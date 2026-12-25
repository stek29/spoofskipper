// SPDX-License-Identifier: GPL-3.0-or-later

package policy

import (
	"cmp"
	"math"
	"slices"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/measure"
	"github.com/stek29/spoofskipper/engine/internal/settings"
)

type Test struct {
	Key   Key
	Probe measure.Kind
}

type Decision struct {
	Target *Key
	Reason string
	Tests  []Test
	Since  time.Time
}

type selection struct {
	tag string
	at  time.Time
}

type challenge struct {
	key   Key
	since time.Time
}

type Policy struct {
	choices map[string]selection
	pending map[string]challenge
	scratch *poolScratch
}

// poolScratch is Decide's reusable pool storage; nothing in it outlives a call.
type poolScratch struct {
	memberSet         map[string]bool
	providerTier      map[string]int
	tier              map[Key]int
	members, filtered []Key
	available         []Key
}

func New() *Policy {
	return &Policy{choices: map[string]selection{}, pending: map[string]challenge{}}
}

// Observe starts the hold when a selection changes, including changes made outside policy.
func (p *Policy) Observe(selector, tag string, now time.Time) {
	if previous, ok := p.choices[selector]; ok && previous.tag == tag {
		return
	}
	if p.choices == nil {
		p.choices = map[string]selection{}
		p.pending = map[string]challenge{}
	}
	p.choices[selector] = selection{tag, now}
	delete(p.pending, selector)
}

func (p *Policy) Decide(selector, current string, candidates map[Key]Candidate, samples map[Key]*Sample, now time.Time, config settings.Settings, members []string) Decision {
	p.Observe(selector, current, now)
	if p.scratch == nil {
		p.scratch = &poolScratch{}
	}
	pool := newPool(selector, current, candidates, samples, now, config, members, p.scratch)
	if len(pool.unresolved) > 0 {
		return Decision{Reason: "priority_health_unknown", Tests: pool.gateTests(pool.unresolved)}
	}
	available := pool.available()
	failed := pool.active != nil && pool.health(*pool.active) == Failed
	if len(available) == 0 {
		tests := pool.gateTests(pool.members)
		if len(tests) == 0 && (failed || pool.active == nil) {
			return Decision{Reason: "all_paths_failed"}
		}
		return Decision{Reason: "health_unknown", Tests: tests}
	}
	if failed || pool.active == nil {
		best, _, _ := pool.best(available, time.Duration(math.MaxInt64))
		if failed {
			since := pool.samples[*pool.active].FailedAt
			if pool.samples[best].ThresholdAt.Before(since) {
				return Decision{Reason: "failover_verify", Tests: []Test{{best, measure.Throttle}}, Since: since}
			}
			return Decision{Target: &best, Reason: "health_failover"}
		}
		return Decision{Target: &best, Reason: "healthy_bootstrap"}
	}
	return p.elective(selector, pool, available)
}

func (p *Policy) elective(selector string, pool pool, available []Key) Decision {
	active := *pool.active
	best, challenger, scored := pool.best(available, settings.ScoreMaxAge)
	if best == active {
		delete(p.pending, selector)
		return Decision{Reason: "current_best"}
	}
	priorityReturn := pool.tier != nil && pool.tier[best] < pool.tier[active]
	incumbent, incumbentScored := pool.value(active, settings.ActiveScoreMaxAge)
	// best is not active, so best ranked it by its ScoreMaxAge score.
	if !priorityReturn {
		if !scored || incumbentScored && challenger < incumbent*settings.Margin {
			delete(p.pending, selector)
			return Decision{Reason: "margin_or_performance_unknown"}
		}
	}
	if pool.now.Sub(p.choices[selector].at) < settings.Hold {
		return Decision{Reason: "hold"}
	}
	pending, exists := p.pending[selector]
	if !exists || pending.key != best {
		pending = challenge{best, pool.now}
		p.pending[selector] = pending
	}
	testReason, switchReason := "challenger_test", "score_improvement"
	measured := pool.samples[best].ThroughputAt()
	if priorityReturn {
		measured = pool.samples[best].ThresholdAt
		testReason, switchReason = "priority_return_test", "priority_return"
	}
	if measured.Before(pending.since) || !fresh(measured, pool.now, settings.FreshSample) {
		return Decision{Reason: testReason, Tests: []Test{{best, measure.Throughput}}, Since: pending.since}
	}
	if !priorityReturn {
		freshScore, scored := pool.value(best, settings.FreshSample)
		if !scored || incumbentScored && freshScore < incumbent*settings.Margin {
			return Decision{Reason: "fresh_challenger_margin"}
		}
	}
	return Decision{Target: &best, Reason: switchReason}
}

type pool struct {
	selector            string
	candidates          map[Key]Candidate
	samples             map[Key]*Sample
	now                 time.Time
	config              settings.Settings
	active              *Key
	members, unresolved []Key
	tier                map[Key]int
	scratch             *poolScratch
}

// newPool builds the membership, health and tier pool. A non-nil scratch lends
// its storage, which stays valid until the next newPool with the same scratch.
func newPool(selector, current string, candidates map[Key]Candidate, samples map[Key]*Sample, now time.Time, config settings.Settings, members []string, scratch *poolScratch) pool {
	if scratch == nil {
		scratch = &poolScratch{}
	}
	p := pool{selector: selector, candidates: candidates, samples: samples, now: now, config: config, scratch: scratch}
	tiers, hasTiers := config.SelectorPriorities[selector]
	providerTier := resetMap(&scratch.providerTier)
	if hasTiers {
		p.tier = resetMap(&scratch.tier)
		for index, providers := range tiers {
			for _, provider := range providers {
				providerTier[provider] = index
			}
		}
	}
	memberSet := resetMap(&scratch.memberSet)
	for _, member := range members {
		memberSet[member] = true
	}
	p.members = scratch.members[:0]
	for key, candidate := range candidates {
		if !memberSet[key.Tag] {
			continue
		}
		if hasTiers {
			// A leaf may match multiple groups and its base provider.
			// The earliest listed tier wins, independent of rule order.
			index, ok := providerTier[candidate.Provider]
			for _, group := range candidate.Groups {
				if tier, listed := providerTier[group]; listed && (!ok || tier < index) {
					index, ok = tier, true
				}
			}
			if !ok {
				continue
			}
			p.tier[key] = index
		}
		p.members = append(p.members, key)
		if key.Tag == current && (p.active == nil || compareKeys(key, *p.active) < 0) {
			active := key
			p.active = &active
		}
	}
	scratch.members = p.members
	slices.SortFunc(p.members, compareKeys)
	if !hasTiers {
		return p
	}
	allowed := p.members
	p.members = nil
	working := scratch.filtered[:0]
	for index := range tiers {
		var unresolved []Key
		for _, key := range allowed {
			switch {
			case p.tier[key] != index:
			case p.healthy(key):
				working = append(working, key)
			case p.health(key) != Failed:
				unresolved = append(unresolved, key)
			}
		}
		if len(working) > 0 {
			p.members = working
			break
		}
		if len(unresolved) > 0 {
			p.unresolved = unresolved
			break
		}
	}
	scratch.filtered = working
	return p
}

// resetMap empties *m for reuse, allocating it on first use.
func resetMap[K comparable, V any](m *map[K]V) map[K]V {
	if *m == nil {
		*m = map[K]V{}
	} else {
		clear(*m)
	}
	return *m
}

func compareKeys(a, b Key) int {
	if order := cmp.Compare(a.Tag, b.Tag); order != 0 {
		return order
	}
	return cmp.Compare(a.Digest, b.Digest)
}

func (p pool) health(key Key) Health {
	if sample := p.samples[key]; sample != nil && sample.Health != "" {
		return sample.Health
	}
	return Unknown
}

func (p pool) healthy(key Key) bool {
	maxAge := time.Duration(min(p.config.GateStandbySeconds*2*float64(time.Second), math.MaxInt64-1024))
	return p.samples[key].IsHealthy(p.now, maxAge)
}

func (p pool) available() []Key {
	available := p.scratch.available[:0]
	for _, key := range p.members {
		if p.healthy(key) {
			available = append(available, key)
		}
	}
	p.scratch.available = available
	return available
}

func (p pool) gateTests(keys []Key) []Test {
	var tests []Test
	for _, key := range keys {
		if p.health(key) != Failed && !p.healthy(key) {
			tests = append(tests, Test{key, measure.Gate})
		}
	}
	return tests
}

func (p pool) value(key Key, maxAge time.Duration) (float64, bool) {
	candidate := p.candidates[key]
	weight, _ := p.config.WeightFor(p.selector, candidate.Provider, candidate.Groups, candidate.Weight)
	return Score(p.samples[key], weight, p.now, maxAge, p.config.RateCapMbps)
}

// best returns the top-ranked key with the score it was ranked by.
func (p pool) best(keys []Key, maxAge time.Duration) (Key, float64, bool) {
	type rank struct {
		value, latency float64
		scored         bool
	}
	rankOf := func(key Key) rank {
		age := maxAge
		if p.active != nil && key == *p.active && maxAge == settings.ScoreMaxAge {
			age = settings.ActiveScoreMaxAge
		}
		value, scored := p.value(key, age)
		return rank{value, p.samples[key].LatencyOrInf(), scored}
	}
	best, bestRank := keys[0], rankOf(keys[0])
	for _, key := range keys[1:] {
		r := rankOf(key)
		if r.scored != bestRank.scored {
			if !r.scored {
				continue
			}
		} else if r.value < bestRank.value || r.value == bestRank.value &&
			(r.latency > bestRank.latency || r.latency == bestRank.latency && compareKeys(key, best) <= 0) {
			continue
		}
		best, bestRank = key, r
	}
	return best, bestRank.value, bestRank.scored
}
