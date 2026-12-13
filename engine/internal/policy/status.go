// SPDX-License-Identifier: GPL-3.0-or-later

package policy

import (
	"math"
	"slices"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/settings"
)

type CandidateDetails struct {
	Key             Key           `json:"-"`
	Tag             string        `json:"tag"`
	BaseWeight      float64       `json:"base_weight"`
	WeightOverride  bool          `json:"weight_override"`
	Tier            *int          `json:"tier,omitempty"`
	Eligibility     string        `json:"eligibility"`
	Score           ScoreDetails  `json:"score_details"`
	Current         bool          `json:"current"`
	HigherTier      bool          `json:"higher_tier"`
	MarginPass      *bool         `json:"margin_pass,omitempty"`
	FreshScore      *ScoreDetails `json:"fresh_score_details,omitempty"`
	FreshMarginPass *bool         `json:"fresh_margin_pass,omitempty"`
	RecoveryScore   *ScoreDetails `json:"recovery_score_details,omitempty"`
}

type Details struct {
	SelectionObservedAt  time.Time          `json:"selection_observed_at,omitzero"`
	HoldRemainingSeconds float64            `json:"hold_remaining_seconds"`
	ChallengeTag         string             `json:"challenge_tag,omitempty"`
	ChallengeSince       time.Time          `json:"challenge_since,omitzero"`
	IncumbentScore       *float64           `json:"incumbent_score,omitempty"`
	RequiredScore        *float64           `json:"required_score,omitempty"`
	Candidates           []CandidateDetails `json:"-"`
}

// State returns observations without starting a hold or advancing a challenge.
func (p *Policy) State(selector string, now time.Time) Details {
	out := Details{}
	if p != nil {
		out.SelectionObservedAt = p.choices[selector].at
		if !out.SelectionObservedAt.IsZero() {
			out.HoldRemainingSeconds = max(0, settings.Hold.Seconds()-now.Sub(out.SelectionObservedAt).Seconds())
		}
		if pending, ok := p.pending[selector]; ok {
			out.ChallengeTag, out.ChallengeSince = pending.key.Tag, pending.since
		}
	}
	return out
}

// Explain uses the same membership, health and tier pool as Decide.
func (p *Policy) Explain(selector, current string, candidates map[Key]Candidate, samples map[Key]*Sample, now time.Time, config settings.Settings, members []string) Details {
	pool := newPool(selector, current, candidates, samples, now, config, members, nil)
	out := p.State(selector, now)
	recovery := pool.active == nil || pool.health(*pool.active) == Failed
	available := pool.available()
	if pool.active != nil {
		if value, ok := pool.value(*pool.active, settings.ActiveScoreMaxAge); ok {
			required := value * settings.Margin
			out.IncumbentScore, out.RequiredScore = &value, &required
		}
	}
	for key, candidate := range candidates {
		if !slices.Contains(members, key.Tag) {
			continue
		}
		age := settings.ScoreMaxAge
		isCurrent := pool.active != nil && key == *pool.active
		if isCurrent {
			age = settings.ActiveScoreMaxAge
		}
		_, override := config.SelectorProviderWeights[selector][candidate.Provider]
		entry := CandidateDetails{Key: key, Tag: key.Tag, Current: isCurrent, BaseWeight: candidate.Weight, WeightOverride: override,
			Score: ExplainScore(samples[key], config.WeightFor(selector, candidate.Provider, candidate.Weight), now, age, config.RateCapMbps)}
		tier, allowed := pool.tier[key]
		if allowed {
			number := tier + 1
			entry.Tier = &number
		}
		switch {
		case pool.tier != nil && !allowed:
			entry.Eligibility = "excluded_provider"
		case pool.health(key) == Failed:
			entry.Eligibility = "failed"
		case slices.Contains(pool.unresolved, key):
			entry.Eligibility = "unknown_blocks_lower_tiers"
		case !pool.healthy(key):
			entry.Eligibility = "health_unknown"
			if pool.health(key) == Healthy {
				entry.Eligibility = "stale_health"
			}
		case !slices.Contains(pool.members, key):
			entry.Eligibility = "higher_tier_preferred"
		default:
			entry.Eligibility = "eligible"
		}
		if !isCurrent && pool.active != nil {
			entry.HigherTier = pool.tier != nil && allowed && tier < pool.tier[*pool.active]
			if !entry.HigherTier {
				pass := entry.Score.Scored && (out.RequiredScore == nil || entry.Score.Value >= *out.RequiredScore)
				entry.MarginPass = &pass
				if !recovery {
					fresh := ExplainScore(samples[key], entry.Score.Weight, now, settings.FreshSample, config.RateCapMbps)
					freshPass := fresh.Scored && (out.RequiredScore == nil || fresh.Value >= *out.RequiredScore)
					entry.FreshScore, entry.FreshMarginPass = &fresh, &freshPass
				}
			}
		}
		if recovery && len(pool.unresolved) == 0 && slices.Contains(available, key) {
			value := ExplainScore(samples[key], entry.Score.Weight, now, time.Duration(math.MaxInt64), config.RateCapMbps)
			entry.RecoveryScore = &value
		}
		out.Candidates = append(out.Candidates, entry)
	}
	slices.SortFunc(out.Candidates, func(a, b CandidateDetails) int { return compareKeys(a.Key, b.Key) })
	return out
}
