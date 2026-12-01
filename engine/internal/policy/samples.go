// SPDX-License-Identifier: GPL-3.0-or-later

package policy

import (
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/measure"
)

const DefaultFailuresToFail = 2

type Health string

const (
	Unknown Health = "unknown"
	Healthy Health = "healthy"
	Failed  Health = "failed"
)

type ThroughputSample struct {
	At              time.Time
	Mbps, LatencyMS float64
}

type Sample struct {
	Latency                                       *float64
	Health                                        Health
	HealthyAt, ThresholdAt, FailedAt, ReachableAt time.Time
	Failures                                      int
	FailedProbe, Confirm                          measure.Kind
	Successes                                     []ThroughputSample
	Last                                          map[measure.Kind]time.Time
	Outcomes                                      map[measure.Kind]string
}

func NewSample() *Sample {
	return &Sample{Health: Unknown, Last: map[measure.Kind]time.Time{}, Outcomes: map[measure.Kind]string{}}
}

func (s *Sample) LatencyOrInf() float64 {
	if s == nil || s.Latency == nil {
		return math.Inf(1)
	}
	return *s.Latency
}

func (s *Sample) ThroughputAt() time.Time {
	if s == nil || len(s.Successes) == 0 {
		return time.Time{}
	}
	return s.Successes[len(s.Successes)-1].At
}

func fresh(at, now time.Time, maxAge time.Duration) bool {
	return !at.IsZero() && !at.After(now) && now.Sub(at) <= maxAge
}

func (s *Sample) IsHealthy(now time.Time, maxAge time.Duration) bool {
	return s != nil && s.Health == Healthy && fresh(s.HealthyAt, now, maxAge)
}

func (s *Sample) Scored(now time.Time, maxAge time.Duration) []ThroughputSample {
	if s == nil || s.Health != Healthy {
		return nil
	}
	var recent []ThroughputSample
	for _, entry := range s.Successes {
		if fresh(entry.At, now, maxAge) {
			recent = append(recent, entry)
		}
	}
	return recent
}

func (s *Sample) Record(result measure.Result, now time.Time, failuresToFail int) {
	probe := result.Probe
	if failuresToFail <= 0 {
		failuresToFail = DefaultFailuresToFail
	}
	if s.Health == "" {
		s.Health = Unknown
	}
	if s.Outcomes == nil {
		s.Outcomes = map[measure.Kind]string{}
	}
	primary := result.Endpoint == 0
	if primary && result.LatencyMS != nil {
		latency := *result.LatencyMS
		if finiteNonnegative(latency) {
			s.Latency = &latency
		}
	}
	if s.Confirm == probe {
		s.Confirm = ""
	}
	if !result.OK {
		s.Outcomes[probe] = "failed"
		s.Failures++
		s.FailedProbe = probe
		if s.Failures < failuresToFail {
			s.Confirm = probe
		} else if s.Health != Failed {
			s.Health, s.FailedAt = Failed, now
		}
		return
	}
	if probe == measure.Gate {
		s.Outcomes[probe] = "ok"
		s.ReachableAt = now
		if s.FailedProbe == measure.Gate && s.Health != Failed {
			s.Failures = 0
		}
		if s.Health == Healthy {
			s.HealthyAt = now
		}
		return
	}
	if !result.PassedThreshold() {
		s.Outcomes[probe] = "too slow, below threshold"
		return
	}
	s.Failures, s.Health, s.HealthyAt, s.ThresholdAt = 0, Healthy, now, now
	s.Confirm = ""
	switch {
	case probe == measure.Throttle:
		s.Outcomes[probe] = "passed"
	case result.Mbps != nil && finiteNonnegative(*result.Mbps):
		s.Outcomes[probe] = fmt.Sprintf("%.1f Mbps", *result.Mbps)
	default:
		s.Outcomes[probe] = "no rate: too slow to measure"
	}
	if !primary {
		s.Outcomes[probe] += " (fallback endpoint, not scored)"
	}
	if primary && probe == measure.Throughput && result.Mbps != nil && finiteNonnegative(*result.Mbps) && s.Latency != nil {
		s.Successes = append(s.Successes, ThroughputSample{now, *result.Mbps, *s.Latency})
		if len(s.Successes) > 3 {
			s.Successes = slices.Clone(s.Successes[len(s.Successes)-3:])
		}
	}
}

func Score(sample *Sample, weight float64, now time.Time, maxAge time.Duration, capMbps float64) (float64, bool) {
	details := ExplainScore(sample, weight, now, maxAge, capMbps)
	return details.Value, details.Scored
}

type ScoreDetails struct {
	Value           float64       `json:"value"`
	Scored          bool          `json:"scored"`
	Weight          float64       `json:"weight"`
	WindowSeconds   float64       `json:"window_seconds"`
	CapMbps         float64       `json:"cap_mbps"`
	MedianMbps      float64       `json:"median_mbps"`
	MedianLatencyMS float64       `json:"median_latency_ms"`
	RateFactor      float64       `json:"rate_factor"`
	LatencyFactor   float64       `json:"latency_factor"`
	Samples         []ScoreSample `json:"samples"`
}

type ScoreSample struct {
	At        time.Time `json:"at"`
	Mbps      float64   `json:"mbps"`
	LatencyMS float64   `json:"latency_ms"`
	InWindow  bool      `json:"in_window"`
	Counted   bool      `json:"counted"`
}

// ExplainScore is the calculation used by policy and its observational status.
func ExplainScore(sample *Sample, weight float64, now time.Time, maxAge time.Duration, capMbps float64) ScoreDetails {
	out := ScoreDetails{Weight: weight, WindowSeconds: maxAge.Seconds(), CapMbps: capMbps, Samples: []ScoreSample{}}
	recent := sample.Scored(now, maxAge)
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

func median(values []float64) float64 {
	slices.Sort(values)
	middle := len(values) / 2
	if len(values)%2 == 0 {
		return values[middle-1]/2 + values[middle]/2
	}
	return values[middle]
}

func finiteNonnegative(value float64) bool {
	return value >= 0 && !math.IsInf(value, 0)
}
