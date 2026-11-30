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
	recent := sample.Scored(now, maxAge)
	if len(recent) == 0 {
		return 0, false
	}
	recent = recent[max(0, len(recent)-3):]
	rates, latencies := make([]float64, len(recent)), make([]float64, len(recent))
	for i, entry := range recent {
		rates[i], latencies[i] = entry.Mbps, entry.LatencyMS
	}
	return weight * math.Pow(min(median(rates), capMbps)/10, .6) * math.Pow(200/max(median(latencies), 20), .4), true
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
