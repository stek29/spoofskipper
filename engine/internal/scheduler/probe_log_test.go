// SPDX-License-Identifier: GPL-3.0-or-later

package scheduler

import (
	"context"
	"testing"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/measure"
	"github.com/stek29/spoofskipper/engine/internal/settings"
)

func TestProbeFailureSummaryAndRecovery(t *testing.T) {
	cfg := settings.Defaults()
	cfg.UplinkURLs = nil
	s, keys := start(t, &fakeCore{}, &fakeClient{}, cfg, proxy("a"), proxy("b"))
	var events []string
	var counts []uint64
	s.log = func(event string, fields map[string]any) {
		if event != "probe_sample" {
			events = append(events, event)
			counts = append(counts, fields["failures_since_report"].(uint64))
		}
	}
	now := time.Now()
	failure := measure.Result{Probe: measure.Gate}
	for i := range 12 {
		s.acceptOrHold(keys["a"], failure, now.Add(time.Duration(i)*30*time.Second))
	}
	if len(events) != 2 || events[0] != "probe_failed" || counts[0] != 1 || counts[1] != 10 {
		t.Fatalf("persistent failures were not summarized: %v %v", events, counts)
	}
	if s.samples[keys["a"]].Failures != 12 {
		t.Fatal("log suppression changed measurement state")
	}
	s.acceptOrHold(keys["a"], measure.Result{Probe: measure.Gate, OK: true}, now.Add(6*time.Minute))
	if len(events) != 3 || events[2] != "probe_recovered" || counts[2] != 1 {
		t.Fatalf("missing recovery or pending failure count: %v %v", events, counts)
	}
	s.acceptOrHold(keys["a"], measure.Result{Probe: measure.Gate, OK: true}, now.Add(7*time.Minute))
	if len(events) != 3 {
		t.Fatal("repeated successful probes logged recovery")
	}
	// Each candidate/probe has its own limit; a new failure after recovery is immediate.
	s.acceptOrHold(keys["a"], failure, now.Add(8*time.Minute))
	s.acceptOrHold(keys["b"], failure, now.Add(8*time.Minute))
	s.acceptOrHold(keys["a"], measure.Result{Probe: measure.Throttle}, now.Add(8*time.Minute))
	if len(events) != 6 || counts[3] != 1 || counts[4] != 1 || counts[5] != 1 {
		t.Fatalf("independent failures were suppressed: %v %v", events, counts)
	}
	// Reconfiguration releases log state for the old candidate set.
	if err := s.Configure(context.Background(), nil, nil, nil, nil, settings.Settings{}); err != nil {
		t.Fatal(err)
	}
	if len(s.probeLogs) != 0 {
		t.Fatal("log state retained across reconfiguration")
	}
}
