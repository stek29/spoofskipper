// SPDX-License-Identifier: GPL-3.0-or-later

package scheduler

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/measure"
	"github.com/stek29/spoofskipper/engine/internal/policy"
	"github.com/stek29/spoofskipper/engine/internal/settings"
)

func rebenchFixture(t *testing.T, statePath string, client *fakeClient) (*Scheduler, map[string]policy.Key, *fakeCore) {
	t.Helper()
	core := &fakeCore{selections: map[string]string{"choice": "a"}}
	cfg := settings.Defaults()
	cfg.UplinkURLs = nil
	cfg.ManagedSelectors = []string{"choice"}
	s, keys := startAt(t, statePath, core, client, cfg, proxy("a"), proxy("b"), proxy("c"), groupEntry("choice", "a", "b"))
	c := s.candidates[keys["c"]]
	c.Provider = "other"
	s.candidates[keys["c"]] = c
	return s, keys, core
}

func measured(s *Scheduler, keys map[string]policy.Key, now time.Time) {
	for _, key := range keys {
		s.samples[key].Record(measure.Result{Probe: measure.Throttle, OK: true, Bytes: measure.ThresholdBytes}, now, 2)
		s.samples[key].Last[measure.Gate] = now
	}
}

func TestRebenchScopeAndKeepsSelection(t *testing.T) {
	client := &fakeClient{run: func(ctx context.Context, _ string, _ measure.Kind, _ int) measure.Result {
		<-ctx.Done()
		return measure.Result{}
	}}
	s, keys, core := rebenchFixture(t, "", client)
	now := time.Now()
	measured(s, keys, now)
	reset := func(tags ...string) map[string]bool {
		out := map[string]bool{}
		for tag, key := range keys {
			out[tag] = s.samples[key].Health == policy.Unknown
		}
		for _, tag := range tags {
			if !out[tag] {
				t.Fatalf("%s was not invalidated", tag)
			}
		}
		return out
	}
	for _, scope := range [][2]string{{"missing", ""}, {"", "missing"}, {"", "a"}} {
		if _, err := s.Rebench(scope[0], scope[1]); !errors.As(err, new(ScopeError)) {
			t.Fatalf("scope %v: expected ScopeError, got %v", scope, err)
		}
	}
	if got := reset(); got["a"] || got["b"] || got["c"] {
		t.Fatal("rejected scopes changed samples")
	}
	if n, err := s.Rebench("other", ""); err != nil || n != 1 {
		t.Fatalf("provider scope: %d, %v", n, err)
	}
	if got := reset("c"); got["a"] || got["b"] {
		t.Fatal("provider scope leaked")
	}
	measured(s, keys, now)
	if n, err := s.Rebench("", "choice"); err != nil || n != 2 {
		t.Fatalf("selector scope: %d, %v", n, err)
	}
	if got := reset("a", "b"); got["c"] && s.samples[keys["c"]].Health == policy.Unknown {
		t.Fatal("selector scope leaked")
	}
	measured(s, keys, now)
	if n, err := s.Rebench("fixture", "choice"); err != nil || n != 2 {
		t.Fatalf("combined scope: %d, %v", n, err)
	}
	measured(s, keys, now)
	if n, err := s.Rebench("", ""); err != nil || n != 3 {
		t.Fatalf("all: %d, %v", n, err)
	}
	reset("a", "b", "c")
	if core.selections["choice"] != "a" {
		t.Fatal("rebench changed the selection")
	}
	s.Tick(now)
	if core.selections["choice"] != "a" {
		t.Fatal("selection moved before new probes completed")
	}
	if snap := s.Snapshot(now); snap.Inflight == 0 || snap.Inflight > s.cfg.ProbeWorkers {
		t.Fatalf("expected bounded re-probing, got %d in flight", snap.Inflight)
	}
}

func TestRebenchCancelsRunningProbesAndPersists(t *testing.T) {
	began := make(chan attempt, 10)
	client := &fakeClient{run: func(ctx context.Context, tag string, kind measure.Kind, endpoint int) measure.Result {
		began <- attempt{tag, kind, endpoint}
		<-ctx.Done()
		return measure.Result{}
	}}
	path := filepath.Join(t.TempDir(), "measurements.json")
	s, keys, _ := rebenchFixture(t, path, client)
	now := time.Now()
	s.Tick(now)
	await(t, began)
	if len(s.jobs) == 0 {
		t.Fatal("no probe running")
	}
	s.checkpoint(now, true)
	if _, err := s.Rebench("", ""); err != nil {
		t.Fatal(err)
	}
	for key, j := range s.jobs {
		if j.path != "" {
			t.Fatalf("%s probe result would still be accepted", key.Tag)
		}
	}
	s.Tick(now.Add(time.Second)) // collects the cancelled results and discards them
	for _, key := range keys {
		if s.samples[key].Health != policy.Unknown || len(s.samples[key].Successes) != 0 {
			t.Fatal("discarded probe recorded a sample")
		}
	}
	// A fresh process must not see the pre-rebench samples.
	measured(s, keys, now)
	s.checkpoint(now.Add(time.Minute), true)
	if _, err := s.Rebench("", ""); err != nil {
		t.Fatal(err)
	}
	store, err := policy.OpenStore(path, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range keys {
		if sample := store.Restore(key, s.paths[key]); sample != nil && (sample.Health != policy.Unknown || len(sample.Successes) != 0) {
			t.Fatalf("%s: checkpoint resurrected invalidated samples", key.Tag)
		}
	}
}
