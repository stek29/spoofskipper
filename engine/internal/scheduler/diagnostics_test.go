// SPDX-License-Identifier: GPL-3.0-or-later

package scheduler

import (
	"encoding/json"
	"maps"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/measure"
	"github.com/stek29/spoofskipper/engine/internal/policy"
	"github.com/stek29/spoofskipper/engine/internal/settings"
)

func TestSnapshotSelectorDiagnosticsAreDetachedAndObservational(t *testing.T) {
	cfg := settings.Defaults()
	cfg.ManagedSelectors = []string{"managed", "empty"}
	cfg.SelectorProviderWeights["managed"] = map[string]float64{"fixture": 2}
	cfg.ProbeURLs = []string{"https://private-url.example.test/secret"}
	cfg.ProbeCABundle = "private-ca-path"
	cfg.DashboardListen = "private-listen"
	core := &fakeCore{selections: map[string]string{"managed": "a", "native": "detour", "detour": "upstream"}}
	a := proxy("a")
	a["detour"] = "native"
	s, keys := start(t, core, &fakeClient{}, cfg, a, proxy("b"), proxy("outside"), proxy("upstream"), groupEntry("managed", "a", "b"), groupEntry("empty", "outside"), groupEntry("native", "detour"), groupEntry("detour", "upstream"))
	now := time.Now()
	for _, tag := range []string{"a", "b"} {
		sample := s.samples[keys[tag]]
		sample.Health, sample.HealthyAt = policy.Healthy, now
		sample.Successes = []policy.ThroughputSample{{At: now.Add(-3 * time.Hour), Mbps: 20, LatencyMS: 50}}
	}
	delete(s.candidates, keys["outside"])
	s.order = slicesWithout(s.order, keys["outside"])
	s.policies["managed"] = policy.New()
	s.policies["managed"].Observe("managed", "a", now)
	s.recordDecision("managed", policy.Decision{Reason: "hold", Tests: []policy.Test{{Key: keys["b"], Probe: measure.Throughput}}, Since: now}, now)
	snapshot := s.Snapshot(now)
	var managed, empty SelectorStatus
	for _, selector := range snapshot.Selectors {
		if selector.Tag == "managed" {
			managed = selector
		}
		if selector.Tag == "empty" {
			empty = selector
		}
	}
	if managed.Choice != "a" || managed.Selected != "a" || len(managed.Candidates) != 2 || len(empty.Unmeasured) != 1 || empty.Selected != "" {
		t.Fatalf("wrong member diagnostics: %+v / %+v", managed, empty)
	}
	if managed.Candidates[0].Policy.Score.Scored || !managed.Candidates[1].Policy.Score.Scored || managed.Candidates[1].Policy.Score.Weight != 2 {
		t.Fatal("selector windows or weights missing")
	}
	edges := managed.Candidates[0].Via
	if len(edges) != 3 || edges[0].Kind != "detour" || edges[0].To != "native" || edges[0].Resolved != "upstream" || edges[1].Kind != "choice" {
		t.Fatalf("bad nested edges: %+v", edges)
	}
	if managed.Diagnostics.HoldRemainingSeconds != settings.Hold.Seconds() || managed.DecisionAt != now || len(managed.Candidates[1].Requested) != 1 {
		t.Fatal("missing decision observation")
	}
	if len(s.jobs) != 0 {
		t.Fatal("snapshot scheduled work")
	}
	encoded, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"private-url", "secret", "private-ca-path", "private-listen", "fixture.example.test"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("private configuration leaked: %s", secret)
		}
	}
	managed.Candidates[0].Last[measure.Gate] = now
	managed.Candidates[1].Policy.Score.Samples[0].Mbps = 999
	managed.Members[0] = "mutated"
	second := s.Snapshot(now)
	again, _ := json.Marshal(second)
	if string(encoded) != string(again) {
		t.Fatal("snapshot mutation reached scheduler state")
	}
	s.Invalidate()
	disabled := s.Snapshot(now.Add(time.Hour))
	if disabled.Enabled || disabled.InspectedAt != snapshot.InspectedAt {
		t.Fatal("disabled inspection incorrectly refreshed")
	}
}

func slicesWithout(keys []policy.Key, remove policy.Key) []policy.Key {
	var result []policy.Key
	for _, key := range keys {
		if key != remove {
			result = append(result, key)
		}
	}
	return result
}

func TestDecisionAgeAndRoutineDue(t *testing.T) {
	s := New("", nil)
	now := time.Unix(10000, 0)
	key := policy.Key{Tag: "a"}
	s.cfg = settings.Defaults()
	sample := policy.NewSample()
	sample.Health = policy.Healthy
	sample.Last[measure.Gate] = now.Add(-time.Minute)
	s.samples = map[policy.Key]*policy.Sample{key: sample}
	decision := policy.Decision{Reason: "challenger_test", Tests: []policy.Test{{Key: key, Probe: measure.Throughput}}, Since: now}
	s.recordDecision("choice", decision, now)
	s.recordDecision("choice", decision, now.Add(time.Minute))
	if s.decisions["choice"].at != now {
		t.Fatal("decision age advanced without a change")
	}
	decision.Since = now.Add(time.Minute)
	s.recordDecision("choice", decision, now.Add(time.Minute))
	if s.decisions["choice"].at != now.Add(time.Minute) {
		t.Fatal("new challenge did not reset decision age")
	}
	before := maps.Clone(sample.Last)
	due := s.routineDue(key, now, true, false, false)
	if due[measure.Gate] != now || due[measure.Throughput] != now || len(due) != 3 || !reflect.DeepEqual(sample.Last, before) {
		t.Fatal("wrong routine due projection")
	}
}
