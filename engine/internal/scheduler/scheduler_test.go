// SPDX-License-Identifier: GPL-3.0-or-later

package scheduler

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/measure"
	"github.com/stek29/spoofskipper/engine/internal/policy"
	"github.com/stek29/spoofskipper/engine/internal/render"
	"github.com/stek29/spoofskipper/engine/internal/settings"
)

type fakeCore struct {
	selections map[string]string
	onSelect   func(string, string)
}

func (c *fakeCore) Selections() map[string]string { return c.selections }
func (c *fakeCore) Select(selector, tag string) error {
	if c.onSelect != nil {
		c.onSelect(selector, tag)
	}
	c.selections[selector] = tag
	return nil
}

type fakeClient struct {
	run    func(context.Context, string, measure.Kind, int) measure.Result
	uplink func(context.Context) bool
	closed bool
}

func (c *fakeClient) Run(ctx context.Context, tag string, kind measure.Kind, endpoint int) measure.Result {
	return c.run(ctx, tag, kind, endpoint)
}
func (c *fakeClient) UplinkUp(ctx context.Context) bool { return c.uplink(ctx) }
func (c *fakeClient) Close()                            { c.closed = true }

func proxy(tag string) map[string]any {
	return map[string]any{"type": "trojan", "tag": tag, "server": "fixture.example.test"}
}

func groupEntry(tag string, members ...any) map[string]any {
	return map[string]any{"type": "selector", "tag": tag, "outbounds": members}
}

func start(t *testing.T, core Core, client *fakeClient, cfg settings.Settings, entries ...map[string]any) (*Scheduler, map[string]policy.Key) {
	t.Helper()
	return startAt(t, "", core, client, cfg, entries...)
}

func startAt(t *testing.T, statePath string, core Core, client *fakeClient, cfg settings.Settings, entries ...map[string]any) (*Scheduler, map[string]policy.Key) {
	t.Helper()
	var outbounds []any
	var candidates []policy.Candidate
	keys := map[string]policy.Key{}
	for _, entry := range entries {
		outbounds = append(outbounds, entry)
		if group(entry) {
			continue
		}
		candidate, err := policy.NewCandidate(entry, "fixture", 1)
		if err != nil {
			t.Fatal(err)
		}
		candidates = append(candidates, candidate)
		keys[candidate.Key.Tag] = candidate.Key
	}
	s := New(statePath, nil)
	t.Cleanup(s.Close)
	cfg.ProbesEnabled = true
	if err := s.Configure(context.Background(), core, client, render.Config{"outbounds": outbounds}, candidates, cfg); err != nil {
		t.Fatal(err)
	}
	return s, keys
}

type attempt struct {
	tag      string
	kind     measure.Kind
	endpoint int
}

func await[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case value := <-ch:
		return value
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not report progress")
		var zero T
		return zero
	}
}

func TestWorkerBoundsAndInvalidation(t *testing.T) {
	began := make(chan attempt, 10)
	var active atomic.Int32
	client := &fakeClient{run: func(ctx context.Context, tag string, kind measure.Kind, endpoint int) measure.Result {
		active.Add(1)
		defer active.Add(-1)
		began <- attempt{tag, kind, endpoint}
		<-ctx.Done()
		return measure.Result{}
	}}
	cfg := settings.Defaults()
	cfg.UplinkURLs = nil
	s, keys := start(t, &fakeCore{}, client, cfg, proxy("a"), proxy("b"), proxy("c"), proxy("d"), proxy("e"), proxy("f"), proxy("g"))
	now := time.Now()
	for _, tag := range []string{"f", "g"} {
		s.samples[keys[tag]].ReachableAt = now
		s.samples[keys[tag]].Last[measure.Gate] = now
	}
	s.Tick(now)
	gates, bodies := 0, 0
	for range 5 {
		switch call := await(t, began); call.kind {
		case measure.Gate:
			gates++
		case measure.Throttle:
			bodies++
		default:
			t.Fatal("unexpected measurement")
		}
	}
	s.Tick(now.Add(time.Second))
	if gates != 4 || bodies != 1 || s.Snapshot(now).Inflight != 5 {
		t.Fatal("expected four gates and one body probe")
	}
	s.Invalidate()
	if active.Load() != 0 || !client.closed || s.Snapshot(now).Inflight != 0 {
		t.Fatal("invalidation returned with active workers")
	}
	for key, sample := range s.samples {
		if !sample.Last[measure.Throttle].IsZero() ||
			(key.Tag != "f" && key.Tag != "g" && !sample.Last[measure.Gate].IsZero()) {
			t.Fatal("cancelled attempts were not rearmed")
		}
	}
}

func TestUplinkFailureDoesNotFailCandidates(t *testing.T) {
	began := make(chan attempt, 10)
	uplink := make(chan bool, 1)
	uplinkBegan := make(chan struct{}, 2)
	client := &fakeClient{
		run: func(_ context.Context, tag string, kind measure.Kind, endpoint int) measure.Result {
			began <- attempt{tag, kind, endpoint}
			return measure.Result{Error: "synthetic-private-diagnostic"}
		},
		uplink: func(ctx context.Context) bool {
			uplinkBegan <- struct{}{}
			select {
			case up := <-uplink:
				return up
			case <-ctx.Done():
				return false
			}
		},
	}
	s, keys := start(t, &fakeCore{}, client, settings.Defaults(), proxy("a"))
	now := time.Now()
	s.Tick(now)
	await(t, began)
	key := keys["a"]
	job := s.jobs[key]
	job.done = ready(await(t, job.done))
	s.jobs[key] = job
	s.Tick(now)
	await(t, uplinkBegan)
	if len(s.held) != 1 || s.samples[key].Failures != 0 {
		t.Fatal("unverified failure was applied")
	}
	uplink <- false
	s.uplink.done = ready(await(t, s.uplink.done))
	s.Tick(now)
	if !s.Snapshot(now).UplinkDown || s.samples[key].Failures != 0 || len(s.held) != 0 || len(s.jobs) != 0 {
		t.Fatal("uplink outage became a failed candidate or probing continued")
	}
	s.Tick(now.Add(settings.UplinkRetry))
	await(t, uplinkBegan)
	uplink <- true
	s.uplink.done = ready(await(t, s.uplink.done))
	s.Tick(now.Add(settings.UplinkRetry))
	if s.Snapshot(now).UplinkDown || len(s.jobs) != 0 {
		t.Fatal("uplink recovery replayed probes before cadence")
	}
}

func ready[T any](value T) <-chan T {
	ch := make(chan T, 1)
	ch <- value
	return ch
}

func TestPolicyQuiescesBeforeSwitchAndRevocation(t *testing.T) {
	began := make(chan attempt, 10)
	var active atomic.Int32
	client := &fakeClient{run: func(ctx context.Context, tag string, kind measure.Kind, endpoint int) measure.Result {
		active.Add(1)
		defer active.Add(-1)
		began <- attempt{tag, kind, endpoint}
		<-ctx.Done()
		return measure.Result{}
	}}
	now := time.Now()
	core := &fakeCore{selections: map[string]string{"choice": "a"}}
	switches := 0
	core.onSelect = func(selector, target string) {
		if active.Load() != 0 || selector != "choice" || target != "b" {
			t.Error("selector changed before probes drained or chose wrong target")
		}
		switches++
	}
	cfg := settings.Defaults()
	cfg.ProbesEnabled = true
	cfg.UplinkURLs = nil
	cfg.ManagedSelectors = []string{"choice"}
	derived := proxy("derived")
	derived["detour"] = "choice"
	s, keys := start(t, core, client, cfg, proxy("a"), proxy("b"), derived, groupEntry("choice", "a", "b"))
	s.Tick(now)
	for range 3 {
		await(t, began)
	}
	a, b, d := keys["a"], keys["b"], keys["derived"]
	s.samples[a].Health, s.samples[a].FailedAt = policy.Failed, now
	for _, key := range []policy.Key{b, d} {
		s.samples[key].Record(measure.Result{Probe: measure.Throttle, OK: true, Bytes: measure.ThresholdBytes}, now, 2)
	}
	firstPath := s.paths[d]
	s.Tick(now)
	if switches != 1 || s.paths[d] == firstPath || s.samples[d].Health != policy.Unknown {
		t.Fatal("switch did not invalidate the dependent path")
	}
	revoked := cfg
	revoked.ManagedSelectors = nil
	s.Restrict(revoked)
	s.Restrict(cfg)
	if s.Snapshot(now).Selectors[0].Managed {
		t.Fatal("unvalidated settings granted selector ownership")
	}
	s.Restrict(settings.Defaults())
	if !client.closed || active.Load() != 0 || s.Snapshot(now).Enabled {
		t.Fatal("probe revocation did not stop the runtime")
	}
}
