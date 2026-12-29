// SPDX-License-Identifier: GPL-3.0-or-later

package manager

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/subs"
)

func TestProviderStatusActivationFailureAndSupersession(t *testing.T) {
	var mode atomic.Int32
	started := make(chan struct{})
	var once sync.Once
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 1:
			w.Header().Set("profile-title", "second")
		case 2:
			http.Error(w, "private-token", http.StatusForbidden)
			return
		case 3:
			once.Do(func() { close(started) })
			<-r.Context().Done()
			return
		default:
			w.Header().Set("profile-title", "first")
		}
		w.Header().Set("subscription-userinfo", "upload=1;download=2;total=10")
		w.Header().Set("announce", "private-hwid")
		fmt.Fprint(w, "vless://00000000-0000-4000-8000-000000000001@127.0.0.1:12345#fixture")
	}))
	t.Cleanup(provider.Close)
	fastBootstrapBackoff(t, 0.01, 0.02)
	source := func(invalid bool) string {
		// The running core's default outbound carries later refreshes.
		outbound := "[{type:'direct',tag:'direct'}] + subscriptions.outbounds"
		if invalid {
			outbound = "[{type:'unknown-protocol',tag:'invalid'}]"
		}
		return fmt.Sprintf(`{schema_version:1,runtime:{egress:{mode:'system',dns_server:'192.0.2.53:53'}},providers:{subscriptions:[{prefix:'provider',url:%q,headers:{'X-Hwid':'private-hwid'}}]},sing_box(subscriptions)::{outbounds:%s}}`, provider.URL+"?token=private-token", outbound)
	}
	s, write := startServiceFixture(t, directRevision("initial"), nil)
	waitService(t, s, func(status Status) bool { return status.Running && !status.Refreshing })
	write(source(false))
	if err := s.Request("refresh"); err != nil {
		t.Fatal(err)
	}
	waitService(t, s, func(status Status) bool {
		return status.Running && !status.Refreshing && len(status.Providers) == 1 && status.Providers[0].Metadata != nil
	})
	initial := s.Status().(Status).Providers[0]
	if initial.Metadata.ProfileTitle != "first" || initial.Metadata.Announcement != "" || initial.LastActivation == nil || initial.LastSuccess == nil || initial.OutboundCount == nil || *initial.OutboundCount != 1 {
		t.Fatalf("initial status incomplete: %+v", initial)
	}
	persisted, err := subs.ReadSnapshot(s.options.StateDir, "provider")
	if err != nil || persisted.Metadata.ProfileTitle != "first" || persisted.ActivatedAt == 0 {
		t.Fatal("active metadata not persisted", err)
	}
	mode.Store(1)
	write(source(true))
	if err := s.Request("refresh"); err != nil {
		t.Fatal(err)
	}
	waitService(t, s, func(status Status) bool { return !status.Refreshing && status.LastEvent == "refresh_failed" })
	failed := s.Status().(Status).Providers[0]
	if failed.Metadata.ProfileTitle != "first" || !reflect.DeepEqual(failed.SnapshotFetchedAt, initial.SnapshotFetchedAt) || !reflect.DeepEqual(failed.LastActivation, initial.LastActivation) || !failed.LastSuccess.After(*initial.LastSuccess) || !failed.Stale || failed.Error != "activation" {
		t.Fatalf("failed activation changed active view: %+v", failed)
	}
	if initial.State != "active" || initial.Stale {
		t.Fatal("published status was mutated")
	}
	mode.Store(2)
	write(source(false))
	if err := s.Request("refresh"); err != nil {
		t.Fatal(err)
	}
	waitService(t, s, func(status Status) bool {
		return !status.Refreshing && len(status.Providers) == 1 && status.Providers[0].Error == "http_status"
	})
	retained := s.Status().(Status).Providers[0]
	if retained.Metadata.ProfileTitle != "first" || !retained.Stale || retained.NextAttempt == nil || !reflect.DeepEqual(retained.LastActivation, initial.LastActivation) {
		t.Fatalf("fetch failure discarded last good: %+v", retained)
	}
	raw, _ := json.Marshal(s.Status())
	for _, secret := range []string{"private-token", "private-hwid", provider.URL} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("status exposed request identity")
		}
	}
	mode.Store(3)
	if err := s.Request("refresh"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("fetch did not begin")
	}
	waitService(t, s, func(status Status) bool { return status.Refreshing && status.Providers[0].State == "fetching" })
	write(directRevision("replacement"))
	if err := s.Request("reload"); err != nil {
		t.Fatal(err)
	}
	waitService(t, s, func(status Status) bool { return status.Running && !status.Refreshing && len(status.Providers) == 0 })
	for i := 0; i < 10; i++ {
		if len(s.Status().(Status).Providers) != 0 {
			t.Fatal("superseded worker restored removed provider")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestProviderStatusCachedStartupAndBackoff(t *testing.T) {
	now := time.Now().UTC()
	spec := subs.Spec{Prefix: "a", Raw: map[string]any{"url": "https://invalid.example/sub"}}
	config := subs.Config{Subscriptions: []subs.Spec{spec}}
	snapshot := &subs.Snapshot{Provider: "a", FetchedAt: float64(now.Add(-time.Hour).Unix()), Metadata: &subs.Metadata{ProfileTitle: "cached"}, Output: subs.Output{Outbounds: []map[string]any{{"type": "direct", "tag": "a"}}}}
	tracker := &providerTracker{}
	tracker.configure(config)
	tracker.progress(providerProgress{loaded: []subs.ProviderStatus{subs.SnapshotStatus(spec, snapshot)}})
	row := tracker.snapshot(now)[0]
	if row.Metadata != nil || row.OutboundCount != nil || !row.Cached || !row.Stale || row.LastActivation != nil {
		t.Fatalf("cached startup claimed activation: %+v", row)
	}
	providers, err := subs.NewProvidersFromConfig(config, t.TempDir(), 7200, subs.Fetcher{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	providers.Snapshots = map[string]*subs.Snapshot{"a": snapshot}
	p := &prepared{providers: providers, snapshots: map[string]*subs.Snapshot{"a": snapshot}}
	tracker.activate(p, now)
	if p.snapshots["a"] == snapshot || snapshot.ActivatedAt != 0 {
		t.Fatal("activation mutated baseline")
	}
	row = tracker.snapshot(now)[0]
	if row.Metadata == nil || row.Metadata.ProfileTitle != "cached" || row.LastActivation == nil || !row.Cached {
		t.Fatal("cached activation missing")
	}
	tracker.configure(subs.Config{Subscriptions: []subs.Spec{{Prefix: "a", Raw: map[string]any{"url": "https://different.example/sub"}}}})
	if tracker.snapshot(now)[0].Metadata != nil {
		t.Fatal("changed provider identity retained metadata")
	}
	p.snapshots = nil
	next := now.Add(time.Second)
	tracker.finish(p, map[string]time.Time{"a": now}, next, now, "activation", true)
	if !tracker.snapshot(now)[0].NextAttempt.Equal(next) {
		t.Fatal("missing bootstrap provider ignored backoff schedule")
	}
}

func TestProviderStatusCachedReloadErrorRecovery(t *testing.T) {
	for _, category := range []string{
		"activation", "persistence", "superseded",
		"fetch", "http_status", "hwid_rejected", "timeout", "body_too_large", "empty", "invalid_subscription", "canceled",
	} {
		t.Run(category, func(t *testing.T) {
			lifecycleError := category == "activation" || category == "persistence" || category == "superseded"
			now := time.Now().UTC()
			spec := subs.Spec{Prefix: "a"}
			config := subs.Config{Subscriptions: []subs.Spec{spec}}
			snapshot := &subs.Snapshot{Provider: "a", FetchedAt: float64(now.Add(-time.Hour).Unix()), Metadata: &subs.Metadata{ProfileTitle: "last good"}, Output: subs.Output{Outbounds: []map[string]any{{"type": "direct", "tag": "a"}}}}
			providers, err := subs.NewProvidersFromConfig(config, t.TempDir(), 7200, subs.Fetcher{}, nil)
			if err != nil {
				t.Fatal(err)
			}
			providers.Snapshots = map[string]*subs.Snapshot{"a": snapshot}
			prepared := &prepared{providers: providers, snapshots: providers.Snapshots}
			tracker := &providerTracker{}
			tracker.configure(config)
			tracker.activate(prepared, now)
			providers.Snapshots = prepared.snapshots
			original := tracker.snapshot(now)[0]
			if lifecycleError {
				tracker.finish(prepared, nil, now.Add(time.Hour), now, category, false)
			} else {
				tracker.progress(providerProgress{observation: &subs.Observation{Prefix: "a", At: now, State: "error", Error: category}})
			}
			failed := tracker.snapshot(now)[0]
			if failed.Error != category || failed.State != "error" || !failed.Stale {
				t.Fatal("failure fixture not established")
			}

			// A cached reload has no fetch observation to clear an earlier failure.
			tracker.configure(config)
			tracker.progress(providerProgress{loaded: []subs.ProviderStatus{subs.SnapshotStatus(spec, providers.Snapshots["a"])}})
			tracker.activate(prepared, now.Add(time.Second))
			tracker.finish(prepared, nil, now.Add(time.Hour), now.Add(time.Second), "", false)
			recovered := tracker.snapshot(now.Add(time.Second))[0]
			if lifecycleError {
				if recovered.Error != "" || recovered.State != "active" || recovered.Stale {
					t.Fatalf("cached reload retained lifecycle failure: %+v", recovered)
				}
			} else if recovered.Error != category || recovered.State != "error" || !recovered.Stale {
				t.Fatalf("cached reload concealed unresolved fetch failure: %+v", recovered)
			}
			if !reflect.DeepEqual(recovered.LastActivation, original.LastActivation) || !reflect.DeepEqual(recovered.LastSuccess, original.LastSuccess) || !reflect.DeepEqual(recovered.Metadata, original.Metadata) {
				t.Fatal("cached reload rewrote snapshot metadata or history")
			}
			if failed.Error != category || failed.State != "error" || !failed.Stale {
				t.Fatal("recovery mutated previously published status")
			}
			if lifecycleError {
				tracker.finish(prepared, nil, now.Add(time.Hour), now.Add(time.Second), "persistence", false)
				failedAgain := tracker.snapshot(now.Add(time.Second))[0]
				if failedAgain.Error != "persistence" || failedAgain.State != "error" || !failedAgain.Stale {
					t.Fatal("new persistence failure was concealed")
				}
			}
		})
	}
}
