// SPDX-License-Identifier: GPL-3.0-or-later

package manager

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/stek29/spoofskipper/engine/internal/settings"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/control"
	"github.com/stek29/spoofskipper/engine/internal/scheduler"
	"github.com/stek29/spoofskipper/engine/internal/subs"
)

func TestServicePreservesHeadersAndRejectsRedirectLeak(t *testing.T) {
	fastBootstrapBackoff(t, 0.01, 0.02)
	var received, leaked atomic.Int64
	var redirect atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked.Add(1) }))
	defer other.Close()
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Hwid") != "synthetic-hwid" || r.Header.Get("X-Custom") != "synthetic-custom" {
			t.Error("custom subscription headers lost")
		}
		received.Add(1)
		if redirect.Load() {
			http.Redirect(w, r, other.URL, http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("vless://00000000-0000-0000-0000-000000000001@127.0.0.1:12345#fixture"))
	}))
	defer provider.Close()
	root, err := os.MkdirTemp("", "ss-manager-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	configDir, stateDir := filepath.Join(root, "config"), filepath.Join(root, "state")
	for _, dir := range []string{configDir, stateDir} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(stateDir, "sing.json"), []byte(`{"outbounds":[{"type":"direct","tag":"direct"}]}`))
	write(filepath.Join(configDir, "staged.jsonnet"), []byte(`{
  schema_version: 1,
  runtime:{egress:{mode:'system',dns_server:'192.0.2.53:53'}},
  providers: import "specs.json",
  sing_box(subscriptions):: {outbounds: [{type:'direct',tag:'direct'}] + subscriptions.outbounds},
}`))
	spec, _ := json.Marshal(map[string]any{"subscriptions": []any{map[string]any{"prefix": "test", "url": provider.URL + "?token=synthetic-token", "headers": map[string]string{"X-Hwid": "synthetic-hwid", "X-Custom": "synthetic-custom"}}}})
	write(filepath.Join(configDir, "specs.json"), spec)
	var mu sync.Mutex
	var logs strings.Builder
	s, err := New(Options{ConfigDir: configDir, Config: "staged.jsonnet", StateDir: stateDir, Log: func(event string, fields map[string]any) {
		mu.Lock()
		defer mu.Unlock()
		raw, _ := json.Marshal(fields)
		logs.WriteString(event + string(raw))
	}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("manager did not stop")
		}
	}()
	waitFor := func(test func() bool) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if test() {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		mu.Lock()
		defer mu.Unlock()
		t.Fatalf("manager condition timed out; events: %s", logs.String())
	}
	waitFor(func() bool { _, err := os.Stat(subs.SnapshotPath(stateDir, "test")); return err == nil })
	if received.Load() != 1 {
		t.Fatal("unexpected initial fetch count")
	}
	redirect.Store(true)
	if err := s.Request("refresh"); err != nil {
		t.Fatal(err)
	}
	waitFor(func() bool { return received.Load() == 2 && !s.Status().(Status).Refreshing })
	if leaked.Load() != 0 {
		t.Fatal("cross-origin redirect reached a different origin")
	}
	if !s.Status().(Status).Running {
		t.Fatal("failed subscription refresh stopped routing")
	}
	mu.Lock()
	defer mu.Unlock()
	for _, secret := range []string{"synthetic-hwid", "synthetic-custom", "synthetic-token", provider.URL, other.URL} {
		if strings.Contains(logs.String(), secret) {
			t.Error("private fetch data appeared in logs")
		}
	}
}

func TestServiceRevokesBeforeFetchingAndGrantsAfterActivation(t *testing.T) {
	oldAddr := dashboardAddress(t)
	nextAddr := dashboardAddress(t)
	started := make(chan struct{})
	var first sync.Once
	release := make(chan struct{})
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		first.Do(func() { close(started) })
		select {
		case <-release:
			fmt.Fprint(w, "vless://00000000-0000-4000-8000-000000000001@127.0.0.1:12345#fixture")
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(provider.Close)
	s, write := startServiceFixture(t, fmt.Sprintf(`{
  schema_version:1,
  runtime:{dashboard_listen:%q,egress:{mode:'system',dns_server:'192.0.2.53:53'}},
  probes:{enabled:true,probe_urls:['https://127.0.0.1:1/probe'],uplink_urls:[]},
  selection:{managed_selectors:['main']},
  sing_box(subscriptions)::{outbounds:[
    {type:'direct',tag:'direct'},
    {type:'trojan',tag:'candidate',server:'127.0.0.1',server_port:1,password:'fixture'},
    {type:'selector',tag:'main',outbounds:['candidate']},
  ]},
}`, oldAddr), nil)
	waitService(t, s, func(status Status) bool {
		measurements, _ := status.Measurements.(scheduler.Snapshot)
		return status.Running && !status.Refreshing && measurements.Enabled &&
			len(measurements.Selectors) == 1 && measurements.Selectors[0].Managed
	})
	assertListening(t, oldAddr, true)

	write(fmt.Sprintf(`{
  schema_version:1,
  runtime:{dashboard_listen:%q,egress:{mode:'system',dns_server:'192.0.2.53:53'}},
  providers:{subscriptions:[{prefix:'next',url:%q}]},
  sing_box(subscriptions)::{outbounds:[{type:'unknown-protocol',tag:'changed'}]},
}`, nextAddr, provider.URL))
	if err := s.Request("refresh"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("provider fetch did not start")
	}
	assertListening(t, oldAddr, false)
	assertListening(t, nextAddr, false)
	waitService(t, s, func(status Status) bool {
		measurements, _ := status.Measurements.(scheduler.Snapshot)
		return status.Running && status.Refreshing && !measurements.Enabled
	})
	if _, err := control.Send(t.Context(), s.options.Socket, "status"); err != nil {
		t.Fatalf("local control socket unavailable after dashboard revocation: %v", err)
	}

	close(release)
	waitService(t, s, func(status Status) bool {
		return status.Running && !status.Refreshing && status.LastEvent == "refresh_failed"
	})
	assertListening(t, nextAddr, false)
	if snapshot, err := subs.ReadSnapshot(s.options.StateDir, "next"); err != nil || snapshot != nil {
		t.Fatalf("failed activation persisted a provider result: %v", err)
	}

	write(fmt.Sprintf(`{
  schema_version:1,
  runtime:{dashboard_listen:%q,egress:{mode:'system',dns_server:'192.0.2.53:53'}},
  sing_box(subscriptions)::{outbounds:[{type:'direct',tag:'direct'}]},
}`, nextAddr))
	if err := s.Request("reload"); err != nil {
		t.Fatal(err)
	}
	waitService(t, s, func(status Status) bool {
		return status.Running && !status.Refreshing && status.LastEvent == "refresh_completed"
	})
	assertListening(t, nextAddr, true)

	write(`{schema_version:2, sing_box(subscriptions):: {}}`)
	if err := s.Request("reload"); err != nil {
		t.Fatal(err)
	}
	waitService(t, s, func(status Status) bool {
		return status.Running && !status.Refreshing && status.LastEvent == "refresh_failed"
	})
	assertListening(t, nextAddr, false)
}

func TestServiceDiscardsChangedSourceDuringFetch(t *testing.T) {
	started := make(chan struct{})
	var first sync.Once
	release := make(chan struct{})
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		first.Do(func() { close(started) })
		select {
		case <-release:
			fmt.Fprint(w, "vless://00000000-0000-4000-8000-000000000001@127.0.0.1:12345#stale")
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(provider.Close)
	var activations atomic.Int32
	s, write := startServiceFixture(t, directRevision("first"), func(event string, _ map[string]any) {
		if event == "activation_succeeded" || event == "activation_hot_succeeded" {
			activations.Add(1)
		}
	})
	waitService(t, s, func(status Status) bool { return status.Running && !status.Refreshing })
	write(fmt.Sprintf(`{
  schema_version:1,
  runtime:{egress:{mode:'system',dns_server:'192.0.2.53:53'}},
  providers:{subscriptions:[{prefix:'superseded',url:%q}]},
  sing_box(subscriptions)::{outbounds:subscriptions.outbounds + [{type:'direct',tag:'stale-route'}]},
}`, provider.URL))
	if err := s.Request("refresh"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("provider fetch did not start")
	}
	write(directRevision("latest"))
	close(release)

	waitService(t, s, func(status Status) bool {
		return status.Running && !status.Refreshing && status.LastEvent == "refresh_completed" && activations.Load() >= 2
	})
	raw, err := os.ReadFile(filepath.Join(s.options.StateDir, "sing.json"))
	if err != nil || !strings.Contains(string(raw), `"tag":"latest"`) || activations.Load() != 2 {
		t.Fatalf("stale revision activated: activations=%d, state=%s, read error=%v", activations.Load(), raw, err)
	}
	if snapshot, err := subs.ReadSnapshot(s.options.StateDir, "superseded"); err != nil || snapshot != nil {
		t.Fatalf("discarded refresh persisted a provider result: %v", err)
	}
}

func directRevision(tag string) string {
	return fmt.Sprintf(`{schema_version:1,runtime:{egress:{mode:'system',dns_server:'192.0.2.53:53'}},sing_box(subscriptions)::{outbounds:[{type:'direct',tag:%q}]}}`, tag)
}

func startServiceFixture(t *testing.T, source string, log func(string, map[string]any)) (*Service, func(string)) {
	t.Helper()
	root, err := os.MkdirTemp("", "ss-v1-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	configDir := filepath.Join(root, "config")
	if err := os.Mkdir(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(source string) {
		t.Helper()
		path := filepath.Join(configDir, "staged")
		if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path, filepath.Join(configDir, "spoofskipper.jsonnet")); err != nil {
			t.Fatal(err)
		}
	}
	write(source)
	s, err := New(Options{ConfigDir: configDir, StateDir: filepath.Join(root, "state"), Socket: filepath.Join(root, "ctl"), Log: log})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("manager failed to stop")
		}
	})
	return s, write
}

func waitService(t *testing.T, s *Service, ready func(Status) bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if ready(s.Status().(Status)) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("manager condition timed out: %+v", s.Status())
}

func dashboardAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func assertListening(t *testing.T, addr string, want bool) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err == nil {
		conn.Close()
	}
	if (err == nil) != want {
		t.Fatalf("dashboard at %s: listening=%t, want %t", addr, err == nil, want)
	}
}

// fastBootstrapBackoff shortens the fixed bootstrap retry timing for tests.
func fastBootstrapBackoff(t *testing.T, backoff, limit float64) {
	t.Helper()
	t.Cleanup(settings.OverrideDefaults(func(s *settings.Settings) {
		s.BootstrapBackoffSeconds, s.BootstrapBackoffMaxSeconds = backoff, limit
	}))
}
