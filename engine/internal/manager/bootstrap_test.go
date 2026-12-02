// SPDX-License-Identifier: GPL-3.0-or-later

package manager

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/config"
	"github.com/stek29/spoofskipper/engine/internal/subs"
)

func writeTestProviders(t *testing.T, dir, base string, names ...string) {
	t.Helper()
	var specs []map[string]string
	for _, name := range names {
		specs = append(specs, map[string]string{"prefix": name, "url": base + "/" + name})
	}
	raw, err := json.Marshal(specs)
	if err != nil {
		t.Fatal(err)
	}
	data := `{schema_version:1, runtime:{egress:{mode:'system',dns_server:'192.0.2.53:53'}}, providers:{subscriptions:` + string(raw) + `},
		sing_box(subscriptions)::{outbounds:[{type:'direct',tag:'direct'}]}}`
	if err := os.WriteFile(filepath.Join(dir, "spoofskipper.jsonnet"), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestBootstrapRetriesMissingProviders(t *testing.T) {
	var ready atomic.Int32
	var calls [2]atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := 0
		if r.URL.Path == "/b" {
			i = 1
		}
		calls[i].Add(1)
		if int(ready.Load()) <= i {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Profile-Update-Interval", "1")
		fmt.Fprintf(w, "vless://00000000-0000-0000-0000-000000000001@127.0.0.1:12345#fixture%d", i)
	}))
	defer server.Close()
	configDir := t.TempDir()
	writeTestProviders(t, configDir, server.URL, "a", "b")
	generation, err := config.Load(t.Context(), configDir, "", false)
	if err != nil {
		t.Fatal(err)
	}
	p, err := subs.NewProvidersFromConfig(generation.Providers, t.TempDir(), generation.Settings.RefreshSeconds, subs.Fetcher{Client: server.Client()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	attempts := map[string]time.Time{}
	var pending map[string]*subs.Snapshot
	for n := 0; n <= 2; n++ {
		ready.Store(int32(n))
		pending, err = fetchSnapshots(t.Context(), p, attempts, true, false, pending)
		if err != nil || len(pending) != n {
			t.Fatalf("bootstrap retry %d returned %d snapshots, err=%v", n, len(pending), err)
		}
	}
	if calls[0].Load() != 2 || calls[1].Load() != 3 {
		t.Fatalf("unexpected fetch counts %d/%d", calls[0].Load(), calls[1].Load())
	}
	result := &prepared{providers: p, snapshots: pending}
	if err := result.commit(attempts); err != nil {
		t.Fatal(err)
	}
	if !result.next.Equal(attempts["a"].Add(time.Hour)) {
		t.Fatal("first advertised interval did not set next refresh")
	}
	for _, name := range []string{"a", "b"} {
		if snapshot, err := subs.ReadSnapshot(p.StateDir, name); err != nil || snapshot == nil {
			t.Fatalf("missing committed provider %s", name)
		}
	}
}

func TestReloadDiscardsCanceledFetchAttempts(t *testing.T) {
	first, retry := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch calls.Add(1) {
		case 1:
			close(first)
			<-r.Context().Done()
		case 2:
			close(retry)
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	configDir, stateDir := t.TempDir(), t.TempDir()
	writeTestProviders(t, configDir, server.URL, "a")
	snapshot := &subs.Snapshot{Provider: "a", Output: subs.Output{Outbounds: []map[string]any{{"tag": "cached", "type": "direct"}}}}
	if err := subs.WriteSnapshot(stateDir, snapshot); err != nil {
		t.Fatal(err)
	}
	// Long macOS test directory names exceed the Unix socket path limit.
	dir, err := os.MkdirTemp("", "ss-reload-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	s, err := New(Options{ConfigDir: configDir, StateDir: stateDir, Socket: filepath.Join(dir, "ctl")})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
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
			t.Error("manager failed to stop")
		}
	}()
	await := func(ch <-chan struct{}) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(5 * time.Second):
			t.Fatal("provider fetch timed out")
		}
	}
	await(first)
	if err := s.Request("reload"); err != nil {
		t.Fatal(err)
	}
	await(retry)
}
