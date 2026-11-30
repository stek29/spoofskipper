// SPDX-License-Identifier: GPL-3.0-or-later

package manager

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/subs"
)

func TestServicePreservesHeadersAndRejectsRedirectLeak(t *testing.T) {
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
	write(filepath.Join(configDir, "sing.jsonnet"), []byte(`{outbounds: [{type:'direct',tag:'direct'}] + std.extVar('subscription_outbounds').outbounds}`))
	write(filepath.Join(configDir, "local-manager.json"), []byte(`{"bootstrap_backoff_seconds":0.01,"bootstrap_backoff_max_seconds":0.02}`))
	spec, _ := json.Marshal(map[string]any{"subscriptions": []any{map[string]any{"prefix": "test", "url": provider.URL, "headers": map[string]string{"X-Hwid": "synthetic-hwid", "X-Custom": "synthetic-custom"}}}})
	write(filepath.Join(configDir, subs.SpecsFile), spec)
	var mu sync.Mutex
	var logs strings.Builder
	s, err := New(Options{ConfigDir: configDir, StateDir: stateDir, Log: func(event string, fields map[string]any) {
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
	for _, secret := range []string{"synthetic-hwid", "synthetic-custom", provider.URL, other.URL} {
		if strings.Contains(logs.String(), secret) {
			t.Error("private fetch data appeared in logs")
		}
	}
}
