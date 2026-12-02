// SPDX-License-Identifier: GPL-3.0-or-later

package manager

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/engine"
	"github.com/stek29/spoofskipper/engine/internal/render"
)

func TestFailedCoreFactoryStartReturnsNilCore(t *testing.T) {
	ctx := engine.RuntimeContext(t.Context(), false)
	native, err := render.Decode([]byte(`{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rule_set":[{"type":"remote","tag":"bad","format":"source","url":"file:///invalid"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := engine.PrepareConfig(ctx, native)
	if err != nil {
		t.Fatal(err)
	}
	f := coreFactory{ctx: ctx}
	if err := f.Check(ctx, prepared); err != nil {
		t.Fatalf("fixture failed check: %v", err)
	}
	core, err := f.Start(ctx, prepared, nil)
	if err == nil || core != nil {
		t.Fatalf("want nil core and startup error, got %T, %v", core, err)
	}
}

func TestServiceRecoversAfterBootstrapFailure(t *testing.T) {
	failed := make(chan struct{}, 1)
	source := `{schema_version:1,runtime:{egress:{mode:'system',dns_server:'192.0.2.53:53'}},sing_box(subscriptions)::{outbounds:[{type:'direct',tag:'direct'}],route:{rule_set:[{type:'remote',tag:'bad',format:'source',url:'file:///invalid'}]}}}`
	s, write := startServiceFixture(t, source, func(event string, _ map[string]any) {
		if event == "activation_failed" {
			select {
			case failed <- struct{}{}:
			default:
			}
		}
	})
	select {
	case <-failed:
	case <-time.After(2 * time.Second):
		t.Fatal("manager did not report failed bootstrap")
	}
	write(directRevision("valid"))
	if err := s.Request("reload"); err != nil {
		t.Fatal(err)
	}
	waitService(t, s, func(status Status) bool { return status.Running })
}

func TestServicePanicAfterWorkerResultUnwinds(t *testing.T) {
	dir, err := os.MkdirTemp("", "ss-result-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	source := `{schema_version:1,runtime:{egress:{mode:'system',dns_server:'192.0.2.53:53'}},sing_box(subscriptions)::{outbounds:[{type:'direct',tag:'direct'}],route:{rule_set:[{type:'remote',tag:'bad',format:'source',url:'file:///invalid'}]}}}`
	if err := os.WriteFile(filepath.Join(dir, "spoofskipper.jsonnet"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	panicValue := new(int)
	s, err := New(Options{ConfigDir: dir, StateDir: dir, Socket: filepath.Join(dir, "ctl"), Log: func(event string, _ map[string]any) {
		if event == "activation_failed" {
			panic(panicValue)
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan any, 1)
	go func() {
		defer func() { done <- recover() }()
		_ = s.Run(ctx)
	}()
	select {
	case recovered := <-done:
		if recovered != panicValue {
			t.Fatalf("unexpected panic value: %v", recovered)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("manager did not unwind after processing its refresh result")
	}
}
