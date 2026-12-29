// SPDX-License-Identifier: GPL-3.0-or-later

package manager

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/engine"
	"github.com/stek29/spoofskipper/engine/internal/render"
	"github.com/stek29/spoofskipper/engine/internal/state"
)

type fakeCore struct {
	selected map[string]string
	closed   bool
	commit   func() error
}

func (c *fakeCore) Close() error                  { c.closed = true; return nil }
func (c *fakeCore) Selections() map[string]string { return c.selected }
func (c *fakeCore) Select(k, v string) error      { c.selected[k] = v; return nil }

// DialContext behaves like a core whose outbounds are all direct, so
// provider refreshes through a running fake core still reach test servers.
func (c *fakeCore) DialContext(ctx context.Context, _, network, address string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, address)
}

func (c *fakeCore) CommitBootstrapSelections() error {
	if c.commit != nil {
		return c.commit()
	}
	return nil
}

type fakeFactory struct {
	starts     []string
	fail       string
	reject     string
	onStart    func(string)
	startError func(context.Context, string) error
	commit     func(string) error
}

func (f *fakeFactory) Check(_ context.Context, cfg *engine.PreparedConfig) error {
	if log := cfg.Options().Log; log != nil && log.Level == f.reject {
		return errors.New("invalid")
	}
	return nil
}
func (f *fakeFactory) Start(ctx context.Context, cfg *engine.PreparedConfig, previous map[string]string) (Core, error) {
	name := ""
	if log := cfg.Options().Log; log != nil {
		name = log.Level
	}
	f.starts = append(f.starts, name)
	if f.onStart != nil {
		f.onStart(name)
	}
	if f.startError != nil {
		if err := f.startError(ctx, name); err != nil {
			return nil, err
		}
	}
	if name != "" && name == f.fail {
		return nil, errors.New("failed")
	}
	if previous == nil {
		previous = make(map[string]string)
	}
	core := &fakeCore{selected: previous}
	if f.commit != nil {
		commit := f.commit
		core.commit = func() error { return commit(name) }
	}
	return core, nil
}

func (f *fakeFactory) PrepareSaved(raw []byte) (*engine.PreparedConfig, error) {
	config, err := render.Decode(raw)
	if err != nil {
		return nil, err
	}
	return engine.PrepareConfig(engine.BaseContext(context.Background()), config)
}

func lifecycleFixture(name string) []byte {
	return []byte(`{"log":{"level":"` + name + `"},"outbounds":[{"outbounds":["leaf"],"tag":"owned","type":"selector"},{"tag":"leaf","type":"direct"}]}`)
}

func applyLifecycleFixture(ctx context.Context, l *Lifecycle, name string, managed []string) error {
	cfg, err := l.Factory.PrepareSaved(lifecycleFixture(name))
	if err != nil {
		return err
	}
	if err := l.Factory.Check(ctx, cfg); err != nil {
		return err
	}
	return l.applyChecked(ctx, cfg, managed, 0)
}

func TestActivationMarkerFailureIsFatal(t *testing.T) {
	ctx := context.Background()
	f := &fakeFactory{}
	l := &Lifecycle{Dir: t.TempDir(), Factory: f}
	if err := applyLifecycleFixture(ctx, l, "old", nil); err != nil {
		t.Fatal(err)
	}
	f.commit = func(name string) error {
		t.Errorf("committed bootstrap selection for %s after marker failure", name)
		return nil
	}
	f.onStart = func(raw string) {
		if raw != "new" {
			return
		}
		if err := os.Remove(l.path("activating")); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(l.path("activating"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(l.path("activating/block"), []byte("occupied"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := applyLifecycleFixture(ctx, l, "new", nil); !errors.Is(err, ErrRecovery) {
		t.Fatalf("want fatal recovery error, got %v", err)
	}
}

func TestActivationRollback(t *testing.T) {
	ctx := context.Background()
	f := &fakeFactory{}
	l := &Lifecycle{Dir: t.TempDir(), Factory: f}
	if err := applyLifecycleFixture(ctx, l, "old", nil); err != nil {
		t.Fatal(err)
	}
	old := l.Core.(*fakeCore)
	old.selected["owned"] = "leaf"
	old.selected["revoked"] = "other"
	f.fail = "new"
	if err := applyLifecycleFixture(ctx, l, "new", []string{"owned"}); !errors.Is(err, ErrRolledBack) {
		t.Fatal(err)
	}
	if !old.closed || !bytes.Equal(l.current, lifecycleFixture("old")) || l.Core.Selections()["owned"] != "leaf" || l.Core.Selections()["revoked"] != "" {
		t.Fatal("rollback failed to preserve owned selection")
	}
	if raw, _ := os.ReadFile(l.path("sing.json")); !bytes.Equal(raw, lifecycleFixture("old")) {
		t.Fatal("live file differs")
	}
	if _, err := os.Stat(l.path("activating")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("marker survived successful recovery")
	}
}

func TestInvalidConfigDoesNotStopCore(t *testing.T) {
	ctx := context.Background()
	f := &fakeFactory{reject: "bad"}
	l := &Lifecycle{Dir: t.TempDir(), Factory: f}
	if err := applyLifecycleFixture(ctx, l, "old", nil); err != nil {
		t.Fatal(err)
	}
	core := l.Core.(*fakeCore)
	if err := applyLifecycleFixture(ctx, l, "bad", nil); err == nil {
		t.Fatal("accepted invalid config")
	}
	if core.closed || l.Core != core {
		t.Fatal("validation disrupted routing")
	}
}

func TestInterruptedActivationRecoversPrevious(t *testing.T) {
	l := &Lifecycle{Dir: t.TempDir(), Factory: &fakeFactory{}}
	for name, value := range map[string]string{"sing.json": "bad", "sing.prev.json": "good", "activating": "yes"} {
		raw := []byte(value)
		if name != "activating" {
			raw = lifecycleFixture(value)
		}
		if err := state.Write(l.path(name), raw); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(l.current, lifecycleFixture("good")) {
		t.Fatal("started uncommitted configuration")
	}
}

func TestFailedFirstActivationIsNotSaved(t *testing.T) {
	factory := &fakeFactory{startError: func(context.Context, string) error { return context.DeadlineExceeded }}
	l := &Lifecycle{Dir: t.TempDir(), Factory: factory}
	if err := applyLifecycleFixture(context.Background(), l, "bad", nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("startup error lost its cause: %v", err)
	}
	if _, err := os.Stat(l.path("sing.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed initial config persisted")
	}
}

func TestStartupTimeoutLeavesFreshRollbackBudget(t *testing.T) {
	ctx := context.Background()
	f := &fakeFactory{}
	l := &Lifecycle{Dir: t.TempDir(), Factory: f}
	if err := applyLifecycleFixture(ctx, l, "old", nil); err != nil {
		t.Fatal(err)
	}
	cfg, err := f.PrepareSaved(lifecycleFixture("new"))
	if err != nil {
		t.Fatal(err)
	}
	f.startError = func(startupCtx context.Context, name string) error {
		deadline, ok := startupCtx.Deadline()
		if !ok {
			t.Fatal("startup has no deadline")
		}
		if name == "new" {
			if time.Until(deadline) > 5*time.Millisecond {
				t.Fatal("candidate startup ignored its budget")
			}
			<-startupCtx.Done()
			return startupCtx.Err()
		}
		if err := startupCtx.Err(); err != nil {
			t.Fatalf("rollback received exhausted candidate context: %v", err)
		}
		return nil
	}
	if err := l.applyChecked(ctx, cfg, nil, 5*time.Millisecond); !errors.Is(err, ErrRolledBack) {
		t.Fatalf("expected rollback after startup timeout, got %v", err)
	}
}

func TestBootstrapSelectionsCommitAfterActivationMarker(t *testing.T) {
	ctx := context.Background()
	f := &fakeFactory{}
	l := &Lifecycle{Dir: t.TempDir(), Factory: f}
	if err := applyLifecycleFixture(ctx, l, "old", nil); err != nil {
		t.Fatal(err)
	}
	f.commit = func(name string) error {
		if _, err := os.Stat(l.path("activating")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("commit ran before marker removal: %v", err)
		}
		if raw, err := os.ReadFile(l.path("sing.json")); err != nil || !bytes.Equal(raw, lifecycleFixture(name)) {
			t.Fatalf("commit ran before durable configuration: %v", err)
		}
		return errors.New("synthetic selection persistence failure")
	}
	if err := applyLifecycleFixture(ctx, l, "new", nil); !errors.Is(err, ErrRecovery) {
		t.Fatalf("selection persistence failure must stop recovery: %v", err)
	}
}

// A saved generation in the removed capture format must not fail recovery or
// start: it stays dormant until a replacement has been activated.
func TestSavedLegacyCaptureStaysDormant(t *testing.T) {
	ctx := engine.RuntimeContext(t.Context(), true)
	legacy := []byte(`{"kernel_capture":{"inbound":"tun"},"route":{"rules":[{"kernel_capture":true,"outbound":"direct"}]},"outbounds":[{"type":"direct","tag":"direct"}]}`)
	if _, err := (coreFactory{ctx: ctx}).PrepareSaved(legacy); !errors.Is(err, errSavedCapture) {
		t.Fatalf("legacy capture accepted: %v", err)
	}
	factory := &fakeFactory{}
	var events []string
	l := &Lifecycle{Dir: t.TempDir(), Factory: legacyCaptureFactory{factory}, Log: func(event string, _ map[string]any) { events = append(events, event) }}
	for _, name := range []string{"sing.json", "sing.prev.json"} {
		if err := state.Write(l.path(name), legacy); err != nil {
			t.Fatal(err)
		}
	}
	if err := state.Write(l.path("activating"), []byte("yes")); err != nil {
		t.Fatal(err)
	}
	if err := l.Recover(ctx); err != nil {
		t.Fatalf("recovery failed on a legacy generation: %v", err)
	}
	if len(factory.starts) != 0 || l.Core != nil || !bytes.Equal(l.current, legacy) || len(events) == 0 || events[len(events)-1] != "saved_capture_format_removed" {
		t.Fatalf("legacy generation was started or the event is missing: %v", events)
	}
	if _, err := os.Stat(l.path("activating")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("recovery marker was kept")
	}
	if err := applyLifecycleFixture(ctx, l, "new", nil); err != nil || len(factory.starts) != 1 {
		t.Fatalf("replacement did not activate: %v", err)
	}
}

type legacyCaptureFactory struct{ *fakeFactory }

func (legacyCaptureFactory) PrepareSaved(raw []byte) (*engine.PreparedConfig, error) {
	if bytes.Contains(raw, []byte("kernel_capture")) {
		return nil, errSavedCapture
	}
	return (&fakeFactory{}).PrepareSaved(raw)
}
