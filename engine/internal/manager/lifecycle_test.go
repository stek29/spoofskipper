// SPDX-License-Identifier: GPL-3.0-or-later

package manager

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"

	"github.com/stek29/spoofskipper/engine/internal/state"
)

type fakeCore struct {
	selected map[string]string
	closed   bool
}

func (c *fakeCore) Close() error                  { c.closed = true; return nil }
func (c *fakeCore) Selections() map[string]string { return c.selected }
func (c *fakeCore) Select(k, v string) error      { c.selected[k] = v; return nil }
func (c *fakeCore) DialContext(context.Context, string, string, string) (net.Conn, error) {
	return nil, errors.New("unused")
}

type fakeFactory struct {
	starts  []string
	fail    string
	reject  string
	onStart func(string)
}

func (f *fakeFactory) Check(_ context.Context, b []byte) error {
	if string(b) == f.reject {
		return errors.New("invalid")
	}
	return nil
}
func (f *fakeFactory) Start(_ context.Context, b []byte) (Core, error) {
	f.starts = append(f.starts, string(b))
	if f.onStart != nil {
		f.onStart(string(b))
	}
	if string(b) == f.fail {
		return nil, errors.New("failed")
	}
	return &fakeCore{selected: map[string]string{}}, nil
}

func TestActivationMarkerFailureIsFatal(t *testing.T) {
	ctx := context.Background()
	f := &fakeFactory{}
	l := &Lifecycle{Dir: t.TempDir(), Factory: f}
	if err := l.Apply(ctx, []byte("old"), nil, nil); err != nil {
		t.Fatal(err)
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
	if err := l.Apply(ctx, []byte("new"), nil, nil); !errors.Is(err, ErrRecovery) {
		t.Fatalf("want fatal recovery error, got %v", err)
	}
}

func TestActivationRollback(t *testing.T) {
	ctx := context.Background()
	f := &fakeFactory{}
	l := &Lifecycle{Dir: t.TempDir(), Factory: f}
	if err := l.Apply(ctx, []byte("old"), nil, nil); err != nil {
		t.Fatal(err)
	}
	old := l.Core.(*fakeCore)
	old.selected["owned"] = "leaf"
	old.selected["revoked"] = "other"
	f.fail = "new"
	if err := l.Apply(ctx, []byte("new"), []string{"owned"}, nil); !errors.Is(err, ErrRolledBack) {
		t.Fatal(err)
	}
	if !old.closed || string(l.Current) != "old" || l.Core.Selections()["owned"] != "leaf" || l.Core.Selections()["revoked"] != "" {
		t.Fatal("rollback failed to preserve owned selection")
	}
	if raw, _ := os.ReadFile(l.path("sing.json")); string(raw) != "old" {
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
	if err := l.Apply(ctx, []byte("old"), nil, nil); err != nil {
		t.Fatal(err)
	}
	core := l.Core.(*fakeCore)
	if err := l.Apply(ctx, []byte("bad"), nil, nil); err == nil {
		t.Fatal("accepted invalid config")
	}
	if core.closed || l.Core != core {
		t.Fatal("validation disrupted routing")
	}
}

func TestInterruptedActivationRecoversPrevious(t *testing.T) {
	l := &Lifecycle{Dir: t.TempDir(), Factory: &fakeFactory{}}
	for name, value := range map[string]string{"sing.json": "bad", "sing.prev.json": "good", "activating": "yes"} {
		if err := state.Write(l.path(name), []byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	if string(l.Current) != "good" {
		t.Fatal("started uncommitted configuration")
	}
}

func TestFailedFirstActivationIsNotSaved(t *testing.T) {
	l := &Lifecycle{Dir: t.TempDir(), Factory: &fakeFactory{fail: "bad"}}
	if err := l.Apply(context.Background(), []byte("bad"), nil, nil); err == nil {
		t.Fatal("accepted failed start")
	}
	if _, err := os.Stat(l.path("sing.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed initial config persisted")
	}
}
