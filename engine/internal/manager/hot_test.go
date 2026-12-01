// SPDX-License-Identifier: GPL-3.0-or-later

package manager

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/engine"
	"github.com/stek29/spoofskipper/engine/internal/render"
	"github.com/stek29/spoofskipper/engine/internal/state"
)

type hotTestCore struct {
	fakeCore
	update *hotTestUpdate
}

func (c *hotTestCore) PrepareHotUpdate(context.Context, *engine.PreparedConfig, engine.HotDelta) (engine.PreparedHotUpdate, error) {
	return c.update, nil
}

type hotTestUpdate struct {
	publish func() (engine.RetiredLeaves, error)
	aborts  int
}

func (u *hotTestUpdate) Publish() (engine.RetiredLeaves, error) { return u.publish() }
func (u *hotTestUpdate) Abort() error {
	u.aborts++
	return nil
}

type hotTestRetired int

func (r *hotTestRetired) Close() error {
	(*r)++
	return nil
}

func hotFixture(t *testing.T, server string) *prepared {
	t.Helper()
	config, err := render.Decode([]byte(`{"outbounds":[{"type":"selector","tag":"owned","outbounds":["node"]},{"type":"trojan","tag":"node","server":"` + server + `"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	core, err := engine.PrepareConfig(engine.BaseContext(context.Background()), config)
	if err != nil {
		t.Fatal(err)
	}
	return &prepared{core: core, config: config, hot: engine.HotConfig{
		Config: config, ManagedSelectors: []string{"owned"}, SubscriptionTags: map[string]bool{"node": true},
	}}
}

func assertHotState(t *testing.T, l *Lifecycle, want []byte, marker bool) {
	t.Helper()
	if raw, err := os.ReadFile(l.path("sing.json")); err != nil || !bytes.Equal(raw, want) {
		t.Fatalf("unexpected saved configuration: %v", err)
	}
	_, err := os.Stat(l.path("activating"))
	if marker && err != nil || !marker && !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected activation marker state: %v", err)
	}
}

func TestHotActivationPersistenceAndDrain(t *testing.T) {
	ctx := context.Background()
	old, next := hotFixture(t, "before.invalid"), hotFixture(t, "after.invalid")
	var drained hotTestRetired
	u := &hotTestUpdate{}
	core := &hotTestCore{update: u}
	factory := &fakeFactory{}
	l := &Lifecycle{Dir: t.TempDir(), Factory: factory, Core: core, current: old.core.Export(), active: old.core, hot: &old.hot}
	if err := state.Write(l.path("sing.json"), old.core.Export()); err != nil {
		t.Fatal(err)
	}
	u.publish = func() (engine.RetiredLeaves, error) {
		assertHotState(t, l, next.core.Export(), true)
		return &drained, nil
	}
	if err := l.applyPrepared(ctx, next, nil); err != nil {
		t.Fatal(err)
	}
	assertHotState(t, l, next.core.Export(), false)
	if l.Core != core || !bytes.Equal(l.current, next.core.Export()) || l.hot != &next.hot || u.aborts != 0 {
		t.Fatal("hot activation did not retain the running core and record its new generation")
	}
	if err := l.expireRetired(l.retireAt.Add(-time.Millisecond)); err != nil || drained != 0 {
		t.Fatalf("closed retirement early: %v", err)
	}
	if err := l.applyPrepared(ctx, hotFixture(t, "third.invalid"), nil); err != nil {
		t.Fatal(err)
	}
	if !core.closed || len(factory.starts) != 1 || drained != 1 {
		t.Fatal("another changed generation during drain must recreate")
	}
}

func TestHotActivationFailedPublishRestoresOldGeneration(t *testing.T) {
	old, next := hotFixture(t, "before.invalid"), hotFixture(t, "after.invalid")
	u := &hotTestUpdate{}
	core := &hotTestCore{update: u}
	l := &Lifecycle{Dir: t.TempDir(), Factory: &fakeFactory{}, Core: core, current: old.core.Export(), active: old.core, hot: &old.hot}
	if err := state.Write(l.path("sing.json"), old.core.Export()); err != nil {
		t.Fatal(err)
	}
	failed := errors.New("synthetic publish failure")
	u.publish = func() (engine.RetiredLeaves, error) {
		assertHotState(t, l, next.core.Export(), true)
		return nil, failed
	}
	if err := l.applyPrepared(context.Background(), next, nil); !errors.Is(err, failed) {
		t.Fatalf("got %v", err)
	}
	assertHotState(t, l, old.core.Export(), false)
	if l.Core != core || l.hot != &old.hot || u.aborts != 1 {
		t.Fatal("failed publication did not keep the previous active generation")
	}
}

func TestHotActivationMarkerFailureIsFatal(t *testing.T) {
	old, next := hotFixture(t, "before.invalid"), hotFixture(t, "after.invalid")
	u := &hotTestUpdate{}
	core := &hotTestCore{update: u}
	l := &Lifecycle{Dir: t.TempDir(), Factory: &fakeFactory{}, Core: core, current: old.core.Export(), active: old.core, hot: &old.hot}
	var drained hotTestRetired
	u.publish = func() (engine.RetiredLeaves, error) {
		assertHotState(t, l, next.core.Export(), true)
		if err := os.Remove(l.path("activating")); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(l.path("activating"), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(l.path("activating/block"), []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
		return &drained, nil
	}
	if err := l.applyPrepared(context.Background(), next, nil); !errors.Is(err, ErrRecovery) {
		t.Fatalf("got %v, want fatal recovery error", err)
	}
	if u.aborts != 0 || !bytes.Equal(l.current, old.core.Export()) {
		t.Fatal("post-publication failure must not abort or report success")
	}
	if err := l.Close(); err != nil || drained != 1 || !core.closed {
		t.Fatalf("shutdown did not close the retired and active runtimes: %v", err)
	}
}

func TestHotProvenanceRequiresEqualDefinition(t *testing.T) {
	cfg := hotFixture(t, "before.invalid").config
	merged, err := render.Decode([]byte(`{"outbounds":[{"type":"trojan","tag":"node","server":"before.invalid"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if !subscriptionOrigins(cfg, merged)["node"] || subscriptionOrigins(hotFixture(t, "after.invalid").config, merged)["node"] {
		t.Fatal("same-tag local override must not acquire provider provenance")
	}
}
