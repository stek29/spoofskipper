// SPDX-License-Identifier: GPL-3.0-or-later

package manager

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/engine"
	"github.com/stek29/spoofskipper/engine/internal/state"
)

const hotDrainTimeout = 30 * time.Second

type hotCore interface {
	PrepareHotUpdate(context.Context, []byte, engine.HotDelta) (engine.PreparedHotUpdate, error)
}

func (l *Lifecycle) applyPrepared(ctx context.Context, next *prepared) error {
	if l.hot != nil && l.retired == nil {
		if core, ok := l.Core.(hotCore); ok {
			if delta, ok := engine.ClassifyHotUpdate(*l.hot, next.hot); ok {
				return l.applyHot(ctx, core, next, delta)
			}
		}
	}
	if l.hot == nil && l.Core != nil && bytes.Equal(next.raw, l.Current) {
		// A recovered instance has no verified provenance until this render.
		if err := l.Factory.Check(ctx, next.raw); err != nil {
			return err
		}
	}
	if err := l.Apply(ctx, next.raw, next.hot.ManagedSelectors, next.members); err != nil {
		return err
	}
	l.hot = &next.hot
	return nil
}

func (l *Lifecycle) applyHot(ctx context.Context, core hotCore, next *prepared, delta engine.HotDelta) error {
	if err := l.Factory.Check(ctx, next.raw); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	update, err := core.PrepareHotUpdate(ctx, next.raw, delta)
	if err != nil {
		return err
	}
	abort := func(cause error, restore bool) error {
		cleanupErr := update.Abort()
		if restore {
			// Write may have renamed the file before reporting a sync failure.
			if err := state.Write(l.path("sing.json"), l.Current); err != nil {
				return ErrRecovery
			}
			if err := state.Remove(l.path("activating")); err != nil {
				return ErrRecovery
			}
		}
		if cleanupErr != nil {
			return ErrRecovery
		}
		return cause
	}
	if err := state.Write(l.path("sing.prev.json"), l.Current); err != nil {
		return abort(err, false)
	}
	if err := state.Write(l.path("activating"), []byte("activating\n")); err != nil {
		return abort(err, true)
	}
	if err := state.Write(l.path("sing.json"), next.raw); err != nil {
		return abort(err, true)
	}
	if err := ctx.Err(); err != nil {
		return abort(err, true)
	}
	retired, err := update.Publish()
	if err != nil {
		return abort(err, true)
	}
	if retired != nil {
		l.retired = retired
		l.retireAt = time.Now().Add(hotDrainTimeout)
	}
	if err := state.Remove(l.path("activating")); err != nil {
		return ErrRecovery
	}
	l.Current = bytes.Clone(next.raw)
	l.hot = &next.hot
	l.event("activation_hot_succeeded")
	return nil
}

func (l *Lifecycle) expireRetired(now time.Time) error {
	if l.retired != nil && !now.Before(l.retireAt) {
		return l.closeRetired()
	}
	return nil
}

func (l *Lifecycle) closeRetired() error {
	if l.retired == nil {
		return nil
	}
	err := l.retired.Close()
	l.retired = nil
	l.retireAt = time.Time{}
	if err != nil {
		return errors.Join(ErrRecovery, err)
	}
	return nil
}
