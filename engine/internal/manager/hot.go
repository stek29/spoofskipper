// SPDX-License-Identifier: GPL-3.0-or-later

package manager

import (
	"context"
	"errors"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/engine"
	"github.com/stek29/spoofskipper/engine/internal/state"
)

const hotDrainTimeout = 30 * time.Second

type hotCore interface {
	PrepareHotUpdate(context.Context, *engine.PreparedConfig, engine.HotDelta) (engine.PreparedHotUpdate, error)
}

func (l *Lifecycle) applyPrepared(ctx context.Context, next *prepared, accept func() error) error {
	if next.core.CapturePlan() != nil && l.capture == nil {
		return engine.ErrCaptureUnavailable
	}
	if err := l.Factory.Check(ctx, next.core); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if l.capture != nil && l.capture.pending && next.core.CapturePlan() != nil {
		if err := l.reconcileCapture(ctx, true); err != nil {
			return err
		}
	}
	if tags, ok := engine.CaptureSourceDelta(l.active, next.core); ok {
		if err := l.publishSources(ctx, next.core, tags, accept, nil); err != nil {
			return err
		}
		l.hot = &next.hot
		l.startupTimeout = next.startupTimeout
		return nil
	}
	if l.hot != nil && l.retired == nil && (l.capture == nil || !l.capture.pending) {
		if core, ok := l.Core.(hotCore); ok {
			if delta, ok := engine.ClassifyHotUpdate(*l.hot, next.hot); ok {
				return l.applyHot(ctx, core, next, delta, accept)
			}
		}
	}
	if accept != nil {
		if err := accept(); err != nil {
			return err
		}
	}
	if err := l.applyChecked(ctx, next.core, next.hot.ManagedSelectors, next.startupTimeout); err != nil {
		return err
	}
	l.hot = &next.hot
	return nil
}

func (l *Lifecycle) applyHot(ctx context.Context, core hotCore, next *prepared, delta engine.HotDelta, accept func() error) error {
	update, err := core.PrepareHotUpdate(ctx, next.core, delta)
	if err != nil {
		return err
	}
	abort := func(cause error, restore bool) error {
		cleanupErr := update.Abort()
		if restore {
			// Write may have renamed the file before reporting a sync failure.
			if err := state.Write(l.path("sing.json"), l.current); err != nil {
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
	if accept != nil {
		if err := accept(); err != nil {
			return abort(err, false)
		}
	}
	if err := state.Write(l.path("sing.prev.json"), l.current); err != nil {
		return abort(err, false)
	}
	if err := state.Write(l.path("activating"), []byte("activating\n")); err != nil {
		return abort(err, true)
	}
	raw := next.core.Export()
	if err := state.Write(l.path("sing.json"), raw); err != nil {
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
	l.current, l.active, l.startupTimeout = raw, next.core, next.startupTimeout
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
