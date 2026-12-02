// SPDX-License-Identifier: GPL-3.0-or-later

package manager

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/engine"
	"github.com/stek29/spoofskipper/engine/internal/settings"
	"github.com/stek29/spoofskipper/engine/internal/state"
)

var (
	ErrRolledBack = errors.New("activation failed; previous configuration restored")
	ErrRecovery   = errors.New("core recovery failed")
)

// Core is the narrow runtime boundary used by the manager and its scheduler.
type Core interface {
	Close() error
	Selections() map[string]string
	Select(selector, target string) error
	DialContext(context.Context, string, string, string) (net.Conn, error)
}

type Factory interface {
	Check(context.Context, *engine.PreparedConfig) error
	Start(context.Context, *engine.PreparedConfig, map[string]string) (Core, error)
	PrepareSaved([]byte) (*engine.PreparedConfig, error)
}

type Lifecycle struct {
	capture        *captureRuntime
	Dir            string
	Factory        Factory
	Core           Core
	current        []byte
	active         *engine.PreparedConfig
	startupTimeout time.Duration
	Log            func(string, map[string]any)

	hot      *engine.HotConfig
	retired  engine.RetiredLeaves
	retireAt time.Time
}

func (l *Lifecycle) event(name string) {
	if l.Log != nil {
		l.Log(name, nil)
	}
}

func (l *Lifecycle) path(name string) string { return filepath.Join(l.Dir, name) }

// Recover starts saved routing before any subscription network access. A marker
// means the previous process died before committing a replacement configuration.
func (l *Lifecycle) Recover(ctx context.Context) error {
	_, err := os.Stat(l.path("activating"))
	interrupted := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if interrupted {
		raw, err := os.ReadFile(l.path("sing.prev.json"))
		if err != nil {
			return ErrRecovery
		}
		if err := state.Write(l.path("sing.json"), raw); err != nil {
			return ErrRecovery
		}
		l.event("interrupted_activation_restored")
	}
	raw, err := os.ReadFile(l.path("sing.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	cfg, err := l.Factory.PrepareSaved(raw)
	if errors.Is(err, errSavedEgress) || errors.Is(err, errSavedCapture) {
		// Retain the prior generation on disk for an explicit restart with
		// matching ownership, or until a replacement has started. A saved
		// generation in the removed capture format is never started: its
		// routing is not the new profile's, so the service stays dormant
		// until a fresh render succeeds.
		if interrupted {
			if err := state.Remove(l.path("activating")); err != nil {
				return ErrRecovery
			}
		}
		l.current = raw
		if errors.Is(err, errSavedCapture) {
			l.event("saved_capture_format_removed")
			return nil
		}
		l.event("saved_egress_incompatible")
		return nil
	}
	var core Core
	if err == nil {
		core, err = l.start(ctx, cfg, nil, l.startupTimeout)
	}
	if err != nil {
		if interrupted {
			return ErrRecovery
		}
		l.event("saved_config_failed")
		return nil
	}
	l.Core, l.current, l.active = core, raw, cfg
	if err := l.finishStartup(core); err != nil {
		return err
	}
	l.event("saved_config_started")
	return nil
}

// applyChecked runs after probes have drained and the option tree has been checked.
func (l *Lifecycle) applyChecked(ctx context.Context, cfg *engine.PreparedConfig, managed []string, timeout time.Duration) error {
	if cfg.MatchesExport(l.current) && l.Core != nil {
		l.startupTimeout = timeout
		return nil
	}
	if err := l.closeRetired(); err != nil {
		return err
	}
	old, oldConfig := l.current, l.active
	choices := map[string]string{}
	if l.Core != nil {
		choices = l.Core.Selections()
	}
	if l.capture != nil && l.capture.pending {
		// A validated capture-disable can retire a failed switch. Preserve the
		// existing recovery marker and restart only the last converged snapshot.
		var err error
		old, err = os.ReadFile(l.path("sing.prev.json"))
		if err != nil {
			return ErrRecovery
		}
		oldConfig, err = l.Factory.PrepareSaved(old)
		if err != nil {
			return ErrRecovery
		}
	} else if len(old) > 0 {
		if err := state.Write(l.path("sing.prev.json"), old); err != nil {
			return err
		}
		if err := state.Write(l.path("activating"), []byte("activating\n")); err != nil {
			return err
		}
	}
	raw := cfg.Export()
	if err := state.Write(l.path("sing.json"), raw); err != nil {
		return err
	}
	if l.Core != nil {
		if err := l.closeCapture(); err != nil {
			return errors.Join(ErrRecovery, err)
		}
		if err := l.Core.Close(); err != nil {
			l.Core = nil
			return ErrRecovery
		}
		l.Core = nil
	}
	core, err := l.start(ctx, cfg, applicableChoices(cfg, managed, choices), timeout)
	if err == nil {
		l.Core, l.current, l.active, l.startupTimeout = core, raw, cfg, timeout
		if err := l.finishStartup(core); err != nil {
			return err
		}
		l.event("activation_succeeded")
		return nil
	}
	if core != nil {
		_ = core.Close()
	}
	l.event("activation_failed")
	if len(old) == 0 {
		if err := state.Remove(l.path("sing.json")); err != nil {
			return err
		}
		return fmt.Errorf("initial core startup failed: %w", err)
	}
	if err := state.Write(l.path("sing.json"), old); err != nil {
		return ErrRecovery
	}
	if oldConfig == nil {
		if err := state.Remove(l.path("activating")); err != nil {
			return ErrRecovery
		}
		return fmt.Errorf("initial core startup failed: %w", err)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	core, err = l.start(ctx, oldConfig, applicableChoices(oldConfig, managed, choices), l.startupTimeout)
	if err != nil {
		l.event("rollback_failed")
		return ErrRecovery
	}
	l.Core, l.current, l.active = core, old, oldConfig
	if err := l.finishStartup(core); err != nil {
		return err
	}
	l.event("rollback_succeeded")
	return ErrRolledBack
}

func (l *Lifecycle) finishStartup(core Core) error {
	if err := state.Remove(l.path("activating")); err != nil {
		return ErrRecovery
	}
	if bootstrap, ok := core.(interface{ CommitBootstrapSelections() error }); ok {
		if err := bootstrap.CommitBootstrapSelections(); err != nil {
			return ErrRecovery
		}
	}
	return nil
}

func (l *Lifecycle) start(ctx context.Context, cfg *engine.PreparedConfig, choices map[string]string, timeout time.Duration) (Core, error) {
	if timeout <= 0 {
		timeout = seconds(settings.Defaults().RevisionTimeout)
	}
	startupCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if p := cfg.CapturePlan(); p != nil {
		if l.capture == nil {
			return nil, engine.ErrCaptureUnavailable
		}
		if err := l.capture.backend.BeforeCore(startupCtx, p); err != nil {
			return nil, err
		}
	}
	core, err := l.Factory.Start(startupCtx, cfg, choices)
	if err != nil {
		return core, err
	}
	if err = l.startCapture(startupCtx, cfg); err != nil {
		cleanErr := l.closeCapture()
		coreErr := core.Close()
		if cleanErr != nil || coreErr != nil {
			return nil, errors.Join(ErrRecovery, err, cleanErr, coreErr)
		}
		return nil, err
	}
	return core, nil
}

func applicableChoices(cfg *engine.PreparedConfig, managed []string, previous map[string]string) map[string]string {
	choices := make(map[string]string, len(managed))
	for _, tag := range managed {
		choice := previous[tag]
		if choice != "" && slices.Contains(cfg.Graph().Dependencies(tag, true), choice) {
			choices[tag] = choice
		}
	}
	return choices
}

func (l *Lifecycle) Close() error {
	retiredErr := errors.Join(l.closeRetired(), l.closeCapture())
	if l.Core == nil {
		return retiredErr
	}
	err := l.Core.Close()
	l.Core = nil
	l.hot = nil
	return errors.Join(retiredErr, err)
}
