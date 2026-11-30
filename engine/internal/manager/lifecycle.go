// SPDX-License-Identifier: GPL-3.0-or-later

package manager

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/engine"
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
	Check(context.Context, []byte) error
	Start(context.Context, []byte) (Core, error)
}

type Lifecycle struct {
	Dir     string
	Factory Factory
	Core    Core
	Current []byte
	Log     func(string, map[string]any)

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
	core, err := l.Factory.Start(ctx, raw)
	if err != nil {
		if interrupted {
			return ErrRecovery
		}
		l.event("saved_config_failed")
		return nil
	}
	l.Core, l.Current = core, raw
	if err := state.Remove(l.path("activating")); err != nil {
		return err
	}
	l.event("saved_config_started")
	return nil
}

// Apply is called only after probes have been cancelled and drained. It keeps
// the previous file and marker until the new core has started successfully.
func (l *Lifecycle) Apply(ctx context.Context, raw []byte, managed []string, members map[string][]string) error {
	if bytes.Equal(raw, l.Current) && l.Core != nil {
		return nil
	}
	if err := l.Factory.Check(ctx, raw); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return l.applyChecked(ctx, raw, managed, members)
}

func (l *Lifecycle) applyChecked(ctx context.Context, raw []byte, managed []string, members map[string][]string) error {
	if bytes.Equal(raw, l.Current) && l.Core != nil {
		return nil
	}
	if err := l.closeRetired(); err != nil {
		return err
	}
	old := l.Current
	choices := map[string]string{}
	if l.Core != nil {
		choices = l.Core.Selections()
	}
	if len(old) > 0 {
		if err := state.Write(l.path("sing.prev.json"), old); err != nil {
			return err
		}
		if err := state.Write(l.path("activating"), []byte("activating\n")); err != nil {
			return err
		}
	}
	if err := state.Write(l.path("sing.json"), raw); err != nil {
		return err
	}
	if l.Core != nil {
		if err := l.Core.Close(); err != nil {
			l.Core = nil
			return ErrRecovery
		}
		l.Core = nil
	}
	core, err := l.Factory.Start(ctx, raw)
	if err == nil {
		for _, tag := range managed {
			if choice := choices[tag]; choice != "" && slices.Contains(members[tag], choice) {
				if err = core.Select(tag, choice); err != nil {
					break
				}
			}
		}
	}
	if err == nil {
		l.Core, l.Current = core, bytes.Clone(raw)
		if err := state.Remove(l.path("activating")); err != nil {
			return ErrRecovery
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
		return errors.New("initial core startup failed")
	}
	if err := state.Write(l.path("sing.json"), old); err != nil {
		return ErrRecovery
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	core, err = l.Factory.Start(ctx, old)
	if err != nil {
		l.event("rollback_failed")
		return ErrRecovery
	}
	l.Core, l.Current = core, old
	for _, tag := range managed {
		if choice := choices[tag]; choice != "" {
			if err := core.Select(tag, choice); err != nil {
				return ErrRecovery
			}
		}
	}
	if err := state.Remove(l.path("activating")); err != nil {
		return ErrRecovery
	}
	l.event("rollback_succeeded")
	return ErrRolledBack
}

func (l *Lifecycle) Close() error {
	retiredErr := l.closeRetired()
	if l.Core == nil {
		return retiredErr
	}
	err := l.Core.Close()
	l.Core = nil
	l.hot = nil
	return errors.Join(retiredErr, err)
}
