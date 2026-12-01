// SPDX-License-Identifier: GPL-3.0-or-later

package manager

import (
	"context"
	"errors"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/capture"
	"github.com/stek29/spoofskipper/engine/internal/engine"
	"github.com/stek29/spoofskipper/engine/internal/kernelcapture"
	"github.com/stek29/spoofskipper/engine/internal/state"
)

type CaptureStatus struct {
	Desired      string `json:"desired,omitempty"`
	Core         string `json:"core,omitempty"`
	Kernel       string `json:"kernel,omitempty"`
	Ready        bool   `json:"ready"`
	Error        string `json:"error,omitempty"`
	SourceError  string `json:"source_error,omitempty"`
	Rules        int    `json:"rules"`
	Alternatives int    `json:"alternatives"`
	Packets      uint64 `json:"packets"`
}
type captureRuntime struct {
	backend *kernelcapture.Backend
	pending bool
	next    time.Time
	backoff time.Duration
	status  CaptureStatus
}

func (l *Lifecycle) captureStatus() *CaptureStatus {
	if l.capture == nil || l.capture.status == (CaptureStatus{}) {
		return nil
	}
	s := l.capture.status
	return &s
}
func (c *captureRuntime) record(p *capture.Plan, err error) {
	c.status.Kernel = c.backend.Active()
	c.status.Packets = c.backend.Packets
	c.status.Ready = err == nil && p.Digest == c.status.Kernel && p.Digest == c.status.Core && p.Digest == c.status.Desired
	c.status.Error = ""
	if err != nil {
		c.status.Error = "kernel_reconcile_failed"
		if c.backoff == 0 {
			c.backoff = time.Second
		} else {
			c.backoff = min(c.backoff*2, 10*time.Second)
		}
		c.next = time.Now().Add(c.backoff)
	} else {
		c.backoff = 0
		c.next = time.Now().Add(15 * time.Second)
	}
}
func (c *captureRuntime) desired(p *capture.Plan) {
	s := p.Summary()
	c.status.Desired = s.Digest
	c.status.Rules = s.Rules
	c.status.Alternatives = s.Alternatives
}
func (l *Lifecycle) reconcileCapture(ctx context.Context, force bool) error {
	c := l.capture
	if c == nil || l.active == nil || l.active.CapturePlan() == nil || l.Core == nil || !force && time.Now().Before(c.next) {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	p := l.active.CapturePlan()
	err := c.backend.Sync(ctx, p)
	c.record(p, err)
	if err == nil && c.pending {
		if err := state.Remove(l.path("activating")); err != nil {
			return ErrRecovery
		}
		c.pending = false
		l.event("capture_converged")
	}
	return err
}
func (l *Lifecycle) closeCapture() error {
	if l.capture == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := l.capture.backend.Close(ctx); err != nil {
		return err
	}
	l.capture.pending = false
	l.capture.status = CaptureStatus{}
	return nil
}
func (l *Lifecycle) startCapture(ctx context.Context, cfg *engine.PreparedConfig) error {
	p := cfg.CapturePlan()
	if p == nil {
		return nil
	}
	c := l.capture
	if c == nil {
		return engine.ErrCaptureUnavailable
	}
	c.desired(p)
	c.status.Core = p.Digest
	err := c.backend.Sync(ctx, p)
	c.record(p, err)
	return err
}

type sourceCore interface {
	PrepareCaptureUpdate(*engine.PreparedConfig, []string) (func() error, error)
}

// A completed matcher publication is independent of the nft switch. Until
// convergence, "activating" keeps the previous dual-plane generation as the
// reboot target and the manager retries the already-published desired plan.
func (l *Lifecycle) publishSources(ctx context.Context, cfg *engine.PreparedConfig, tags []string, accept, saveSource func() error) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	c := l.capture
	if c == nil {
		return engine.ErrCaptureUnavailable
	}
	if c.pending {
		if err := l.reconcileCapture(ctx, true); err != nil {
			return err
		}
	}
	instance, ok := l.Core.(sourceCore)
	if !ok {
		return errors.New("serving core lacks live capture sources")
	}
	publishCore, err := instance.PrepareCaptureUpdate(cfg, tags)
	if err != nil {
		return err
	}
	p := cfg.CapturePlan()
	publishKernel, err := c.backend.Stage(ctx, p)
	if err != nil {
		if saveSource == nil {
			c.desired(p)
		}
		c.record(p, err)
		return err
	}
	if accept != nil {
		if err = accept(); err != nil {
			return err
		}
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = state.Write(l.path("sing.prev.json"), l.current); err != nil {
		return err
	}
	if err = state.Write(l.path("activating"), []byte("capture\n")); err != nil {
		return ErrRecovery
	}
	raw := cfg.Export()
	if err = state.Write(l.path("sing.json"), raw); err != nil {
		return ErrRecovery
	}
	if err = publishCore(); err != nil {
		return ErrRecovery
	}
	// From here recovery restores the previous converged generation on
	// failure. Do not expose rejected candidate bytes to the source poller.
	if saveSource != nil {
		if err = saveSource(); err != nil {
			return errors.Join(ErrRecovery, err)
		}
	}
	c.desired(p)
	l.active, l.current = cfg, raw
	c.status.Core = p.Digest
	c.pending = true
	err = publishKernel()
	c.record(p, err)
	if err != nil {
		// Report the lag via status and retry independently of source changes.
		l.event("capture_kernel_pending")
		return nil
	}
	if err = state.Remove(l.path("activating")); err != nil {
		return ErrRecovery
	}
	c.pending = false
	l.event("capture_sources_published")
	return nil
}
