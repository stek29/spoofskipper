// SPDX-License-Identifier: GPL-3.0-or-later

package manager

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/config"
	"github.com/stek29/spoofskipper/engine/internal/control"
	"github.com/stek29/spoofskipper/engine/internal/engine"
	"github.com/stek29/spoofskipper/engine/internal/render"
	"github.com/stek29/spoofskipper/engine/internal/scheduler"
	"github.com/stek29/spoofskipper/engine/internal/settings"
)

// runState is the event loop's mutable state. Only Service.Run's goroutine
// touches it; every event handler returns a non-nil error only when the
// service must stop.
type runState struct {
	s         *Service
	ctx       context.Context
	coreCtx   context.Context
	server    *control.Server
	lifecycle *Lifecycle
	files     *captureFiles
	probes    *scheduler.Scheduler
	tracker   *engine.TrafficTracker
	ticker    *time.Ticker

	captureEvents <-chan struct{}

	job               *refreshJob
	retry             *prepared // partial bootstrap result reused by the next attempt
	active            activeRuntime
	attempts          map[string]time.Time
	providerStatus    *providerTracker
	dashboard         string
	next              time.Time
	backoff           time.Duration
	cached, force     bool
	recoveryAttempted bool
	lastEvent         string
	lastUpdate        time.Time
	published         time.Time
	summary           statusSummary
}

func (st *runState) log(event string, fields map[string]any) { st.s.options.Log(event, fields) }

// statusRefresh is how often the loop republishes the fallback status. Readers
// normally get a fresh snapshot built on request: building one walks every
// candidate and selector, so doing it on every 100 ms tick churned megabytes a
// second on large configurations.
const statusRefresh = 30 * time.Second

// buildStatus snapshots the loop's state and publishes it as the fallback.
func (st *runState) buildStatus() Status {
	_, stuck := render.RenderState()
	now := time.Now()
	status := Status{Capture: st.lifecycle.captureStatus(), Running: st.lifecycle.Core != nil, Refreshing: st.job != nil, RenderStuck: stuck, LastEvent: st.lastEvent, LastUpdate: st.lastUpdate, CoreVersion: engine.Version(), Measurements: st.probes.Snapshot(now), PassiveTraffic: st.tracker.Snapshot(), TrafficSeen: st.tracker.Seen(), Providers: st.providerStatus.snapshot(now)}
	st.s.status.Store(status)
	st.published = now
	return status
}

// update republishes the fallback status when it is due or the loop's own
// summary changed, so a busy loop still leaves a recent view behind.
func (st *runState) update() {
	summary := statusSummary{running: st.lifecycle.Core != nil, refreshing: st.job != nil, event: st.lastEvent, at: st.lastUpdate}
	if summary != st.summary || time.Since(st.published) >= statusRefresh {
		st.summary = summary
		st.buildStatus()
	}
}

type statusSummary struct {
	running, refreshing bool
	event               string
	at                  time.Time
}

// stopJob cancels the running refresh and waits for its worker to finish.
func (st *runState) stopJob() {
	if st.job != nil {
		st.job.cancel()
		for range st.job.events {
		}
	}
}

func (st *runState) run() error {
	st.s.running.Store(true)
	defer func() {
		st.s.running.Store(false)
		st.buildStatus()
	}()
	for {
		if st.ctx.Err() != nil {
			return nil
		}
		st.drainRequests()
		if st.job == nil && !time.Now().Before(st.next) {
			st.job = st.s.startRefresh(st.ctx, st.attempts, st.cached, st.force, st.retry)
			st.cached, st.force = false, false
		}
		var events <-chan jobEvent
		if st.job != nil {
			events = st.job.events
		}
		st.update()
		var err error
		select {
		case <-st.ctx.Done():
			return nil
		case command := <-st.s.requests:
			st.request(command)
		case reply := <-st.s.statusRequests:
			reply <- st.buildStatus()
		case <-st.captureEvents:
			// Callbacks are postpublication and multiple tags can signal the same generation.
			st.lifecycle.capture.next = time.Time{}
		case req := <-st.s.rebenches:
			st.onRebench(req)
		case req := <-st.s.installs:
			err = st.onInstall(req)
		case event := <-events:
			err = st.onJobEvent(event)
		case now := <-st.ticker.C:
			err = st.onTick(now)
		}
		if err != nil {
			return err
		}
	}
}

func (st *runState) request(command string) {
	if command == "resync" {
		st.lifecycle.capture.next = time.Time{}
		st.files.next = time.Time{}
		st.files.audit = time.Time{}
		return
	}
	if st.job != nil {
		st.job.superseded = true
		st.job.cancel()
	}
	st.cached, st.force = command == "reload", command == "refresh"
	st.retry = nil
	st.next = time.Now()
}

func (st *runState) drainRequests() {
	for {
		select {
		case command := <-st.s.requests:
			st.request(command)
		default:
			return
		}
	}
}

func (st *runState) onInstall(req sourceInstall) error {
	err := st.files.refresh(req.ctx, st.lifecycle, req.tag, req.data)
	if err != nil && st.lifecycle.active != nil && st.lifecycle.active.CapturePlan() != nil {
		st.lifecycle.capture.status.SourceError = "source_install_failed"
	} else if err == nil {
		st.lifecycle.capture.status.SourceError = ""
	}
	req.done <- installResult{st.lifecycle.captureStatus(), err}
	if errors.Is(err, ErrRecovery) {
		return err
	}
	return nil
}

func (st *runState) onTick(now time.Time) error {
	if err := st.lifecycle.reconcileCapture(st.ctx, false); errors.Is(err, ErrRecovery) {
		return err
	}
	if err := st.files.poll(st.ctx, st.lifecycle, false); err != nil {
		if errors.Is(err, ErrRecovery) {
			return err
		}
		st.lifecycle.capture.status.SourceError = "source_refresh_failed"
	}
	if err := st.lifecycle.expireRetired(now); err != nil {
		return err
	}
	st.probes.Tick(now)
	return nil
}

// restrict applies only the revocations of newly loaded settings: probes,
// managed selectors and the dashboard address can narrow before a refresh
// proves the rest of the generation.
func (st *runState) restrict(cfg settings.Settings) {
	st.probes.Restrict(cfg)
	active := &st.active.settings
	active.ProbesEnabled = active.ProbesEnabled && cfg.ProbesEnabled
	active.ManagedSelectors = slices.DeleteFunc(slices.Clone(active.ManagedSelectors), func(tag string) bool {
		return !active.ProbesEnabled || !slices.Contains(cfg.ManagedSelectors, tag)
	})
	if st.dashboard != "" && st.dashboard != cfg.DashboardListen {
		if err := st.server.Listen(""); err != nil {
			st.log("dashboard_close_failed", nil)
		}
		st.dashboard = ""
	}
}

func (st *runState) configureProbes() {
	if err := configureProbes(st.ctx, st.probes, st.lifecycle.Core, st.active); err != nil {
		st.active.settings.ProbesEnabled = false
		st.active.settings.ManagedSelectors = nil
		st.log("scheduler_configure_failed", nil)
	}
}

func (st *runState) onJobEvent(event jobEvent) error {
	job := st.job
	switch {
	case event.progress != nil:
		if !job.superseded {
			st.providerStatus.progress(*event.progress)
		}
		return nil
	case event.result != nil:
		return st.onResult(event.result)
	}
	return st.onMetadata(event.generation)
}

// onMetadata answers the worker's metadata handshake: restrict, then either
// refuse the egress or recover the saved core before granting network access.
func (st *runState) onMetadata(generation *config.Generation) error {
	job := st.job
	st.drainRequests()
	if job.superseded {
		return nil
	}
	if generation == nil {
		st.restrict(settings.Defaults())
		st.log("config_metadata_invalid", nil)
		return nil
	}
	job.generation = generation
	st.s.shutdownTimeout.Store(int64(seconds(generation.Settings.ShutdownTimeout)))
	st.restrict(generation.Settings)
	egress := generation.Settings.Egress
	if st.lifecycle.Core != nil && egress != st.active.settings.Egress {
		job.proceed <- refreshEgress{err: errEgressRestart}
		return nil
	}
	var permit refreshEgress
	permit.dialer, permit.err = engine.SystemBootstrapDialer(egress)
	if permit.err != nil {
		job.proceed <- permit
		return nil
	}
	if !st.recoveryAttempted {
		st.lifecycle.Factory = coreFactory{ctx: st.coreCtx, egress: egress}
		st.lifecycle.startupTimeout = seconds(generation.Settings.RevisionTimeout)
		if err := st.lifecycle.Recover(st.ctx); err != nil {
			return err
		}
		st.recoveryAttempted = true
		st.active.settings.Egress = egress
		// A recovered core was saved from this site's config; assume its
		// subscription paths until the first activation replaces them.
		st.active.settings.SubscriptionOutbounds = generation.Settings.SubscriptionOutbounds
	}
	st.providerStatus.configure(generation.Providers)
	permit.core = st.lifecycle.Core
	permit.paths = st.active.settings.SubscriptionOutbounds
	job.proceed <- permit
	return nil
}

// onResult consumes the worker's final result. A non-nil error is fatal.
func (st *runState) onResult(result *prepared) error {
	job := st.job
	st.drainRequests()
	job.cancel()
	if job.superseded {
		st.job = nil
		return nil
	}
	generation := job.generation
	cfg := settings.Defaults()
	if generation != nil {
		cfg = generation.Settings
	}
	verified, err := st.activate(result, generation, cfg)
	if err != nil {
		return err
	}
	if result.err != nil && generation != nil && !verified && !job.superseded &&
		!errors.Is(result.err, render.ErrRenderBusy) && !errors.Is(result.err, render.ErrRenderTimeout) {
		if err := generation.Verify(); err != nil {
			result.err = err
		}
	}
	if result.err != nil {
		st.drainRequests()
	}
	if job.superseded {
		st.job = nil
		return nil
	}

	st.lastUpdate = time.Now()
	st.next = result.next
	st.chooseRetryInputs(result, job, generation)
	st.job = nil
	if result.err == nil {
		st.onRefreshSuccess(result)
	} else {
		st.onRefreshFailure(result, generation, cfg)
	}
	return nil
}

// activate installs a successful result. It reports whether the generation was
// verified during activation; the error is non-nil only for fatal recovery
// failures. Other failures are left in result.err.
func (st *runState) activate(result *prepared, generation *config.Generation, cfg settings.Settings) (verified bool, fatal error) {
	if result.err != nil {
		return false, nil
	}
	job := st.job
	quiesced := false
	result.err = st.lifecycle.applyPrepared(st.ctx, result, func() error {
		st.drainRequests()
		if job.superseded {
			return context.Canceled
		}
		st.probes.Invalidate()
		quiesced = true
		err := generation.Verify()
		verified = true
		st.drainRequests()
		if job.superseded {
			return context.Canceled
		}
		return err
	})
	if errors.Is(result.err, ErrRecovery) {
		st.job = nil // The completed worker's result has already been consumed.
		return verified, result.err
	}
	if result.err == nil {
		st.active = activeRuntime{settings: cfg, caPEM: generation.ProbeCAPEM, config: result.config, candidates: result.candidates}
		st.configureProbes()
		if st.dashboard != cfg.DashboardListen {
			if err := st.server.Listen(cfg.DashboardListen); err != nil {
				st.log("dashboard_listen_failed", nil)
			} else {
				st.dashboard = cfg.DashboardListen
			}
		}
	} else if quiesced && st.lifecycle.Core != nil && !errors.Is(result.err, config.ErrInputsChanged) {
		// A rollback can replace the core. Restore only the previously
		// active policy that survived the metadata revocations.
		st.configureProbes()
	}
	return verified, nil
}

// chooseRetryInputs decides what the next attempt reuses: a superseded input
// or busy renderer retries the same request soon, missing metadata or a render
// timeout retries the same request without partial state, and anything else
// carries the job's attempt times forward.
func (st *runState) chooseRetryInputs(result *prepared, job *refreshJob, generation *config.Generation) {
	switch {
	case errors.Is(result.err, config.ErrInputsChanged) || errors.Is(result.err, render.ErrRenderBusy):
		st.restrict(settings.Defaults())
		st.retry = nil
		st.cached, st.force = job.cached, job.force
		st.next = st.lastUpdate.Add(250 * time.Millisecond)
	case generation == nil || errors.Is(result.err, render.ErrRenderTimeout):
		st.cached, st.force = job.cached, job.force
		st.retry = nil
	default:
		st.attempts = job.attempts
	}
}

func (st *runState) onRefreshSuccess(result *prepared) {
	st.lastEvent = "refresh_completed"
	st.retry = nil
	st.backoff = 0
	st.providerStatus.activate(result, st.lastUpdate)
	failure := ""
	if err := result.commit(st.attempts); err != nil {
		failure = "persistence"
		st.lastEvent = "provider_persist_failed"
		st.log(st.lastEvent, nil)
	} else {
		st.next = result.next
	}
	st.providerStatus.finish(result, st.attempts, st.next, st.lastUpdate, failure, st.lifecycle.Core == nil)
}

func (st *runState) onRefreshFailure(result *prepared, generation *config.Generation, cfg settings.Settings) {
	st.lastEvent = "refresh_failed"
	if errors.Is(result.err, errEgressRestart) {
		st.lastEvent = "egress_restart_required"
		st.next = st.lastUpdate.Add(seconds(st.active.settings.RefreshSeconds))
		st.log(st.lastEvent, nil)
		return
	}
	fields := map[string]any{}
	if st.s.options.Diagnostics {
		fields["diagnostic"] = result.err.Error()
	}
	st.log(st.lastEvent, fields)
	bootstrapping := st.lifecycle.Core == nil
	if errors.Is(result.err, config.ErrInputsChanged) || errors.Is(result.err, render.ErrRenderBusy) {
		st.providerStatus.finish(result, st.attempts, st.next, st.lastUpdate, "superseded", bootstrapping)
		return
	}
	if bootstrapping && generation != nil && !errors.Is(result.err, render.ErrRenderTimeout) {
		st.retry = result
	}
	st.next, st.backoff = failureSchedule(st.next, st.lastUpdate, !bootstrapping, st.backoff,
		seconds(cfg.BootstrapBackoffSeconds), seconds(cfg.BootstrapBackoffMaxSeconds))
	st.providerStatus.finish(result, st.attempts, st.next, st.lastUpdate, "activation", bootstrapping)
}

// failureSchedule returns the next attempt time after a failed refresh and the
// backoff to carry forward. With a running core the provider schedule stands but
// never sooner than five seconds out. Without one, retries wait the current
// backoff (initial when unset, capped at limit) and the backoff doubles up to
// the cap for the next failure.
func failureSchedule(next, lastUpdate time.Time, coreRunning bool, backoff, initial, limit time.Duration) (time.Time, time.Duration) {
	if coreRunning {
		if next.Before(lastUpdate.Add(5 * time.Second)) {
			next = lastUpdate.Add(5 * time.Second)
		}
		return next, backoff
	}
	if backoff == 0 {
		backoff = initial
	}
	backoff = min(backoff, limit)
	return lastUpdate.Add(backoff), backoff + min(backoff, limit-backoff)
}
