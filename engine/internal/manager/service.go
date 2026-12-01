// SPDX-License-Identifier: GPL-3.0-or-later

// Package manager owns serialized configuration activation and scheduling.
package manager

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync/atomic"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/config"
	"github.com/stek29/spoofskipper/engine/internal/control"
	"github.com/stek29/spoofskipper/engine/internal/engine"
	"github.com/stek29/spoofskipper/engine/internal/kernelcapture"
	"github.com/stek29/spoofskipper/engine/internal/measure"
	"github.com/stek29/spoofskipper/engine/internal/policy"
	"github.com/stek29/spoofskipper/engine/internal/render"
	"github.com/stek29/spoofskipper/engine/internal/scheduler"
	"github.com/stek29/spoofskipper/engine/internal/settings"
	"github.com/stek29/spoofskipper/engine/internal/subs"
)

type Options struct {
	ConfigDir        string
	Config           string
	StateDir         string
	MeasurementsPath string
	Socket           string
	Diagnostics      bool
	Log              func(string, map[string]any)
}

type Status struct {
	Capture        *CaptureStatus         `json:"capture,omitempty"`
	Providers      []subs.ProviderStatus  `json:"providers"`
	Running        bool                   `json:"running"`
	Refreshing     bool                   `json:"refreshing"`
	RenderStuck    bool                   `json:"render_stuck"`
	LastEvent      string                 `json:"last_event"`
	LastUpdate     time.Time              `json:"last_update"`
	CoreVersion    string                 `json:"core_version"`
	Measurements   any                    `json:"measurements"`
	PassiveTraffic []engine.TrafficSample `json:"passive_traffic,omitempty"`
}

type Service struct {
	options         Options
	requests        chan string
	installs        chan sourceInstall
	status          atomic.Value
	shutdownTimeout atomic.Int64
}

func New(options Options) (*Service, error) {
	var err error
	options.ConfigDir, err = filepath.Abs(options.ConfigDir)
	if err != nil {
		return nil, err
	}
	options.StateDir, err = filepath.Abs(options.StateDir)
	if err != nil {
		return nil, err
	}
	if options.Socket == "" {
		options.Socket = filepath.Join(options.StateDir, "manager.sock")
	}
	if options.MeasurementsPath == "" {
		options.MeasurementsPath = filepath.Join(options.StateDir, "measurements.json")
	} else {
		options.MeasurementsPath, err = filepath.Abs(options.MeasurementsPath)
		if err != nil {
			return nil, err
		}
	}
	if options.Log == nil {
		options.Log = func(string, map[string]any) {}
	}
	s := &Service{options: options, requests: make(chan string, 8), installs: make(chan sourceInstall)}
	s.status.Store(Status{CoreVersion: engine.Version()})
	s.shutdownTimeout.Store(int64(seconds(settings.Defaults().ShutdownTimeout)))
	return s, nil
}

// Request queues an operation; success means accepted, not activated.
func (s *Service) Request(command string) error {
	if command != "reload" && command != "refresh" && command != "resync" {
		return errors.New("unknown control command")
	}
	select {
	case s.requests <- command:
		return nil
	default:
		return errors.New("manager command queue is full")
	}
}

func (s *Service) Status() any { return s.status.Load().(Status) }

// ShutdownTimeout bounds process termination, not a live core replacement.
func (s *Service) ShutdownTimeout() time.Duration { return time.Duration(s.shutdownTimeout.Load()) }

type refreshJob struct {
	cancel     context.CancelFunc
	progress   chan providerProgress
	metadata   chan *config.Generation
	proceed    chan refreshEgress
	result     chan *prepared
	attempts   map[string]time.Time
	cached     bool
	force      bool
	superseded bool
	generation *config.Generation
}

type refreshEgress struct {
	core   Core
	dialer *net.Dialer
	err    error
}

type activeRuntime struct {
	settings   settings.Settings
	caPEM      []byte
	config     render.Config
	candidates []policy.Candidate
}

func (s *Service) Run(parent context.Context) (runErr error) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	if err := os.MkdirAll(s.options.StateDir, 0o700); err != nil {
		return errors.New("cannot create manager state directory")
	}
	server, err := control.New(s.options.Socket, s.Status, s.Request, s.install)
	if err != nil {
		return err
	}
	defer server.Close()
	tracker := &engine.TrafficTracker{}
	coreCtx := engine.RuntimeContext(engine.WithBasePath(ctx, s.options.ConfigDir), s.options.Diagnostics)
	coreCtx = engine.WithTrafficTracker(coreCtx, tracker)
	events := make(chan struct{}, 1)
	coreCtx = engine.WithCaptureEvents(coreCtx, events)
	backend := kernelcapture.New(s.options.Socket)
	defer backend.Release()
	if err := backend.Recover(ctx); err != nil {
		return err
	}
	files := captureFiles{base: s.options.ConfigDir}
	lifecycle := &Lifecycle{Dir: s.options.StateDir, Log: s.options.Log, capture: &captureRuntime{backend: backend}}
	defer func() { runErr = errors.Join(runErr, lifecycle.Close()) }()
	probes := scheduler.New(s.options.MeasurementsPath, s.options.Log)
	defer probes.Close()

	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	attempts := map[string]time.Time{}
	next := time.Now()
	var backoff time.Duration
	var job *refreshJob
	var retry *prepared
	var active activeRuntime
	recoveryAttempted := false
	providerStatus := &providerTracker{}
	var dashboard string
	cached, force := true, false
	lastEvent := "manager_started"
	lastUpdate := time.Now()
	defer func() {
		if job != nil {
			job.cancel()
			<-job.result
		}
	}()
	update := func() {
		_, stuck := render.RenderState()
		s.status.Store(Status{Capture: lifecycle.captureStatus(), Running: lifecycle.Core != nil, Refreshing: job != nil, RenderStuck: stuck, LastEvent: lastEvent, LastUpdate: lastUpdate, CoreVersion: engine.Version(), Measurements: probes.Snapshot(time.Now()), PassiveTraffic: tracker.Snapshot(), Providers: providerStatus.snapshot(time.Now())})
	}
	restrict := func(cfg settings.Settings) {
		probes.Restrict(cfg)
		active.settings.ProbesEnabled = active.settings.ProbesEnabled && cfg.ProbesEnabled
		active.settings.ManagedSelectors = slices.DeleteFunc(slices.Clone(active.settings.ManagedSelectors), func(tag string) bool {
			return !active.settings.ProbesEnabled || !slices.Contains(cfg.ManagedSelectors, tag)
		})
		if dashboard != "" && dashboard != cfg.DashboardListen {
			if err := server.Listen(""); err != nil {
				s.options.Log("dashboard_close_failed", nil)
			}
			dashboard = ""
		}
	}
	configure := func() {
		if err := configureProbes(ctx, probes, lifecycle.Core, active); err != nil {
			active.settings.ProbesEnabled = false
			active.settings.ManagedSelectors = nil
			s.options.Log("scheduler_configure_failed", nil)
		}
	}
	request := func(command string) {
		if command == "resync" {
			lifecycle.capture.next = time.Time{}
			files.next = time.Time{}
			files.audit = time.Time{}
			return
		}
		if job != nil {
			job.superseded = true
			job.cancel()
		}
		cached, force = command == "reload", command == "refresh"
		retry = nil
		next = time.Now()
	}
	drainRequests := func() {
		for {
			select {
			case command := <-s.requests:
				request(command)
			default:
				return
			}
		}
	}

	for {
		if ctx.Err() != nil {
			return nil
		}
		drainRequests()
		if job == nil && !time.Now().Before(next) {
			job = s.startRefresh(ctx, attempts, cached, force, retry)
			cached, force = false, false
		}
		var progress <-chan providerProgress
		var metadata <-chan *config.Generation
		var results <-chan *prepared
		if job != nil {
			progress = job.progress
			metadata = job.metadata
			if metadata == nil {
				results = job.result
			}
		}

		update()
		select {
		case <-ctx.Done():
			return nil
		case command := <-s.requests:
			request(command)
		case <-events:
			// Callbacks are postpublication and multiple tags can signal the same generation.
			lifecycle.capture.next = time.Time{}
		case req := <-s.installs:
			err := files.refresh(req.ctx, lifecycle, req.tag, req.data)
			if err != nil && lifecycle.active != nil && lifecycle.active.CapturePlan() != nil {
				lifecycle.capture.status.SourceError = "source_install_failed"
			} else if err == nil {
				lifecycle.capture.status.SourceError = ""
			}
			req.done <- installResult{lifecycle.captureStatus(), err}
			if errors.Is(err, ErrRecovery) {
				return err
			}
		case event := <-progress:
			if !job.superseded {
				providerStatus.progress(event)
			}
		case generation := <-metadata:
			job.metadata = nil
			drainRequests()
			if job.superseded {
				continue
			}
			if generation == nil {
				restrict(settings.Defaults())
				s.options.Log("config_metadata_invalid", nil)
				continue
			}
			job.generation = generation
			s.shutdownTimeout.Store(int64(seconds(generation.Settings.ShutdownTimeout)))
			restrict(generation.Settings)
			egress := generation.Settings.Egress
			if lifecycle.Core != nil && egress != active.settings.Egress {
				job.proceed <- refreshEgress{err: errEgressRestart}
				continue
			}
			var permit refreshEgress
			if egress.SystemRouting() {
				permit.dialer, permit.err = engine.SystemBootstrapDialer(egress)
				if permit.err != nil {
					job.proceed <- permit
					continue
				}
			}
			if !recoveryAttempted {
				lifecycle.Factory = coreFactory{ctx: coreCtx, egress: egress}
				lifecycle.startupTimeout = seconds(generation.Settings.RevisionTimeout)
				if err := lifecycle.Recover(ctx); err != nil {
					return err
				}
				recoveryAttempted = true
				active.settings.Egress = egress
			}
			providerStatus.configure(generation.Providers)
			permit.core = lifecycle.Core
			job.proceed <- permit
		case result := <-results:
			drainRequests()
			for len(job.progress) > 0 {
				event := <-job.progress
				if !job.superseded {
					providerStatus.progress(event)
				}
			}
			job.cancel()
			if job.superseded {
				job = nil
				continue
			}
			generation := job.generation
			cfg := settings.Defaults()
			if generation != nil {
				cfg = generation.Settings
			}

			quiesced := false
			verified := false
			if result.err == nil {
				result.err = lifecycle.applyPrepared(ctx, result, func() error {
					drainRequests()
					if job.superseded {
						return context.Canceled
					}
					probes.Invalidate()
					quiesced = true
					err := generation.Verify()
					verified = true
					drainRequests()
					if job.superseded {
						return context.Canceled
					}
					return err
				})
				if errors.Is(result.err, ErrRecovery) {
					job = nil // The completed worker's result has already been consumed.
					return result.err
				}
				if result.err == nil {
					active = activeRuntime{settings: cfg, caPEM: generation.ProbeCAPEM, config: result.config, candidates: result.candidates}
					configure()
					if dashboard != cfg.DashboardListen {
						if err := server.Listen(cfg.DashboardListen); err != nil {
							s.options.Log("dashboard_listen_failed", nil)
						} else {
							dashboard = cfg.DashboardListen
						}
					}
				} else if quiesced && lifecycle.Core != nil && !errors.Is(result.err, config.ErrInputsChanged) {
					// A rollback can replace the core. Restore only the previously
					// active policy that survived the metadata revocations.
					configure()
				}
			}
			if result.err != nil && generation != nil && !verified && !job.superseded &&
				!errors.Is(result.err, render.ErrRenderBusy) && !errors.Is(result.err, render.ErrRenderTimeout) {
				if err := generation.Verify(); err != nil {
					result.err = err
				}
			}
			if result.err != nil {
				drainRequests()
			}
			if job.superseded {
				job = nil
				continue
			}

			lastUpdate = time.Now()
			next = result.next
			if errors.Is(result.err, config.ErrInputsChanged) || errors.Is(result.err, render.ErrRenderBusy) {
				restrict(settings.Defaults())
				retry = nil
				cached, force = job.cached, job.force
				next = lastUpdate.Add(250 * time.Millisecond)
			} else if generation == nil || errors.Is(result.err, render.ErrRenderTimeout) {
				cached, force = job.cached, job.force
				retry = nil
			} else {
				attempts = job.attempts
			}
			job = nil

			if result.err == nil {
				lastEvent = "refresh_completed"
				retry = nil
				backoff = 0
				providerStatus.activate(result, lastUpdate)
				failure := ""
				if err := result.commit(attempts); err != nil {
					failure = "persistence"
					lastEvent = "provider_persist_failed"
					s.options.Log(lastEvent, nil)
				} else {
					next = result.next
				}
				providerStatus.finish(result, attempts, next, lastUpdate, failure, lifecycle.Core == nil)
				continue
			}

			lastEvent = "refresh_failed"
			if errors.Is(result.err, errEgressRestart) {
				lastEvent = "egress_restart_required"
				next = lastUpdate.Add(seconds(active.settings.RefreshSeconds))
				s.options.Log(lastEvent, nil)
				continue
			}
			fields := map[string]any{}
			if s.options.Diagnostics {
				fields["diagnostic"] = result.err.Error()
			}
			s.options.Log(lastEvent, fields)
			if errors.Is(result.err, config.ErrInputsChanged) || errors.Is(result.err, render.ErrRenderBusy) {
				providerStatus.finish(result, attempts, next, lastUpdate, "superseded", lifecycle.Core == nil)
				continue
			}
			if lifecycle.Core == nil {
				if generation != nil && !errors.Is(result.err, render.ErrRenderTimeout) {
					retry = result
				}
				if backoff == 0 {
					backoff = seconds(cfg.BootstrapBackoffSeconds)
				}
				limit := seconds(cfg.BootstrapBackoffMaxSeconds)
				backoff = min(backoff, limit)
				next = lastUpdate.Add(backoff)
				backoff += min(backoff, limit-backoff)
			} else if next.Before(lastUpdate.Add(5 * time.Second)) {
				next = lastUpdate.Add(5 * time.Second)
			}
			providerStatus.finish(result, attempts, next, lastUpdate, "activation", lifecycle.Core == nil)
		case now := <-ticker.C:
			if err := lifecycle.reconcileCapture(ctx, false); errors.Is(err, ErrRecovery) {
				return err
			}
			if err := files.poll(ctx, lifecycle, false); err != nil {
				if errors.Is(err, ErrRecovery) {
					return err
				}
				lifecycle.capture.status.SourceError = "source_refresh_failed"
			}
			if err := lifecycle.expireRetired(now); err != nil {
				return err
			}
			probes.Tick(now)
		}
	}
}

func (s *Service) startRefresh(ctx context.Context, attempts map[string]time.Time, cached, force bool, retry *prepared) *refreshJob {
	ctx, cancel := context.WithCancel(ctx)
	job := &refreshJob{
		cancel: cancel, metadata: make(chan *config.Generation, 1),
		proceed: make(chan refreshEgress, 1), result: make(chan *prepared, 1), progress: make(chan providerProgress, 16),
		attempts: maps.Clone(attempts), cached: cached, force: force,
	}
	metadata := job.metadata
	go func() {
		defer close(job.result)
		generation, err := config.Load(ctx, s.options.ConfigDir, s.options.Config, s.options.Diagnostics)
		if err == nil {
			err = generation.Verify()
		}
		if err != nil {
			metadata <- nil
			job.result <- &prepared{err: err}
			return
		}
		metadata <- generation
		select {
		case <-ctx.Done():
			job.result <- &prepared{err: ctx.Err()}
		case permit := <-job.proceed:
			if permit.err != nil {
				job.result <- &prepared{err: permit.err, next: time.Now().Add(seconds(generation.Settings.RefreshSeconds))}
				return
			}
			job.result <- s.refresh(ctx, permit, generation, job.attempts, cached, force, retry, func(event providerProgress) {
				select {
				case job.progress <- event:
				case <-ctx.Done():
				}
			})
		}
	}()
	return job
}

func (s *Service) refresh(ctx context.Context, egress refreshEgress, generation *config.Generation, attempts map[string]time.Time, cached, force bool, retry *prepared, observers ...func(providerProgress)) *prepared {
	cfg := generation.Settings
	result := &prepared{egress: cfg.Egress, next: time.Now().Add(seconds(cfg.RefreshSeconds))}
	if err := ctx.Err(); err != nil {
		result.err = err
		return result
	}
	var dial func(context.Context, string, string) (net.Conn, error)
	if egress.dialer != nil {
		dial = egress.dialer.DialContext
	} else if egress.core != nil {
		dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			return egress.core.DialContext(ctx, engine.UplinkTag, network, address)
		}
	} else {
		dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			d, err := engine.BootstrapDialer(0)
			if err != nil {
				return nil, err
			}
			return d.DialContext(ctx, network, address)
		}
	}
	transport := &http.Transport{DialContext: dial, ResponseHeaderTimeout: subs.ReadTimeout, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	p, err := subs.NewProvidersFromConfig(generation.Providers, s.options.StateDir, cfg.RefreshSeconds, subs.Fetcher{Client: &http.Client{Transport: transport}}, s.options.Log)
	if err != nil {
		result.err = err
		return result
	}
	result.providers = p
	if len(observers) > 0 {
		observe := observers[0]
		rows := make([]subs.ProviderStatus, 0, len(p.Config.Subscriptions))
		for _, spec := range p.Config.Subscriptions {
			row := subs.SnapshotStatus(spec, p.Snapshots[spec.Prefix])
			interval := p.RefreshInterval(spec)
			row.EffectiveRefreshSeconds = &interval
			rows = append(rows, row)
		}
		observe(providerProgress{loaded: rows})
		p.Observe = func(event subs.Observation) { observe(providerProgress{observation: &event}) }
	}
	pending := p.Snapshots
	if !cached {
		var accumulated map[string]*subs.Snapshot
		if retry != nil && retry.egress == cfg.Egress && retry.providers != nil && reflect.DeepEqual(retry.providers.Config, p.Config) {
			accumulated = retry.snapshots
		}
		pending, err = fetchSnapshots(ctx, p, attempts, egress.core == nil, force, accumulated)
	}
	result.snapshots = pending
	result.next = p.NextRefresh(attempts)
	if err == nil && len(pending) == 0 && p.Config.Configured() {
		err = errors.New("waiting for provider snapshots")
		result.snapshots = nil
	}
	if err == nil {
		prepared, prepareErr := prepare(ctx, generation, p, pending, s.options.Diagnostics)
		if prepareErr == nil {
			prepared.next = result.next
			return prepared
		}
		err = prepareErr
	}
	result.err = err
	return result
}

func fetchSnapshots(ctx context.Context, p *subs.Providers, attempts map[string]time.Time, bootstrap, force bool, pending map[string]*subs.Snapshot) (map[string]*subs.Snapshot, error) {
	if !bootstrap {
		return p.Refresh(ctx, attempts, force, nil)
	}
	// Keep the disk baseline for Commit's change detection.
	fetch := *p
	fetch.Snapshots = maps.Clone(p.Snapshots)
	for _, spec := range p.Config.Subscriptions {
		if snapshot := pending[spec.Prefix]; snapshot != nil {
			fetch.Snapshots[spec.Prefix] = snapshot
		}
		if fetch.Snapshots[spec.Prefix] == nil {
			// Bootstrap backoff controls retries until a provider first succeeds.
			delete(attempts, spec.Prefix)
		}
	}
	snapshots, err := fetch.Refresh(ctx, attempts, force, nil)
	if err != nil {
		return fetch.Snapshots, err
	}
	return snapshots, nil
}

func (p *prepared) commit(attempts map[string]time.Time) error {
	if err := p.providers.Commit(p.snapshots); err != nil {
		return err
	}
	p.next = p.providers.NextRefresh(attempts)
	return nil
}

func configureProbes(ctx context.Context, probes *scheduler.Scheduler, core Core, active activeRuntime) error {
	cfg := active.settings
	var client scheduler.ProbeClient
	if cfg.ProbesEnabled {
		skip, evidence, maximum := cfg.ThroughputBytes()
		c, err := measure.New(measure.Config{URLs: cfg.ProbeURLs, CABundlePEM: active.caPEM, ProbeTimeout: seconds(cfg.ProbeTimeout), ProbeStallTimeout: seconds(cfg.ProbeStallTimeout), ThroughputSeconds: seconds(cfg.ThroughputSeconds), SkipBytes: skip, EvidenceBytes: evidence, MaxBytes: maximum, RateCapMbps: cfg.RateCapMbps, UplinkURLs: cfg.UplinkURLs, DirectTag: engine.UplinkTag}, core.DialContext)
		if err != nil {
			return err
		}
		client = c
	}
	return probes.Configure(ctx, core, client, active.config, active.candidates, cfg)
}
