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
	TrafficSeen    []engine.TrafficSeen   `json:"traffic_seen,omitempty"`
}

type Service struct {
	options         Options
	requests        chan string
	installs        chan sourceInstall
	rebenches       chan rebenchRequest
	status          atomic.Value
	statusRequests  chan chan Status
	running         atomic.Bool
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
	s := &Service{options: options, requests: make(chan string, 8), installs: make(chan sourceInstall), rebenches: make(chan rebenchRequest), statusRequests: make(chan chan Status)}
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

// statusWait bounds how long a reader waits for the event loop to build a
// fresh status before falling back to the last published one.
const statusWait = 2 * time.Second

// Status returns a snapshot built on demand by the event loop, which owns the
// scheduler state. While the loop is busy (a core restart, for example) or not
// running, it returns the last published snapshot instead.
func (s *Service) Status() any {
	if s.running.Load() {
		reply := make(chan Status, 1)
		timeout := time.NewTimer(statusWait)
		defer timeout.Stop()
		select {
		case s.statusRequests <- reply:
			select {
			case status := <-reply:
				return status
			case <-timeout.C:
			}
		case <-timeout.C:
		}
	}
	return s.status.Load().(Status)
}

// ShutdownTimeout bounds process termination, not a live core replacement.
func (s *Service) ShutdownTimeout() time.Duration { return time.Duration(s.shutdownTimeout.Load()) }

// refreshJob is one background refresh. The worker reports on a single ordered
// channel: progress events, then one metadata event, then (after the loop sends
// the egress permit on proceed) more progress and finally one result, after
// which the channel is closed.
type refreshJob struct {
	cancel     context.CancelFunc
	events     chan jobEvent
	proceed    chan refreshEgress
	attempts   map[string]time.Time
	cached     bool
	force      bool
	superseded bool
	generation *config.Generation
}

// jobEvent carries exactly one of: provider progress, the loaded metadata (nil
// when it is invalid), or the final result.
type jobEvent struct {
	progress   *providerProgress
	generation *config.Generation
	result     *prepared
}

type refreshEgress struct {
	core Core
	// paths are the running core's subscription outbounds (empty: default).
	paths  []string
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
	server.HandleRebench(s.Rebench)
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
	st := &runState{
		s: s, ctx: ctx, coreCtx: coreCtx, server: server, lifecycle: lifecycle, files: &files, probes: probes, tracker: tracker,
		ticker: ticker, captureEvents: events,
		attempts: map[string]time.Time{}, providerStatus: &providerTracker{}, next: time.Now(),
		cached: true, lastEvent: "manager_started", lastUpdate: time.Now(),
	}
	defer st.stopJob()
	return st.run()
}

func (s *Service) startRefresh(ctx context.Context, attempts map[string]time.Time, cached, force bool, retry *prepared) *refreshJob {
	ctx, cancel := context.WithCancel(ctx)
	job := &refreshJob{
		cancel: cancel, events: make(chan jobEvent, 16), proceed: make(chan refreshEgress, 1),
		attempts: maps.Clone(attempts), cached: cached, force: force,
	}
	go func() {
		defer close(job.events)
		generation, err := config.Load(ctx, s.options.ConfigDir, s.options.Config, s.options.Diagnostics)
		if err == nil {
			err = generation.Verify()
		}
		if err == nil && !generation.Settings.Egress.SystemRouting() {
			err = errEgressRequired
		}
		if err != nil {
			job.events <- jobEvent{}
			job.events <- jobEvent{result: &prepared{err: err}}
			return
		}
		job.events <- jobEvent{generation: generation}
		select {
		case <-ctx.Done():
			job.events <- jobEvent{result: &prepared{err: ctx.Err()}}
		case permit := <-job.proceed:
			if permit.err != nil {
				job.events <- jobEvent{result: &prepared{err: permit.err, next: time.Now().Add(seconds(generation.Settings.RefreshSeconds))}}
				return
			}
			result := s.refresh(ctx, permit, generation, job.attempts, cached, force, retry, func(event providerProgress) {
				select {
				case job.events <- jobEvent{progress: &event}:
				case <-ctx.Done():
				}
			})
			job.events <- jobEvent{result: result}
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
	paths := refreshPaths(egress)
	defer func() {
		for _, path := range paths {
			path.Client.CloseIdleConnections()
		}
	}()
	p, err := subs.NewProvidersFromConfig(generation.Providers, s.options.StateDir, cfg.RefreshSeconds, subs.Fetcher{Paths: paths}, s.options.Log)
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

// refreshPaths are the provider fetch paths: the system bootstrap dialer
// until a core runs, then the running core's subscription outbounds in
// order, where "direct" is the bootstrap dialer and an empty list is the
// core's default outbound.
func refreshPaths(egress refreshEgress) []subs.Path {
	client := func(dial func(context.Context, string, string) (net.Conn, error)) *http.Client {
		return &http.Client{Transport: &http.Transport{DialContext: dial, TLSHandshakeTimeout: subs.HandshakeTimeout,
			ResponseHeaderTimeout: subs.ReadTimeout, DisableKeepAlives: true}}
	}
	direct := subs.Path{Name: settings.SubscriptionDirect, Client: client(egress.dialer.DialContext)}
	if egress.core == nil {
		return []subs.Path{direct}
	}
	tags := egress.paths
	if len(tags) == 0 {
		tags = []string{""}
	}
	paths := make([]subs.Path, 0, len(tags))
	for _, tag := range tags {
		if tag == settings.SubscriptionDirect {
			paths = append(paths, direct)
			continue
		}
		core, tag := egress.core, tag
		name := tag
		if name == "" {
			name = "default"
		}
		paths = append(paths, subs.Path{Name: name, Client: client(func(ctx context.Context, network, address string) (net.Conn, error) {
			ctx, cancel := context.WithTimeout(ctx, subs.HandshakeTimeout)
			defer cancel()
			return core.DialContext(ctx, tag, network, address)
		})})
	}
	return paths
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
