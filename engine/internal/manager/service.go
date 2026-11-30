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
	"sync/atomic"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/control"
	"github.com/stek29/spoofskipper/engine/internal/engine"
	"github.com/stek29/spoofskipper/engine/internal/measure"
	"github.com/stek29/spoofskipper/engine/internal/policy"
	"github.com/stek29/spoofskipper/engine/internal/render"
	"github.com/stek29/spoofskipper/engine/internal/scheduler"
	"github.com/stek29/spoofskipper/engine/internal/settings"
	"github.com/stek29/spoofskipper/engine/internal/subs"
)

type Options struct {
	ConfigDir   string
	StateDir    string
	Socket      string
	Diagnostics bool
	Log         func(string, map[string]any)
}

type Status struct {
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
	options  Options
	requests chan string
	status   atomic.Value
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
	if options.Log == nil {
		options.Log = func(string, map[string]any) {}
	}
	s := &Service{options: options, requests: make(chan string, 8)}
	s.status.Store(Status{CoreVersion: engine.Version()})
	return s, nil
}

// Request queues an operation; success means accepted, not activated.
func (s *Service) Request(command string) error {
	if command != "reload" && command != "refresh" {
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

func (s *Service) loadSettings() settings.Settings {
	cfg, err := settings.Load(s.options.ConfigDir)
	if err != nil {
		s.options.Log("settings_invalid", map[string]any{"probes_enabled": false, "managed_selectors": []string{}})
		return settings.Defaults()
	}
	return cfg
}

func (s *Service) Run(parent context.Context) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	if err := os.MkdirAll(s.options.StateDir, 0o700); err != nil {
		return errors.New("cannot create manager state directory")
	}
	server, err := control.New(s.options.Socket, s.Status, s.Request)
	if err != nil {
		return err
	}
	defer server.Close()
	tracker := &engine.TrafficTracker{}
	coreCtx := engine.RuntimeContext(engine.WithBasePath(ctx, s.options.ConfigDir), s.options.Diagnostics)
	coreCtx = engine.WithTrafficTracker(coreCtx, tracker)
	lifecycle := &Lifecycle{Dir: s.options.StateDir, Factory: coreFactory{coreCtx}, Log: s.options.Log}
	defer lifecycle.Close()
	probes := scheduler.New(filepath.Join(s.options.StateDir, "measurements.json"), s.options.Log)
	defer probes.Close()
	cfg := s.loadSettings()
	activeSettings := settings.Defaults()
	if err := server.Listen(cfg.DashboardListen); err != nil {
		s.options.Log("dashboard_listen_failed", nil)
	}
	if err := lifecycle.Recover(ctx); err != nil {
		return err
	}
	if lifecycle.Core != nil {
		if config, err := render.Decode(lifecycle.Current); err == nil {
			// Saved routing is usable immediately; ownership waits for a checked
			// render under the current settings and provider definitions.
			if err := probes.Configure(ctx, lifecycle.Core, nil, config, nil, settings.Defaults()); err != nil {
				s.options.Log("scheduler_configure_failed", nil)
			}
		}
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	attempts := map[string]time.Time{}
	var taskAttempts map[string]time.Time
	next := time.Now()
	backoff := seconds(cfg.BootstrapBackoffSeconds)
	results := make(chan *prepared, 1)
	var taskCancel context.CancelFunc
	var retrySnapshots map[string]*subs.Snapshot
	working, cached, force, queuedReload, queuedRefresh := false, true, false, false, false
	lastEvent := "manager_started"
	lastUpdate := time.Now()
	defer func() {
		if taskCancel != nil {
			taskCancel()
			<-results
		}
	}()
	update := func() {
		_, stuck := render.RenderState()
		s.status.Store(Status{Running: lifecycle.Core != nil, Refreshing: working, RenderStuck: stuck, LastEvent: lastEvent, LastUpdate: lastUpdate, CoreVersion: engine.Version(), Measurements: probes.Snapshot(time.Now()), PassiveTraffic: tracker.Snapshot()})
	}
	for {
		if !working && !time.Now().Before(next) {
			cfg = s.loadSettings()
			probes.Restrict(cfg)
			if err := server.Listen(cfg.DashboardListen); err != nil {
				s.options.Log("dashboard_listen_failed", nil)
			}
			taskCtx, stop := context.WithCancel(ctx)
			taskCancel = stop
			core := lifecycle.Core
			working = true
			cachedOnly, forceFetch, pending := cached, force, retrySnapshots
			cached, force = false, false
			taskAttempts = maps.Clone(attempts)
			go func(cfg settings.Settings) {
				result := s.refresh(taskCtx, core, cfg, taskAttempts, cachedOnly, forceFetch, pending)
				results <- result
			}(cfg)
		}
		update()
		select {
		case <-ctx.Done():
			return nil
		case command := <-s.requests:
			if command == "refresh" {
				queuedRefresh = true
			} else {
				queuedReload = true
			}
			probes.Restrict(s.loadSettings())
			if taskCancel != nil {
				taskCancel()
			} else {
				cached, force = !queuedRefresh, queuedRefresh
				queuedReload, queuedRefresh = false, false
				retrySnapshots = nil
				next = time.Now()
			}
		case result := <-results:
			taskCancel()
			taskCancel = nil
			working = false
			if queuedReload || queuedRefresh {
				cached, force = !queuedRefresh, queuedRefresh
				queuedReload, queuedRefresh = false, false
				retrySnapshots = nil
				next = time.Now()
				continue
			}
			attempts = taskAttempts
			if result.err == nil {
				probes.Invalidate()
				result.err = lifecycle.applyPrepared(ctx, result)
				if errors.Is(result.err, ErrRecovery) {
					return result.err
				}
				if result.err == nil {
					if err := s.configure(ctx, probes, lifecycle.Core, result.config, result.candidates, cfg); err != nil {
						s.options.Log("scheduler_configure_failed", nil)
					}
					activeSettings = cfg
					result.err = result.commit(attempts)
				} else if lifecycle.Core != nil {
					// Rebuild the old scheduler under the new ownership restrictions.
					if old, err := render.Decode(lifecycle.Current); err == nil {
						restricted := activeSettings
						restricted.ManagedSelectors = nil
						for _, tag := range activeSettings.ManagedSelectors {
							for _, allowed := range cfg.ManagedSelectors {
								if tag == allowed {
									restricted.ManagedSelectors = append(restricted.ManagedSelectors, tag)
								}
							}
						}
						restricted.ProbesEnabled = activeSettings.ProbesEnabled && cfg.ProbesEnabled
						candidates, _, err := candidateGraph(old, result.providers, result.providers.Snapshots, restricted)
						if err == nil {
							_ = s.configure(ctx, probes, lifecycle.Core, old, candidates, restricted)
						}
						activeSettings = restricted
					}
				}
			}
			next = result.next
			lastUpdate = time.Now()
			if result.err != nil {
				lastEvent = "refresh_failed"
				fields := map[string]any{}
				if s.options.Diagnostics {
					fields["diagnostic"] = result.err.Error()
				}
				s.options.Log(lastEvent, fields)
				if lifecycle.Core == nil {
					retrySnapshots = result.snapshots
					next = time.Now().Add(backoff)
					backoff = min(backoff*2, seconds(cfg.BootstrapBackoffMaxSeconds))
				} else if next.Before(time.Now().Add(5 * time.Second)) {
					next = time.Now().Add(5 * time.Second)
				}
			} else {
				lastEvent = "refresh_completed"
				retrySnapshots = nil
				backoff = seconds(cfg.BootstrapBackoffSeconds)
			}
		case now := <-ticker.C:
			if err := lifecycle.expireRetired(now); err != nil {
				return err
			}
			probes.Tick(now)
		}
	}
}

func (s *Service) refresh(ctx context.Context, core Core, cfg settings.Settings, attempts map[string]time.Time, cached, force bool, pending map[string]*subs.Snapshot) *prepared {
	result := &prepared{next: time.Now().Add(seconds(cfg.RefreshSeconds)), snapshots: pending}
	var dial func(context.Context, string, string) (net.Conn, error)
	if core != nil {
		dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			return core.DialContext(ctx, engine.UplinkTag, network, address)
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
	p, err := subs.NewProviders(s.options.ConfigDir, s.options.StateDir, cfg.RefreshSeconds, subs.Fetcher{Client: &http.Client{Transport: transport}}, s.options.Log)
	if err != nil {
		result.err = err
		return result
	}
	if cached {
		pending = p.Snapshots
	} else {
		pending, err = fetchSnapshots(ctx, p, attempts, core == nil, force, pending)
	}
	result.snapshots = pending
	result.next = p.NextRefresh(attempts)
	if err == nil && len(pending) == 0 && p.Config.Configured() {
		err = errors.New("waiting for provider snapshots")
		result.snapshots = nil
	}
	if err == nil {
		prepared, prepareErr := prepare(ctx, s.options.ConfigDir, cfg, p, pending, s.options.Diagnostics)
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

func (s *Service) configure(ctx context.Context, probes *scheduler.Scheduler, core Core, config render.Config, candidates []policy.Candidate, cfg settings.Settings) error {
	var client scheduler.ProbeClient
	if cfg.ProbesEnabled {
		skip, evidence, maximum := cfg.ThroughputBytes()
		c, err := measure.New(measure.Config{URLs: cfg.ProbeURLs, CABundle: cfg.ProbeCABundle, ProbeTimeout: seconds(cfg.ProbeTimeout), ProbeStallTimeout: seconds(cfg.ProbeStallTimeout), ThroughputSeconds: seconds(cfg.ThroughputSeconds), SkipBytes: skip, EvidenceBytes: evidence, MaxBytes: maximum, RateCapMbps: cfg.RateCapMbps, UplinkURLs: cfg.UplinkURLs, DirectTag: engine.UplinkTag}, core.DialContext)
		if err != nil {
			return err
		}
		client = c
	}
	return probes.Configure(ctx, core, client, config, candidates, cfg)
}
