// SPDX-License-Identifier: GPL-3.0-or-later

// Package scheduler runs bounded probes and applies selector policy on one owner goroutine.
package scheduler

import (
	"context"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/measure"
	"github.com/stek29/spoofskipper/engine/internal/policy"
	"github.com/stek29/spoofskipper/engine/internal/render"
	"github.com/stek29/spoofskipper/engine/internal/settings"
)

type ProbeClient interface {
	Run(context.Context, string, measure.Kind, int) measure.Result
	UplinkUp(context.Context) bool
	Close()
}

type Core interface {
	Selections() map[string]string
	Select(string, string) error
}

// selectionComparer lets a core confirm unchanged selections without building a map.
type selectionComparer interface {
	SelectionsEqual(map[string]string) bool
}

type downloadSource interface {
	DownloadGeneration(key policy.Key, path string) uint64
	HasRecentDownload(key policy.Key, path string, generation uint64, since time.Time, minimum uint64) bool
	PassiveFailures(key policy.Key, path string, generation uint64) (attempts, failures, download uint64)
}

type Scheduler struct {
	downloads        downloadSource
	passive          map[policy.Key]*throughputDeferral
	deferralsStarted uint64
	passiveConfirmAt map[policy.Key]time.Time

	log         func(string, map[string]any)
	store       *policy.Store
	core        Core
	client      ProbeClient
	ctx         context.Context
	cfg         settings.Settings
	graph       *render.Graph
	definitions map[string]policy.Key
	candidates  map[policy.Key]policy.Candidate
	samples     map[policy.Key]*policy.Sample
	order       []policy.Key
	paths       map[policy.Key]string
	active      map[string]string
	selections  map[string]string
	managed     []string
	policies    map[string]*policy.Policy
	reasons     map[string]string
	decisions   map[string]decisionRecord
	inspectedAt time.Time
	rotation    map[string]time.Time
	// standbyGroups is standbys' reusable per-provider scratch.
	standbyGroups map[string][]rankedKey
	// scheduleOrder is schedule's reusable ordering buffer.
	scheduleOrder []policy.Key
	// members caches each managed selector's leaves for the configured graph.
	members map[string][]string

	jobs          map[policy.Key]job
	held          map[policy.Key]measure.Result
	uplink        *uplinkJob
	uplinkDown    bool
	uplinkChecked time.Time
	probeLogs     map[policy.Key]map[measure.Kind]probeLog
}

type job struct {
	kind             measure.Kind
	path             string
	cancel           context.CancelFunc
	done             <-chan measure.Result
	rotated          bool
	previousRotation time.Time
}

type uplinkJob struct {
	cancel context.CancelFunc
	done   <-chan bool
}

func New(statePath string, log func(string, map[string]any)) *Scheduler {
	if log == nil {
		log = func(string, map[string]any) {}
	}
	store, err := policy.OpenStore(statePath, time.Now())
	if err != nil {
		log("measurement_state_invalid", nil)
	}
	return &Scheduler{
		log: log, store: store, rotation: store.Rotation(),
		policies: map[string]*policy.Policy{}, reasons: map[string]string{}, decisions: map[string]decisionRecord{},
		jobs: map[policy.Key]job{}, held: map[policy.Key]measure.Result{},
		passive: make(map[policy.Key]*throughputDeferral),
	}
}

// Configure transfers ownership of client to the scheduler.
func (s *Scheduler) Configure(ctx context.Context, core Core, client ProbeClient, config render.Config, candidates []policy.Candidate, cfg settings.Settings) error {
	s.Invalidate()
	clear(s.probeLogs)
	clear(s.decisions)
	if !cfg.ProbesEnabled {
		if client != nil {
			client.Close()
		}
		clear(s.passive)
		s.cfg, s.managed = cfg, nil
		s.policies, s.reasons = map[string]*policy.Policy{}, map[string]string{}
		return nil
	}
	if err := s.configure(ctx, core, client, config, candidates, cfg); err != nil {
		if client != nil {
			client.Close()
		}
		clear(s.passive)
		s.cfg = settings.Settings{}
		s.managed = nil
		return err
	}
	return nil
}

func (s *Scheduler) configure(ctx context.Context, core Core, client ProbeClient, config render.Config, candidates []policy.Candidate, cfg settings.Settings) error {
	if core == nil || client == nil || len(cfg.ProbeURLs) == 0 || cfg.ProbeWorkers < 1 || cfg.ProbeWorkers > 4 {
		return errors.New("invalid probe runtime")
	}
	graph, err := render.NewGraph(config)
	if err != nil {
		return err
	}
	if err := graph.Validate(); err != nil {
		return err
	}
	definitions := make(map[string]policy.Key, len(graph.Entries))
	for tag, entry := range graph.Entries {
		key, err := policy.SampleKey(entry)
		if err != nil {
			return err
		}
		definitions[tag] = key
	}
	proxyTags := render.ProxyTags(config)
	entries := make(map[policy.Key]policy.Candidate, len(candidates))
	samples := make(map[policy.Key]*policy.Sample, len(candidates))
	paths := make(map[policy.Key]string, len(candidates))
	for _, candidate := range candidates {
		tag := candidate.Key.Tag
		if !proxyTags[tag] {
			continue
		}
		candidate.Key, candidate.Outbound = definitions[tag], graph.Entries[tag]
		key := candidate.Key
		entries[key] = candidate
		if old := s.samples[key]; old != nil {
			samples[key], paths[key] = old, s.paths[key]
		} else {
			samples[key] = policy.NewSample()
		}
	}
	managed := slices.Clone(cfg.ManagedSelectors)
	for _, selector := range managed {
		if graph.Entries[selector]["type"] != "selector" {
			return errors.New("managed selector is missing or incompatible")
		}
	}
	s.managed = managed
	for selector := range s.policies {
		if !slices.Contains(managed, selector) {
			delete(s.policies, selector)
			delete(s.reasons, selector)
			delete(s.decisions, selector)
		}
	}
	if !sameThroughputSettings(s.cfg, cfg) {
		clear(s.passive)
	}
	for key := range s.passive {
		if _, exists := entries[key]; !exists {
			delete(s.passive, key)
		}
	}
	s.ctx, s.core, s.client, s.cfg = ctx, core, client, cfg
	s.downloads, _ = core.(downloadSource)
	s.graph, s.definitions = graph, definitions
	s.members = nil
	s.candidates, s.samples, s.paths = entries, samples, paths
	s.order = slices.SortedFunc(maps.Keys(entries), compareKeys)
	s.uplinkDown, s.uplinkChecked = false, time.Time{}
	s.selections = nil
	s.inspect()
	return nil
}

// Restrict applies revocations immediately. A checked Configure can grant ownership.
func (s *Scheduler) Restrict(cfg settings.Settings) {
	allowed := s.managed[:0]
	for _, selector := range s.managed {
		if cfg.ProbesEnabled && slices.Contains(cfg.ManagedSelectors, selector) {
			allowed = append(allowed, selector)
		} else {
			delete(s.policies, selector)
			delete(s.reasons, selector)
			delete(s.decisions, selector)
		}
	}
	s.managed = allowed
	if !cfg.ProbesEnabled {
		s.Invalidate()
		clear(s.passive)
		s.cfg.ProbesEnabled = false
	}
}

// Invalidate quiesces traffic before the caller can close or recreate the core.
func (s *Scheduler) Invalidate() {
	if s.client != nil {
		s.checkpoint(time.Now(), true)
	}
	s.drain(true)
	s.core, s.client, s.ctx, s.downloads = nil, nil, nil, nil
}

func (s *Scheduler) drain(closeClient bool) {
	for _, j := range s.jobs {
		j.cancel()
	}
	if s.uplink != nil {
		s.uplink.cancel()
	}
	if closeClient && s.client != nil {
		s.client.Close()
	}
	for key, j := range s.jobs {
		<-j.done
		s.rearm(key, j.kind)
		if j.rotated {
			s.rotation[s.candidates[key].ProbeProvider()] = j.previousRotation
		}
	}
	if s.uplink != nil {
		<-s.uplink.done
		s.uplink = nil
	}
	for key, result := range s.held {
		s.rearm(key, result.Probe)
	}
	clear(s.jobs)
	clear(s.held)
}

func (s *Scheduler) rearm(key policy.Key, kind measure.Kind) {
	if sample := s.samples[key]; sample != nil {
		delete(sample.Last, kind)
		if sample.FailedProbe == kind && sample.Failures > 0 && sample.Health != policy.Failed {
			sample.Confirm = kind
		}
	}
}

func (s *Scheduler) Close() {
	if s.client != nil && s.ctx.Err() == nil {
		s.inspect()
		s.collect(time.Now())
	}
	s.Invalidate()
	clear(s.passive)
}

func (s *Scheduler) Tick(now time.Time) {
	if s.client == nil || s.ctx.Err() != nil {
		return
	}
	s.inspect()
	s.collect(now)
	s.checkUplink(now)
	if !s.uplinkDown {
		requested := s.applyPolicy(now)
		s.passiveConfirm(now)
		s.schedule(now, requested)
	} else {
		for _, d := range s.passive {
			d.stop("uplink_down")
		}
	}
	s.checkpoint(now, false)
}

func (s *Scheduler) checkpoint(now time.Time, force bool) {
	interrupted := make([]policy.Interruption, 0, len(s.jobs)+len(s.held))
	for key, j := range s.jobs {
		interrupted = append(interrupted, policy.Interruption{
			Test: policy.Test{Key: key, Probe: j.kind}, Provider: s.candidates[key].ProbeProvider(),
		})
	}
	for key, result := range s.held {
		interrupted = append(interrupted, policy.Interruption{
			Test: policy.Test{Key: key, Probe: result.Probe}, Provider: s.candidates[key].ProbeProvider(),
		})
	}
	err := s.store.Checkpoint(now, policy.CheckpointState{
		Samples: s.samples, Paths: s.paths, Rotation: s.rotation, Interrupted: interrupted,
	}, force)
	if err != nil {
		s.log("measurement_state_write_failed", nil)
	}
}
