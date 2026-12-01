// SPDX-License-Identifier: GPL-3.0-or-later

package manager

import (
	"maps"
	"reflect"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/subs"
)

type providerProgress struct {
	loaded      []subs.ProviderStatus
	observation *subs.Observation
}

// Only Run's event loop owns this tracker. Workers send immutable projections;
// status readers never touch worker-owned attempts or pending snapshot maps.
type providerTracker struct {
	specs []subs.Spec
	rows  map[string]subs.ProviderStatus
}

func (t *providerTracker) configure(config subs.Config) {
	previous := map[string]subs.Spec{}
	for _, spec := range t.specs {
		previous[spec.Prefix] = spec
	}
	rows := map[string]subs.ProviderStatus{}
	for _, spec := range config.Subscriptions {
		row := subs.ProviderStatus{Prefix: spec.Prefix, State: "missing", Stale: true}
		if old, ok := previous[spec.Prefix]; ok && reflect.DeepEqual(old, spec) {
			row = t.rows[spec.Prefix]
			row.NextAttempt = nil
		}
		if spec.RefreshSeconds > 0 {
			value := spec.RefreshSeconds
			row.ConfiguredRefreshSeconds = &value
		}
		rows[spec.Prefix] = row
	}
	t.specs, t.rows = config.Subscriptions, rows
}

func (t *providerTracker) progress(progress providerProgress) {
	for _, loaded := range progress.loaded {
		row, ok := t.rows[loaded.Prefix]
		if !ok {
			continue
		}
		row.EffectiveRefreshSeconds = loaded.EffectiveRefreshSeconds
		if row.OutboundCount == nil {
			row.Cached = loaded.Cached
			row.LastSuccess = loaded.LastSuccess
			if row.Cached {
				row.State = "cached"
			}
		}
		t.rows[loaded.Prefix] = row
	}
	if observation := progress.observation; observation != nil {
		row, ok := t.rows[observation.Prefix]
		if !ok {
			return
		}
		at := observation.At.UTC()
		row.State, row.Error = observation.State, observation.Error
		row.NextAttempt = nil
		switch observation.State {
		case "fetching":
			row.LastAttempt = &at
			row.Stale = true
		case "pending":
			row.LastSuccess = &at
		case "error":
			row.Stale = true
		}
		t.rows[observation.Prefix] = row
	}
}

func (t *providerTracker) activate(p *prepared, now time.Time) {
	// Copy snapshots before adding activation timestamps; disk baselines and
	// bootstrap retries continue to refer to the unchanged previous generation.
	pending := maps.Clone(p.snapshots)
	for _, spec := range t.specs {
		row := t.rows[spec.Prefix]
		snapshot := pending[spec.Prefix]
		if snapshot == nil {
			continue
		}
		projected := subs.SnapshotStatus(spec, snapshot)
		changed := row.OutboundCount == nil || !reflect.DeepEqual(row.SnapshotFetchedAt, projected.SnapshotFetchedAt)
		if changed {
			copy := *snapshot
			copy.ActivatedAt = float64(now.UnixNano()) / 1e9
			pending[spec.Prefix] = &copy
			at := now.UTC()
			row.LastActivation = &at
		}
		row.Metadata, row.OutboundCount, row.SnapshotFetchedAt = projected.Metadata, projected.OutboundCount, projected.SnapshotFetchedAt
		if row.LastSuccess == nil {
			row.LastSuccess = projected.LastSuccess
		}
		row.Cached = snapshot == p.providers.Snapshots[spec.Prefix]
		// Cached activation resolves lifecycle failures, but cannot resolve a
		// failed fetch. A new persistence failure is recorded by finish.
		switch row.Error {
		case "activation", "persistence", "superseded":
			row.Error = ""
		}
		if row.Error == "" {
			row.State, row.Stale = "active", false
		}
		t.rows[spec.Prefix] = row
	}
	p.snapshots = pending
}

func (t *providerTracker) finish(p *prepared, attempts map[string]time.Time, next, now time.Time, failure string, bootstrap bool) {
	for _, spec := range t.specs {
		row := t.rows[spec.Prefix]
		if failure != "" && row.Error == "" {
			row.State, row.Error, row.Stale = "error", failure, true
		}
		if p.providers != nil {
			interval := p.providers.RefreshInterval(spec)
			row.EffectiveRefreshSeconds = &interval
			due := p.providers.RefreshAt(spec, attempts)
			if bootstrap && p.snapshots[spec.Prefix] == nil {
				due = next
			}
			if due.Before(next) {
				due = next
			}
			if due.Before(now) {
				due = now
			}
			due = due.UTC()
			row.NextAttempt = &due
		} else {
			row.NextAttempt = nil
		}
		t.rows[spec.Prefix] = row
	}
}

func (t *providerTracker) snapshot(now time.Time) []subs.ProviderStatus {
	rows := make([]subs.ProviderStatus, 0, len(t.specs))
	for _, spec := range t.specs {
		row := t.rows[spec.Prefix]
		if row.NextAttempt != nil && !now.Before(*row.NextAttempt) {
			row.Stale = true
		}
		// Every mutation replaces pointer fields instead of changing their values.
		// The returned slice and metadata projection are never mutated afterward.
		rows = append(rows, row)
	}
	return rows
}
