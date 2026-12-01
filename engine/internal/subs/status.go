// SPDX-License-Identifier: GPL-3.0-or-later

package subs

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/subs/transform"
)

// ProviderStatus is an owned public view, with no request or outbound data.
type ProviderStatus struct {
	ConfiguredRefreshSeconds *float64   `json:"configured_refresh_seconds"`
	EffectiveRefreshSeconds  *float64   `json:"effective_refresh_seconds"`
	Prefix                   string     `json:"prefix"`
	State                    string     `json:"state"`
	LastAttempt              *time.Time `json:"last_attempt"`
	LastSuccess              *time.Time `json:"last_success"`
	LastActivation           *time.Time `json:"last_activation"`
	SnapshotFetchedAt        *time.Time `json:"snapshot_fetched_at"`
	NextAttempt              *time.Time `json:"next_attempt"`
	OutboundCount            *int       `json:"outbound_count"`
	Cached                   bool       `json:"cached"`
	Stale                    bool       `json:"stale"`
	Error                    string     `json:"error"`
	Metadata                 *Metadata  `json:"metadata"`
}

// Observation is fetch progress only. The manager publishes active metadata
// separately after the entire prepared generation has been activated.
type Observation struct {
	Prefix string
	At     time.Time
	State  string
	Error  string
}

func (p *Providers) observe(prefix, state string, err error) {
	if p.Observe != nil {
		p.Observe(Observation{Prefix: prefix, At: p.now(), State: state, Error: FailureCategory(err)})
	}
}

// FailureCategory is deliberately bounded; upstream errors may contain secrets.
func FailureCategory(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, ErrFetchDeadline), errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, ErrFetchFailed):
		return "fetch"
	case errors.Is(err, ErrHTTPStatus):
		return "http_status"
	case errors.Is(err, ErrHWIDRejected):
		return "hwid_rejected"
	case errors.Is(err, ErrBodyTooLarge):
		return "body_too_large"
	case errors.Is(err, ErrNoLinks), errors.Is(err, ErrEmptyProvider):
		return "empty"
	default:
		return "invalid_subscription"
	}
}

// SnapshotStatus projects only an accepted snapshot. Callers decide whether
// it is active; a persisted snapshot by itself does not prove a running core.
func SnapshotStatus(spec Spec, snapshot *Snapshot) ProviderStatus {
	row := ProviderStatus{Prefix: spec.Prefix, State: "missing", Stale: true}
	if snapshot == nil {
		return row
	}
	count := len(snapshot.Output.Outbounds)
	row.OutboundCount = &count
	row.SnapshotFetchedAt = snapshotTime(snapshot.FetchedAt)
	row.LastSuccess = row.SnapshotFetchedAt
	row.LastActivation = snapshotTime(snapshot.ActivatedAt)
	row.State, row.Cached = "cached", true
	if snapshot.Metadata != nil {
		headers, _ := transform.ReadHeaders(spec.Raw["headers"])
		requestURL, _ := spec.Raw["url"].(string)
		metadata := snapshot.Metadata.Safe(requestURL, headers)
		row.Metadata = &metadata
	}
	return row
}

func snapshotTime(seconds float64) *time.Time {
	if seconds <= 0 || seconds > 253402300799 || math.IsNaN(seconds) || math.IsInf(seconds, 0) {
		return nil
	}
	t := time.Unix(int64(seconds), int64((seconds-math.Trunc(seconds))*1e9)).UTC()
	return &t
}
