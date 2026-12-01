// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"context"
	"errors"

	"github.com/stek29/spoofskipper/engine/internal/policy"
)

type trafficTrackerContextKey struct{}

// WithTrafficTracker makes subsequent cores share the same traffic windows.
func WithTrafficTracker(ctx context.Context, tracker *TrafficTracker) context.Context {
	return context.WithValue(ctx, trafficTrackerContextKey{}, tracker)
}

// StartPrepared starts a managed core with an independent copy of the options.
func StartPrepared(ctx context.Context, cfg *PreparedConfig) (*Instance, error) {
	return start(ctx, cfg.Options(), cfg.trafficDefinitions, true)
}

func trafficDefinition(raw map[string]any) (policy.Candidate, error) {
	key, err := policy.SampleKey(raw)
	if err != nil {
		return policy.Candidate{}, errors.New("invalid traffic definition")
	}
	return policy.Candidate{Key: key, Outbound: raw}, nil
}
