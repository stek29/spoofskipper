// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"context"
	"errors"

	"github.com/stek29/spoofskipper/engine/internal/policy"
	"github.com/stek29/spoofskipper/engine/internal/render"
)

type trafficTrackerContextKey struct{}

// WithTrafficTracker makes subsequent cores share the same traffic windows.
func WithTrafficTracker(ctx context.Context, tracker *TrafficTracker) context.Context {
	return context.WithValue(ctx, trafficTrackerContextKey{}, tracker)
}

// StartConfig starts a managed core from complete rendered JSON. The traffic
// identities come from that JSON, before sing-box normalizes typed options.
func StartConfig(ctx context.Context, raw []byte) (*Instance, error) {
	opts, err := Parse(ctx, raw)
	if err != nil {
		return nil, err
	}
	config, err := render.Decode(raw)
	if err != nil {
		return nil, coreError(ctx, err, "invalid rendered core configuration")
	}
	graph, err := render.NewGraph(config)
	if err != nil {
		return nil, coreError(ctx, err, "invalid rendered outbound definitions")
	}
	var definitions []policy.Candidate
	for tag := range render.ProxyTags(config) {
		definition, err := trafficDefinition(graph.Entries[tag])
		if err != nil {
			return nil, err
		}
		definitions = append(definitions, definition)
	}
	return start(ctx, opts, definitions, true)
}

func trafficDefinition(raw map[string]any) (policy.Candidate, error) {
	key, err := policy.SampleKey(raw)
	if err != nil {
		return policy.Candidate{}, errors.New("invalid traffic definition")
	}
	return policy.Candidate{Key: key, Outbound: raw}, nil
}
