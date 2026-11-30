// SPDX-License-Identifier: GPL-3.0-or-later

package manager

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"sort"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/config"
	"github.com/stek29/spoofskipper/engine/internal/engine"
	"github.com/stek29/spoofskipper/engine/internal/policy"
	"github.com/stek29/spoofskipper/engine/internal/render"
	"github.com/stek29/spoofskipper/engine/internal/settings"
	"github.com/stek29/spoofskipper/engine/internal/subs"
)

type prepared struct {
	raw        []byte
	config     render.Config
	candidates []policy.Candidate
	members    map[string][]string
	hot        engine.HotConfig
	providers  *subs.Providers
	snapshots  map[string]*subs.Snapshot
	next       time.Time
	err        error
}

// Render builds native config from the generation and the saved provider outputs.
func Render(ctx context.Context, generation *config.Generation, p *subs.Providers, managed, diagnostics bool) (render.Config, error) {
	native, _, err := build(ctx, generation, p, p.Snapshots, managed, diagnostics)
	return native, err
}

func build(ctx context.Context, generation *config.Generation, p *subs.Providers, snapshots map[string]*subs.Snapshot, managed, diagnostics bool) (render.Config, map[string]any, error) {
	outputs := make(map[string]subs.Output, len(snapshots))
	for tag, snapshot := range snapshots {
		outputs[tag] = snapshot.Output
	}
	merged, err := subs.Merge(p.Config.Subscriptions, outputs)
	if err != nil {
		return nil, nil, preparationError("merge provider snapshots", err, diagnostics)
	}
	native, err := generation.Build(ctx, merged, managed)
	return native, merged, err
}

func prepare(ctx context.Context, generation *config.Generation, p *subs.Providers, snapshots map[string]*subs.Snapshot, diagnostics bool) (*prepared, error) {
	if p.Config.Configured() && len(snapshots) == 0 {
		return nil, errors.New("waiting for provider snapshots")
	}
	config, merged, err := build(ctx, generation, p, snapshots, true, diagnostics)
	if err != nil {
		return nil, err
	}
	cfg := generation.Settings
	if err := runtimeConfig(config); err != nil {
		return nil, preparationError("prepare managed core", err, diagnostics)
	}
	candidates, members, err := candidateGraph(config, p, snapshots, cfg)
	if err != nil {
		return nil, preparationError("prepare selector policy", err, diagnostics)
	}
	raw, err := json.Marshal(config)
	if err != nil {
		return nil, err
	}
	hot := engine.HotConfig{Config: config, ManagedSelectors: cfg.ManagedSelectors, SubscriptionTags: subscriptionOrigins(config, merged)}
	return &prepared{raw: raw, config: config, candidates: candidates, members: members, hot: hot, providers: p, snapshots: snapshots}, nil
}

// CheckConfig compiles and checks the same managed core as the service.
func CheckConfig(ctx context.Context, generation *config.Generation, p *subs.Providers, configDir string, diagnostics bool) error {
	base, err := filepath.Abs(configDir)
	if err != nil {
		return preparationError("resolve config directory", err, diagnostics)
	}
	next, err := prepare(ctx, generation, p, p.Snapshots, diagnostics)
	if err != nil {
		return err
	}
	factory := coreFactory{engine.RuntimeContext(engine.WithBasePath(ctx, base), diagnostics)}
	checkErr := factory.Check(ctx, next.raw)
	if err := generation.Verify(); err != nil {
		return err
	}
	if checkErr != nil {
		return preparationError("check", checkErr, diagnostics)
	}
	return nil
}

func preparationError(stage string, err error, diagnostics bool) error {
	if diagnostics {
		return fmt.Errorf("%s: %w", stage, err)
	}
	return errors.New(stage + " failed (diagnostics suppressed to protect secrets; rerun with -diagnostics)")
}

func subscriptionOrigins(config render.Config, merged map[string]any) map[string]bool {
	definitions, _ := merged["outbounds"].([]any)
	providerDefinitions := make(map[string][]byte, len(definitions))
	for _, value := range definitions {
		entry, _ := value.(map[string]any)
		if tag, ok := entry["tag"].(string); ok && tag != "" {
			if data, err := json.Marshal(entry); err == nil {
				providerDefinitions[tag] = data
			}
		}
	}
	result := make(map[string]bool, len(providerDefinitions))
	outbounds, _ := config["outbounds"].([]any)
	for _, value := range outbounds {
		entry, _ := value.(map[string]any)
		tag, _ := entry["tag"].(string)
		if expected, ok := providerDefinitions[tag]; ok {
			if data, err := json.Marshal(entry); err == nil && bytes.Equal(data, expected) {
				result[tag] = true
			}
		}
	}
	return result
}

func runtimeConfig(config render.Config) error {
	g, err := render.NewGraph(config)
	if err != nil {
		return err
	}
	if _, exists := g.Entries[engine.UplinkTag]; exists {
		return errors.New("reserved uplink tag collision")
	}
	outbounds, _ := config["outbounds"].([]any)
	config["outbounds"] = append(outbounds, map[string]any{"type": "direct", "tag": engine.UplinkTag})
	route, exists := config["route"]
	if !exists {
		route = map[string]any{}
		config["route"] = route
	}
	r, ok := route.(map[string]any)
	if !ok {
		return errors.New("route must be an object")
	}
	// Container egress follows the main default route; no WAN name is pinned.
	if _, ok := r["auto_detect_interface"]; !ok {
		r["auto_detect_interface"] = true
	}
	setTunStack(config)
	return render.Validate(config)
}

func setTunStack(config render.Config) {
	if inbounds, ok := config["inbounds"].([]any); ok {
		for _, v := range inbounds {
			if inbound, ok := v.(map[string]any); ok && inbound["type"] == "tun" {
				inbound["stack"] = "system"
				// sing-box 1.14 rejects the old GSO option; the system stack
				// handles this internally.
				delete(inbound, "gso")
			}
		}
	}
}

func candidateGraph(config render.Config, p *subs.Providers, snapshots map[string]*subs.Snapshot, cfg settings.Settings) ([]policy.Candidate, map[string][]string, error) {
	g, err := render.NewGraph(config)
	if err != nil {
		return nil, nil, err
	}
	providers := map[string]string{}
	if p != nil {
		for _, spec := range p.Config.Subscriptions {
			if snapshot := snapshots[spec.Prefix]; snapshot != nil {
				for _, outbound := range snapshot.Output.Outbounds {
					if tag, ok := outbound["tag"].(string); ok {
						providers[tag] = spec.Prefix
					}
				}
			}
		}
	}
	tags := []string{}
	for tag := range render.ProxyTags(config) {
		tags = append(tags, tag)
	}
	sort.Strings(tags)
	var candidates []policy.Candidate
	for _, tag := range tags {
		provider, ok := providers[tag]
		if !ok {
			provider = tag
		}
		if alias, ok := cfg.OutboundProviders[tag]; ok {
			provider = alias
		}
		weight := 1.0
		if v, ok := cfg.ProviderWeights[provider]; ok {
			weight = v
		}
		c, err := policy.NewCandidate(g.Entries[tag], provider, weight)
		if err != nil {
			return nil, nil, err
		}
		candidates = append(candidates, c)
	}
	members := map[string][]string{}
	for tag, entry := range g.Entries {
		if entry["type"] == "selector" {
			for _, v := range entry["outbounds"].([]any) {
				members[tag] = append(members[tag], v.(string))
			}
		}
	}
	return candidates, members, nil
}

func seconds(n float64) time.Duration {
	if n >= float64(math.MaxInt64)/float64(time.Second) {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(n * float64(time.Second))
}

type coreFactory struct{ ctx context.Context }

func (f coreFactory) Check(ctx context.Context, raw []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	opts, err := engine.Parse(f.ctx, raw)
	if err != nil {
		return err
	}
	return engine.Check(f.ctx, opts)
}
func (f coreFactory) Start(ctx context.Context, raw []byte) (Core, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Older saved Python configurations predate the dedicated direct outbound.
	config, err := render.Decode(raw)
	if err != nil {
		return nil, err
	}
	g, err := render.NewGraph(config)
	if err != nil {
		return nil, err
	}
	if entry, exists := g.Entries[engine.UplinkTag]; exists {
		if entry["type"] != "direct" || len(entry) != 2 {
			return nil, errors.New("saved uplink outbound is not the manager direct outbound")
		}
	} else {
		if err := runtimeConfig(config); err != nil {
			return nil, err
		}
	}
	setTunStack(config)
	raw, err = json.Marshal(config)
	if err != nil {
		return nil, err
	}
	return engine.StartConfig(f.ctx, raw)
}
