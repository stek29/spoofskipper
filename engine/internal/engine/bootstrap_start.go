// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"maps"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"
)

const bootstrapTimeout = 30 * time.Second

// StartBootstrap verifies the configured startup paths in a disposable box
// before constructing the serving box. The serving context outlives startup.
func StartBootstrap(lifetime, startup context.Context, cfg *PreparedConfig, previous map[string]string) (*Instance, error) {
	if cfg.CapturePlan() != nil && lifetime.Value(captureEventsKey{}) == nil {
		return nil, ErrCaptureUnavailable
	}
	ctx, cancel := context.WithCancel(startup)
	if _, bounded := startup.Deadline(); !bounded {
		cancel()
		ctx, cancel = context.WithTimeout(startup, bootstrapTimeout)
	}
	defer cancel()
	stopLifetime := context.AfterFunc(lifetime, cancel)
	defer stopLifetime()

	options := cfg.Options()
	resources, err := bootstrapResources(lifetime, options)
	if err != nil {
		return nil, coreError(lifetime, err, "invalid bootstrap resource configuration")
	}
	previous = validBootstrapChoices(options, previous)
	choices := previous
	var winners map[string]string
	if len(resources) > 0 {
		choices, winners, err = discoverBootstrapChoices(ctx, lifetime, cfg.Options(), previous, resources)
		if err != nil {
			return nil, coreError(lifetime, err, "outbound bootstrap failed")
		}
	}

	// Cache lookups override authored defaults. Use an instance-local override
	// at selector initialization, leaving persistent choices alone until the
	// serving core has started.
	for _, outbound := range options.Outbounds {
		if selector, ok := outbound.Options.(*option.SelectorOutboundOptions); ok {
			if target := choices[outbound.Tag]; includesChoice(selector.Outbounds, target) {
				selector.Default = target
			}
		}
	}
	fullCtx, cancelFull := context.WithCancel(lifetime)
	stopStart := context.AfterFunc(ctx, cancelFull)
	for _, resource := range resources {
		if resource.clash {
			clash := options.Experimental.ClashAPI
			var release func()
			fullCtx, clash.ExternalUIDownloadDetour, release = bootstrapClashContext(fullCtx, ctx, options, clash.ExternalUIDownloadDetour)
			defer release()
			break
		}
	}
	instance, err := startBootstrapCore(fullCtx, options, cfg, choices, winners, stopStart, ctx)
	return finishBootstrapCore(instance, err, cancelFull)
}

func startBootstrapCore(ctx context.Context, options option.Options, cfg *PreparedConfig, choices, winners map[string]string, stopStart func() bool, startup context.Context) (*Instance, error) {
	instance, err := startConfigured(ctx, options, cfg.trafficDefinitions, true, func(boxCtx context.Context) error {
		if cache := service.FromContext[adapter.CacheFile](boxCtx); cache != nil {
			service.MustRegister[adapter.CacheFile](boxCtx, &bootstrapCache{CacheFile: cache, choices: choices, pending: winners})
		}
		return captureSources(boxCtx, cfg)
	})
	stopped := stopStart()
	if !stopped && err == nil {
		return nil, errors.Join(startup.Err(), instance.Close())
	}
	if err != nil && startup.Err() != nil {
		return nil, startup.Err()
	}
	return instance, err
}

func finishBootstrapCore(instance *Instance, err error, cancel context.CancelFunc) (*Instance, error) {
	if err != nil {
		cancel()
		return nil, err
	}
	// The child cancellation releases its parent registration when this box
	// closes. Instance.Close also cancels its own scope before closing the box.
	context.AfterFunc(instance.Context(), cancel)
	if cache, ok := service.FromContext[adapter.CacheFile](instance.Context()).(*bootstrapCache); ok {
		cache.clearChoices()
	}
	return instance, nil
}

func includesChoice(members []string, target string) bool {
	if target == "" {
		return false
	}
	for _, member := range members {
		if member == target {
			return true
		}
	}
	return false
}

func bootstrapMiniOptions(options option.Options) option.Options {
	options.Inbounds = nil
	options.Services = nil
	options.Experimental = nil
	options.NTP = nil
	if options.Log != nil {
		options.Log.Output = ""
	}
	if options.Route != nil {
		options.Route.Rules = nil
		options.Route.GeoIP = nil
		options.Route.Geosite = nil
		options.Route.FindProcess = false
		options.Route.FindNeighbor = false
	}
	return options
}

func validBootstrapChoices(options option.Options, choices map[string]string) map[string]string {
	if len(choices) == 0 {
		return nil
	}
	valid := maps.Clone(choices)
	for tag := range valid {
		keep := false
		for _, outbound := range options.Outbounds {
			if outbound.Tag == tag {
				selector, ok := outbound.Options.(*option.SelectorOutboundOptions)
				keep = ok && includesChoice(selector.Outbounds, valid[tag])
				break
			}
		}
		if !keep {
			delete(valid, tag)
		}
	}
	return valid
}

func bootstrapDNSRuleSets(rules []option.DNSRule, tags map[string]bool) {
	for _, rule := range rules {
		if rule.Type == C.RuleTypeLogical {
			bootstrapDNSRuleSets(rule.LogicalOptions.Rules, tags)
		} else {
			for _, tag := range rule.DefaultOptions.RuleSet {
				tags[tag] = true
			}
		}
	}
}

// CommitBootstrapSelections persists the choices changed by connectivity
// checks after the manager has accepted the serving generation.
func (i *Instance) CommitBootstrapSelections() error {
	i.access.RLock()
	defer i.access.RUnlock()
	if err := i.ctx.Err(); err != nil {
		return err
	}
	cache, ok := service.FromContext[adapter.CacheFile](i.ctx).(*bootstrapCache)
	if !ok {
		return nil
	}
	return coreError(i.ctx, cache.commit(), "bootstrap selections could not be saved")
}
