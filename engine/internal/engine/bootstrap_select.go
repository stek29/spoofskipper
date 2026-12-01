// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing/service"
)

func (r bootstrapResource) sameGate(other bootstrapResource) bool {
	return r.origin == other.origin && r.clash == other.clash && r.detour == other.detour &&
		r.defaultOutbound == other.defaultOutbound && reflect.DeepEqual(r.httpOptions, other.httpOptions)
}

const (
	bootstrapGateTimeout = 2 * time.Second
	bootstrapMaxGates    = 384
)

func discoverBootstrapChoices(startup, lifetime context.Context, options option.Options, previous map[string]string, resources []bootstrapResource) (choices, winners map[string]string, err error) {
	ctx := service.ExtendContext(lifetime)
	cache, closeCache := openBootstrapCache(ctx, options.Experimental)
	defer closeCache()
	if cache != nil {
		service.MustRegister[adapter.CacheFile](ctx, &bootstrapCache{CacheFile: cache, readOnly: true, choices: previous})
	}
	pending := make([]bootstrapResource, 0, len(resources))
	for _, resource := range resources {
		if resource.ruleSet == nil || !bootstrapRuleSetCached(ctx, resource.ruleTag, *resource.ruleSet) {
			if !slices.ContainsFunc(pending, func(other bootstrapResource) bool {
				return resource.sameGate(other)
			}) {
				pending = append(pending, resource)
			}
		}
	}
	if len(pending) == 0 {
		return previous, nil, nil
	}

	mini := bootstrapMiniOptions(options)
	withRules, cleanupRules := bootstrapDNSResources(ctx, &mini)
	defer cleanupRules()
	ctx = bootstrapRegistryContext(ctx, func(key, value any) any {
		if _, ok := key.(*adapter.DNSRouter); ok {
			return bootstrapDNSRouter{DNSRouter: value.(adapter.DNSRouter), requiresRules: withRules}
		}
		return value
	})
	service.MustRegisterPtr(ctx, urltest.NewHistoryStorage())
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(startup, cancel)
	defer stop()
	for _, outbound := range mini.Outbounds {
		if selector, ok := outbound.Options.(*option.SelectorOutboundOptions); ok {
			if target := previous[outbound.Tag]; includesChoice(selector.Outbounds, target) {
				selector.Default = target
			}
		}
	}
	instance, err := startConfigured(ctx, mini, nil, false, nil)
	if err != nil {
		return nil, nil, err
	}
	defer func() { err = errors.Join(err, instance.Close()) }()

	initial := instance.Selections()
	selection := bootstrapSelection{instance: instance, options: mini, remaining: bootstrapMaxGates}
	if err := selection.establish(startup, pending); err != nil {
		return nil, nil, err
	}
	choices = maps.Clone(previous)
	if choices == nil {
		choices = make(map[string]string)
	}
	winners = make(map[string]string)
	for tag, target := range instance.Selections() {
		ob, _ := instance.box.Outbound().Outbound(tag)
		if _, ok := ob.(*group.Selector); ok {
			choices[tag] = target
			if target != initial[tag] {
				winners[tag] = target
			}
		}
	}
	return choices, winners, nil
}

type bootstrapSelection struct {
	instance  *Instance
	options   option.Options
	remaining int
}

func (s *bootstrapSelection) establish(ctx context.Context, resources []bootstrapResource) error {
	validated := make([]bootstrapResource, 0, len(resources))
	for _, resource := range resources {
		if s.gate(ctx, resource) {
			validated = append(validated, resource)
			continue
		}
		if !s.search(ctx, resource, validated, make(map[string]bool)) {
			if err := ctx.Err(); err != nil {
				return err
			}
			return errors.New("no working configured startup resource path")
		}
		validated = append(validated, resource)
	}
	return ctx.Err()
}

func (s *bootstrapSelection) selectors(resource bootstrapResource) []*group.Selector {
	manager := s.instance.box.Outbound()
	var root adapter.Outbound
	if resource.detour != "" {
		root, _ = manager.Outbound(resource.detour)
	} else if resource.defaultOutbound {
		root = manager.Default()
	}
	var selectors []*group.Selector
	seen, seenDNS := make(map[string]bool), make(map[string]bool)
	var visit func(adapter.Outbound)
	var visitDNS func(option.DialerOptions)
	lookup := func(tag string) adapter.Outbound {
		ob, _ := manager.Outbound(tag)
		return ob
	}
	visitDNS = func(dial option.DialerOptions) {
		resolver := dial.DomainResolver
		if resolver == nil && s.options.Route != nil {
			resolver = s.options.Route.DefaultDomainResolver
		}
		if s.options.DNS == nil {
			return
		}
		tag := ""
		if resolver != nil {
			tag = resolver.Server
		} else if len(s.options.DNS.Servers) == 1 {
			tag = s.options.DNS.Servers[0].Tag
		}
		if tag == "" || seenDNS[tag] {
			return
		}
		seenDNS[tag] = true
		for _, server := range s.options.DNS.Servers {
			if server.Tag == tag {
				if opts, ok := server.Options.(option.DialerOptionsWrapper); ok {
					dial := opts.TakeDialerOptions()
					visit(lookup(dial.Detour))
					if hasDomainServer(server.Options) && (dial.Detour == "" || dial.DomainResolver != nil) {
						visitDNS(dial)
					}
				}
				break
			}
		}
	}
	visit = func(outbound adapter.Outbound) {
		if outbound == nil || seen[outbound.Tag()] {
			return
		}
		seen[outbound.Tag()] = true
		children := outbound.Dependencies()
		if selector, ok := outbound.(*group.Selector); ok {
			selectors = append(selectors, selector)
			if selected := selector.Selected("tcp"); selected != nil {
				children = []string{selected.Tag()}
			} else {
				children = nil
			}
		}
		for _, child := range children {
			visit(lookup(child))
		}
		for _, config := range s.options.Outbounds {
			if config.Tag == outbound.Tag() {
				if opts, ok := config.Options.(option.DialerOptionsWrapper); ok {
					dial := opts.TakeDialerOptions()
					if (hasDomainServer(config.Options) || outbound.Type() == "direct") && (dial.Detour == "" || dial.DomainResolver != nil) {
						visitDNS(dial)
					}
				}
				break
			}
		}
	}
	visit(root)
	if !resource.clash {
		path := resource.effectiveHTTPOptions(s.options)
		if path.DomainResolver != nil || (!path.DefaultOutbound && path.Detour == "") || path.ResolveOnDetour {
			visitDNS(path.DialerOptions)
		}
	}
	return selectors
}

func hasDomainServer(opts any) bool {
	server, ok := opts.(option.ServerOptionsWrapper)
	if !ok {
		return false
	}
	host := server.TakeServerOptions().Server
	_, err := netip.ParseAddr(host)
	return host != "" && err != nil
}

func (s *bootstrapSelection) search(ctx context.Context, resource bootstrapResource, validated []bootstrapResource, assigned map[string]bool) bool {
	if ctx.Err() != nil || s.remaining <= 0 {
		return false
	}
	selectors := s.selectors(resource)
	index := slices.IndexFunc(selectors, func(selector *group.Selector) bool { return !assigned[selector.Tag()] })
	if index < 0 {
		if !s.gate(ctx, resource) {
			return false
		}
		for _, earlier := range validated {
			if !s.gate(ctx, earlier) {
				return false
			}
		}
		return true
	}
	selector := selectors[index]
	assigned[selector.Tag()] = true
	defer delete(assigned, selector.Tag())
	current := selector.Selected("tcp")
	members := slices.Clone(selector.All())
	if current != nil {
		if i := slices.Index(members, current.Tag()); i >= 0 {
			members[0], members[i] = members[i], members[0]
		}
	}
	for _, member := range members {
		if ctx.Err() != nil || s.remaining <= 0 {
			break
		}
		if selector.SelectOutbound(member) && s.search(ctx, resource, validated, assigned) {
			return true
		}
	}
	if current != nil {
		selector.SelectOutbound(current.Tag())
	}
	return false
}

func (s *bootstrapSelection) gate(ctx context.Context, resource bootstrapResource) bool {
	if ctx.Err() != nil || s.remaining <= 0 {
		return false
	}
	s.remaining--
	ctx, cancel := context.WithTimeout(ctx, bootstrapGateTimeout)
	defer cancel()
	return resource.check(ctx, s.instance) == nil
}
