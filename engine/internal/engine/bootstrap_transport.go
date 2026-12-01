// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"

	"github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

type bootstrapRegistry struct {
	service.Registry
	wrap func(any, any) any
}

func (r bootstrapRegistry) Register(key, value any) any {
	return r.Registry.Register(key, r.wrap(key, value))
}

func (r bootstrapRegistry) Clone() service.Registry {
	return bootstrapRegistry{Registry: r.Registry.Clone(), wrap: r.wrap}
}

func bootstrapRegistryContext(ctx context.Context, wrap func(any, any) any) context.Context {
	ctx = service.ContextWithDefaultRegistry(ctx)
	return service.ContextWithRegistry(ctx, bootstrapRegistry{
		Registry: service.RegistryFromContext(ctx).Clone(), wrap: wrap,
	})
}

func bootstrapClashContext(lifetime, startup context.Context, options option.Options, detour string) (context.Context, string, func()) {
	tags := make(map[string]bool)
	for _, outbound := range options.Outbounds {
		tags[outbound.Tag] = true
	}
	for _, endpoint := range options.Endpoints {
		tags[endpoint.Tag] = true
	}
	tag := "__spoofskipper_bootstrap_ui"
	for tags[tag] {
		tag += "_"
	}
	var active atomic.Bool
	active.Store(true)
	return bootstrapRegistryContext(lifetime, func(key, value any) any {
		if _, ok := key.(*adapter.OutboundManager); ok {
			return &startupOutboundManager{OutboundManager: value.(adapter.OutboundManager), alias: tag, detour: detour, startup: startup, active: &active}
		}
		return value
	}), tag, func() { active.Store(false) }
}

type startupOutboundManager struct {
	adapter.OutboundManager
	alias   string
	detour  string
	startup context.Context
	active  *atomic.Bool
}

func (m *startupOutboundManager) Outbound(tag string) (adapter.Outbound, bool) {
	if tag != m.alias {
		return m.OutboundManager.Outbound(tag)
	}
	outbound := m.Default()
	if m.detour != "" {
		var ok bool
		outbound, ok = m.OutboundManager.Outbound(m.detour)
		if !ok {
			return nil, false
		}
	}
	if !m.active.Load() {
		return outbound, true
	}
	return startupOutbound{Outbound: outbound, startup: m.startup}, true
}

type startupOutbound struct {
	adapter.Outbound
	startup context.Context
}

func (o startupOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(o.startup, cancel)
	conn, err := o.Outbound.DialContext(ctx, network, destination)
	stop()
	cancel()
	if err != nil {
		return nil, err
	}
	if deadline, ok := o.startup.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			conn.Close()
			return nil, err
		}
	}
	return &startupConn{Conn: conn, stop: context.AfterFunc(o.startup, func() { _ = conn.Close() })}, nil
}

type startupConn struct {
	net.Conn
	stop func() bool
}

func (c *startupConn) Close() error {
	c.stop()
	return c.Conn.Close()
}

type bootstrapDNSRouter struct {
	adapter.DNSRouter
	requiresRules bool
}

type bootstrapDNSKey struct{}

func (r bootstrapDNSRouter) check(ctx context.Context, options adapter.DNSQueryOptions) (context.Context, error) {
	if r.requiresRules && options.Transport == nil {
		return nil, errors.New("bootstrap DNS lookup depends on unavailable rule sets")
	}
	depth, _ := ctx.Value(bootstrapDNSKey{}).(int)
	if depth >= 12 {
		return nil, errors.New("bootstrap DNS resolution dependency cycle")
	}
	return context.WithValue(ctx, bootstrapDNSKey{}, depth+1), nil
}

func (r bootstrapDNSRouter) Lookup(ctx context.Context, domain string, options adapter.DNSQueryOptions) ([]netip.Addr, error) {
	ctx, err := r.check(ctx, options)
	if err != nil {
		return nil, err
	}
	return r.DNSRouter.Lookup(ctx, domain, options)
}

func (r bootstrapDNSRouter) Exchange(ctx context.Context, message *dns.Msg, options adapter.DNSQueryOptions) (*dns.Msg, error) {
	ctx, err := r.check(ctx, options)
	if err != nil {
		return nil, err
	}
	return r.DNSRouter.Exchange(ctx, message, options)
}

func (r bootstrapDNSRouter) ExchangeAsync(ctx context.Context, message *dns.Msg, options adapter.DNSQueryOptions, callback func(*dns.Msg, error)) {
	ctx, err := r.check(ctx, options)
	if err != nil {
		callback(nil, err)
		return
	}
	r.DNSRouter.ExchangeAsync(ctx, message, options, callback)
}
