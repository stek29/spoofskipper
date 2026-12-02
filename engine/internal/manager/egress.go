// SPDX-License-Identifier: GPL-3.0-or-later

package manager

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/sagernet/sing-box/option"
	"github.com/stek29/spoofskipper/engine/internal/engine"
	"github.com/stek29/spoofskipper/engine/internal/settings"
)

var errSavedEgress = errors.New("saved core has incompatible egress ownership")

// errSavedCapture marks a saved core written with the removed annotated capture
// format. Like errSavedEgress it is retained on disk and stays dormant until a
// fresh render of the (migrated) profile has started.
var errSavedCapture = errors.New("saved core uses the removed capture format")
var errEgressRequired = errors.New("runtime.egress with dns_server is required to serve")
var errEgressRestart = errors.New("runtime.egress changed; restart the service")

func matchesMark(value any, expected uint32) bool {
	raw, err := json.Marshal(value)
	var mark option.FwMark
	return err == nil && json.Unmarshal(raw, &mark) == nil && uint32(mark) == expected
}

func configureNativeEgress(route, uplink map[string]any, policy settings.EgressPolicy) error {
	if value, present := route["auto_detect_interface"]; present && value != false {
		return errors.New("runtime.egress system mode requires route.auto_detect_interface=false")
	}
	if value, present := route["default_mark"]; present && !matchesMark(value, policy.BypassMark) {
		return errors.New("route.default_mark conflicts with runtime.egress")
	}
	route["auto_detect_interface"] = false
	if policy.BypassMark != 0 {
		route["default_mark"] = policy.BypassMark
	}
	// The reserved outbound records the mode and mark in the same journaled
	// native bytes as the rest of the core. Zero is explicit in system mode.
	uplink["routing_mark"] = policy.BypassMark
	return nil
}

func validateNativeEgress(opts option.Options, policy settings.EgressPolicy) error {
	route := opts.Route
	if route == nil || route.AutoDetectInterface || route.DefaultInterface != "" ||
		route.DefaultNetworkStrategy != nil || len(route.DefaultNetworkType) != 0 ||
		len(route.DefaultFallbackNetworkType) != 0 || uint32(route.DefaultMark) != policy.BypassMark {
		return errors.New("native route egress conflicts with runtime.egress")
	}
	check := func(kind string, d option.DialerOptions) error {
		if d.BindInterface != "" || d.Inet4BindAddress != nil || d.Inet6BindAddress != nil ||
			d.NetNs != "" || d.NetworkStrategy != nil || len(d.NetworkType) != 0 ||
			len(d.FallbackNetworkType) != 0 || d.RoutingMark != 0 && uint32(d.RoutingMark) != policy.BypassMark {
			return fmt.Errorf("native %s dialer conflicts with runtime.egress", kind)
		}
		return nil
	}
	checkWrapper := func(kind string, value any) error {
		if wrapper, ok := value.(option.DialerOptionsWrapper); ok {
			return check(kind, wrapper.TakeDialerOptions())
		}
		return nil
	}
	for _, inbound := range opts.Inbounds {
		if tun, ok := inbound.Options.(*option.TunInboundOptions); ok &&
			(tun.AutoRoute || tun.AutoRedirect || tun.NetNs != "") {
			return errors.New("runtime.egress system mode requires TUN auto_route and auto_redirect off in the host namespace")
		}
	}
	for _, outbound := range opts.Outbounds {
		if err := checkWrapper("outbound", outbound.Options); err != nil {
			return err
		}
	}
	for _, endpoint := range opts.Endpoints {
		if _, ok := endpoint.Options.(*option.TailscaleEndpointOptions); ok {
			// Its magicsock transport installs its own default link control.
			return errors.New("native Tailscale endpoints do not support runtime.egress system mode")
		}
		if err := checkWrapper("endpoint", endpoint.Options); err != nil {
			return err
		}
	}
	if opts.DNS != nil {
		for _, server := range opts.DNS.Servers {
			if err := checkWrapper("DNS", server.Options); err != nil {
				return err
			}
		}
	}
	if opts.NTP != nil {
		if err := check("NTP", opts.NTP.DialerOptions); err != nil {
			return err
		}
	}
	for _, client := range opts.HTTPClients {
		if err := check("HTTP client", client.DialerOptions); err != nil {
			return err
		}
	}
	for _, set := range route.RuleSet {
		if client := set.RemoteOptions.HTTPClient; client != nil {
			if err := check("rule-set HTTP client", client.DialerOptions); err != nil {
				return err
			}
		}
	}
	for _, rule := range route.Rules {
		action := rule.DefaultOptions.RuleAction
		if rule.Type == "logical" {
			action = rule.LogicalOptions.RuleAction
		}
		if action.RouteOptions.NetworkStrategy != nil || action.RouteOptionsOptions.NetworkStrategy != nil ||
			action.BypassOptions.NetworkStrategy != nil {
			return errors.New("native route rule network_strategy conflicts with runtime.egress")
		}
	}
	return nil
}

func validatePreparedEgress(core *engine.PreparedConfig, policy settings.EgressPolicy) error {
	if plan := core.CapturePlan(); plan != nil && (!policy.SystemRouting() || plan.Host.BypassMark != policy.BypassMark) {
		return errors.New("kernel_capture requires matching runtime.egress system policy and bypass_mark")
	}
	if policy.SystemRouting() {
		return validateNativeEgress(core.Options(), policy)
	}
	return nil // check, render and run without a policy use native routing options.
}
