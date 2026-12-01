// SPDX-License-Identifier: GPL-3.0-or-later

package capture

import (
	"errors"
	"fmt"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	"maps"
	"slices"
)

// Exactly the raw-IP exclusions in sing/common/network.IsPublicAddr.
var privateCIDRs = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "224.0.0.0/4", "169.254.0.0/16", "0.0.0.0", "fc00::/7", "::1", "ff00::/8", "fe80::/10", "::"}

func (c *compiler) routeRule(rule object, designated bool) ([]Alternative, error) {
	if rule == nil {
		return nil, errors.New("expected a native rule")
	}
	if rule["type"] != "logical" && rule["invert"] != true && rule["inbound"] != nil {
		var tags badoption.Listable[string]
		if err := decode(rule["inbound"], &tags); err != nil {
			return nil, errors.New("invalid inbound")
		}
		if len(tags) > 0 && !slices.Contains(tags, c.inbound) {
			if designated {
				return nil, errors.New("designated rule excludes target TUN")
			}
			// This default rule cannot select any raw packet entering the target TUN.
			return nil, nil
		}
	}
	act, hasAction := rule["action"]
	if !hasAction || act == "route" {
		if outbound, _ := rule["outbound"].(string); outbound == "" {
			return nil, errors.New("expected terminal route with explicit outbound")
		}
	} else if designated || act != "bypass" {
		return nil, errors.New("unsupported action before or at designated rule")
	} else if rule["outbound"] == nil || rule["outbound"] == "" {
		// With auto_redirect disabled the native router continues after a
		// bypass without an outbound, applying none of its route options.
		return nil, nil
	}
	match := maps.Clone(rule)
	delete(match, "action")
	delete(match, "outbound")
	alts, err := c.expression(match, true, 0)
	if err != nil {
		return nil, err
	}
	return finish(alts, designated)
}

func (c *compiler) expression(r object, route bool, depth int) ([]Alternative, error) {
	c.nodes++
	if depth >= maxDepth || c.nodes > maxRules {
		return nil, errLimit
	}
	if r == nil {
		return nil, errors.New("expected native rule object")
	}
	if r["invert"] == true {
		return nil, errors.New("unsupported inverted capture predicate")
	}
	if val, ok := r["invert"]; ok && val != false {
		return nil, errors.New("invalid invert field")
	}
	if r["type"] == "logical" {
		if err := fields(r, "type", "mode", "rules", "invert"); err != nil {
			return nil, err
		}
		children, _ := r["rules"].([]any)
		if len(children) == 0 || len(children) > maxRules {
			return nil, errors.New("invalid logical children")
		}
		and := r["mode"] == "and"
		if !and && r["mode"] != "or" {
			return nil, errors.New("invalid logical mode")
		}
		var out []Alternative
		if and {
			out = []Alternative{{}}
		}
		for i, raw := range children {
			child, _ := raw.(object)
			next, err := c.expression(child, route, depth+1)
			if err != nil {
				return nil, fmt.Errorf("rules[%d]: %w", i, err)
			}
			if and {
				out, err = c.product(out, next, false)
			} else {
				out, err = appendAlts(out, next)
			}
			if err != nil {
				return nil, err
			}
		}
		return out, nil
	}
	if kind, ok := r["type"]; ok && kind != "default" && kind != "" {
		return nil, errors.New("unsupported rule type")
	}
	allowed := []string{"type", "invert", "source_ip_cidr", "ip_cidr", "port", "port_range", "network"}
	if route {
		allowed = append(allowed, "rule_set", "inbound", "ip_is_private", "source_ip_is_private")
	}
	if err := fields(r, allowed...); err != nil {
		return nil, err
	}
	var raw option.DefaultHeadlessRule
	if err := decode(r, &raw); err != nil {
		return nil, errors.New("invalid native match value")
	}
	if err := c.charge(1 + len(raw.SourceIPCIDR) + len(raw.IPCIDR) + len(raw.Port) + len(raw.PortRange) + len(raw.Network)); err != nil {
		return nil, err
	}
	if r["ip_is_private"] == true {
		raw.IPCIDR = append(raw.IPCIDR, privateCIDRs...)
	}
	if r["source_ip_is_private"] == true {
		raw.SourceIPCIDR = append(raw.SourceIPCIDR, privateCIDRs...)
	}
	src, err := prefixes(raw.SourceIPCIDR)
	if err != nil {
		return nil, err
	}
	dst, err := prefixes(raw.IPCIDR)
	if err != nil {
		return nil, err
	}
	ports, err := portRanges(raw.Port, raw.PortRange)
	if err != nil {
		return nil, err
	}
	networks := raw.Network
	if len(networks) == 0 {
		networks = []string{""}
	} else {
		for _, n := range networks {
			if n != "tcp" && n != "udp" && n != "icmp" {
				return nil, errors.New("unsupported network")
			}
		}
		slices.Sort(networks)
		networks = slices.Compact(networks)
	}
	if !route && !raw.IsValid() {
		return nil, errors.New("empty headless rule")
	}
	var outer []Alternative
	for _, n := range networks {
		outer = append(outer, Alternative{src, dst, n, ports})
	}
	var inbound, tags badoption.Listable[string]
	if err := decode(r["inbound"], &inbound); err != nil {
		return nil, errors.New("invalid inbound")
	}
	if len(inbound) > 0 && !slices.Contains(inbound, c.inbound) {
		return nil, nil
	}
	if err := decode(r["rule_set"], &tags); err != nil {
		return nil, errors.New("invalid rule_set reference")
	}
	if len(tags) == 0 {
		return outer, nil
	}
	var result []Alternative
	for _, tag := range tags {
		set, err := c.resolve(tag)
		if err != nil {
			return nil, fmt.Errorf("rule_set %q: %w", tag, err)
		}
		matched, err := c.product(outer, set.alts, set.mergeable)
		if err != nil {
			return nil, err
		}
		result, err = appendAlts(result, matched)
		if err != nil {
			return nil, err
		}
	}
	return result, nil
}
