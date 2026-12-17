// SPDX-License-Identifier: GPL-3.0-or-later

// Package capture compiles the explicit `capture` list. The same list yields
// the sing-box route rules (Spec.RouteRules) and the nftables classifier plan.
package capture

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"

	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badoption"
)

type PortRange struct{ First, Last uint16 }

// Match is one transport alternative. An empty Network matches any transport.
// Ports are a union of inclusive ranges (nil: any port) and require a Network
// in plans; a capture match may omit the Network, meaning tcp and udp.
type Match struct {
	Network  string
	Ports    []PortRange
	NFTExtra *NFTExtra `json:",omitempty"`
}

// Rule is one destination group of a capture rule: Destination is the union
// of the rule-set rules sharing the transport Scope. Packets to Destination
// within Scope from ExcludeSource are exempted from this rule only: they are
// not steered. Match lists the capture alternatives, each already intersected
// with Scope, so the rule steers the packets that both a capture match and a
// rule-set rule select (sing-box semantics).
type Rule struct {
	RuleSets      []string
	Outbound      string
	Destination   []netip.Prefix
	ExcludeSource []netip.Prefix
	Scope         Match
	Match         []Match
}

// Plan is the ordered classifier: every exclusion first, then every capture,
// in rule order. A packet matching no rule is not steered.
type Plan struct {
	Host      Host
	Interface string
	Rules     []Rule
	Sources   []Source
	Digest    string
}

type Summary struct {
	Digest              string
	Rules, Alternatives int
}

// Summary counts rules and transport alternatives.
func (p *Plan) Summary() Summary {
	if p == nil {
		return Summary{}
	}
	s := Summary{Digest: p.Digest, Rules: len(p.Rules)}
	for _, r := range p.Rules {
		s.Alternatives += len(r.Match)
	}
	return s
}

type object = map[string]any

const (
	MaxSourceBytes = 4 << 20
	maxSourceTotal = 8 << 20
	maxDepth       = 16
	maxSetRules    = 4096
)

var errLimit = errors.New("capture exceeds planner limit")

type compiler struct {
	sets                     map[string]int
	declarations, nativeSets []any
	sources                  []Source
	compiled                 map[string][]group
	read                     func(string) ([]byte, error)
	bytes                    int
}

// Compile returns a durable configuration with immutable inline set snapshots,
// its native-only view, and the classifier plan. Input trees are never mutated.
// A nil reader accepts only already-snapshotted or inline referenced sets.
// Configurations without a kernel block compile to no plan; the renderer has
// already expanded their route rules.
func Compile(config object, read func(string) ([]byte, error)) (snapshot, native object, plan *Plan, err error) {
	if err := RejectLegacy(config); err != nil {
		return nil, nil, nil, err
	}
	raw, present := config["capture"]
	if !present {
		return config, config, nil, nil
	}
	spec, err := Parse(raw)
	if err != nil {
		return nil, nil, nil, err
	}
	if spec.Kernel == nil {
		return nil, nil, nil, errors.New("capture without a kernel block must be expanded by the renderer")
	}
	p, err := newPlan(config, spec)
	if err != nil {
		return nil, nil, nil, err
	}
	route, _ := config["route"].(object)
	declarations, _ := route["rule_set"].([]any)
	c := compiler{read: read, declarations: slices.Clone(declarations), nativeSets: slices.Clone(declarations), sets: map[string]int{}, compiled: map[string][]group{}}
	for i, raw := range declarations {
		decl, _ := raw.(object)
		if _, ok := decl[snapshotKey]; ok && read != nil {
			return nil, nil, nil, errors.New("reserved local source snapshot field")
		}
		var tags badoption.Listable[string]
		if err := decode(decl["tag"], &tags); err != nil {
			return nil, nil, nil, errors.New("invalid rule-set tag")
		}
		for _, tag := range tags {
			if _, exists := c.sets[tag]; exists {
				return nil, nil, nil, errors.New("duplicate rule-set tag")
			}
			c.sets[tag] = i
		}
	}
	for i, r := range spec.Rules {
		var groups []group
		for _, tag := range r.RuleSets {
			set, err := c.resolve(tag)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("capture.rules[%d]: rule_set %q: %w", i, tag, err)
			}
			for _, g := range set {
				groups = addGroup(groups, g.dst, g.m)
			}
		}
		excluded, err := r.excluded()
		if err != nil {
			return nil, nil, nil, fmt.Errorf("capture.rules[%d]: %w", i, err)
		}
		alternatives := []Match{{}}
		if !r.Wildcard() {
			alternatives = nil
			for _, m := range r.Match {
				alternatives = append(alternatives, m.expand()...)
			}
		}
		for _, g := range groups {
			dst, err := unionPrefixes(g.dst)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("capture.rules[%d]: %w", i, err)
			}
			rule := Rule{RuleSets: r.RuleSets, Outbound: r.Outbound, Destination: dst, ExcludeSource: excluded, Scope: g.m}
			for _, m := range alternatives {
				if x, ok := g.m.intersect(m); ok && !slices.ContainsFunc(rule.Match, x.equal) {
					rule.Match = append(rule.Match, x)
				}
			}
			if len(rule.Match) > 0 || len(excluded) > 0 {
				p.Rules = append(p.Rules, rule)
			}
		}
	}
	snapRoute := maps.Clone(route)
	if declarations != nil {
		snapRoute["rule_set"] = c.declarations
	}
	snapshot = maps.Clone(config)
	snapshot["route"] = snapRoute
	cleanRoute := maps.Clone(snapRoute)
	if declarations != nil {
		cleanRoute["rule_set"] = c.nativeSets
	}
	native = maps.Clone(snapshot)
	native["route"] = cleanRoute
	delete(native, "capture")
	p.Sources = c.sources
	data, err := json.Marshal(p)
	if err != nil {
		return nil, nil, nil, err
	}
	p.Digest = fmt.Sprintf("%x", sha256.Sum256(data))
	return snapshot, native, p, nil
}

func decode(value any, out any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return singjson.Unmarshal(data, out)
}

func newPlan(config object, spec *Spec) (*Plan, error) {
	h := *spec.Kernel
	inbounds, _ := config["inbounds"].([]any)
	var iface string
	for _, item := range inbounds {
		entry, _ := item.(object)
		if entry["tag"] != spec.Inbound {
			continue
		}
		if iface != "" || entry["type"] != "tun" {
			return nil, errors.New("capture requires a unique TUN inbound")
		}
		cfg := maps.Clone(entry)
		delete(cfg, "type")
		delete(cfg, "tag")
		var tun option.TunInboundOptions
		if err := decode(cfg, &tun); err != nil {
			return nil, errors.New("invalid capture TUN")
		}
		iface = tun.InterfaceName
		if !ifname.MatchString(iface) || slices.Contains(h.IngressInterfaces, iface) || tun.AutoRoute || tun.AutoRedirect || tun.StrictRoute || tun.DNSMode != "disabled" || tun.Stack != "" && tun.Stack != "system" || tun.NetNs != "" {
			return nil, errors.New("capture TUN requires distinct explicit interface_name, system stack, disabled DNS and manual routing in the host namespace")
		}
		table := tun.IPRoute2TableIndex
		if table == 0 {
			table = 2022
		}
		if int64(h.Table) == int64(table) {
			return nil, errors.New("capture.kernel.table collides with TUN table")
		}
	}
	if iface == "" {
		return nil, errors.New("capture TUN inbound missing")
	}
	return &Plan{Host: h, Interface: iface}, nil
}
