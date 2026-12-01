// SPDX-License-Identifier: GPL-3.0-or-later

// Package capture projects designated native route rules onto raw IP tuples.
package capture

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"sort"

	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badoption"
)

type Host struct {
	Inbound           string   `json:"inbound"`
	IngressInterfaces []string `json:"ingress_interfaces"`
	Output            bool     `json:"output"`
	Mark              uint32   `json:"mark"`
	Mask              uint32   `json:"mask"`
	BypassMark        uint32   `json:"bypass_mark"`
	Table             uint32   `json:"table"`
	Priority          uint32   `json:"priority"`
}

type PortRange struct{ First, Last uint16 }

// Empty dimensions are wildcards. Within each dimension values are a union.
type Alternative struct {
	Source, Destination []netip.Prefix
	Network             string
	Ports               []PortRange
}
type Rule struct {
	Index        int
	Capture      bool
	Alternatives []Alternative
}

// Rules apply in order, first match wins.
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

func (p *Plan) Summary() Summary {
	if p == nil {
		return Summary{}
	}
	s := Summary{Digest: p.Digest, Rules: len(p.Rules)}
	for _, r := range p.Rules {
		s.Alternatives += len(r.Alternatives)
	}
	return s
}

type object = map[string]any

const (
	MaxSourceBytes  = 4 << 20
	maxSourceTotal  = 8 << 20
	maxDepth        = 16
	maxRules        = 4096
	maxAlternatives = 4096
	maxWork         = 500000
)

type compiler struct {
	inbound                  string
	sets                     map[string]int
	declarations, nativeSets []any
	sources                  []Source
	compiled                 map[string]setExpression
	read                     func(string) ([]byte, error)
	bytes, work, nodes       int
}

var errLimit = errors.New("kernel capture expression exceeds planner limit")

func (c *compiler) charge(n int) error {
	c.work += n
	if c.work > maxWork {
		return errLimit
	}
	return nil
}

// Compile returns a durable configuration with immutable inline set snapshots,
// its native-only view, and the projected plan. Input trees are never mutated.
// A nil reader accepts only already-snapshotted or inline referenced sets.
func Compile(config object, read func(string) ([]byte, error)) (snapshot, native object, plan *Plan, err error) {
	route, _ := config["route"].(object)
	rules, _ := route["rules"].([]any)
	host, enabled := config["kernel_capture"]
	last := -1
	for i, raw := range rules {
		rule, _ := raw.(object)
		if v, ok := rule["kernel_capture"]; ok {
			if v != true || !enabled {
				return nil, nil, nil, fmt.Errorf("route.rules[%d].kernel_capture requires true and a kernel_capture block", i)
			}
			last = i
		}
	}
	if !enabled {
		return config, config, nil, nil
	}
	if last < 0 || last >= maxRules {
		return nil, nil, nil, errors.New("kernel_capture requires designated rules within the planner limit")
	}
	p, err := newPlan(config, host)
	if err != nil {
		return nil, nil, nil, err
	}
	declarations, _ := route["rule_set"].([]any)
	c := compiler{inbound: p.Host.Inbound, read: read, declarations: slices.Clone(declarations), nativeSets: slices.Clone(declarations), sets: map[string]int{}, compiled: map[string]setExpression{}}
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
	cleanRules := slices.Clone(rules)
	total := 0
	for i, raw := range rules[:last+1] {
		r, _ := raw.(object)
		designated := r["kernel_capture"] == true
		clean := maps.Clone(r)
		delete(clean, "kernel_capture")
		cleanRules[i] = clean
		alts, err := c.routeRule(clean, designated)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("route.rules[%d]: %w", i, err)
		}
		if len(alts) == 0 {
			continue
		}
		total += len(alts)
		if total > maxAlternatives {
			return nil, nil, nil, errLimit
		}
		p.Rules = append(p.Rules, Rule{i, designated, alts})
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
	cleanRoute["rules"] = cleanRules
	native = maps.Clone(snapshot)
	native["route"] = cleanRoute
	delete(native, "kernel_capture")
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

var ifname = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$`)

func newPlan(config object, raw any) (*Plan, error) {
	obj, ok := raw.(object)
	if !ok {
		return nil, errors.New("kernel_capture must be an object")
	}
	if err := fields(obj, "inbound", "ingress_interfaces", "output", "mark", "mask", "bypass_mark", "table", "priority"); err != nil {
		return nil, err
	}
	var h Host
	if err := decode(raw, &h); err != nil {
		return nil, errors.New("invalid kernel_capture host settings")
	}
	if h.Inbound == "" || len(h.IngressInterfaces) == 0 || len(h.IngressInterfaces) > 64 {
		return nil, errors.New("kernel_capture requires a TUN inbound and explicit ingress interfaces")
	}
	if h.Mark == 0 || h.Mark & ^h.Mask != 0 || h.BypassMark&h.Mask != 0 || h.BypassMark&(h.BypassMark-1) != 0 || h.Output && h.BypassMark == 0 {
		return nil, errors.New("invalid capture mark, mask or bypass_mark")
	}
	if h.Table == 0 || h.Table >= 252 && h.Table <= 255 || h.Priority == 0 || h.Priority >= 32766 {
		return nil, errors.New("invalid owned routing table or priority")
	}
	sort.Strings(h.IngressInterfaces)
	for i, name := range h.IngressInterfaces {
		if !ifname.MatchString(name) || i > 0 && name == h.IngressInterfaces[i-1] {
			return nil, errors.New("invalid or duplicate ingress interface")
		}
	}
	inbounds, _ := config["inbounds"].([]any)
	var iface string
	for _, item := range inbounds {
		entry, _ := item.(object)
		if entry["tag"] != h.Inbound {
			continue
		}
		if iface != "" || entry["type"] != "tun" {
			return nil, errors.New("kernel_capture requires a unique TUN inbound")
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
			return nil, errors.New("kernel_capture table collides with TUN table")
		}
	}
	if iface == "" {
		return nil, errors.New("capture TUN inbound missing")
	}
	return &Plan{Host: h, Interface: iface}, nil
}

func fields(m object, allowed ...string) error {
	for k := range m {
		if !slices.Contains(allowed, k) {
			return fmt.Errorf("unsupported field %q", k)
		}
	}
	return nil
}
