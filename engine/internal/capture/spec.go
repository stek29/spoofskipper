// SPDX-License-Identifier: GPL-3.0-or-later

package capture

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// DefaultInbound names the TUN inbound captured traffic enters.
const DefaultInbound = "tun"

// DefaultExcludeOutbound receives traffic from excluded sources.
const DefaultExcludeOutbound = "direct"

const (
	maxRules      = 256
	maxMatches    = 64
	maxExclusions = 4096
)

// Host holds the Linux settings of the optional kernel classifier.
type Host struct {
	IngressInterfaces []string `json:"ingress_interfaces"`
	Output            bool     `json:"output"`
	Mark              uint32   `json:"mark"`
	Mask              uint32   `json:"mask"`
	BypassMark        uint32   `json:"bypass_mark"`
	Table             uint32   `json:"table"`
	Priority          uint32   `json:"priority"`
}

// RuleSpec is one declarative capture rule. It is the single source of both
// the generated sing-box route rules and the kernel classifier rules.
type RuleSpec struct {
	RuleSets        []string
	Outbound        string
	Match           []Match
	ExcludeSource   []string
	ExcludeOutbound string
}

// Spec is the validated form of the `capture` configuration object.
type Spec struct {
	Inbound string
	Kernel  *Host
	Rules   []RuleSpec
}

var errLegacy = errors.New("capture: the `capture: [...]` list, the top-level `kernel_capture` block and `kernel_capture: true` route-rule annotations were replaced by `capture: {kernel, rules}`; see engine/internal/capture/README.md")

// RejectLegacy fails on configuration written for the removed capture forms,
// so a stale profile cannot silently change routing.
func RejectLegacy(config map[string]any) error {
	if _, ok := config["kernel_capture"]; ok {
		return errLegacy
	}
	if _, ok := config["capture"].([]any); ok {
		return errLegacy
	}
	if route, _ := config["route"].(map[string]any); route != nil {
		rules, _ := route["rules"].([]any)
		for _, raw := range rules {
			if rule, _ := raw.(map[string]any); rule != nil {
				if _, ok := rule["kernel_capture"]; ok {
					return errLegacy
				}
			}
		}
	}
	return nil
}

func objectFields(m map[string]any, where string, allowed ...string) error {
	for k := range m {
		if !slices.Contains(allowed, k) {
			return fmt.Errorf("%s: unsupported field", where)
		}
	}
	return nil
}

func stringList(raw any) ([]string, bool) {
	if s, ok := raw.(string); ok {
		return []string{s}, s != ""
	}
	items, ok := raw.([]any)
	if !ok || len(items) == 0 {
		return nil, false
	}
	out := make([]string, len(items))
	for i, item := range items {
		s, ok := item.(string)
		if !ok || s == "" {
			return nil, false
		}
		out[i] = s
	}
	return out, true
}

func uintValue(raw any, limit uint64) (uint64, bool) {
	var v uint64
	switch n := raw.(type) {
	case json.Number:
		var err error
		if v, err = strconv.ParseUint(n.String(), 10, 64); err != nil {
			return 0, false
		}
	case int:
		if n < 0 {
			return 0, false
		}
		v = uint64(n)
	case int64:
		if n < 0 {
			return 0, false
		}
		v = uint64(n)
	case uint32:
		v = uint64(n)
	case float64:
		if n < 0 || n != math.Trunc(n) || n > float64(limit) {
			return 0, false
		}
		v = uint64(n)
	default:
		return 0, false
	}
	return v, v <= limit
}

var ifname = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$`)

func parseHost(raw any) (*Host, error) {
	obj, ok := raw.(map[string]any)
	if !ok {
		return nil, errors.New("capture.kernel must be an object")
	}
	if err := objectFields(obj, "capture.kernel", "ingress_interfaces", "output", "mark", "mask", "bypass_mark", "table", "priority"); err != nil {
		return nil, err
	}
	h := &Host{}
	names, ok := stringList(obj["ingress_interfaces"])
	if _, single := obj["ingress_interfaces"].(string); !ok || single || len(names) > 64 {
		return nil, errors.New("capture.kernel.ingress_interfaces must list one or more interface names")
	}
	h.IngressInterfaces = slices.Clone(names)
	if v, present := obj["output"]; present {
		if h.Output, ok = v.(bool); !ok {
			return nil, errors.New("capture.kernel.output must be a boolean")
		}
	}
	for _, f := range []struct {
		key string
		dst *uint32
	}{{"mark", &h.Mark}, {"mask", &h.Mask}, {"bypass_mark", &h.BypassMark}, {"table", &h.Table}, {"priority", &h.Priority}} {
		v, present := obj[f.key]
		if !present && f.key == "bypass_mark" {
			continue
		}
		n, ok := uintValue(v, math.MaxUint32)
		if !ok {
			return nil, fmt.Errorf("capture.kernel.%s must be an unsigned 32-bit integer", f.key)
		}
		*f.dst = uint32(n)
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
	return h, nil
}

// parsePortRange reads sing-box's "first:last" syntax; either end may be
// omitted.
func parsePortRange(s string) (PortRange, bool) {
	lo, hi, ok := strings.Cut(s, ":")
	r := PortRange{1, 65535}
	for _, f := range []struct {
		text string
		dst  *uint16
	}{{lo, &r.First}, {hi, &r.Last}} {
		if f.text == "" {
			continue
		}
		n, err := strconv.ParseUint(f.text, 10, 16)
		if err != nil || n == 0 {
			return r, false
		}
		*f.dst = uint16(n)
	}
	return r, ok && r.First <= r.Last
}

// parsePorts reads the port and port_range fields shared by capture matches
// and rule-set rules into merged inclusive ranges.
func parsePorts(obj map[string]any, where string) ([]PortRange, error) {
	var ports []PortRange
	if v, present := obj["port"]; present {
		items, ok := v.([]any)
		if !ok {
			items = []any{v}
		}
		for _, item := range items {
			n, ok := uintValue(item, 65535)
			if !ok || n == 0 {
				return nil, fmt.Errorf("%s: port must list integers from 1 to 65535", where)
			}
			ports = append(ports, PortRange{uint16(n), uint16(n)})
		}
	}
	if v, present := obj["port_range"]; present {
		items, ok := stringList(v)
		if !ok {
			return nil, fmt.Errorf("%s: port_range must list first:last strings", where)
		}
		for _, item := range items {
			r, ok := parsePortRange(item)
			if !ok {
				return nil, fmt.Errorf("%s: invalid port_range %q", where, item)
			}
			ports = append(ports, r)
		}
	}
	if len(ports) == 0 && (obj["port"] != nil || obj["port_range"] != nil) {
		return nil, fmt.Errorf("%s: port must not be empty", where)
	}
	return mergeRanges(ports), nil
}

func parseMatch(raw any, where string) (Match, error) {
	obj, ok := raw.(map[string]any)
	if !ok || len(obj) == 0 {
		return Match{}, fmt.Errorf("%s must be a non-empty object", where)
	}
	if err := objectFields(obj, where, "network", "port", "port_range", "nft_extra"); err != nil {
		return Match{}, err
	}
	var m Match
	if v, present := obj["network"]; present {
		m.Network, _ = v.(string)
		if m.Network != "tcp" && m.Network != "udp" {
			return Match{}, fmt.Errorf("%s: network must be \"tcp\" or \"udp\"", where)
		}
	}
	var err error
	m.Ports, err = parsePorts(obj, where)
	if extra, present := obj["nft_extra"]; present && err == nil {
		if m.Network != "udp" || len(m.Ports) != 1 || m.Ports[0].First != m.Ports[0].Last {
			return Match{}, fmt.Errorf("%s.nft_extra requires UDP and one destination port", where)
		}
		m.NFTExtra, err = parseNFTExtra(extra, where+".nft_extra")
	}
	return m, err
}

// Parse validates the shape of a `capture` object. It does not look at the
// rest of the configuration; Compile and the renderer check references.
func Parse(raw any) (*Spec, error) {
	if _, ok := raw.([]any); ok {
		return nil, errLegacy
	}
	obj, ok := raw.(map[string]any)
	if !ok || obj == nil {
		return nil, errors.New("capture must be an object with rules and an optional kernel block")
	}
	if err := objectFields(obj, "capture", "inbound", "kernel", "rules"); err != nil {
		return nil, err
	}
	spec := &Spec{Inbound: DefaultInbound}
	if v, present := obj["inbound"]; present {
		if spec.Inbound, ok = v.(string); !ok || spec.Inbound == "" {
			return nil, errors.New("capture.inbound must name a TUN inbound")
		}
	}
	if v, present := obj["kernel"]; present {
		var err error
		if spec.Kernel, err = parseHost(v); err != nil {
			return nil, err
		}
	}
	rules, ok := obj["rules"].([]any)
	if !ok || len(rules) == 0 || len(rules) > maxRules {
		return nil, errors.New("capture.rules must be a non-empty array")
	}
	for i, item := range rules {
		where := fmt.Sprintf("capture.rules[%d]", i)
		entry, ok := item.(map[string]any)
		if !ok || entry == nil {
			return nil, fmt.Errorf("%s must be an object", where)
		}
		if err := objectFields(entry, where, "rule_set", "outbound", "match", "exclude_source", "exclude_outbound"); err != nil {
			return nil, err
		}
		var rule RuleSpec
		if rule.RuleSets, ok = stringList(entry["rule_set"]); !ok {
			return nil, fmt.Errorf("%s: rule_set must name one or more rule sets", where)
		}
		seen := map[string]bool{}
		for _, tag := range rule.RuleSets {
			if seen[tag] {
				return nil, fmt.Errorf("%s: duplicate rule_set", where)
			}
			seen[tag] = true
		}
		if rule.Outbound, ok = entry["outbound"].(string); !ok || rule.Outbound == "" {
			return nil, fmt.Errorf("%s: outbound is required", where)
		}
		rule.ExcludeOutbound = DefaultExcludeOutbound
		if v, present := entry["exclude_outbound"]; present {
			if rule.ExcludeOutbound, ok = v.(string); !ok || rule.ExcludeOutbound == "" {
				return nil, fmt.Errorf("%s: exclude_outbound must name an outbound", where)
			}
		}
		if v, present := entry["exclude_source"]; present {
			if rule.ExcludeSource, ok = stringList(v); !ok || len(rule.ExcludeSource) > maxExclusions {
				return nil, fmt.Errorf("%s: exclude_source must list source addresses or prefixes", where)
			}
			if _, err := prefixes(rule.ExcludeSource); err != nil {
				return nil, fmt.Errorf("%s: exclude_source: %w", where, err)
			}
		}
		if v, present := entry["match"]; present {
			items, ok := v.([]any)
			if !ok || len(items) == 0 || len(items) > maxMatches {
				return nil, fmt.Errorf("%s: match must be a non-empty array", where)
			}
			for j, item := range items {
				m, err := parseMatch(item, fmt.Sprintf("%s.match[%d]", where, j))
				if err != nil {
					return nil, err
				}
				if m.NFTExtra != nil && spec.Kernel == nil {
					return nil, fmt.Errorf("%s: nft_extra requires capture.kernel", where)
				}
				rule.Match = append(rule.Match, m)
			}
		}
		spec.Rules = append(spec.Rules, rule)
	}
	return spec, nil
}

// Wildcard reports whether the rule matches every transport and port.
func (r RuleSpec) Wildcard() bool { return len(r.Match) == 0 }

func anyList[T any](values []T) []any {
	out := make([]any, len(values))
	for i, v := range values {
		out[i] = v
	}
	return out
}

func ruleSetRef(tags []string) any {
	if len(tags) == 1 {
		return tags[0]
	}
	return anyList(tags)
}

func (m Match) route() map[string]any {
	out := map[string]any{}
	if m.Network != "" {
		out["network"] = m.Network
	}
	// The rendered tree holds only decoded JSON values (see render.Decode).
	var ports, ranges []any
	for _, r := range m.Ports {
		if r.First == r.Last {
			ports = append(ports, json.Number(strconv.Itoa(int(r.First))))
		} else {
			ranges = append(ranges, fmt.Sprintf("%d:%d", r.First, r.Last))
		}
	}
	if ports != nil {
		out["port"] = ports
	}
	if ranges != nil {
		out["port_range"] = ranges
	}
	return out
}

// RouteRules returns the sing-box route rules for the capture list: first the
// per-rule source exclusions, then the capture rules, each in list order. The
// kernel classifier uses the same order. Destination ports and the transport
// stay in their own AND branch so a rule set cannot OR its own port items.
func (s *Spec) RouteRules() []any {
	var out []any
	for _, r := range s.Rules {
		if len(r.ExcludeSource) == 0 {
			continue
		}
		out = append(out, map[string]any{
			"type": "logical", "mode": "and", "action": "route", "outbound": r.ExcludeOutbound,
			"rules": []any{
				map[string]any{"inbound": s.Inbound, "source_ip_cidr": anyList(r.ExcludeSource)},
				map[string]any{"rule_set": ruleSetRef(r.RuleSets)},
			},
		})
	}
	for _, r := range s.Rules {
		if r.Wildcard() {
			out = append(out, map[string]any{"inbound": s.Inbound, "rule_set": ruleSetRef(r.RuleSets), "action": "route", "outbound": r.Outbound})
			continue
		}
		var scope map[string]any
		if len(r.Match) == 1 {
			scope = r.Match[0].route()
		} else {
			alternatives := make([]any, len(r.Match))
			for i, m := range r.Match {
				alternatives[i] = m.route()
			}
			scope = map[string]any{"type": "logical", "mode": "or", "rules": alternatives}
		}
		out = append(out, map[string]any{
			"type": "logical", "mode": "and", "action": "route", "outbound": r.Outbound,
			"rules": []any{map[string]any{"inbound": s.Inbound}, scope, map[string]any{"rule_set": ruleSetRef(r.RuleSets)}},
		})
	}
	return out
}

// Prefixes reports the parsed exclusion sources of a rule.
func (r RuleSpec) excluded() ([]netip.Prefix, error) {
	if len(r.ExcludeSource) == 0 {
		return nil, nil
	}
	return prefixes(r.ExcludeSource)
}
