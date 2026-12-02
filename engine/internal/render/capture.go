// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"errors"
	"strconv"

	"github.com/stek29/spoofskipper/engine/internal/capture"
)

// ApplyCapture expands the engine-only `capture` object into sing-box route
// rules. The rules are inserted as one block before the first terminal route
// rule (route, bypass with outbound, reject, hijack-dns), so only sniff,
// resolve and route-options rules may precede it. Other existing rules retain
// their order and route.final remains the fallback.
//
// Without a kernel block the capture object is consumed. With one it stays in
// the configuration so the engine can derive the nftables classifier from the
// very same rules (capture.Compile).
func ApplyCapture(config Config) error {
	if err := capture.RejectLegacy(config); err != nil {
		return err
	}
	raw, present := config["capture"]
	if !present {
		return nil
	}
	spec, err := capture.Parse(raw)
	if err != nil {
		return err
	}
	graph, err := NewGraph(config)
	if err != nil {
		return err
	}
	inbounds, err := captureTags(config["inbounds"], "inbounds")
	if err != nil {
		return err
	}
	route, ok := config["route"].(map[string]any)
	if !ok || route == nil {
		return errors.New("capture requires a route object")
	}
	ruleSets, err := captureTags(route["rule_set"], "route.rule_set")
	if err != nil {
		return err
	}
	if inbounds[spec.Inbound]["type"] != "tun" {
		return errors.New("capture requires a known tun inbound")
	}
	for _, rule := range spec.Rules {
		for _, tag := range rule.RuleSets {
			if ruleSets[tag] == nil {
				return errors.New("capture references an unknown rule set")
			}
		}
		if graph.Entries[rule.Outbound] == nil {
			return errors.New("capture requires a known outbound or endpoint")
		}
		if len(rule.ExcludeSource) > 0 && graph.Entries[rule.ExcludeOutbound] == nil {
			return errors.New("capture requires a known exclude_outbound")
		}
	}
	generated := spec.RouteRules()

	var rules []any
	if rawRules, present := route["rules"]; present {
		rules, ok = rawRules.([]any)
		if !ok || rules == nil {
			return errCaptureRouteRules
		}
	}
	// The block goes ahead of every terminal rule so no earlier rule can route
	// captured traffic away from what the classifier steers. A non-terminal
	// rule after the first terminal one still applies after the block.
	position := len(rules)
	for i, rule := range rules {
		terminal, err := captureTerminal(rule)
		if err != nil {
			return err
		}
		if terminal && position == len(rules) {
			position = i
		}
	}
	combined := make([]any, 0, len(rules)+len(generated))
	combined = append(combined, rules[:position]...)
	combined = append(combined, generated...)
	combined = append(combined, rules[position:]...)
	route["rules"] = combined
	if spec.Kernel == nil {
		delete(config, "capture")
	}
	return nil
}

func captureTags(raw any, section string) (map[string]map[string]any, error) {
	items, ok := raw.([]any)
	if !ok || items == nil {
		return nil, errors.New("capture requires a valid " + section + " array")
	}
	tags := make(map[string]map[string]any, len(items))
	for i, item := range items {
		entry, ok := item.(map[string]any)
		if !ok || entry == nil {
			return nil, errors.New("capture requires objects in " + section)
		}
		tag, err := captureRuleString(entry, "tag")
		if err != nil {
			return nil, errors.New("capture requires string tags in " + section)
		}
		if tag == "" && section == "inbounds" {
			// The core assigns the array index as the tag for untagged inbounds.
			tag = strconv.Itoa(i)
		}
		if tag == "" || tags[tag] != nil {
			return nil, errors.New("capture requires unique tags in " + section)
		}
		tags[tag] = entry
	}
	return tags, nil
}

func captureStringList(raw any, allowEmpty bool) ([]string, bool) {
	if value, ok := raw.(string); ok {
		return []string{value}, value != ""
	}
	items, ok := raw.([]any)
	if !ok || items == nil || (!allowEmpty && len(items) == 0) {
		return nil, false
	}
	values := make([]string, 0, len(items))
	seen := make(map[string]bool, len(items))
	for _, item := range items {
		value, ok := item.(string)
		if !ok || value == "" || (!allowEmpty && seen[value]) {
			return nil, false
		}
		seen[value] = true
		values = append(values, value)
	}
	return values, true
}

var errCaptureRouteRules = errors.New("capture requires valid route.rules")

// captureTerminal reports whether the core stops at this rule's action. Only
// the leading run of non-terminal rules (sniff, resolve, route-options, and a
// bypass without outbound) may precede the capture block; any other rule might
// route captured traffic differently from what the classifier steers.
func captureTerminal(raw any) (bool, error) {
	rule, ok := raw.(map[string]any)
	if !ok || len(rule) == 0 {
		return false, errCaptureRouteRules
	}
	action, err := captureRuleString(rule, "action")
	if err != nil {
		return false, err
	}
	outbound, err := captureRuleString(rule, "outbound")
	if err != nil {
		return false, err
	}
	switch action {
	case "", "route":
		if outbound == "" {
			return false, errCaptureRouteRules
		}
		return true, nil
	case "bypass":
		return outbound != "", nil
	case "reject", "hijack-dns":
		return true, nil
	case "route-options", "sniff", "resolve":
		return false, nil
	}
	return false, errors.New("capture: unsupported route rule action; it cannot be placed relative to the capture block")
}

func captureRuleString(rule map[string]any, key string) (string, error) {
	raw, present := rule[key]
	if !present {
		return "", nil
	}
	value, ok := raw.(string)
	if !ok {
		return "", errCaptureRouteRules
	}
	return value, nil
}
