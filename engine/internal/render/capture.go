// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"

	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"
)

// ApplyCapture converts the engine-only capture list into sing-box route rules.
// The list is inserted as a block before the first terminal default rule with
// only an inbound match (or no match), provided it covers a captured inbound.
// Other existing rules retain their order and route.final remains the fallback.
func ApplyCapture(config Config) error {
	raw, present := config["capture"]
	if !present {
		return nil
	}
	entries, ok := raw.([]any)
	if !ok || entries == nil {
		return errors.New("capture must be an array")
	}
	if len(entries) == 0 {
		delete(config, "capture")
		return nil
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

	captured := make(map[string]bool)
	generated := make([]any, 0, len(entries))
	for _, entry := range entries {
		rule, inbound, err := captureRule(entry, inbounds, ruleSets, graph)
		if err != nil {
			return err
		}
		captured[inbound] = true
		generated = append(generated, rule)
	}
	var rules []any
	if rawRules, present := route["rules"]; present {
		rules, ok = rawRules.([]any)
		if !ok || rules == nil {
			return errCaptureRouteRules
		}
	}
	position := len(rules)
	for i, rule := range rules {
		terminal, err := captureCatchall(rule, captured)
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
	delete(config, "capture")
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

func captureRule(raw any, inbounds, ruleSets map[string]map[string]any, graph *Graph) (map[string]any, string, error) {
	entry, ok := raw.(map[string]any)
	if !ok || entry == nil {
		return nil, "", errors.New("capture entries must be objects")
	}
	for key := range entry {
		switch key {
		case "rule_set", "outbound", "inbound", "network", "port":
		default:
			return nil, "", errors.New("unknown capture field")
		}
	}
	sets, ok := captureStringList(entry["rule_set"], false)
	if !ok {
		return nil, "", errors.New("capture rule_set must name one or more distinct rule sets")
	}
	for _, tag := range sets {
		if ruleSets[tag] == nil {
			return nil, "", errors.New("capture references an unknown rule set")
		}
	}
	outbound, _ := entry["outbound"].(string)
	if graph.Entries[outbound] == nil {
		return nil, "", errors.New("capture requires a known outbound or endpoint")
	}
	inbound := "tun"
	if value, present := entry["inbound"]; present {
		inbound, _ = value.(string)
	}
	if inbounds[inbound]["type"] != "tun" {
		return nil, "", errors.New("capture requires a known tun inbound")
	}

	match := map[string]any{"inbound": inbound}
	if value, present := entry["network"]; present {
		networks, ok := captureStringList(value, false)
		if !ok {
			return nil, "", errors.New("capture network must contain distinct tcp or udp values")
		}
		for _, network := range networks {
			if network != "tcp" && network != "udp" {
				return nil, "", errors.New("capture network must contain only tcp or udp")
			}
		}
		match["network"] = value
	}
	if value, present := entry["port"]; present {
		ports, ok := capturePorts(value)
		if !ok {
			return nil, "", errors.New("capture port must be a nonempty array of distinct integers from 1 to 65535")
		}
		match["port"] = ports
	}
	if len(match) > 1 {
		// sing-box may OR destination ports in a default rule with ports in
		// its rule set. Keep the port constraint in its own AND branch.
		return map[string]any{
			"type": "logical", "mode": "and", "action": "route", "outbound": outbound,
			"rules": []any{match, map[string]any{"rule_set": entry["rule_set"]}},
		}, inbound, nil
	}
	match["rule_set"] = entry["rule_set"]
	match["action"] = "route"
	match["outbound"] = outbound
	return match, inbound, nil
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

func capturePorts(raw any) ([]any, bool) {
	items, ok := raw.([]any)
	if !ok || len(items) == 0 {
		return nil, false
	}
	ports := make([]any, 0, len(items))
	seen := make(map[uint16]bool, len(items))
	for _, item := range items {
		var port int64
		switch value := item.(type) {
		case json.Number:
			var err error
			port, err = value.Int64()
			if err != nil {
				return nil, false
			}
		case int:
			port = int64(value)
		case float64:
			if value < 1 || value > 65535 || value != float64(int64(value)) {
				return nil, false
			}
			port = int64(value)
		default:
			return nil, false
		}
		if port < 1 || port > 65535 || seen[uint16(port)] {
			return nil, false
		}
		seen[uint16(port)] = true
		ports = append(ports, json.Number(strconv.FormatInt(port, 10)))
	}
	return ports, true
}

var errCaptureRouteRules = errors.New("capture requires valid route.rules")

// captureCatchall validates the rule structure used to place the capture
// block. Full sing-box syntax and option validation remains with the core.
func captureCatchall(raw any, captured map[string]bool) (bool, error) {
	rule, ok := raw.(map[string]any)
	if !ok || len(rule) == 0 {
		return false, errCaptureRouteRules
	}
	kind, err := captureRuleString(rule, "type")
	if err != nil {
		return false, err
	}
	invert, ok := rule["invert"].(bool)
	if _, present := rule["invert"]; present && !ok {
		return false, errCaptureRouteRules
	}
	if kind == "logical" {
		mode, _ := rule["mode"].(string)
		rules, _ := rule["rules"].([]any)
		if (mode != "and" && mode != "or") || len(rules) == 0 {
			return false, errCaptureRouteRules
		}
		for _, nested := range rules {
			if _, err := captureCatchall(nested, nil); err != nil {
				return false, err
			}
		}
	} else if kind != "" && kind != "default" {
		return false, errCaptureRouteRules
	}
	var inbounds []string
	if inbound, present := rule["inbound"]; present {
		inbounds, ok = captureStringList(inbound, true)
		if !ok {
			return false, errCaptureRouteRules
		}
	}
	action, err := captureRuleString(rule, "action")
	if err != nil {
		return false, err
	}
	outbound, err := captureRuleString(rule, "outbound")
	if err != nil {
		return false, err
	}
	if captured == nil {
		// Nested rules carry match conditions only.
		if action != "" || outbound != "" {
			return false, errCaptureRouteRules
		}
		return false, nil
	}
	terminal := false
	switch action {
	case "", "route", "bypass":
		if action != "bypass" && outbound == "" {
			return false, errCaptureRouteRules
		}
		terminal = outbound != ""
	case "reject", "hijack-dns":
		terminal = true
	case "route-options", "sniff", "resolve":
	default:
		return false, errCaptureRouteRules
	}
	if !terminal || kind == "logical" {
		return false, nil
	}
	scoped, err := captureHasOtherMatches(rule, action)
	if err != nil || scoped {
		return false, err
	}
	if len(inbounds) == 0 {
		// The core matches a rule without conditions before applying invert.
		return true, nil
	}
	for inbound := range captured {
		if slices.Contains(inbounds, inbound) != invert {
			return true, nil
		}
	}
	return false, nil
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

func captureHasOtherMatches(rule map[string]any, action string) (bool, error) {
	raw, err := json.Marshal(rule)
	if err != nil {
		return false, errCaptureRouteRules
	}
	type defaultFields struct {
		option.RawDefaultRule
		Type   string `json:"type"`
		Action string `json:"action"`
	}
	var fields defaultFields
	var target any = &fields
	switch action {
	case "", "route", "bypass":
		target = &struct {
			*defaultFields
			option.RouteActionOptions
		}{defaultFields: &fields}
	case "reject":
		// Decode the fields directly without promoting RejectActionOptions's
		// UnmarshalJSON method to the whole rule.
		type rejectFields option.RejectActionOptions
		target = &struct {
			*defaultFields
			rejectFields
		}{defaultFields: &fields}
	}
	if err := singjson.UnmarshalContextDisallowUnknownFields(context.Background(), raw, target); err != nil {
		return false, errCaptureRouteRules
	}
	matches := fields.RawDefaultRule
	matches.Inbound = nil
	matches.Invert = false
	if matches.InterfaceAddress != nil && matches.InterfaceAddress.Size() == 0 {
		matches.InterfaceAddress = nil
	}
	if matches.NetworkInterfaceAddress != nil && matches.NetworkInterfaceAddress.Size() == 0 {
		matches.NetworkInterfaceAddress = nil
	}
	if len(matches.RuleSet) == 0 {
		matches.RuleSetIPCIDRMatchSource = false
		matches.Deprecated_RulesetIPCIDRMatchSource = false
	}
	// The core's match options omit empty lists and zero values when encoded.
	// Route action options are separate and do not affect matching.
	canonical, err := json.Marshal(matches)
	if err != nil {
		return false, errCaptureRouteRules
	}
	return string(canonical) != "{}", nil
}
