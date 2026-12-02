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
	"github.com/stek29/spoofskipper/engine/internal/capture"
)

// ApplyCapture expands the engine-only `capture` object into sing-box route
// rules. The rules are inserted as a block before the first terminal default
// rule with only an inbound match (or no match), provided it covers the
// captured inbound. Other existing rules retain their order and route.final
// remains the fallback.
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
	captured := map[string]bool{spec.Inbound: true}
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
