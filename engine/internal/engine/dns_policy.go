// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"errors"
	"reflect"
	"strconv"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
)

// Use the same rule-set admission policy for serving, offline bootstrap checks,
// and recovery from a saved native configuration.
func requireFakeIPLists(opts *option.Options) error {
	if opts.DNS == nil {
		return nil
	}
	fake := make(map[string]bool)
	for i, server := range opts.DNS.Servers {
		if server.Type == C.DNSTypeFakeIP {
			tag := server.Tag
			if tag == "" {
				tag = strconv.Itoa(i)
			}
			fake[tag] = true
		}
	}
	if len(fake) == 0 {
		return nil
	}
	required := make(map[string]bool)
	// The core decoder collapses explicit empty lists and omitted fields.
	var authored struct {
		DNS struct{ Rules []authoredDNSRule }
	}
	if err := json.Unmarshal(opts.RawMessage, &authored); err != nil {
		return err
	}
	for i, rule := range opts.DNS.Rules {
		if authored.DNS.Rules[i].emptyGroup(rule) {
			return errors.New("empty DNS rule_set would match every name for the selected query types")
		}
		action := rule.DefaultOptions.DNSRuleAction
		if rule.Type == C.RuleTypeLogical {
			action = rule.LogicalOptions.DNSRuleAction
		}
		if action.Action == C.RuleActionTypeRoute && fake[action.RouteOptions.Server] {
			collectFakeIPLists(rule, false, required)
		}
	}
	if len(required) == 0 || opts.Route == nil {
		return nil
	}

	var sets []option.RuleSet
	for _, set := range opts.Route.RuleSet {
		count := 0
		for _, tag := range set.Tag {
			if required[tag] {
				count++
			}
		}
		if set.RequireNonempty || count == 0 || count == len(set.Tag) {
			set.RequireNonempty = set.RequireNonempty || count > 0
			sets = append(sets, set)
			continue
		}
		// The parser already validated {tag} placeholders in multi-tag sets.
		for _, tag := range set.Tag {
			single := set
			single.Tag = []string{tag}
			single.RequireNonempty = required[tag]
			sets = append(sets, single)
		}
	}
	opts.Route.RuleSet = sets
	return nil
}

type authoredDNSRule struct {
	RuleSet json.RawMessage   `json:"rule_set"`
	Rules   []authoredDNSRule `json:"rules"`
}

func (a authoredDNSRule) emptyGroup(rule option.DNSRule) bool {
	if rule.Type == C.RuleTypeLogical {
		for i, child := range rule.LogicalOptions.Rules {
			if a.Rules[i].emptyGroup(child) {
				return true
			}
		}
		return false
	}
	match := rule.DefaultOptions.RawDefaultDNSRule
	if len(a.RuleSet) == 0 || a.RuleSet[0] != '[' || len(match.RuleSet) != 0 || len(match.QueryType) == 0 {
		return false
	}
	match.RuleSet, match.QueryType = nil, nil
	return reflect.DeepEqual(match, option.RawDefaultDNSRule{})
}

func collectFakeIPLists(rule option.DNSRule, inverted bool, required map[string]bool) {
	if rule.Type == C.RuleTypeLogical {
		for _, child := range rule.LogicalOptions.Rules {
			collectFakeIPLists(child, inverted != rule.LogicalOptions.Invert, required)
		}
	} else if inverted == rule.DefaultOptions.Invert {
		for _, tag := range rule.DefaultOptions.RuleSet {
			required[tag] = true
		}
	}
}
