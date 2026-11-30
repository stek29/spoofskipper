// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"encoding/json"
	"maps"
	"reflect"
	"slices"

	"github.com/stek29/spoofskipper/engine/internal/render"
)

// HotConfig is a complete validated render and its ownership at activation.
// SubscriptionTags comes from the provider snapshots before aliases/weights.
type HotConfig struct {
	Config           render.Config
	ManagedSelectors []string
	SubscriptionTags map[string]bool
}

// HotDelta names leaf definitions in the new render and selector lists that
// must be published together. Order is the complete new outbound tag order.
type HotDelta struct {
	Put, Remove, Order []string
	Members            map[string][]string
}

// ClassifyHotUpdate accepts only subscription changes whose affected leaves
// are reachable exclusively through owned selectors. False delegates unchanged
// or ineligible configurations to the normal activation path.
func ClassifyHotUpdate(old, next HotConfig) (HotDelta, bool) {
	before, ok := indexHotConfig(old)
	if !ok {
		return HotDelta{}, false
	}
	after, ok := indexHotConfig(next)
	if !ok || !maps.Equal(before.managed, after.managed) ||
		before.defaultTag != after.defaultTag ||
		!reflect.DeepEqual(before.static, after.static) {
		return HotDelta{}, false
	}

	changed := map[string]bool{}
	delta := HotDelta{Order: slices.Clone(after.order), Members: map[string][]string{}}
	for _, tag := range before.order {
		if after.outbounds[tag] == nil {
			changed[tag] = true
			delta.Remove = append(delta.Remove, tag)
		}
	}
	for _, tag := range after.order {
		prior, updated := before.outbounds[tag], after.outbounds[tag]
		if reflect.DeepEqual(prior, updated) {
			continue
		}
		if after.managed[tag] {
			if prior == nil || !reflect.DeepEqual(except(prior, "outbounds"), except(updated, "outbounds")) {
				return HotDelta{}, false
			}
			delta.Members[tag] = after.graph.Dependencies(tag, true)
		} else {
			changed[tag] = true
			delta.Put = append(delta.Put, tag)
		}
	}
	if len(changed)+len(delta.Members) == 0 {
		return HotDelta{}, false
	}

	// Keep every static outbound's relative position. In particular, reordering
	// an implicit default changes routing even if the tag definitions are equal.
	retained := func(order []string) []string {
		return slices.DeleteFunc(slices.Clone(order), func(tag string) bool { return changed[tag] })
	}
	if !slices.Equal(retained(before.order), retained(after.order)) {
		return HotDelta{}, false
	}

	for _, index := range []*hotIndex{before, after} {
		for tag := range index.managed {
			for _, member := range index.graph.Dependencies(tag, true) {
				if changed[member] {
					delta.Members[tag] = after.graph.Dependencies(tag, true)
					break
				}
			}
		}
	}
	affected := map[string]bool{}
	for tag := range delta.Members {
		affected[tag] = true
		// The relative order of unchanged local members must be preserved.
		locals := func(index *hotIndex) []string {
			return slices.DeleteFunc(index.graph.Dependencies(tag, true), func(m string) bool { return index.subscription[m] })
		}
		if !slices.Equal(locals(before), locals(after)) {
			return HotDelta{}, false
		}
	}
	if !before.allows(changed, affected) || !after.allows(changed, affected) {
		return HotDelta{}, false
	}
	return delta, true
}

type hotIndex struct {
	graph                 *render.Graph
	outbounds             map[string]map[string]any
	order                 []string
	static                map[string]any
	managed, subscription map[string]bool
	defaultTag            string
}

func indexHotConfig(c HotConfig) (*hotIndex, bool) {
	g, err := render.NewGraph(c.Config)
	if err != nil || g.Validate() != nil {
		return nil, false
	}
	list, ok := c.Config["outbounds"].([]any)
	if !ok || len(list) == 0 {
		return nil, false
	}
	i := &hotIndex{graph: g, outbounds: map[string]map[string]any{}, managed: map[string]bool{}, subscription: c.SubscriptionTags, static: except(c.Config, "outbounds")}
	for _, item := range list {
		e := item.(map[string]any)
		tag := e["tag"].(string)
		i.order = append(i.order, tag)
		i.outbounds[tag] = e
	}
	i.defaultTag = i.order[0]
	if value, exists := c.Config["route"]; exists {
		route, ok := value.(map[string]any)
		if !ok {
			return nil, false
		}
		if final, exists := route["final"]; exists {
			tag, ok := final.(string)
			if !ok {
				return nil, false
			}
			if tag != "" {
				if g.Entries[tag] == nil {
					return nil, false
				}
				i.defaultTag = tag
			}
		}
	}
	for _, tag := range c.ManagedSelectors {
		if i.managed[tag] || i.outbounds[tag]["type"] != "selector" {
			return nil, false
		}
		members := g.Dependencies(tag, true)
		if len(members) == 0 {
			return nil, false
		}
		unique := map[string]bool{}
		for _, member := range members {
			if member == "" || unique[member] {
				return nil, false
			}
			unique[member] = true
		}
		i.managed[tag] = true
	}
	return i, true
}

func except(m map[string]any, keys ...string) map[string]any {
	result := maps.Clone(m)
	for _, k := range keys {
		delete(result, k)
	}
	return result
}

func (i *hotIndex) allows(changed, affected map[string]bool) bool {
	if changed[i.defaultTag] || changed[UplinkTag] || mentionsTag(i.static, changed) {
		return false
	}
	ownedMember := map[string]bool{}
	for tag, e := range i.graph.Entries {
		rest := except(e, "tag")
		if i.managed[tag] {
			for _, m := range i.graph.Dependencies(tag, true) {
				ownedMember[m] = true
			}
			delete(rest, "outbounds")
		}
		if mentionsTag(rest, changed) {
			return false
		}
		if changed[tag] && (!i.subscription[tag] || !hotLeaf(i.outbounds[tag])) {
			return false
		}
	}
	for tag := range changed {
		if i.graph.Entries[tag] != nil && !ownedMember[tag] {
			return false
		}
	}
	// Each managed selector load is atomic, but two independent loads along
	// a single path (including detours via WARP) can cross an update.
	seen := map[string]int{}
	graphTags := map[string]bool{}
	for tag := range i.graph.Entries {
		graphTags[tag] = true
	}
	var affectedDepth func(string) int
	affectedDepth = func(tag string) int {
		if n, ok := seen[tag]; ok {
			return n
		}
		// An option outside the modeled edges could introduce another hop,
		// e.g. a nested HTTP client detour. Its target may be a static group
		// that leads to the second changing selector.
		unknown := except(i.graph.Entries[tag], "type", "tag", "detour")
		if i.graph.Entries[tag]["type"] == "hysteria2" && unknown["realm"] != nil {
			// Realm uses a resolver and may resolve a named HTTP client whose
			// outbound detour is not a direct edge in this graph.
			return 2
		}
		switch i.graph.Entries[tag]["type"] {
		case "selector", "urltest":
			delete(unknown, "outbounds")
			delete(unknown, "default")
		}
		if mentionsTag(unknown, graphTags) {
			return 2
		}
		n := 0
		for _, dep := range i.graph.Dependencies(tag, false) {
			n = max(n, affectedDepth(dep))
		}
		if affected[tag] {
			n++
		}
		seen[tag] = n
		return n
	}
	for tag := range affected {
		if affectedDepth(tag) > 1 {
			return false
		}
	}
	// A leaf can reach the default DNS resolver without naming it. Reject
	// resolver and client references that can lead back to a changing selector.
	resolverTargets := map[string]bool{}
	for tag := range i.graph.Entries {
		if affectedDepth(tag) > 0 {
			// A native URLTest can retain an in-flight probe of an old leaf
			// and publish its result by tag after the replacement is live.
			if i.graph.Entries[tag]["type"] == "urltest" {
				return false
			}
			resolverTargets[tag] = true
		}
	}
	if mentionsTag(i.static["dns"], resolverTargets) || mentionsTag(i.static["http_clients"], resolverTargets) {
		return false
	}
	return true
}

func hotLeaf(e map[string]any) bool {
	// The reference manager captures explicit domain resolver references
	// during box construction. Its cached dependency set cannot be updated.
	if _, ok := e["domain_resolver"]; ok {
		return false
	}
	switch e["type"] {
	case "vless", "vmess", "shadowsocks", "trojan", "hysteria2":
		return true
	}
	return false
}

// Scan both known and unrecognized option locations. Matching an unrelated
// string can conservatively choose recreation. Only decoded JSON is accepted.
func mentionsTag(value any, tags map[string]bool) bool {
	switch v := value.(type) {
	case string:
		return tags[v]
	case nil, bool, json.Number, float64:
		return false
	case []any:
		for _, item := range v {
			if mentionsTag(item, tags) {
				return true
			}
		}
	case map[string]any:
		for key, item := range v {
			if tags[key] || mentionsTag(item, tags) {
				return true
			}
		}
	default:
		return true
	}
	return false
}
