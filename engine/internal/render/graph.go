// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"errors"
	"slices"
)

// GroupTypes are the outbound types whose members are other outbounds.
var GroupTypes = []string{"selector", "urltest"}

// nonProxyTypes are leaves that are never measured or selected by the manager.
var nonProxyTypes = []string{"selector", "urltest", "direct", "block", "dns"}

// Graph is one view of the rendered outbounds and endpoints by tag.
type Graph struct {
	Entries map[string]map[string]any
	order   []string
}

// NewGraph indexes outbounds and endpoints, rejecting missing and duplicate
// tags.
func NewGraph(config Config) (*Graph, error) {
	entries, err := graphEntries(config)
	if err != nil {
		return nil, err
	}
	g := &Graph{Entries: map[string]map[string]any{}}
	for _, entry := range entries {
		tag, _ := entry["tag"].(string)
		if tag == "" {
			return nil, errors.New("outbound/endpoint without a string tag")
		}
		if _, dup := g.Entries[tag]; dup {
			return nil, errors.New("duplicate outbound/endpoint tags")
		}
		g.Entries[tag] = entry
		g.order = append(g.order, tag)
	}
	return g, nil
}

// graphEntries returns the outbounds and endpoints, rejecting malformed
// shapes that the lenient readers below would otherwise skip: a section that
// is not a list, an entry that is not an object, and members, detours or
// defaults that are not strings.
func graphEntries(config Config) ([]map[string]any, error) {
	var entries []map[string]any
	for _, section := range []string{"outbounds", "endpoints"} {
		value, present := config[section]
		if !present {
			continue
		}
		list, ok := value.([]any)
		if !ok {
			return nil, errors.New("outbounds and endpoints must be lists of objects")
		}
		for _, item := range list {
			entry, ok := item.(map[string]any)
			if !ok {
				return nil, errors.New("outbounds and endpoints must be lists of objects")
			}
			if members, present := entry["outbounds"]; present {
				list, ok := members.([]any)
				if !ok {
					return nil, errors.New("group members must be a list of tags")
				}
				for _, member := range list {
					if _, ok := member.(string); !ok {
						return nil, errors.New("group members must be a list of tags")
					}
				}
			}
			for _, key := range []string{"detour", "default"} {
				// null is accepted like Python's falsy checks.
				if value := entry[key]; value != nil {
					if _, ok := value.(string); !ok {
						return nil, errors.New("detour and default must be tags")
					}
				}
			}
			entries = append(entries, entry)
		}
	}
	return entries, nil
}

// Dependencies are the members of a group and the detour of any entry.
func (g *Graph) Dependencies(tag string, groupsOnly bool) []string {
	entry := g.Entries[tag]
	members := strings(entry["outbounds"])
	if detour, _ := entry["detour"].(string); !groupsOnly && detour != "" {
		members = append(members, detour)
	}
	return members
}

func isGroup(entry map[string]any) bool {
	kind, _ := entry["type"].(string)
	return slices.Contains(GroupTypes, kind)
}

// fold walks the dependency tree of tag, rejecting unknown tags and cycles.
func fold[T any](g *Graph, tag string, groupsOnly bool, combine func(entry map[string]any, children []T) T) (T, error) {
	done := map[string]T{}
	var visit func(current string, ancestors map[string]bool) (T, error)
	visit = func(current string, ancestors map[string]bool) (T, error) {
		var zero T
		if ancestors[current] {
			return zero, errors.New("outbound dependency cycle")
		}
		entry, ok := g.Entries[current]
		if !ok {
			return zero, errors.New("unknown outbound dependency")
		}
		if value, ok := done[current]; ok {
			return value, nil
		}
		next := map[string]bool{current: true}
		for k := range ancestors {
			next[k] = true
		}
		var children []T
		for _, child := range g.Dependencies(current, groupsOnly) {
			value, err := visit(child, next)
			if err != nil {
				return zero, err
			}
			children = append(children, value)
		}
		done[current] = combine(entry, children)
		return done[current], nil
	}
	return visit(tag, map[string]bool{})
}

// Validate checks every entry: groups are non-empty, defaults are members,
// and all dependencies exist without cycles.
func (g *Graph) Validate() error {
	for _, tag := range g.order {
		entry := g.Entries[tag]
		dependencies := g.Dependencies(tag, false)
		if isGroup(entry) && len(dependencies) == 0 {
			return errors.New("empty selector group")
		}
		if def, _ := entry["default"].(string); def != "" && !slices.Contains(dependencies, def) {
			return errors.New("selector default is not a member")
		}
		if _, err := fold(g, tag, false, func(map[string]any, []struct{}) struct{} { return struct{}{} }); err != nil {
			return err
		}
	}
	return nil
}

// Leaves flattens nested groups below tag into their non-group members.
func (g *Graph) Leaves(tag string) ([]string, error) {
	return fold(g, tag, true, func(entry map[string]any, children [][]string) []string {
		if !isGroup(entry) {
			return []string{entry["tag"].(string)}
		}
		var leaves []string
		for _, branch := range children {
			leaves = append(leaves, branch...)
		}
		return leaves
	})
}

// Validate checks the outbound graph of a rendered configuration.
func Validate(config Config) error {
	graph, err := NewGraph(config)
	if err != nil {
		return err
	}
	return graph.Validate()
}

// ProxyTags are the rendered outbounds and endpoints a managed selector may
// choose: every leaf except groups, direct, block and dns.
func ProxyTags(config Config) map[string]bool {
	tags := map[string]bool{}
	for _, entry := range append(objects(config["outbounds"]), objects(config["endpoints"])...) {
		kind, _ := entry["type"].(string)
		if tag, _ := entry["tag"].(string); tag != "" && !slices.Contains(nonProxyTypes, kind) {
			tags[tag] = true
		}
	}
	return tags
}

// FlattenManagedSelectors replaces each managed selector's members with its
// unique proxy leaves and drops its default; native groups stay in place.
func FlattenManagedSelectors(config Config, managed []string) error {
	if len(managed) == 0 {
		return nil
	}
	graph, err := NewGraph(config)
	if err != nil {
		return err
	}
	// Reject cycles before recursively expanding members.
	if err := graph.Validate(); err != nil {
		return err
	}
	selectable := ProxyTags(config)
	for _, selector := range managed {
		entry, ok := graph.Entries[selector]
		if !ok || entry["type"] != "selector" {
			return errors.New("managed selector missing or incompatible")
		}
		leaves, err := graph.Leaves(selector)
		if err != nil {
			return err
		}
		var members []any
		seen := map[string]bool{}
		for _, leaf := range leaves {
			if !selectable[leaf] {
				return errors.New("managed selector has incompatible candidate members")
			}
			if !seen[leaf] {
				seen[leaf] = true
				members = append(members, leaf)
			}
		}
		if len(members) == 0 {
			return errors.New("managed selector has incompatible candidate members")
		}
		entry["outbounds"] = members
		delete(entry, "default")
	}
	return nil
}

func objects(value any) []map[string]any {
	list, _ := value.([]any)
	result := make([]map[string]any, 0, len(list))
	for _, item := range list {
		if object, ok := item.(map[string]any); ok {
			result = append(result, object)
		}
	}
	return result
}

func strings(value any) []string {
	list, _ := value.([]any)
	result := make([]string, 0, len(list))
	for _, item := range list {
		if s, ok := item.(string); ok {
			result = append(result, s)
		}
	}
	return result
}
