// SPDX-License-Identifier: GPL-3.0-or-later

package transform

import (
	"errors"
	"fmt"
	"maps"
	"slices"
)

// Output is one provider's (or the merged) subscription output.
type Output struct {
	Outbounds []map[string]any    `json:"outbounds"`
	Groups    map[string][]string `json:"groups"`
}

// Transform renames, filters and groups parsed outbounds. The input maps are
// not modified; group members keep input order. Every outbound needs a string
// tag and type.
func Transform(outbounds []map[string]any, o Options) (Output, error) {
	out := Output{Outbounds: []map[string]any{}, Groups: map[string][]string{}}
	for i, source := range outbounds {
		fail := func(err error) (Output, error) {
			return Output{}, fmt.Errorf("outbound %d: %w", i, err)
		}
		tag, ok := source["tag"].(string)
		if !ok {
			return fail(errors.New("tag must be a string"))
		}
		kind, ok := source["type"].(string)
		if !ok {
			return fail(errors.New("type must be a string"))
		}
		context := map[string]string{"prefix": o.Prefix, "type": kind, "name": tag}
		maps.Copy(context, matchNameParts(tag, o.NameRegex))

		outbound := maps.Clone(source)
		newTag := tag
		if o.TagTemplate != "" {
			var err error
			if newTag, err = renderTemplate(o.TagTemplate, context, tag); err != nil {
				return fail(err)
			}
			outbound["tag"] = newTag
		}
		if o.IgnoreRegex != nil && o.IgnoreRegex.MatchString(newTag) {
			continue
		}
		if transport, ok := outbound["transport"].(map[string]any); ok {
			if kind, ok := transport["type"].(string); ok && slices.Contains(o.ExcludeTransportTypes, kind) {
				continue
			}
		}
		out.Outbounds = append(out.Outbounds, outbound)

		if o.GroupTemplate == "" || o.GroupExcludeRegex != nil && o.GroupExcludeRegex.MatchString(newTag) {
			continue
		}
		group, err := renderTemplate(o.GroupTemplate, context, o.GroupFallback)
		if err != nil {
			return fail(err)
		}
		out.Groups[group] = append(out.Groups[group], newTag)
	}
	return out, nil
}
