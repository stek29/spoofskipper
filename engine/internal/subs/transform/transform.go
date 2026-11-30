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
// not modified; group members keep input order.
//
// Every outbound needs a string tag and a type. Python would also pass through
// other tags in some configurations; here they are errors.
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
		captures, err := matchNameParts(tag, o.NameRegex)
		if err != nil {
			return fail(err)
		}
		rawType, ok := source["type"]
		if !ok {
			return fail(errors.New("missing type"))
		}
		kind, err := pyStr(rawType)
		if err != nil {
			return fail(fmt.Errorf("type: %w", err))
		}
		context := map[string]string{"prefix": o.Prefix, "type": kind, "name": tag}
		maps.Copy(context, captures)

		outbound := maps.Clone(source)
		newTag := tag
		if o.TagTemplate != "" {
			if newTag, err = renderTemplate(o.TagTemplate, context, tag); err != nil {
				return fail(err)
			}
			outbound["tag"] = newTag
		}

		if o.IgnoreRegex != nil {
			ignored, err := o.IgnoreRegex.search(newTag)
			if err != nil {
				return fail(err)
			}
			if ignored {
				continue
			}
		}

		if transport, ok := outbound["transport"].(map[string]any); ok {
			switch kind := transport["type"].(type) {
			case string:
				if slices.Contains(o.ExcludeTransportTypes, kind) {
					continue
				}
			case map[string]any, []any:
				return fail(errors.New("transport type must be a scalar"))
			}
		}

		out.Outbounds = append(out.Outbounds, outbound)

		if o.GroupTemplate == "" {
			continue
		}
		if o.GroupExcludeRegex != nil {
			excluded, err := o.GroupExcludeRegex.search(newTag)
			if err != nil {
				return fail(err)
			}
			if excluded {
				continue
			}
		}
		group, err := renderTemplate(o.GroupTemplate, context, o.GroupFallback)
		if err != nil {
			return fail(err)
		}
		out.Groups[group] = append(out.Groups[group], newTag)
	}
	return out, nil
}
