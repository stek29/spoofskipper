// SPDX-License-Identifier: GPL-3.0-or-later

package settings

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/stek29/spoofskipper/engine/internal/tagregex"
)

// ProviderGroup matches final tags optionally scoped to one base provider. Patterns are
// compiled once per configuration generation, before fetching subscriptions.
type ProviderGroup struct {
	Name         string         `json:"name"`
	Provider     string         `json:"provider,omitempty"`
	TagRegex     *regexp.Regexp `json:"tag_regex"`
	ExcludeRegex *regexp.Regexp `json:"exclude_regex,omitempty"`
}

func (g *ProviderGroup) UnmarshalJSON(data []byte) error {
	var fields map[string]string
	if json.Unmarshal(data, &fields) != nil {
		return errInvalid
	}
	for key, value := range fields {
		switch key {
		case "name", "provider", "tag_regex", "exclude_regex":
			if strings.TrimSpace(value) == "" {
				return errInvalid
			}
		default:
			return errInvalid
		}
	}
	if fields["name"] == "" || fields["tag_regex"] == "" {
		return errInvalid
	}
	match, err := tagregex.Compile(fields["tag_regex"])
	if err != nil {
		return errInvalid
	}
	var exclude *regexp.Regexp
	if pattern, ok := fields["exclude_regex"]; ok {
		exclude, err = tagregex.Compile(pattern)
		if err != nil {
			return errInvalid
		}
	}
	*g = ProviderGroup{Name: fields["name"], Provider: fields["provider"], TagRegex: match, ExcludeRegex: exclude}
	return nil
}

func (s Settings) groupBase(name string) (string, bool) {
	for _, group := range s.ProviderGroups {
		if group.Name == name {
			return group.Provider, true
		}
	}
	return "", false
}

func (s Settings) IsProviderGroup(name string) bool {
	_, ok := s.groupBase(name)
	return ok
}

// Classify keeps overlapping tier memberships but assigns at most one
// independent standby budget. Tier-only groups share their provider's probes.
func (s Settings) Classify(provider, tag string) (groups []string, probeGroup string) {
	for _, group := range s.ProviderGroups {
		if group.Provider != "" && provider != group.Provider {
			continue
		}
		if !group.TagRegex.MatchString(tag) ||
			group.ExcludeRegex != nil && group.ExcludeRegex.MatchString(tag) {
			continue
		}
		groups = append(groups, group.Name)
		_, size := s.ProviderShortlistSizes[group.Name]
		_, rotation := s.ProviderRotationSeconds[group.Name]
		if probeGroup == "" && (size || rotation) {
			probeGroup = group.Name
		}
	}
	return groups, probeGroup
}

// The first matching group with a weight wins, then the base provider.
func weightFor(weights map[string]float64, provider string, groups []string, fallback float64) (float64, bool) {
	for _, group := range groups {
		if weight, ok := weights[group]; ok {
			return weight, true
		}
	}
	if weight, ok := weights[provider]; ok {
		return weight, true
	}
	return fallback, false
}
