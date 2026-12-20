// SPDX-License-Identifier: GPL-3.0-or-later

// Package transform renames, filters and groups parsed outbounds and applies
// outbound settings. Errors never carry header names, values or other private input.
package transform

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/stek29/spoofskipper/engine/internal/tagregex"
)

var defaultExcludedTransportTypes = []string{"xhttp"}

// Options are the per-subscription transform options.
type Options struct {
	URL    string
	Prefix string

	// Regexes are nil when unset.
	NameRegex         *regexp.Regexp
	IgnoreRegex       *regexp.Regexp
	GroupExcludeRegex *regexp.Regexp

	// Templates are "" when unset.
	TagTemplate   string
	GroupTemplate string
	GroupFallback string

	ExcludeTransportTypes []string

	// Fingerprints is the subscription's uTLS fingerprint setting.
	Fingerprints FingerprintPolicy
}

// ValidateTemplates checks the pattern-independent template syntax and that
// placeholders name available fields or captures.
func (o Options) ValidateTemplates() error {
	context := map[string]string{"prefix": "", "type": "", "name": ""}
	if o.NameRegex != nil {
		for i, name := range o.NameRegex.SubexpNames() {
			context[strconv.Itoa(i)] = ""
			if name != "" {
				context[name] = ""
			}
		}
	}
	if _, err := renderTemplate(o.TagTemplate, context, ""); err != nil {
		return fmt.Errorf("invalid tag_template: %w", err)
	}
	if _, err := renderTemplate(o.GroupTemplate, context, ""); err != nil {
		return fmt.Errorf("invalid group_template: %w", err)
	}
	return nil
}

// ReadHeaders validates private per-subscription headers and lowercases the
// names. v is the decoded JSON value, nil when absent.
func ReadHeaders(v any) (map[string]string, error) {
	result := map[string]string{}
	if v == nil {
		return result, nil
	}
	headers, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("subscription headers must be an object")
	}
	invalid := errors.New("invalid subscription header")
	for key, raw := range headers {
		value, ok := raw.(string)
		if !ok || !isToken(key) || strings.IndexFunc(value, func(c rune) bool { return c < 32 || c > 126 }) >= 0 {
			return nil, invalid
		}
		lower := strings.ToLower(key)
		if _, seen := result[lower]; seen {
			return nil, invalid
		}
		result[lower] = value
	}
	return result, nil
}

// ParseOptions validates one subscription spec. Headers are read separately;
// see ReadHeaders.
func ParseOptions(spec map[string]any) (Options, error) {
	o := Options{GroupFallback: "other", ExcludeTransportTypes: slices.Clone(defaultExcludedTransportTypes)}
	url, ok := spec["url"].(string)
	if !ok || url == "" {
		return Options{}, errors.New("each subscription must include a non-empty string url")
	}
	o.URL = url
	var err error

	if raw := spec["exclude_transport_types"]; raw != nil {
		bad := errors.New("exclude_transport_types must be an array of non-empty strings")
		list, ok := raw.([]any)
		if !ok {
			return Options{}, bad
		}
		o.ExcludeTransportTypes = []string{}
		for _, item := range list {
			s, ok := item.(string)
			if !ok || s == "" {
				return Options{}, bad
			}
			o.ExcludeTransportTypes = append(o.ExcludeTransportTypes, s)
		}
	}

	if o.Fingerprints, err = readFingerprintPolicy(spec["fingerprints"]); err != nil {
		return Options{}, err
	}

	// Strings; null leaves the default, and so does "" for the templates.
	for name, target := range map[string]*string{
		"prefix": &o.Prefix, "group_fallback": &o.GroupFallback,
		"tag_template": &o.TagTemplate, "group_template": &o.GroupTemplate,
	} {
		switch value := spec[name].(type) {
		case nil:
		case string:
			if value != "" || name == "prefix" || name == "group_fallback" {
				*target = value
			}
		default:
			return Options{}, fmt.Errorf("%s must be a string", name)
		}
	}
	for name, target := range map[string]**regexp.Regexp{
		"name_regex": &o.NameRegex, "ignore_regex": &o.IgnoreRegex, "group_exclude_regex": &o.GroupExcludeRegex,
	} {
		pattern, ok := spec[name].(string)
		if !ok && spec[name] != nil {
			return Options{}, fmt.Errorf("%s must be a string", name)
		}
		if pattern == "" {
			continue
		}
		var err error
		if *target, err = tagregex.Compile(pattern); err != nil {
			return Options{}, fmt.Errorf("%s: %w", name, err)
		}
	}
	return o, nil
}

// isToken matches [!#$%&'*+.^_`|~0-9A-Za-z-]+ in full.
func isToken(s string) bool {
	return s != "" && strings.IndexFunc(s, func(c rune) bool {
		return !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			strings.ContainsRune("!#$%&'*+.^_`|~-", c))
	}) < 0
}
