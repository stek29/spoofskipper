// SPDX-License-Identifier: GPL-3.0-or-later

// Package transform ports the transform and settings half of the Python
// manager's parser.py. Results must be JSON-equal to Python's for the same
// input, because measurement history keys depend on them. Where Go cannot
// reproduce Python exactly it returns an error instead of guessing.
//
// Errors never carry header names, values or other private input.
//
// Callers should decode private JSON with json.Decoder.UseNumber, so that
// str() of a number can tell 1 from 1.0 as Python does.
package transform

import (
	"errors"
	"fmt"
	"slices"
)

var defaultExcludedTransportTypes = []string{"xhttp"}

// Options are the per-subscription transform options.
type Options struct {
	URL    string
	Prefix string

	// Regexes are nil when unset.
	NameRegex         *Regexp
	IgnoreRegex       *Regexp
	GroupExcludeRegex *Regexp

	// Templates are "" when unset.
	TagTemplate   string
	GroupTemplate string
	GroupFallback string

	ExcludeTransportTypes []string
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
		if !ok || !isToken(key) {
			return nil, invalid
		}
		for _, c := range value {
			if c < 32 || c > 126 {
				return nil, invalid
			}
		}
		lower := asciiLower(key)
		if _, seen := result[lower]; seen {
			return nil, invalid
		}
		result[lower] = value
	}
	return result, nil
}

// ParseOptions validates one subscription spec. Headers are not read here; see
// ReadHeaders.
func ParseOptions(spec map[string]any) (Options, error) {
	var o Options
	url, ok := spec["url"].(string)
	if !ok || url == "" {
		return Options{}, errors.New("each subscription must include a non-empty string url")
	}
	o.URL = url

	badExclude := errors.New("exclude_transport_types must be an array of non-empty strings")
	if raw := spec["exclude_transport_types"]; raw == nil {
		o.ExcludeTransportTypes = slices.Clone(defaultExcludedTransportTypes)
	} else {
		list, ok := raw.([]any)
		if !ok {
			return Options{}, badExclude
		}
		o.ExcludeTransportTypes = []string{}
		for _, item := range list {
			s, ok := item.(string)
			if !ok || s == "" {
				return Options{}, badExclude
			}
			o.ExcludeTransportTypes = append(o.ExcludeTransportTypes, s)
		}
	}

	for _, field := range []struct {
		name, fallback string
		target         *string
	}{
		{"prefix", "", &o.Prefix},
		{"group_fallback", "other", &o.GroupFallback},
	} {
		*field.target = field.fallback
		if value, present := spec[field.name]; present {
			s, err := pyStr(value)
			if err != nil {
				return Options{}, fmt.Errorf("%s: %w", field.name, err)
			}
			*field.target = s
		}
	}

	// Python treats every falsy value of the remaining fields as unset.
	optional := func(name string) (string, error) {
		value := spec[name]
		if !truthy(value) {
			return "", nil
		}
		s, ok := value.(string)
		if !ok {
			return "", fmt.Errorf("%s must be a string", name)
		}
		return s, nil
	}
	for _, field := range []struct {
		name   string
		target **Regexp
	}{
		{"name_regex", &o.NameRegex},
		{"ignore_regex", &o.IgnoreRegex},
		{"group_exclude_regex", &o.GroupExcludeRegex},
	} {
		pattern, err := optional(field.name)
		if err != nil {
			return Options{}, err
		}
		if pattern == "" {
			continue
		}
		if *field.target, err = compilePattern(pattern); err != nil {
			return Options{}, fmt.Errorf("%s: %w", field.name, err)
		}
	}
	var err error
	if o.TagTemplate, err = optional("tag_template"); err != nil {
		return Options{}, err
	}
	if o.GroupTemplate, err = optional("group_template"); err != nil {
		return Options{}, err
	}
	return o, nil
}

// isToken matches [!#$%&'*+.^_`|~0-9A-Za-z-]+ in full.
func isToken(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range []byte(s) {
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case slices.Contains([]byte("!#$%&'*+.^_`|~-"), c):
		default:
			return false
		}
	}
	return true
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}
