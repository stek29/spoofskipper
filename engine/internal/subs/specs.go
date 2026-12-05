// SPDX-License-Identifier: GPL-3.0-or-later

package subs

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/stek29/spoofskipper/engine/internal/subs/transform"
)

// Spec is one subscription entry.
type Spec struct {
	Prefix string
	// RefreshSeconds overrides the refresh interval; 0 means unset.
	RefreshSeconds float64
	// Raw is the entry as written, for transform.ParseOptions. It holds the
	// URL and headers, so it must never be logged.
	Raw map[string]any
}

// Config stores the validated provider metadata.
type Config struct {
	Subscriptions []Spec
	// Raw holds the validated provider section and must never be logged.
	Raw map[string]any
	// Fingerprints is the outbound_settings.fingerprints uTLS pool.
	Fingerprints []string
}

// Configured reports whether any provider is configured.
func (c Config) Configured() bool { return len(c.Subscriptions) > 0 }

// errSpecs never quotes the file: it holds URLs and headers.
var errSpecs = errors.New("invalid subscription specs")

// ParseConfig validates v1 provider metadata before any snapshot or network I/O.
// The envelope loader validates the provider section's top-level keys.
func ParseConfig(raw map[string]any) (Config, error) {
	list, ok := raw["subscriptions"].([]any)
	if _, present := raw["subscriptions"]; !ok && present {
		return Config{}, errors.New("subscriptions must be a list of objects")
	}
	var config Config
	seen := map[string]bool{}
	for _, item := range list {
		entry, ok := item.(map[string]any)
		if !ok {
			return Config{}, errors.New("subscriptions must be a list of objects")
		}
		spec := Spec{Raw: entry}
		if value, present := entry["refresh_seconds"]; present {
			// Accept int or float, but not bool, in (0, max float].
			number, ok := value.(json.Number)
			seconds, err := number.Float64()
			if !ok || err != nil || !(seconds > 0) || math.IsInf(seconds, 0) {
				return Config{}, errors.New("subscription refresh_seconds must be a positive finite number")
			}
			spec.RefreshSeconds = seconds
		}
		if err := validateSpec(entry); err != nil {
			return Config{}, err
		}
		if value, present := entry["prefix"]; present {
			if spec.Prefix, ok = value.(string); !ok {
				return Config{}, errors.New("provider prefixes must be unique")
			}
		}
		if seen[spec.Prefix] {
			return Config{}, errors.New("provider prefixes must be unique")
		}
		seen[spec.Prefix] = true
		config.Subscriptions = append(config.Subscriptions, spec)
	}
	if err := validateOutboundSettings(raw); err != nil {
		return Config{}, err
	}
	fingerprints, err := transform.ReadFingerprints(raw)
	if err != nil {
		return Config{}, err
	}
	config.Fingerprints = fingerprints
	config.Raw = raw
	return config, nil
}

func validateSpec(entry map[string]any) error {
	if !nonNullFields(entry, "url", "prefix", "refresh_seconds", "headers", "name_regex",
		"ignore_regex", "group_exclude_regex", "group_fallback", "tag_template", "group_template",
		"exclude_transport_types", "fingerprints") {
		return errSpecs
	}
	options, err := transform.ParseOptions(entry)
	if err != nil {
		return err
	}
	if !validProviderURL(options.URL) {
		return errors.New("invalid subscription URL")
	}
	if _, err := transform.ReadHeaders(entry["headers"]); err != nil {
		return err
	}
	return options.ValidateTemplates()
}

func validProviderURL(raw string) bool {
	if strings.IndexFunc(raw, unicode.IsSpace) >= 0 {
		return false
	}
	req, err := http.NewRequest(http.MethodGet, raw, nil)
	if err != nil {
		return false
	}
	u := req.URL
	if (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if strings.HasPrefix(u.Host, "[") {
		address, err := netip.ParseAddr(u.Hostname())
		if err != nil || !address.Is6() {
			return false
		}
	} else if strings.Contains(u.Hostname(), ":") {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		return err == nil && n > 0
	}
	return true
}

func validateOutboundSettings(raw map[string]any) error {
	value, present := raw["outbound_settings"]
	if !present {
		return nil
	}
	settings, ok := value.(map[string]any)
	invalid := errors.New("invalid outbound_settings")
	if !ok || !nonNullFields(settings, "global", "types", "fingerprints") {
		return invalid
	}
	_, types, err := transform.ReadOutboundSettings(raw)
	if err != nil {
		return err
	}
	if entries, ok := settings["types"].(map[string]any); ok {
		for typ, value := range entries {
			if typ == "" || value == nil || types[typ] == nil {
				return invalid
			}
		}
	}
	return nil
}

func nonNullFields(obj map[string]any, allowed ...string) bool {
	for key, value := range obj {
		if value == nil || !slices.Contains(allowed, key) {
			return false
		}
	}
	return true
}

func decodeSingleJSON(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	return nil
}
