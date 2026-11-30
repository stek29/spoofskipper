// SPDX-License-Identifier: GPL-3.0-or-later

package subs

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"

	"github.com/stek29/spoofskipper/engine/internal/subs/transform"
)

// SpecsFile is the private subscription list in the config directory.
const SpecsFile = "local-subs-config.json"

// Spec is one subscription entry.
type Spec struct {
	Prefix string
	// RefreshSeconds overrides the refresh interval; 0 means unset.
	RefreshSeconds float64
	// Raw is the entry as written, for transform.ParseOptions. It holds the
	// URL and headers, so it must never be logged.
	Raw map[string]any
}

// Config is the whole specs file.
type Config struct {
	Subscriptions []Spec
	// Raw is the whole file; outbound_settings is validated when refreshing,
	// as in Python, so a bad value does not stop rendering from snapshots.
	Raw map[string]any
	// Fingerprints is the outbound_settings.fingerprints uTLS pool.
	Fingerprints []string
}

// Configured reports whether any provider is configured. Like the Python
// manager's Providers.configured, an empty list means none: the config
// directory then renders as is.
func (c Config) Configured() bool { return len(c.Subscriptions) > 0 }

// errSpecs never quotes the file: it holds URLs and headers.
var errSpecs = errors.New("invalid subscription specs")

// ReadConfig mirrors subscriptions.read_specs. A missing file means no
// providers.
func ReadConfig(configDir string) (Config, error) {
	data, err := os.ReadFile(filepath.Join(configDir, SpecsFile))
	if errors.Is(err, os.ErrNotExist) {
		return Config{}, nil
	}
	if err != nil {
		return Config{}, err
	}
	var raw map[string]any
	if err := decodeSingleJSON(data, &raw); err != nil || raw == nil {
		return Config{}, errSpecs
	}
	list, ok := raw["subscriptions"].([]any)
	if !ok {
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
		if value, present := entry["prefix"]; present {
			if spec.Prefix, ok = value.(string); !ok {
				return Config{}, errors.New("provider prefixes must be unique")
			}
		} else {
			entry["prefix"] = "" // the sing-subs default, as setdefault does
		}
		if _, err := transform.ReadHeaders(entry["headers"]); err != nil {
			return Config{}, err
		}
		if value, present := entry["refresh_seconds"]; present {
			// Python accepts int or float, but not bool, in (0, max float].
			number, ok := value.(json.Number)
			seconds, err := number.Float64()
			if !ok || err != nil || !(seconds > 0) || math.IsInf(seconds, 0) {
				return Config{}, errors.New("subscription refresh_seconds must be a positive finite number")
			}
			spec.RefreshSeconds = seconds
		}
		if seen[spec.Prefix] {
			return Config{}, errors.New("provider prefixes must be unique")
		}
		seen[spec.Prefix] = true
		config.Subscriptions = append(config.Subscriptions, spec)
	}
	if config.Fingerprints, err = transform.ReadFingerprints(raw); err != nil {
		return Config{}, err
	}
	config.Raw = raw
	return config, nil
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

// ReadSpecs returns the configured subscriptions in order, or nil when there
// are none (see Config.Configured).
func ReadSpecs(configDir string) ([]Spec, error) {
	config, err := ReadConfig(configDir)
	if err != nil || !config.Configured() {
		return nil, err
	}
	return config.Subscriptions, nil
}
