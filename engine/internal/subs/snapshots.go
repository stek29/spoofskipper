// SPDX-License-Identifier: GPL-3.0-or-later

// Package subs reads provider specs and last-good snapshots in the Python
// manager's on-disk format and merges them for rendering.
//
// Phase 0 only reads: fetching, parsing links and scheduling come in phase 1.
package subs

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// SpecsFile is the private subscription list in the config directory.
const SpecsFile = "local-subs-config.json"

// Spec is the part of one subscription entry phase 0 needs.
type Spec struct {
	Prefix string `json:"prefix"`
}

// ReadSpecs returns the configured subscriptions in order, or nil when there
// are none: the specs file is absent or lists no subscriptions. Like the
// Python manager, no providers means the config directory renders as is.
func ReadSpecs(configDir string) ([]Spec, error) {
	data, err := os.ReadFile(filepath.Join(configDir, SpecsFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var document struct {
		Subscriptions []map[string]any `json:"subscriptions"`
	}
	if err := json.Unmarshal(data, &document); err != nil {
		return nil, errors.New("invalid subscription specs") // never echo private content
	}
	if document.Subscriptions == nil {
		return nil, errors.New("subscriptions must be a list of objects")
	}
	specs := make([]Spec, 0, len(document.Subscriptions))
	seen := map[string]bool{}
	for _, entry := range document.Subscriptions {
		if entry == nil {
			return nil, errors.New("subscriptions must be a list of objects")
		}
		prefix := "" // the sing-subs default
		if value, ok := entry["prefix"]; ok {
			s, ok := value.(string)
			if !ok {
				return nil, errors.New("provider prefixes must be unique strings")
			}
			prefix = s
		}
		if seen[prefix] {
			return nil, errors.New("provider prefixes must be unique strings")
		}
		seen[prefix] = true
		specs = append(specs, Spec{Prefix: prefix})
	}
	if len(specs) == 0 {
		return nil, nil
	}
	return specs, nil
}

// SnapshotPath is where the Python manager keeps a provider's snapshot.
func SnapshotPath(stateDir, prefix string) string {
	sum := sha256.Sum256([]byte(prefix))
	return filepath.Join(stateDir, "providers", hex.EncodeToString(sum[:])+".json")
}

// Output is one provider's (or the merged) subscription output.
type Output struct {
	Outbounds []map[string]any    `json:"outbounds"`
	Groups    map[string][]string `json:"groups"`
}

type snapshot struct {
	Provider string `json:"provider"`
	Output   Output `json:"output"`
}

// LoadSnapshots reads the last-good output of every spec that has one.
func LoadSnapshots(stateDir string, specs []Spec) (map[string]Output, error) {
	outputs := map[string]Output{}
	for _, spec := range specs {
		data, err := os.ReadFile(SnapshotPath(stateDir, spec.Prefix))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var s snapshot
		if err := json.Unmarshal(data, &s); err != nil || s.Provider != spec.Prefix || len(s.Output.Outbounds) == 0 {
			return nil, fmt.Errorf("invalid provider snapshot for %q", spec.Prefix)
		}
		outputs[spec.Prefix] = s.Output
	}
	return outputs, nil
}

// Merge combines outputs in spec order: identical duplicate outbounds are
// kept once, conflicting ones are an error, and group members are unioned in
// first-seen order. It mirrors parser.merge_outputs.
func Merge(specs []Spec, outputs map[string]Output) (map[string]any, error) {
	outbounds := []any{}
	seen := map[string]string{}
	groups := map[string]any{}
	members := map[string]map[string]bool{}
	for _, spec := range specs {
		output, ok := outputs[spec.Prefix]
		if !ok {
			continue
		}
		for _, outbound := range output.Outbounds {
			tag, _ := outbound["tag"].(string)
			canonical, err := json.Marshal(outbound) // map keys sort; enough for equality
			if err != nil {
				return nil, err
			}
			previous, dup := seen[tag]
			if !dup {
				seen[tag] = string(canonical)
				outbounds = append(outbounds, outbound)
			} else if previous != string(canonical) {
				return nil, fmt.Errorf("conflicting outbound definitions for tag: %s", tag)
			}
		}
		for name, tags := range output.Groups {
			if _, ok := groups[name]; !ok {
				groups[name] = []any{}
				members[name] = map[string]bool{}
			}
			for _, tag := range tags {
				if !members[name][tag] {
					members[name][tag] = true
					groups[name] = append(groups[name].([]any), tag)
				}
			}
		}
	}
	return map[string]any{"outbounds": outbounds, "groups": groups}, nil
}
