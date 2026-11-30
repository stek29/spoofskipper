// SPDX-License-Identifier: GPL-3.0-or-later

// Package subs fetches subscriptions, keeps each provider's last-good
// snapshot in the Python manager's on-disk format, and merges them for
// rendering. Link parsing and tag transforms live in the links and transform
// subpackages.
package subs

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/stek29/spoofskipper/engine/internal/subs/transform"
)

// SnapshotPath is where the Python manager keeps a provider's snapshot.
func SnapshotPath(stateDir, prefix string) string {
	sum := sha256.Sum256([]byte(prefix))
	return filepath.Join(stateDir, "providers", hex.EncodeToString(sum[:])+".json")
}

// Output is one provider's (or the merged) subscription output.
type Output = transform.Output

// Snapshot is a provider's last-good output, in the Python manager's format.
type Snapshot struct {
	Provider  string  `json:"provider"`
	FetchedAt float64 `json:"fetched_at"`
	Output    Output  `json:"output"`
	// ProfileRefreshSeconds is the advertised refresh interval, if any.
	ProfileRefreshSeconds float64 `json:"profile_refresh_seconds,omitempty"`
}

// ReadSnapshot returns the provider's snapshot, or nil when it has none.
// Numbers stay json.Number, so duplicate detection and rendering never round.
func ReadSnapshot(stateDir, prefix string) (*Snapshot, error) {
	data, err := os.ReadFile(SnapshotPath(stateDir, prefix))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var s Snapshot
	if err := decoder.Decode(&s); err != nil || s.Provider != prefix || len(s.Output.Outbounds) == 0 {
		return nil, fmt.Errorf("invalid provider snapshot for %q", prefix)
	}
	return &s, nil
}

// WriteSnapshot stores a snapshot atomically, formatted like state.write_json
// (two-space indent, non-ASCII kept, trailing newline).
func WriteSnapshot(stateDir string, s *Snapshot) error {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(s); err != nil {
		return err
	}
	return atomicWrite(SnapshotPath(stateDir, s.Provider), buffer.Bytes())
}

// LoadSnapshots reads the last-good output of every spec that has one.
func LoadSnapshots(stateDir string, specs []Spec) (map[string]Output, error) {
	outputs := map[string]Output{}
	for _, spec := range specs {
		s, err := ReadSnapshot(stateDir, spec.Prefix)
		if err != nil {
			return nil, err
		}
		if s != nil {
			outputs[spec.Prefix] = s.Output
		}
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
