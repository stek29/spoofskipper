// SPDX-License-Identifier: GPL-3.0-or-later

package scheduler

import (
	"cmp"
	"maps"
	"slices"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/policy"
	"github.com/stek29/spoofskipper/engine/internal/render"
)

func compareKeys(a, b policy.Key) int {
	if order := cmp.Compare(a.Tag, b.Tag); order != 0 {
		return order
	}
	return cmp.Compare(a.Digest, b.Digest)
}

func (s *Scheduler) inspect() {
	s.inspectedAt = time.Now()
	if comparer, ok := s.core.(selectionComparer); ok && s.selections != nil && comparer.SelectionsEqual(s.selections) {
		return
	}
	selections := s.core.Selections()
	if s.selections != nil && maps.Equal(selections, s.selections) {
		return
	}
	s.selections = make(map[string]string, len(selections))
	maps.Copy(s.selections, selections)
	active := make(map[string]string, len(selections))
	for selector := range selections {
		if leaf := s.selectedLeaf(selector, selections); leaf != "" {
			active[selector] = leaf
		}
	}
	s.active = active
	identities := make(map[string]*policy.PathIdentity, len(s.graph.Entries))
	now := time.Now()
	restored := 0
	for _, key := range s.order {
		path := ""
		if identity := s.pathIdentity(key.Tag, selections, identities); identity != nil {
			path = policy.PathDigest(*identity)
		}
		if previous := s.paths[key]; previous != path {
			if j, exists := s.jobs[key]; exists {
				j.cancel()
				// A choice can move away and back before a cancelled probe finishes.
				j.path = ""
				s.jobs[key] = j
			}
			delete(s.held, key)
			delete(s.passive, key)
			delete(s.probeLogs, key)
			s.samples[key] = policy.NewSample()
			s.paths[key] = path
		}
		if s.downloads != nil && path != "" {
			generation := s.downloads.DownloadGeneration(key, path)
			d := s.passive[key]
			if generation == 0 {
				delete(s.passive, key)
			} else if d == nil || d.generation != generation {
				s.passive[key] = &throughputDeferral{generation: generation, since: now}
			}
		} else {
			delete(s.passive, key)
		}
		if sample := s.store.Restore(key, path); sample != nil {
			s.samples[key] = sample
			restored++
		}
	}
	if restored > 0 {
		s.log("measurement_state_restored", map[string]any{"candidates": restored})
	}
}

func group(entry map[string]any) bool {
	kind, _ := entry["type"].(string)
	return slices.Contains(render.GroupTypes, kind)
}

// The validated graph is acyclic. A live group choice still needs to be a member.
func (s *Scheduler) selectedLeaf(tag string, selections map[string]string) string {
	for {
		entry := s.graph.Entries[tag]
		if entry == nil {
			return ""
		}
		if !group(entry) {
			return tag
		}
		next := selections[tag]
		if !slices.Contains(s.graph.Dependencies(tag, true), next) {
			return ""
		}
		tag = next
	}
}

func (s *Scheduler) pathIdentity(tag string, selections map[string]string, found map[string]*policy.PathIdentity) *policy.PathIdentity {
	if identity, ok := found[tag]; ok {
		return identity
	}
	key, ok := s.definitions[tag]
	if !ok {
		return nil
	}
	entry := s.graph.Entries[tag]
	dependencies := s.graph.Dependencies(tag, false)
	if group(entry) {
		selected := selections[tag]
		if !slices.Contains(s.graph.Dependencies(tag, true), selected) {
			found[tag] = nil
			return nil
		}
		dependencies = []string{selected}
		if detour, _ := entry["detour"].(string); detour != "" {
			dependencies = append(dependencies, detour)
		}
	}
	identity := policy.PathIdentity{Key: key}
	for _, child := range dependencies {
		dependency := s.pathIdentity(child, selections, found)
		if dependency == nil {
			found[tag] = nil
			return nil
		}
		identity.Children = append(identity.Children, *dependency)
	}
	found[tag] = &identity
	return &identity
}
