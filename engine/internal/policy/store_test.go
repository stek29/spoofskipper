// SPDX-License-Identifier: GPL-3.0-or-later

package policy

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/measure"
)

func TestPythonIdentityWithUnicodeAndDetour(t *testing.T) {
	outbound := map[string]any{"type": "trojan", "tag": "edge-\U0001f680", "server_port": 443, "tls": map[string]any{"enabled": true}, "password": "a<&b"}
	key, err := SampleKey(outbound)
	if err != nil || key.Digest != "49300e72cdf81a6da22ba092ec3b95d88a0c278a7e0cf84e80be7f8cfce002d1" {
		t.Fatal("outbound digest differs from Python fixture")
	}
	if got := PathDigest(PathIdentity{Key: key}); got != "c19cfcf9f89c4afd4f3893ffd7c8efedea3d85bf4bbb7e9fd094285ca4a7a703" {
		t.Fatal("path digest differs from Python fixture")
	}
	outbound["password"] = "changed"
	changed, err := SampleKey(outbound)
	if err != nil || PathDigest(PathIdentity{Key: key, Children: []PathIdentity{{Key: changed}}}) == PathDigest(PathIdentity{Key: key, Children: []PathIdentity{{Key: key}}}) {
		t.Fatal("changing the selected dependency did not change path identity")
	}
}

func TestCheckpointRestoresMatchingPathAndRearmsWork(t *testing.T) {
	path := filepath.Join(t.TempDir(), "measurements.json")
	now := time.Unix(20000, 0)
	key, _ := SampleKey(map[string]any{"tag": "a", "password": "fixture-secret"})
	dependency, _ := SampleKey(map[string]any{"tag": "selected", "type": "direct"})
	identity := PathDigest(PathIdentity{Key: key, Children: []PathIdentity{{Key: dependency}}})
	store, err := OpenStore(path, now)
	if err != nil {
		t.Fatal(err)
	}
	sample := sampleAt(now.Add(-time.Minute), 42)
	sample.Last[measure.Gate] = now
	sample.Outcomes[measure.Gate] = "failed (fixture-secret)"
	sample.Last[measure.Throughput] = now
	state := CheckpointState{Samples: map[Key]*Sample{key: sample}, Paths: map[Key]string{key: identity},
		Rotation: map[string]time.Time{"a": now}, Interrupted: []Interruption{{Test: Test{key, measure.Throughput}, Provider: "a"}}}
	if err := store.Checkpoint(now, state, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("saved early")
	}
	if err := store.Checkpoint(now, state, true); err != nil {
		t.Fatal(err)
	}
	if !sample.Last[measure.Throughput].Equal(now) {
		t.Fatal("checkpoint changed live cadence")
	}
	content, err := os.ReadFile(path)
	info, statErr := os.Stat(path)
	if err != nil || statErr != nil || strings.Contains(string(content), "fixture-secret") || info.Mode().Perm() != 0600 {
		t.Fatal("checkpoint not private")
	}
	later := now.Add(20 * time.Second)
	newStore, err := OpenStore(path, later)
	if err != nil {
		t.Fatal(err)
	}
	if newStore.Restore(key, "") != nil {
		t.Fatal("unresolved path restored evidence")
	}
	got := newStore.Restore(key, identity)
	if got == nil || len(got.Successes) != 1 || later.Sub(got.ThroughputAt()) != 80*time.Second ||
		got.Outcomes[measure.Gate] != "failed" || !got.Last[measure.Gate].Equal(now) {
		t.Fatal("restored sample lost evidence or refreshed its timestamps")
	}
	if !got.Last[measure.Throughput].IsZero() || len(newStore.Rotation()) != 0 {
		t.Fatal("interrupted work was not rearmed")
	}
	newStore, err = OpenStore(path, later)
	if err != nil {
		t.Fatal(err)
	}
	if newStore.Restore(key, PathDigest(PathIdentity{Key: key})) != nil || newStore.Restore(key, identity) != nil {
		t.Fatal("mismatched paths retained evidence")
	}
	if newStore, err = OpenStore(path, now.Add(-time.Second)); err == nil || newStore.Restore(key, identity) != nil {
		t.Fatal("backwards clock restored evidence")
	}
}

func TestCheckpointWritesOnlyPersistedChangesUnlessForced(t *testing.T) {
	path := filepath.Join(t.TempDir(), "measurements.json")
	now := time.Unix(20000, 0)
	key, err := SampleKey(map[string]any{"tag": "a", "type": "direct"})
	if err != nil {
		t.Fatal(err)
	}
	sample := sampleAt(now.Add(-time.Minute), 42)
	state := CheckpointState{
		Samples:  map[Key]*Sample{key: sample},
		Paths:    map[Key]string{key: PathDigest(PathIdentity{Key: key})},
		Rotation: map[string]time.Time{"a": now},
	}
	store, err := OpenStore(path, now)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint := func(at time.Time, force bool) []byte {
		t.Helper()
		if err := store.Checkpoint(at, state, force); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	initial := checkpoint(now.Add(checkpointInterval), false)
	sample.Outcomes[measure.Gate] = "not a persistable outcome"
	if got := checkpoint(now.Add(2*checkpointInterval), false); !bytes.Equal(initial, got) {
		t.Fatal("periodic checkpoint rewrote unchanged persistent data")
	}

	reopenAt := now.Add(3 * checkpointInterval)
	store, err = OpenStore(path, reopenAt)
	if err != nil {
		t.Fatal(err)
	}
	if got := checkpoint(reopenAt.Add(checkpointInterval), false); !bytes.Equal(initial, got) {
		t.Fatal("periodic checkpoint rewrote the state loaded on open")
	}
	forced := checkpoint(reopenAt.Add(2*checkpointInterval), true)
	if bytes.Equal(initial, forced) {
		t.Fatal("forced checkpoint did not write unchanged data")
	}
	state.Interrupted = []Interruption{{Test: Test{key, measure.Throughput}, Provider: "a"}}
	if got := checkpoint(reopenAt.Add(3*checkpointInterval), false); bytes.Equal(forced, got) {
		t.Fatal("periodic checkpoint missed a change to persisted probe state")
	}
}

func TestCheckpointRetriesFailedUnchangedForcedSave(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	path := filepath.Join(dir, "measurements.json")
	now := time.Unix(20000, 0)
	store, err := OpenStore(path, now)
	if err != nil {
		t.Fatal(err)
	}
	state := CheckpointState{}
	if err := store.Checkpoint(now, state, true); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dir, dir+".held"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir, nil, 0600); err != nil {
		t.Fatal(err)
	}
	failedAt := now.Add(time.Second)
	if err := store.Checkpoint(failedAt, state, true); !errors.Is(err, errStateWrite) {
		t.Fatalf("forced checkpoint error = %v", err)
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dir+".held", dir); err != nil {
		t.Fatal(err)
	}
	if err := store.Checkpoint(failedAt.Add(checkpointInterval), state, false); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(before, after) {
		t.Fatal("next periodic checkpoint skipped the failed forced save")
	}
}
