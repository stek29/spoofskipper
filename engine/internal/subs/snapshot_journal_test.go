// SPDX-License-Identifier: GPL-3.0-or-later

package subs

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func journalFixture(prefix string, generation float64) *Snapshot {
	return &Snapshot{Provider: prefix, FetchedAt: generation, Output: Output{
		Outbounds: []map[string]any{{"tag": prefix}},
	}}
}

func TestSnapshotCommitFailurePreservesGeneration(t *testing.T) {
	state := t.TempDir()
	a := journalFixture("a", 1)
	b := journalFixture("b", 1)
	if err := WriteSnapshot(state, a); err != nil {
		t.Fatal(err)
	}
	specs := []Spec{{Prefix: "a"}, {Prefix: "b"}}
	p := &Providers{StateDir: state, Config: Config{Subscriptions: specs}, Snapshots: map[string]*Snapshot{"a": a}}
	// The second destination cannot receive a regular file. Reject the
	// transaction before replacing either snapshot.
	blocked := SnapshotPath(state, "b")
	if err := os.Mkdir(blocked, 0o700); err != nil {
		t.Fatal(err)
	}
	pending := map[string]*Snapshot{"a": journalFixture("a", 2), "b": b}
	if err := p.Commit(pending); err == nil {
		t.Fatal("commit succeeded with a blocked snapshot target")
	}
	if err := os.Remove(blocked); err != nil {
		t.Fatal(err)
	}
	reopened, err := readSnapshots(state, specs)
	if err != nil || len(reopened) != 1 || reopened["a"] == nil || reopened["a"].FetchedAt != 1 || p.Snapshots["a"] != a {
		t.Fatal("failed commit changed the snapshot generation")
	}
}

func TestSnapshotJournalRecoversInterruptedMaterialization(t *testing.T) {
	state := t.TempDir()
	if err := WriteSnapshot(state, journalFixture("a", 2)); err != nil {
		t.Fatal(err)
	}
	if err := WriteSnapshot(state, journalFixture("b", 1)); err != nil {
		t.Fatal(err)
	}
	if err := WriteSnapshot(state, journalFixture("c", 1)); err != nil {
		t.Fatal(err)
	}
	// Model power loss after materializing a only.
	batch := map[string]*Snapshot{"a": journalFixture("a", 2), "b": journalFixture("b", 2)}
	data, err := encodeSnapshots(batch)
	if err != nil {
		t.Fatal(err)
	}
	journal := filepath.Join(state, "providers", snapshotJournal)
	if err := os.WriteFile(journal, data, 0o600); err != nil {
		t.Fatal(err)
	}

	specs := []Spec{{Prefix: "a"}, {Prefix: "b"}, {Prefix: "c"}}
	p, err := NewProvidersFromConfig(Config{Subscriptions: specs}, state, 0, Fetcher{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for prefix, want := range map[string]float64{"a": 2, "b": 2, "c": 1} {
		if got := p.Snapshots[prefix]; got == nil || got.FetchedAt != want {
			t.Fatalf("snapshot %s has wrong generation", prefix)
		}
	}
	blocked := SnapshotPath(state, "b")
	if err := os.Remove(blocked); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(blocked, 0o700); err != nil {
		t.Fatal(err)
	}
	newer := map[string]*Snapshot{"a": journalFixture("a", 3), "b": journalFixture("b", 3)}
	if err := p.Commit(newer); err == nil {
		t.Fatal("commit replaced an unrecovered journal")
	}
	if contents, err := os.ReadFile(journal); err != nil || string(contents) != string(data) {
		t.Fatal("failed replay altered the committed journal")
	}
	if snapshot, err := ReadSnapshot(state, "b"); err != nil || snapshot == nil || snapshot.FetchedAt != 2 {
		t.Fatal("failed replay hid the committed snapshot")
	}
	if err := os.Remove(blocked); err != nil {
		t.Fatal(err)
	}
	if err := p.Commit(p.Snapshots); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(journal); !os.IsNotExist(err) {
		t.Fatal("recovered journal was not cleared")
	}
	got, err := ReadSnapshot(state, "b")
	if err != nil || got == nil || got.FetchedAt != 2 {
		t.Fatal("journal entry was not materialized")
	}
}

func TestSnapshotJournalRejectsCorruption(t *testing.T) {
	state := t.TempDir()
	if err := WriteSnapshot(state, journalFixture("a", 1)); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(state, "providers", snapshotJournal)
	if err := os.WriteFile(path, []byte(`{"a":null}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if snapshot, err := ReadSnapshot(state, "a"); err == nil || snapshot != nil {
		t.Fatal("read fell back to flat snapshot despite an invalid journal")
	}
	if err := WriteSnapshot(state, journalFixture("a", 2)); err == nil {
		t.Fatal("write ignored an invalid journal")
	}
}

func TestSnapshotCommitLockWaitHonorsContext(t *testing.T) {
	state := t.TempDir()
	dir, err := openSnapshotDir(context.Background(), state, true, true)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	batch := map[string]*Snapshot{"a": journalFixture("a", 1)}
	if committed, err := publishSnapshots(ctx, state, batch, nil); committed || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("commit under held lock = %t, %v", committed, err)
	}
}

func TestSnapshotCommitRejectsStaleBaseline(t *testing.T) {
	state := t.TempDir()
	for _, prefix := range []string{"a", "b"} {
		if err := WriteSnapshot(state, journalFixture(prefix, 1)); err != nil {
			t.Fatal(err)
		}
	}
	cfg := Config{Subscriptions: []Spec{{Prefix: "a"}, {Prefix: "b"}}}
	p, err := NewProvidersFromConfig(cfg, state, 0, Fetcher{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteSnapshot(state, journalFixture("b", 2)); err != nil {
		t.Fatal(err)
	}
	pending := map[string]*Snapshot{"a": journalFixture("a", 3), "b": p.Snapshots["b"]}
	if err := p.Commit(pending); err == nil {
		t.Fatal("commit accepted stale baseline")
	}
	got, err := readSnapshots(state, cfg.Subscriptions)
	if err != nil || got["a"].FetchedAt != 1 || got["b"].FetchedAt != 2 {
		t.Fatal("stale commit changed committed snapshots")
	}
}

func TestWriteSnapshotRejectsInvalidSnapshot(t *testing.T) {
	state := t.TempDir()
	if err := WriteSnapshot(state, &Snapshot{Provider: "a"}); err == nil {
		t.Fatal("write accepted a snapshot without outbounds")
	}
	if snapshot, err := ReadSnapshot(state, "a"); err != nil || snapshot != nil {
		t.Fatal("invalid snapshot changed the committed state")
	}
}
