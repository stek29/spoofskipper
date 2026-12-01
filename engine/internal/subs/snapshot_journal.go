// SPDX-License-Identifier: GPL-3.0-or-later

package subs

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
)

const snapshotJournal = ".snapshot-transaction.json"

func validSnapshot(prefix string, snapshot *Snapshot) bool {
	return snapshot != nil && snapshot.Provider == prefix && len(snapshot.Output.Outbounds) != 0
}

func readSnapshotJournal(dir string) (map[string]*Snapshot, error) {
	data, err := os.ReadFile(filepath.Join(dir, snapshotJournal))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var snapshots map[string]*Snapshot
	if err := decodeSingleJSON(data, &snapshots); err != nil || len(snapshots) == 0 {
		return nil, errors.New("invalid provider snapshot transaction")
	}
	for prefix, snapshot := range snapshots {
		if !validSnapshot(prefix, snapshot) {
			return nil, errors.New("invalid provider snapshot transaction")
		}
	}
	return snapshots, nil
}

// publishSnapshots returns committed once the whole batch becomes visible.
// The journal remains authoritative until the Python-format files are durable.
func publishSnapshots(ctx context.Context, stateDir string, batch map[string]*Snapshot, verify func() error) (committed bool, err error) {
	for prefix, snapshot := range batch {
		if !validSnapshot(prefix, snapshot) {
			return false, errors.New("invalid provider snapshot")
		}
	}
	var data []byte
	if len(batch) != 0 {
		data, err = encodeSnapshots(batch)
		if err != nil {
			return false, err
		}
	}
	dir, err := openSnapshotDir(ctx, stateDir, true, len(batch) != 0)
	if err != nil {
		return false, err
	}
	if dir == nil {
		return true, nil
	}
	defer dir.Close()

	journal, err := readSnapshotJournal(dir.Name())
	if err != nil {
		return false, err
	}
	if journal != nil {
		if err := materializeSnapshots(ctx, stateDir, dir, journal); err != nil {
			return false, err
		}
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if len(batch) == 0 {
		return true, nil
	}
	if verify != nil {
		if err := verify(); err != nil {
			return false, err
		}
	}
	for prefix := range batch {
		info, err := os.Lstat(SnapshotPath(stateDir, prefix))
		if err == nil && !info.Mode().IsRegular() {
			return false, errors.New("provider snapshot target is not a regular file")
		}
		if err != nil && !os.IsNotExist(err) {
			return false, err
		}
	}
	if err := replaceSnapshotFile(ctx, filepath.Join(dir.Name(), snapshotJournal), data); err != nil {
		return false, err
	}
	return true, materializeSnapshots(ctx, stateDir, dir, batch)
}

func materializeSnapshots(ctx context.Context, stateDir string, dir *os.File, snapshots map[string]*Snapshot) error {
	// Persist the journal before any of the legacy paths can change.
	if err := dir.Sync(); err != nil {
		return err
	}
	for _, prefix := range slices.Sorted(maps.Keys(snapshots)) {
		data, err := encodeSnapshots(snapshots[prefix])
		if err != nil {
			return err
		}
		if err := replaceSnapshotFile(ctx, SnapshotPath(stateDir, prefix), data); err != nil {
			return err
		}
	}
	if err := dir.Sync(); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(dir.Name(), snapshotJournal)); err != nil {
		return err
	}
	return dir.Sync()
}
