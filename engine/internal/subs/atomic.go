// SPDX-License-Identifier: GPL-3.0-or-later

package subs

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// openSnapshotDir locks the directory inode so readers also work on read-only
// mounts without a lock file. The caller releases the lock by closing it.
func openSnapshotDir(ctx context.Context, stateDir string, write, create bool) (*os.File, error) {
	dir := filepath.Join(stateDir, "providers")
	if create {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		if err := syncDir(stateDir); err != nil {
			return nil, err
		}
	}
	handle, err := os.Open(dir)
	if os.IsNotExist(err) && !create {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	mode := unix.LOCK_SH
	if write {
		mode = unix.LOCK_EX
	}
	for {
		if err = ctx.Err(); err != nil {
			handle.Close()
			return nil, err
		}
		err = unix.Flock(int(handle.Fd()), mode|unix.LOCK_NB)
		if err == nil {
			break
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if !errors.Is(err, unix.EWOULDBLOCK) {
			handle.Close()
			return nil, err
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	return handle, nil
}

// replaceSnapshotFile assumes the writer lock. Reusing the staging name
// bounds leftover files even if the process is repeatedly interrupted.
func replaceSnapshotFile(ctx context.Context, path string, data []byte) error {
	stage := filepath.Join(filepath.Dir(path), ".snapshot-stage")
	if err := os.Remove(stage); err != nil && !os.IsNotExist(err) {
		return err
	}
	file, err := os.OpenFile(stage, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer os.Remove(stage)
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return os.Rename(stage, path)
}

func syncDir(dir string) error {
	handle, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer handle.Close()
	return handle.Sync()
}
