// SPDX-License-Identifier: GPL-3.0-or-later

package subs

import (
	"os"
	"path/filepath"
)

// atomicWrite mirrors state.atomic_write: create the directory (0700) if
// needed, write a temporary file in it, fsync, rename over the target and
// fsync the directory.
func atomicWrite(path string, data []byte) error {
	dir := filepath.Dir(path)
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		if err := syncDir(filepath.Dir(dir)); err != nil {
			return err
		}
	}
	file, err := os.CreateTemp(dir, ".manager-")
	if err != nil {
		return err
	}
	name := file.Name()
	defer os.Remove(name) // no-op after a successful rename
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
	if err := os.Rename(name, path); err != nil {
		return err
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	handle, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer handle.Close()
	return handle.Sync()
}
