// SPDX-License-Identifier: GPL-3.0-or-later

package kernelcapture

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func (b *Backend) lock() error {
	if b.guard != nil {
		return nil
	}
	f, err := os.OpenFile(filepath.Join(filepath.Dir(b.path), "capture.lock"), os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	if err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return errLeaseBusy
		}
		return err
	}
	b.guard = f
	return nil
}
