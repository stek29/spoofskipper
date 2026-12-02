// SPDX-License-Identifier: GPL-3.0-or-later

//go:build linux

package engine

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func socketMarkControl(mark uint32) (func(string, string, syscall.RawConn) error, error) {
	if mark == 0 {
		return nil, nil
	}
	return func(_, _ string, raw syscall.RawConn) error {
		var sockErr error
		if err := raw.Control(func(fd uintptr) {
			sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark))
		}); err != nil {
			return err
		}
		return sockErr
	}, nil
}
