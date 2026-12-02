// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !linux

package engine

import (
	"errors"
	"syscall"
)

func socketMarkControl(mark uint32) (func(string, string, syscall.RawConn) error, error) {
	if mark != 0 {
		return nil, errors.New("bootstrap socket marks require Linux")
	}
	return nil, nil
}
