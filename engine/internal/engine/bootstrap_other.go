// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !linux

package engine

import (
	"errors"
	"net"
	"syscall"
)

func socketMarkControl(mark uint32) (func(string, string, syscall.RawConn) error, error) {
	if mark != 0 {
		return nil, errors.New("bootstrap socket marks require Linux")
	}
	return nil, nil
}

func BootstrapDialer(mark uint32) (*net.Dialer, error) {
	return nil, errors.New("bootstrap routing requires Linux")
}
