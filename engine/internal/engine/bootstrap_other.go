// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !linux

package engine

import (
	"errors"
	"net"
)

func BootstrapDialer(mark uint32) (*net.Dialer, error) {
	return nil, errors.New("bootstrap routing requires Linux")
}
