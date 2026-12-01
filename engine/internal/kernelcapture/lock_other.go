// SPDX-License-Identifier: GPL-3.0-or-later
//go:build !linux

package kernelcapture

import "errors"

func (*Backend) lock() error { return errors.New("kernel capture requires Linux") }
