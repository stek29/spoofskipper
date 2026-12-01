// SPDX-License-Identifier: GPL-3.0-or-later
//go:build !linux

package recovery

import "errors"

func (*Owner) lock() error { return errors.New("kernel capture requires Linux") }
