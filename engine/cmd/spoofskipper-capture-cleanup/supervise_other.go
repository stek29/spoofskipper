//go:build !linux

// SPDX-License-Identifier: GPL-3.0-or-later

package main

import "errors"

func supervise(string, []string) error { return errors.New("capture supervision requires Linux") }
