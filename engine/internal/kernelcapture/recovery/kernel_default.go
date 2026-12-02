// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !capturelab

package recovery

func newKernel() Kernel { return netKernel{} }
