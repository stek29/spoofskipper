// SPDX-License-Identifier: GPL-3.0-or-later

//go:build capturelab

package recovery

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"github.com/stek29/spoofskipper/engine/internal/kernelcapture/nfnl"
)

// The capturelab build lets the disposable Linux lab fail kernel
// transactions on demand. Marker files in $SS_CAPTURE_FAULT_DIR select the
// fault: reject-check fails every validation-only batch, reject-switch fails
// the batch that installs the ingress hook, and reject-cleanup fails every
// committed batch. Release builds never contain this file.
type faultKernel struct{ Kernel }

func newKernel() Kernel { return faultKernel{netKernel{}} }

func marker(name string) bool {
	dir := os.Getenv("SS_CAPTURE_FAULT_DIR")
	if dir == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(dir, name))
	return err == nil
}

func (k faultKernel) Apply(ctx context.Context, ops []nfnl.Op, commit bool) error {
	switch {
	case !commit && marker("reject-check"):
		return errors.New("injected check failure")
	case commit && marker("reject-cleanup"):
		return errors.New("injected commit failure")
	case commit && marker("reject-switch"):
		for _, o := range ops {
			if o.Type == nfnl.NewChain && o.Hooked {
				return errors.New("injected switch failure")
			}
		}
	}
	return k.Kernel.Apply(ctx, ops, commit)
}
