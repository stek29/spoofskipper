// SPDX-License-Identifier: GPL-3.0-or-later

package kernelcapture

import (
	"context"
	"errors"

	"github.com/stek29/spoofskipper/engine/internal/kernelcapture/rtnl"
)

func (b *Backend) tunnel(ctx context.Context) error {
	l, err := b.owner.Kernel.Link(ctx, b.owner.Lease().Interface)
	if err != nil {
		return errors.New("capture TUN unavailable")
	}
	if l.Kind != "tun" || l.TunType != rtnl.TunIFF || !l.Up() {
		return errors.New("capture requires an attached UP TUN")
	}
	if b.ifindex != 0 && b.ifindex != l.Index {
		return errors.New("serving TUN was replaced")
	}
	b.ifindex = l.Index
	return nil
}

func (b *Backend) readyPath(ctx context.Context) error {
	if err := b.tunnel(ctx); err != nil {
		return b.disarm(ctx, err)
	}
	missing, err := b.owner.MissingRoutes(ctx, true)
	if err == nil && len(missing) > 0 {
		err = errors.New("capture policy path is incomplete")
	}
	if err != nil {
		return b.disarm(ctx, err)
	}
	return nil
}
