// SPDX-License-Identifier: GPL-3.0-or-later

package kernelcapture

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
)

func (b *Backend) tunnel(ctx context.Context) error {
	data, err := b.owner.Command(ctx, "", "ip", "-j", "-d", "link", "show", "dev", b.owner.Lease().Interface)
	if err != nil {
		return errors.New("capture TUN unavailable")
	}
	var links []struct {
		Ifindex  int
		Flags    []string
		Linkinfo struct {
			Kind string                `json:"info_kind"`
			Data struct{ Type string } `json:"info_data"`
		}
	}
	if json.Unmarshal(data, &links) != nil || len(links) != 1 || links[0].Linkinfo.Kind != "tun" || links[0].Linkinfo.Data.Type != "tun" || !slices.Contains(links[0].Flags, "UP") || !slices.Contains(links[0].Flags, "LOWER_UP") {
		return errors.New("capture requires an attached UP TUN")
	}
	if b.ifindex != 0 && b.ifindex != links[0].Ifindex {
		return errors.New("serving TUN was replaced")
	}
	b.ifindex = links[0].Ifindex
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
