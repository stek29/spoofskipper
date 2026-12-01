// SPDX-License-Identifier: GPL-3.0-or-later

package kernelcapture

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/stek29/spoofskipper/engine/internal/capture"
	"github.com/stek29/spoofskipper/engine/internal/kernelcapture/recovery"
)

type Backend struct {
	owner        *recovery.Owner
	Packets      uint64
	ifindex      int
	slot, active string
	fingerprint  [32]byte
}

func New(socket string) *Backend {
	return &Backend{owner: recovery.New(socket)}
}
func (b *Backend) Active() string { return b.active }

func (b *Backend) Release() { b.owner.Release() }

func (b *Backend) Recover(ctx context.Context) error {
	if err := b.owner.Recover(ctx); err != nil {
		return err
	}
	if b.owner.Lease().Token == "" {
		b.clearPublished()
	}
	return nil
}

func (b *Backend) digest(ctx context.Context, name string) ([32]byte, error) {
	raw, err := b.owner.Command(ctx, "", "nft", "-s", "-n", "-j", "list", "table", "inet", name)
	if err != nil {
		return [32]byte{}, err
	}
	return inventoryDigest(raw, true)
}

// BeforeCore rejects reuse of a pre-existing TUN. After core startup the
// backend binds the first attached link index and refuses a replacement.
func (b *Backend) BeforeCore(ctx context.Context, p *capture.Plan) error {
	raw, err := b.owner.Command(ctx, "", "ip", "-j", "link", "show")
	if err != nil {
		return err
	}
	var links []struct{ Ifname string }
	if json.Unmarshal(raw, &links) != nil {
		return errors.New("invalid interface inventory")
	}
	for _, link := range links {
		if link.Ifname == p.Interface {
			return errors.New("capture TUN interface already exists")
		}
	}
	return nil
}

// Remove steering immediately on observed path loss. If nft itself is
// unavailable the independent per-family lease expires in the kernel.
func (b *Backend) disarm(ctx context.Context, cause error) error {
	if b.slot == "" {
		return cause
	}
	name := b.owner.Lease().TableName(b.slot)
	b.active = ""
	return errors.Join(cause, b.owner.Transaction(ctx, fmt.Sprintf("flush chain inet %s owner_%s\nflush set inet %s lease\n", name, b.owner.Lease().Token, name)))
}

func newLeaseToken() (string, error) {
	var token [16]byte
	if _, err := rand.Read(token[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(token[:]), nil
}

func (b *Backend) Stage(ctx context.Context, p *capture.Plan) (func() error, error) {
	if b.owner.Lease().Token == "" {
		h := p.Host
		if err := b.owner.Acquire(ctx, recovery.Lease{
			Table: h.Table, Priority: h.Priority, Mark: h.Mark, Mask: h.Mask, Interface: p.Interface,
		}, newLeaseToken); err != nil {
			return nil, err
		}
	}
	l := b.owner.Lease()
	if p.Interface != l.Interface || p.Host.Table != l.Table || p.Host.Priority != l.Priority || p.Host.Mark != l.Mark || p.Host.Mask != l.Mask {
		return nil, errors.New("capture routing ownership changed")
	}
	if err := b.tunnel(ctx); err != nil {
		return nil, b.disarm(ctx, err)
	}
	missing, err := b.owner.MissingRoutes(ctx, true)
	if err != nil {
		return nil, b.disarm(ctx, err)
	}
	slots, err := b.owner.OwnedTables(ctx, true)
	if err != nil {
		return nil, err
	}
	for _, obj := range missing {
		if err := b.owner.AddRoute(ctx, obj); err != nil {
			return nil, err
		}
	}
	active, live := slots[b.slot]
	if !live {
		b.active = ""
	}
	if live {
		digest, err := b.digest(ctx, active.Name)
		if err != nil {
			return nil, err
		}
		if digest != b.fingerprint {
			b.active = ""
		}
		if digest == b.fingerprint {
			raw, err := b.owner.Command(ctx, "", "nft", "-j", "list", "counter", "inet", active.Name, "captured")
			if err != nil {
				return nil, err
			}
			var stats struct {
				Nftables []struct{ Counter *struct{ Packets uint64 } }
			}
			if json.Unmarshal(raw, &stats) != nil {
				return nil, errors.New("invalid capture counter")
			}
			for _, obj := range stats.Nftables {
				if obj.Counter != nil {
					b.Packets = obj.Counter.Packets
				}
			}

			// Keep serving the last good classifier during a failed source update.
			renew := fmt.Sprintf("flush chain inet %s owner_%s\nflush set inet %s lease\nadd element inet %s lease { ipv4, ipv6 }\n", active.Name, l.Token, active.Name, active.Name)
			if err := b.owner.Transaction(ctx, renew); err != nil {
				return nil, err
			}
			if p.Digest == b.active {
				return func() error { return b.readyPath(ctx) }, nil
			}
		}
	}
	slot := "a"
	if b.slot == "a" {
		slot = "b"
	}
	name := l.TableName(slot)
	prog, switchHooks, err := build(p, name, l.Token)
	if err != nil {
		return nil, err
	}
	if leftover, ok := slots[slot]; ok {
		// nft can cache a removed table's interval elements when the same
		// name is recreated within one transaction. This slot is unreachable.
		if err = b.owner.Transaction(ctx, recovery.RemoveTable(leftover)); err != nil {
			return nil, err
		}
	}
	if live {
		switchHooks += recovery.RemoveTable(active)
	}
	if len(prog.batches) == 1 && len(prog.batches[0])+len(switchHooks) <= batchSize {
		switchHooks = prog.batches[0] + switchHooks
	} else {
		for i, s := range prog.batches {
			if i > 0 {
				s = fmt.Sprintf("flush chain inet %s owner_%s\n", name, l.Token) + s
			}
			if err = b.stageBatch(ctx, prog, s); err != nil {
				return nil, err
			}
		}
		if err := b.verifyStage(ctx, prog); err != nil {
			return nil, err
		}
		switchHooks = fmt.Sprintf("flush chain inet %s owner_%s\n", name, l.Token) + switchHooks
	}
	if _, err = b.owner.Command(ctx, switchHooks, "nft", "-c", "-f", "-"); err != nil {
		return nil, err
	}
	return func() error {
		if err := b.readyPath(ctx); err != nil {
			return err
		}
		if prog.verified != ([32]byte{}) {
			// The manager can journal and publish native matchers after Stage.
			// Reject staging objects that changed in that interval.
			inventory, err := b.stageInventory(ctx, prog)
			if err != nil {
				return err
			}
			digest, err := inventoryDigest(inventory, false)
			if err != nil {
				return err
			}
			if digest != prog.verified {
				return errors.New("staged classifier changed before publication")
			}
		}
		echo, err := b.owner.Command(ctx, switchHooks, "nft", "-f", "-", "-e", "-s", "-n", "-j")
		if err != nil {
			return err
		}
		b.slot, b.active = slot, ""
		b.Packets = 0
		if err := b.readyPath(ctx); err != nil {
			return err
		}
		if err = prog.recordEcho(echo, true); err != nil {
			return b.disarm(ctx, err)
		}
		observed, err := b.stageInventory(ctx, prog)
		if err != nil {
			return b.disarm(ctx, err)
		}
		if err = prog.verifyInventory(observed, true); err != nil {
			return b.disarm(ctx, err)
		}
		fingerprint, err := inventoryDigest(observed, true)
		if err != nil {
			return b.disarm(ctx, err)
		}
		b.active, b.fingerprint = p.Digest, fingerprint
		return nil
	}, nil
}

func (b *Backend) Sync(ctx context.Context, p *capture.Plan) error {
	publish, err := b.Stage(ctx, p)
	if err != nil {
		return err
	}
	return publish()
}

func (b *Backend) Close(ctx context.Context) error {
	if b.owner.Lease().Token == "" {
		return nil
	}
	if err := b.owner.Close(ctx); err != nil {
		return err
	}
	b.clearPublished()
	return nil
}

func (b *Backend) clearPublished() {
	b.ifindex = 0
	b.slot = ""
	b.active = ""
}
