// SPDX-License-Identifier: GPL-3.0-or-later

package kernelcapture

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"

	"github.com/stek29/spoofskipper/engine/internal/capture"
	"github.com/stek29/spoofskipper/engine/internal/kernelcapture/nfnl"
	"github.com/stek29/spoofskipper/engine/internal/kernelcapture/recovery"
	"github.com/stek29/spoofskipper/engine/internal/kernelcapture/rtnl"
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

// BeforeCore rejects reuse of a pre-existing TUN. After core startup the
// backend binds the first attached link index and refuses a replacement.
func (b *Backend) BeforeCore(ctx context.Context, p *capture.Plan) error {
	_, err := b.owner.Kernel.Link(ctx, p.Interface)
	if errors.Is(err, rtnl.ErrNoDevice) {
		return nil
	}
	if err != nil {
		return err
	}
	return errors.New("capture TUN interface already exists")
}

// Remove steering immediately on observed path loss. If netlink itself is
// unavailable the independent per-family lease expires in the kernel.
func (b *Backend) disarm(ctx context.Context, cause error) error {
	if b.slot == "" {
		return cause
	}
	name := b.owner.Lease().TableName(b.slot)
	b.active = ""
	return errors.Join(cause, b.owner.Transaction(ctx, nfnl.FlushChain(name, "owner_"+b.owner.Lease().Token), nfnl.FlushSet(name, "lease")))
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
		inv, err := nfnl.Read(ctx, active.Name)
		if err != nil {
			return nil, err
		}
		digest := inventoryDigest(inv)
		if digest != b.fingerprint {
			b.active = ""
		}
		if digest == b.fingerprint {
			packets, ok := counterPackets(inv)
			if !ok {
				return nil, errors.New("invalid capture counter")
			}
			b.Packets = packets

			// Keep serving the last good classifier during a failed source update.
			renew := []nfnl.Op{nfnl.FlushChain(active.Name, "owner_"+l.Token), nfnl.FlushSet(active.Name, "lease"), nfnl.AddElems(active.Name, "lease", leaseElems())}
			if err := b.owner.Transaction(ctx, renew...); err != nil {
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
	prog, hook, err := build(p, name, l.Token)
	if err != nil {
		return nil, err
	}
	if leftover, ok := slots[slot]; ok {
		// This slot is unreachable. Remove it before recreating the same name.
		if err = b.owner.Transaction(ctx, recovery.RemoveTable(leftover)); err != nil {
			return nil, err
		}
	}
	final := hook
	if live {
		final = append(final, recovery.RemoveTable(active))
	}
	var switchOps []nfnl.Op
	size := 0
	for _, o := range final {
		size += o.Size()
	}
	if len(prog.batches) == 1 && batchBytes(prog.batches[0])+size <= batchSize {
		switchOps = append(append(switchOps, prog.batches[0]...), final...)
	} else {
		for i, ops := range prog.batches {
			if i > 0 {
				ops = append([]nfnl.Op{nfnl.FlushChain(name, "owner_"+l.Token)}, ops...)
			}
			if err = b.owner.Transaction(ctx, ops...); err != nil {
				return nil, err
			}
		}
		if err := b.verifyStage(ctx, prog); err != nil {
			return nil, err
		}
		switchOps = append([]nfnl.Op{nfnl.FlushChain(name, "owner_"+l.Token)}, final...)
	}
	// Ask the kernel to validate the switch without committing it.
	if err = b.owner.Kernel.Apply(ctx, switchOps, false); err != nil {
		return nil, err
	}
	return func() error {
		if err := b.readyPath(ctx); err != nil {
			return err
		}
		if prog.verified != ([32]byte{}) {
			// The manager can journal and publish native matchers after Stage.
			// Reject staging objects that changed in that interval.
			inv, err := nfnl.Read(ctx, name)
			if err != nil {
				return err
			}
			if inventoryDigest(inv) != prog.verified {
				return errors.New("staged classifier changed before publication")
			}
		}
		if err := b.owner.Transaction(ctx, switchOps...); err != nil {
			return err
		}
		b.slot, b.active = slot, ""
		b.Packets = 0
		if err := b.readyPath(ctx); err != nil {
			return err
		}
		observed, err := nfnl.Read(ctx, name)
		if err != nil {
			return b.disarm(ctx, err)
		}
		if err = prog.verify(observed, true); err != nil {
			return b.disarm(ctx, err)
		}
		b.active, b.fingerprint = p.Digest, inventoryDigest(observed)
		return nil
	}, nil
}

func (b *Backend) verifyStage(ctx context.Context, p *program) error {
	inv, err := nfnl.Read(ctx, p.table)
	if err != nil {
		return err
	}
	if err := p.verify(inv, false); err != nil {
		return err
	}
	p.verified = inventoryDigest(inv)
	return nil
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
