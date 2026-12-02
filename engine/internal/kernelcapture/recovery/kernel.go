// SPDX-License-Identifier: GPL-3.0-or-later

package recovery

import (
	"context"

	"github.com/stek29/spoofskipper/engine/internal/kernelcapture/nfnl"
	"github.com/stek29/spoofskipper/engine/internal/kernelcapture/rtnl"
)

// Kernel is the netlink surface capture needs. Production code uses the
// direct implementation; tests wrap it to inject failures.
type Kernel interface {
	Tables(ctx context.Context) ([]nfnl.Table, error)
	Apply(ctx context.Context, ops []nfnl.Op, commit bool) error
	Rules(ctx context.Context, family byte) ([]rtnl.Rule, error)
	Routes(ctx context.Context, family byte) ([]rtnl.Route, error)
	ChangeRule(ctx context.Context, family byte, add bool, l Lease) error
	ChangeRoute(ctx context.Context, family byte, add bool, l Lease, ifindex int) error
	Link(ctx context.Context, name string) (rtnl.Link, error)
}

type netKernel struct{}

func (netKernel) Tables(ctx context.Context) ([]nfnl.Table, error) { return nfnl.Tables(ctx) }
func (netKernel) Apply(ctx context.Context, ops []nfnl.Op, commit bool) error {
	return nfnl.Apply(ctx, ops, commit)
}
func (netKernel) Rules(ctx context.Context, f byte) ([]rtnl.Rule, error) { return rtnl.Rules(ctx, f) }
func (netKernel) Routes(ctx context.Context, f byte) ([]rtnl.Route, error) {
	return rtnl.Routes(ctx, f)
}
func (netKernel) ChangeRule(ctx context.Context, f byte, add bool, l Lease) error {
	return rtnl.ChangeRule(ctx, f, add, l.Table, l.Priority, l.Mark, l.Mask)
}
func (netKernel) ChangeRoute(ctx context.Context, f byte, add bool, l Lease, ifindex int) error {
	return rtnl.ChangeRoute(ctx, f, add, l.Table, ifindex)
}
func (netKernel) Link(ctx context.Context, name string) (rtnl.Link, error) {
	return rtnl.GetLink(ctx, name)
}

// Table is an observed inet table.
type Table = nfnl.Table
