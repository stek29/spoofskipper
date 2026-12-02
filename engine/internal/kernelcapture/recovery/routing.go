// SPDX-License-Identifier: GPL-3.0-or-later

package recovery

import (
	"context"
	"errors"
	"fmt"

	"github.com/stek29/spoofskipper/engine/internal/kernelcapture/rtnl"
)

type Lease struct {
	Token                       string
	Table, Priority, Mark, Mask uint32
	Interface                   string
}

func (l Lease) TableName(slot string) string { return fmt.Sprintf("sscap_%d_%s", l.Table, slot) }
func (l Lease) String() string {
	return fmt.Sprintf("%s\t%d\t%d\t%d\t%d\t%s\n", l.Token, l.Table, l.Priority, l.Mark, l.Mask, l.Interface)
}

// RouteObject names one policy-routing object kind of one family.
type RouteObject struct {
	family byte
	kind   string
}

// row is a rule or route reduced to the facts ownership depends on.
type row struct {
	table, priority uint32
	owned           bool
	// ambiguousFor reports whether deleting the owned object could instead
	// consume this foreign row (rtnetlink deletes accept partial selectors).
	ambiguous bool
}

func (b *Owner) rows(ctx context.Context, obj RouteObject) ([]row, error) {
	l := b.lease
	var out []row
	if obj.kind == "rule" {
		rules, err := b.Kernel.Rules(ctx, obj.family)
		if err != nil {
			return nil, err
		}
		for _, r := range rules {
			owned := r.Table == l.Table && r.Protocol == rtnl.ProtocolCapture && r.Plain &&
				r.Priority == l.Priority && r.Mark == l.Mark && r.Mask == l.Mask
			related := r.Table == l.Table || r.Priority == l.Priority
			if related {
				out = append(out, row{table: r.Table, priority: r.Priority, owned: owned, ambiguous: !owned && r.Priority == l.Priority})
			}
		}
		return out, nil
	}
	routes, err := b.Kernel.Routes(ctx, obj.family)
	if err != nil {
		return nil, err
	}
	ifindex := -1
	if link, err := b.Kernel.Link(ctx, l.Interface); err == nil {
		ifindex = link.Index
	} else if !errors.Is(err, rtnl.ErrNoDevice) {
		return nil, err
	}
	for _, r := range routes {
		if r.Table != l.Table {
			continue
		}
		owned := r.Protocol == rtnl.ProtocolCapture && r.Plain && r.Default && r.Type == 1 &&
			int(r.OIf) == ifindex && r.Flags&^rtnl.FlagLinkdown == 0
		if obj.family == rtnl.AFInet6 {
			owned = owned && r.Priority == 1024 && r.Pref == 0 && r.Scope == rtnl.ScopeUniverse
		} else {
			owned = owned && r.Scope == rtnl.ScopeLink && r.Priority == 0 && r.Pref == -1
		}
		same := r.Default && int(r.OIf) == ifindex
		// A zero IPv4 metric is also a wildcard for delete on some kernels.
		out = append(out, row{table: r.Table, owned: owned, ambiguous: !owned && same && (obj.family == rtnl.AFInet || r.Priority == 1024)})
	}
	return out, nil
}

func (b *Owner) MissingRoutes(ctx context.Context, allowOwned bool) (missing []RouteObject, err error) {
	for _, family := range []byte{rtnl.AFInet, rtnl.AFInet6} {
		for _, kind := range []string{"route", "rule"} {
			rows, err := b.rows(ctx, RouteObject{family, kind})
			if err != nil {
				return nil, err
			}
			found := false
			for _, r := range rows {
				if found || !allowOwned || !r.owned {
					return nil, errors.New("capture policy table or priority collision")
				}
				found = true
			}
			if !found {
				missing = append(missing, RouteObject{family, kind})
			}
		}
	}
	return missing, nil
}

func (b *Owner) AddRoute(ctx context.Context, obj RouteObject) error {
	return b.change(ctx, obj, true)
}

func (b *Owner) change(ctx context.Context, obj RouteObject, add bool) error {
	if obj.kind == "rule" {
		return b.Kernel.ChangeRule(ctx, obj.family, add, b.lease)
	}
	link, err := b.Kernel.Link(ctx, b.lease.Interface)
	if err != nil {
		return err
	}
	return b.Kernel.ChangeRoute(ctx, obj.family, add, b.lease, link.Index)
}

// Linux rule deletion accepts partial selectors. An omitted attribute (e.g.
// iif) is a wildcard. Never issue DEL when it could consume a foreign row.
func (b *Owner) cleanObject(ctx context.Context, obj RouteObject) error {
	rows, err := b.rows(ctx, obj)
	if err != nil {
		return err
	}
	owned, ambiguous := 0, false
	for _, r := range rows {
		if r.owned {
			owned++
		} else {
			ambiguous = ambiguous || r.ambiguous
		}
	}
	if owned == 0 {
		return nil
	}
	if owned != 1 || ambiguous {
		return errors.New("ambiguous capture policy cleanup")
	}
	if err = b.change(ctx, obj, false); err != nil {
		return err
	}
	rows, err = b.rows(ctx, obj)
	if err != nil {
		return err
	}
	for _, r := range rows {
		if r.owned {
			return errors.New("capture policy entry survived deletion")
		}
	}
	return nil
}
