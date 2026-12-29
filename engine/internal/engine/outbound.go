// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"net"
	"strconv"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/protocol/group"
	M "github.com/sagernet/sing/common/metadata"
)

const UplinkTag = "__spoofskipper_uplink"

// Selections returns each group's current TCP choice, used for HTTP probe path identity.
func (i *Instance) Selections() map[string]string {
	i.access.RLock()
	defer i.access.RUnlock()
	choices := make(map[string]string)
	if i.ctx.Err() != nil {
		return choices
	}
	for _, g := range i.groupsLocked() {
		if selected := g.Selected("tcp"); selected != nil {
			choices[g.Tag()] = selected.Tag()
		}
	}
	return choices
}

// SelectionsEqual reports whether Selections would equal previous, without allocating.
func (i *Instance) SelectionsEqual(previous map[string]string) bool {
	i.access.RLock()
	defer i.access.RUnlock()
	if i.ctx.Err() != nil {
		return len(previous) == 0
	}
	count := 0
	for _, g := range i.groupsLocked() {
		selected := g.Selected("tcp")
		if selected == nil {
			continue
		}
		count++
		if choice, ok := previous[g.Tag()]; !ok || choice != selected.Tag() {
			return false
		}
	}
	return count == len(previous)
}

// groupsLocked returns the outbound groups, listing them only after a publication
// changed the outbound set. The caller holds i.access in either mode; Publish,
// the only runtime change to the set, holds it exclusively and drops the cache.
func (i *Instance) groupsLocked() []adapter.OutboundGroup {
	if cached := i.groups.Load(); cached != nil {
		return *cached
	}
	var groups []adapter.OutboundGroup
	for _, ob := range i.box.Outbound().Outbounds() {
		if g, ok := ob.(adapter.OutboundGroup); ok {
			groups = append(groups, g)
		}
	}
	i.groups.Store(&groups)
	return groups
}

func (i *Instance) Select(selector, target string) error {
	i.access.RLock()
	defer i.access.RUnlock()
	if err := i.ctx.Err(); err != nil {
		return err
	}
	ob, _ := i.box.Outbound().Outbound(selector)
	s, ok := ob.(*group.Selector)
	if !ok {
		return errors.New("selector unavailable")
	}
	if !s.SelectOutbound(target) {
		return errors.New("target is not a member of the selector")
	}
	return nil
}

// DialContext dials through the outbound tag, or through the core's default
// outbound (route.final, else the first outbound) when tag is empty.
func (i *Instance) DialContext(ctx context.Context, tag, network, address string) (net.Conn, error) {
	return i.dial(ctx, tag, network, address, false)
}

func (i *Instance) DialUplink(ctx context.Context, network, address string) (net.Conn, error) {
	return i.dial(ctx, UplinkTag, network, address, true)
}

func (i *Instance) dial(ctx context.Context, tag, network, address string, directOnly bool) (net.Conn, error) {
	i.access.RLock()
	defer i.access.RUnlock()
	if err := i.ctx.Err(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var ob adapter.Outbound
	var ok bool
	if tag == "" && !directOnly {
		ob = i.box.Outbound().Default()
		ok = ob != nil && ob.Tag() != UplinkTag
	} else {
		ob, ok = i.box.Outbound().Outbound(tag)
	}
	if !ok || (directOnly && ob.Type() != C.TypeDirect) {
		return nil, errors.New("outbound unavailable")
	}
	host, portText, err := net.SplitHostPort(address)
	port, portErr := strconv.ParseUint(portText, 10, 16)
	if err != nil || host == "" || portErr != nil || port == 0 {
		return nil, errors.New("invalid dial address")
	}
	// Wake outstanding dials before Close takes the write lock.
	dialCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(i.ctx, cancel)
	defer func() { stop(); cancel() }()
	conn, err := ob.DialContext(dialCtx, network, M.ParseSocksaddr(address))
	if err != nil {
		return nil, coreError(i.ctx, err, "core dial failed")
	}
	return conn, nil
}
