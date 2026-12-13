// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"maps"
	"reflect"
	"slices"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/stek29/spoofskipper/engine/internal/policy"
)

type PreparedHotUpdate interface {
	Abort() error
	Publish() (RetiredLeaves, error)
}

type RetiredLeaves interface {
	Close() error
}

type preparedHotUpdate struct {
	instance *Instance
	core     *box.PreparedUpdate
	staged   []adapter.Outbound
	old      []adapter.Outbound
	done     func()
	abortErr error
}

// PrepareHotUpdate starts replacement leaves and binds their traffic identities
// before publishing. The caller must publish or abort the returned update.
func (i *Instance) PrepareHotUpdate(ctx context.Context, cfg *PreparedConfig, delta HotDelta) (PreparedHotUpdate, error) {
	i.access.Lock()
	defer i.access.Unlock()
	if err := i.ctx.Err(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if i.pending != nil {
		return nil, errors.New("an outbound update is already prepared")
	}
	update, definitions, err := cfg.hotDefinitions(delta)
	if err != nil {
		return nil, err
	}
	var old []adapter.Outbound
	for _, tags := range [][]string{delta.Put, delta.Remove} {
		for _, tag := range tags {
			if outbound, loaded := i.box.Outbound().Outbound(tag); loaded {
				old = append(old, outbound)
			}
		}
	}
	prepareCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(i.ctx, cancel)
	done := func() {
		stop()
		cancel()
	}
	prepared, err := i.box.PrepareOutboundUpdate(prepareCtx, update)
	if err != nil {
		done()
		return nil, coreError(i.ctx, err, "prepare outbound update failed")
	}
	pending := &preparedHotUpdate{instance: i, core: prepared, staged: prepared.StagedOutbounds(), old: old, done: done}
	i.pending = pending
	for _, outbound := range pending.staged {
		definition, ok := definitions[outbound.Tag()]
		if !ok {
			return nil, errors.Join(errors.New("unexpected staged outbound"), pending.abortLocked())
		}
		i.traffic.bind(outbound, definition)
	}
	return pending, nil
}

func (cfg *PreparedConfig) hotDefinitions(delta HotDelta) (box.OutboundDelta, map[string]policy.Candidate, error) {
	update := box.OutboundDelta{
		Remove: slices.Clone(delta.Remove), Order: slices.Clone(delta.Order), Members: maps.Clone(delta.Members),
	}
	for selector, members := range update.Members {
		update.Members[selector] = slices.Clone(members)
	}
	definitions := make(map[string]policy.Candidate, len(delta.Put))
	for _, tag := range delta.Put {
		index, found := cfg.outbounds[tag]
		definition, leaf := cfg.definitions[tag]
		if !found || !leaf {
			return box.OutboundDelta{}, nil, errors.New("outbound update requires a rendered leaf definition")
		}
		outbound := cloneOptionValue(reflect.ValueOf(cfg.options.Outbounds[index])).Interface().(option.Outbound)
		update.Put = append(update.Put, outbound)
		definitions[tag] = definition
	}
	return update, definitions, nil
}

func (p *preparedHotUpdate) Abort() error {
	p.instance.access.Lock()
	defer p.instance.access.Unlock()
	return p.abortLocked()
}

func (p *preparedHotUpdate) abortLocked() error {
	i := p.instance
	if i.pending != p {
		return p.abortErr
	}
	i.pending = nil
	p.done()
	for _, outbound := range p.staged {
		i.traffic.unbind(outbound)
	}
	p.abortErr = coreError(i.ctx, p.core.Abort(), "abort outbound update failed")
	p.clear()
	return p.abortErr
}

func (p *preparedHotUpdate) Publish() (RetiredLeaves, error) {
	i := p.instance
	i.access.Lock()
	defer i.access.Unlock()
	if i.pending != p {
		return nil, errors.New("outbound update is no longer prepared")
	}
	if err := i.ctx.Err(); err != nil {
		return nil, errors.Join(err, p.abortLocked())
	}
	retired, err := p.core.Publish()
	i.groups.Store(nil)
	if err != nil {
		return nil, errors.Join(coreError(i.ctx, err, "publish outbound update failed"), p.abortLocked())
	}
	i.pending = nil
	p.done()
	old := &retiredHotLeaves{instance: i, core: retired, old: p.old}
	p.clear()
	if i.retired == nil {
		i.retired = make(map[*retiredHotLeaves]struct{})
	}
	i.retired[old] = struct{}{}
	return old, nil
}

func (p *preparedHotUpdate) clear() {
	p.core = nil
	p.staged = nil
	p.old = nil
	p.done = nil
}

type retiredHotLeaves struct {
	instance *Instance
	core     *box.RetiredLeaves
	old      []adapter.Outbound
	err      error
}

func (r *retiredHotLeaves) Close() error {
	r.instance.access.Lock()
	defer r.instance.access.Unlock()
	return r.closeLocked()
}

func (r *retiredHotLeaves) closeLocked() error {
	i := r.instance
	if _, pending := i.retired[r]; !pending {
		return r.err
	}
	delete(i.retired, r)
	if r.core != nil {
		r.err = coreError(i.ctx, r.core.Close(), "retire outbound update failed")
	}
	for _, outbound := range r.old {
		i.traffic.unbind(outbound)
	}
	r.core = nil
	r.old = nil
	return r.err
}
