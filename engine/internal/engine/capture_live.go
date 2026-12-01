// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"slices"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"
)

type captureEventsKey struct{}

// WithCaptureEvents connects the managed startup path to the serialized
// capture lifecycle. Callbacks run after matcher publication and never block.
func WithCaptureEvents(ctx context.Context, events chan<- struct{}) context.Context {
	return context.WithValue(ctx, captureEventsKey{}, events)
}

type inlineUpdater interface {
	PrepareInlineRules([]option.HeadlessRule) (func() error, error)
}

func captureSources(ctx context.Context, cfg *PreparedConfig) error {
	p := cfg.CapturePlan()
	if p == nil {
		return nil
	}
	events, _ := ctx.Value(captureEventsKey{}).(chan<- struct{})
	if events == nil {
		return ErrCaptureUnavailable
	}
	router := service.FromContext[adapter.Router](ctx)
	for _, src := range p.Sources {
		set, ok := router.RuleSet(src.Tag)
		if !ok {
			return errors.New("capture source absent in core")
		}
		if _, ok := set.(inlineUpdater); !ok {
			return errors.New("core lacks live inline rule-set publication")
		}
		set.RegisterCallback(func(adapter.RuleSet) {
			select {
			case events <- struct{}{}:
			default:
			}
		})
	}
	return nil
}

// PrepareCaptureUpdate compiles all changed sets before publishing any tag.
// Only the manager owns publication; Instance.Close uses the same access lock.
func (i *Instance) PrepareCaptureUpdate(next *PreparedConfig, tags []string) (func() error, error) {
	i.access.Lock()
	defer i.access.Unlock()
	if err := i.ctx.Err(); err != nil {
		return nil, err
	}
	router := service.FromContext[adapter.Router](i.ctx)
	var publications []func() error
	for _, spec := range next.options.Route.RuleSet {
		if len(spec.Tag) != 1 || !slices.Contains(tags, spec.Tag[0]) {
			continue
		}
		set, ok := router.RuleSet(spec.Tag[0])
		if !ok {
			return nil, errors.New("capture source absent in core")
		}
		updater, ok := set.(inlineUpdater)
		if !ok {
			return nil, errors.New("core lacks live inline rule-set publication")
		}
		publish, err := updater.PrepareInlineRules(spec.InlineOptions.Rules)
		if err != nil {
			return nil, err
		}
		publications = append(publications, publish)
	}
	if len(publications) != len(tags) {
		return nil, errors.New("capture source declarations changed")
	}
	return func() error {
		i.access.Lock()
		defer i.access.Unlock()
		if err := i.ctx.Err(); err != nil {
			return err
		}
		for _, publish := range publications {
			if err := publish(); err != nil {
				return err
			}
		}
		return nil
	}, nil
}
