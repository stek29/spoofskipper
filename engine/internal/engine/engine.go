// SPDX-License-Identifier: GPL-3.0-or-later

// Package engine is the only package that imports sing-box. Everything else
// in this module talks to the embedded core through it, so upstream API
// changes stay in one place.
package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"sync"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/experimental/deprecated"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
)

// Version is the embedded sing-box module version, for status output.
// sing-box's own constant.Version is only set by its release ldflags.
func Version() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range info.Deps {
			if dep.Path == "github.com/sagernet/sing-box" {
				if dep.Replace != nil {
					return dep.Replace.Path + "@" + dep.Replace.Version
				}
				return dep.Version
			}
		}
	}
	return "unknown"
}

// BaseContext carries the protocol registries every parse and instance
// needs, as cmd/sing-box sets them up.
func BaseContext(parent context.Context) context.Context {
	return include.Context(service.ContextWith(parent, deprecated.NewStderrManager(log.StdLogger())))
}

// WithBasePath makes the core resolve relative file paths (local rule-sets,
// cache file, Clash UI) against dir instead of the working directory.
func WithBasePath(parent context.Context, dir string) context.Context {
	return filemanager.WithDefault(parent, dir, "", os.Getuid(), os.Getgid())
}

// Parse decodes a rendered configuration into sing-box options. Errors are
// returned as sing-box reports them; callers decide whether they may be
// logged, since option errors can quote values.
func Parse(ctx context.Context, raw []byte) (option.Options, error) {
	return json.UnmarshalExtendedContext[option.Options](ctx, raw)
}

// LimitLogLevel raises a trace or debug core log level to info and reports
// whether it did. Debug messages quote private values verbatim (remote
// rule-set URLs with tokens, for example), so they are only allowed with
// diagnostics.
func LimitLogLevel(options *option.Options) bool {
	if options.Log == nil {
		return false
	}
	switch options.Log.Level {
	case "trace", "debug":
		options.Log.Level = "info"
		return true
	}
	return false
}

// Check builds and closes an instance without starting it, which is what
// `sing-box check` does.
func Check(ctx context.Context, options option.Options) error {
	ctx, cancel := context.WithCancel(service.ExtendContext(ctx))
	defer cancel()
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		return err
	}
	return instance.Close()
}

// Instance is one running sing-box box.
type Instance struct {
	ctx    context.Context
	cancel context.CancelFunc
	box    *box.Box
	once   sync.Once
	err    error
}

// Start builds and starts an instance. A failed start leaves nothing running.
// If parent is cancelled while starting (a termination signal), the
// partially started instance is closed and the error wraps context.Canceled.
func Start(parent context.Context, options option.Options) (*Instance, error) {
	ctx, cancel := context.WithCancel(service.ExtendContext(parent))
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		cancel()
		return nil, fmt.Errorf("create: %w", err)
	}
	err = parent.Err()
	if err == nil {
		err = instance.Start()
	}
	if err == nil {
		err = parent.Err()
	}
	if err != nil {
		closeErr := instance.Close()
		cancel()
		return nil, errors.Join(fmt.Errorf("start: %w", err), closeErr)
	}
	return &Instance{ctx: ctx, cancel: cancel, box: instance}, nil
}

// Context is the instance's service context, for looking up its managers.
func (i *Instance) Context() context.Context { return i.ctx }

// Close stops the instance once; later calls return the first result.
func (i *Instance) Close() error {
	i.once.Do(func() {
		i.cancel()
		i.err = i.box.Close()
	})
	return i.err
}
