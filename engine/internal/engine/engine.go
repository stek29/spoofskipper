// SPDX-License-Identifier: GPL-3.0-or-later

// Package engine manages the embedded sing-box instance and its services.
package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"sync"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/experimental/deprecated"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
	"github.com/stek29/spoofskipper/engine/internal/policy"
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

type privateRuntimeKey struct{}

// RuntimeContext is shared by a manager's successive core instances. Every
// instance gets its own service registry and reuses the URL test history.
func RuntimeContext(parent context.Context, diagnostics bool) context.Context {
	ctx := service.ExtendContext(parent)
	if diagnostics {
		ctx = BaseContext(ctx)
	} else {
		ctx = include.Context(service.ContextWith[deprecated.Manager](ctx, nil))
		ctx = context.WithValue(ctx, privateRuntimeKey{}, true)
	}
	return service.ContextWithPtr(ctx, urltest.NewHistoryStorage())
}

func privateRuntime(ctx context.Context) bool { return ctx.Value(privateRuntimeKey{}) == true }

func coreError(ctx context.Context, err error, message string) error {
	if err == nil || !privateRuntime(ctx) {
		return err
	}
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded} {
		if errors.Is(err, cause) {
			return cause
		}
	}
	return errors.New(message)
}

func newBox(ctx context.Context, options option.Options, enableUpdates bool) (*box.Box, error) {
	if privateRuntime(ctx) {
		options.Log = &option.LogOptions{Disabled: true}
	}
	return box.New(box.Options{Context: ctx, Options: options, EnableOutboundUpdates: enableUpdates})
}

// WithBasePath makes the core resolve relative file paths (local rule-sets,
// cache file, Clash UI) against dir instead of the working directory.
func WithBasePath(parent context.Context, dir string) context.Context {
	return filemanager.WithDefault(parent, dir, "", os.Getuid(), os.Getgid())
}

// Parse decodes the rendered configuration. Private runtimes redact option errors.
func Parse(ctx context.Context, raw []byte) (option.Options, error) {
	opts, err := json.UnmarshalExtendedContext[option.Options](ctx, raw)
	if err == nil {
		err = requireFakeIPLists(&opts)
	}
	return opts, coreError(ctx, err, "invalid core configuration")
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
	instance, err := newBox(ctx, options, false)
	if err != nil {
		return coreError(ctx, err, "core configuration check failed")
	}
	return coreError(ctx, closeUnstarted(ctx, instance), "core check cleanup failed")
}

// closeUnstarted closes a box that was never started. Box.Close only runs
// cleanups recorded by the start scope, but constructors already allocate: a
// WireGuard endpoint builds its gVisor stack and TCP processor goroutines and
// registers their cleanup at the initialize stage. Without it the stack and
// everything it references stay alive for the life of the process.
func closeUnstarted(ctx context.Context, instance *box.Box) error {
	scope := adapter.NewScope(ctx, logger.NOP())
	var err error
	for _, endpoint := range instance.Endpoint().Endpoints() {
		err = errors.Join(err, endpoint.Start(adapter.StartStateInitialize, scope))
	}
	return errors.Join(err, scope.Close(), instance.Close())
}

// Instance is one running sing-box box.
type Instance struct {
	ctx     context.Context
	cancel  context.CancelFunc
	box     *box.Box
	access  sync.RWMutex
	traffic *trafficHooks
	pending *preparedHotUpdate
	retired map[*retiredHotLeaves]struct{}
	once    sync.Once
	err     error
}

// Start builds and starts an instance. A failed start leaves nothing running.
// If parent is cancelled while starting (a termination signal), the
// partially started instance is closed and the error wraps context.Canceled.
func Start(parent context.Context, options option.Options) (*Instance, error) {
	return start(parent, options, nil, false)
}

func start(parent context.Context, options option.Options, definitions []policy.Candidate, enableUpdates bool) (*Instance, error) {
	return startConfigured(parent, options, definitions, enableUpdates, nil)
}

func startConfigured(parent context.Context, options option.Options, definitions []policy.Candidate, enableUpdates bool, configure func(context.Context) error) (*Instance, error) {
	ctx, cancel := context.WithCancel(service.ExtendContext(parent))
	instance, err := newBox(ctx, options, enableUpdates)
	if err != nil {
		cancel()
		return nil, coreError(ctx, fmt.Errorf("create: %w", err), "core creation failed")
	}
	tracker, _ := parent.Value(trafficTrackerContextKey{}).(*TrafficTracker)
	if tracker == nil {
		tracker = new(TrafficTracker)
	}
	traffic := tracker.install(instance, definitions)
	err = parent.Err()
	if err == nil && configure != nil {
		err = configure(ctx)
	}
	if err == nil {
		err = instance.Start()
	}
	if err == nil {
		err = parent.Err()
	}
	if err != nil {
		closeErr := instance.Close()
		cancel()
		return nil, coreError(ctx, errors.Join(fmt.Errorf("start: %w", err), closeErr), "core start failed")
	}
	return &Instance{ctx: ctx, cancel: cancel, box: instance, traffic: traffic}, nil
}

// Context is the instance's service context, for looking up its managers.
func (i *Instance) Context() context.Context { return i.ctx }

// Close stops the instance once; later calls return the first result.
func (i *Instance) Close() error {
	i.once.Do(func() {
		i.cancel()
		i.access.Lock()
		defer i.access.Unlock()
		var cleanup error
		if i.pending != nil {
			cleanup = i.pending.abortLocked()
		}
		for old := range i.retired {
			cleanup = errors.Join(cleanup, old.closeLocked())
		}
		i.err = errors.Join(cleanup, coreError(i.ctx, i.box.Close(), "core shutdown failed"))
	})
	return i.err
}
