// SPDX-License-Identifier: GPL-3.0-or-later

// Package render evaluates the Jsonnet configuration into a sing-box
// configuration tree and applies the manager's structural rewrites.
//
// It reproduces the Python manager's compiler.render, minus the parts that
// only served the out-of-process core: the injected Clash API, the loopback
// probe inbound with its routes, and the revision outbound.
package render

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/google/go-jsonnet"
)

// SubscriptionsFile is the name config.jsonnet imports for merged
// subscriptions. With providers configured it is served from memory instead
// of the config directory.
const SubscriptionsFile = "local-subs.json"

// SubscriptionsExtVar carries the same merged subscriptions as Jsonnet code.
const SubscriptionsExtVar = "subscription_outbounds"

// ErrRenderFailed hides Jsonnet diagnostics, which may quote secrets.
var ErrRenderFailed = errors.New("jsonnet render failed (diagnostics suppressed to protect secrets)")

// Timeout bounds one Jsonnet evaluation, like the Python manager's 60 s
// subprocess timeout.
const Timeout = 60 * time.Second

// ErrRenderTimeout reports an evaluation that exceeded Timeout.
var ErrRenderTimeout = errors.New("jsonnet render timed out")

var ErrRenderBusy = errors.New("previous jsonnet render is still running")

var evaluation struct {
	sync.Mutex
	running    bool
	stuck      bool
	generation uint64
}

// RenderState lets the status page report a timed-out VM that is still running.
func RenderState() (running, stuck bool) {
	evaluation.Lock()
	defer evaluation.Unlock()
	return evaluation.running, evaluation.stuck
}

// Config is a rendered sing-box configuration as a generic JSON tree. Numbers
// are kept as json.Number so nothing is rounded before sing-box parses them.
type Config = map[string]any

// Input describes one render.
type Input struct {
	// Template is the entry file, normally <config dir>/sing.jsonnet.
	Template string
	// Subscriptions is the merged {"outbounds": [...], "groups": {...}}
	// document, or nil when no providers are configured. With nil the config
	// directory renders as is, including any local-subs.json on disk.
	Subscriptions any
	// ManagedSelectors are flattened to their proxy leaves.
	ManagedSelectors []string
	// Diagnostics returns Jsonnet's own error text instead of
	// ErrRenderFailed and lets std.trace write to stderr. Only for
	// interactive debugging: both may contain secrets.
	Diagnostics bool
}

// Render evaluates the template and applies the manager's rewrites.
func Render(ctx context.Context, in Input) (Config, error) {
	config, err := Evaluate(ctx, in)
	if err != nil {
		return nil, err
	}
	if err := FlattenManagedSelectors(config, in.ManagedSelectors); err != nil {
		return nil, err
	}
	if err := ApplyCapture(config); err != nil {
		return nil, err
	}
	if err := Validate(config); err != nil {
		return nil, err
	}
	return config, nil
}

// Evaluate runs Jsonnet only, without rewrites or validation. It returns
// when ctx is cancelled or Timeout passes; go-jsonnet cannot be interrupted,
// so the abandoned evaluation finishes in the background and is discarded.
func Evaluate(ctx context.Context, in Input) (Config, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	template, err := filepath.Abs(in.Template)
	if err != nil {
		return nil, err
	}
	ext := in.Subscriptions
	if ext == nil {
		ext = map[string]any{"outbounds": []any{}, "groups": map[string]any{}}
	}
	extCode, err := json.Marshal(ext)
	if err != nil {
		return nil, fmt.Errorf("encode subscriptions: %w", err)
	}
	importer := &overlayImporter{files: map[string]jsonnet.Contents{}}
	if in.Subscriptions != nil {
		importer.overlay = map[string]string{
			filepath.Join(filepath.Dir(template), SubscriptionsFile): string(extCode),
		}
	}
	vm := jsonnet.MakeVM()
	vm.SetTraceOut(io.Discard)
	if in.Diagnostics {
		vm.SetTraceOut(os.Stderr)
	}
	vm.Importer(importer)
	vm.ExtCode(SubscriptionsExtVar, string(extCode))
	vm.ExtVar("config_dir", filepath.Dir(template))
	type result struct {
		output string
		err    error
	}
	done := make(chan result, 1)
	evaluation.Lock()
	if evaluation.running {
		evaluation.Unlock()
		return nil, ErrRenderBusy
	}
	evaluation.running = true
	evaluation.generation++
	generation := evaluation.generation
	evaluation.Unlock()
	go func() {
		output, err := vm.EvaluateFile(template)
		evaluation.Lock()
		evaluation.running, evaluation.stuck = false, false
		evaluation.Unlock()
		done <- result{output, err}
	}()
	markStuck := func() {
		evaluation.Lock()
		if evaluation.generation == generation {
			evaluation.stuck = evaluation.running
		}
		evaluation.Unlock()
	}
	timer := time.NewTimer(Timeout)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		markStuck()
		return nil, ctx.Err()
	case <-timer.C:
		markStuck()
		return nil, ErrRenderTimeout
	case r := <-done:
		if r.err != nil {
			if in.Diagnostics {
				return nil, r.err
			}
			return nil, ErrRenderFailed
		}
		return Decode([]byte(r.output))
	}
}

// Decode parses a JSON object, keeping numbers exact.
func Decode(data []byte) (Config, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var config Config
	if err := decoder.Decode(&config); err != nil {
		return nil, fmt.Errorf("decode rendered config: %w", err)
	}
	if config == nil {
		return nil, errors.New("rendered config is not an object")
	}
	return config, nil
}

// overlayImporter reads imports from disk, except for overlaid absolute paths.
// Contents are cached per path, as go-jsonnet requires stable results.
type overlayImporter struct {
	overlay map[string]string
	mu      sync.Mutex
	files   map[string]jsonnet.Contents
}

func (i *overlayImporter) Import(importedFrom, importedPath string) (jsonnet.Contents, string, error) {
	path := importedPath
	if !filepath.IsAbs(path) {
		path = filepath.Join(filepath.Dir(importedFrom), importedPath)
	}
	path = filepath.Clean(path)
	i.mu.Lock()
	defer i.mu.Unlock()
	if contents, ok := i.files[path]; ok {
		return contents, path, nil
	}
	var contents jsonnet.Contents
	if data, ok := i.overlay[path]; ok {
		contents = jsonnet.MakeContents(data)
	} else {
		data, err := os.ReadFile(path)
		if err != nil {
			return jsonnet.Contents{}, "", fmt.Errorf("couldn't open import %q: %w", importedPath, err)
		}
		contents = jsonnet.MakeContentsRaw(data)
	}
	i.files[path] = contents
	return contents, path, nil
}
