// SPDX-License-Identifier: GPL-3.0-or-later

// Package config compiles one revision of the versioned engine entrypoint.
package config

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/google/go-jsonnet"

	"github.com/stek29/spoofskipper/engine/internal/capture"
	"github.com/stek29/spoofskipper/engine/internal/render"
	"github.com/stek29/spoofskipper/engine/internal/settings"
	"github.com/stek29/spoofskipper/engine/internal/subs"
)

const DefaultEntrypoint = "spoofskipper.jsonnet"

var (
	errInvalidEnvelope    = errors.New("invalid configuration envelope")
	errUnsupportedVersion = errors.New("unsupported configuration schema version")
	errInvalidBuilder     = errors.New("configuration requires a hidden sing_box function with one parameter")
	errInvalidNative      = errors.New("invalid rendered sing-box configuration")
)

// Generation holds prevalidated metadata and the captured inputs of one
// configuration attempt. Discard it after a failed or superseded build.
type Generation struct {
	Settings   settings.Settings
	Providers  subs.Config
	ProbeCAPEM []byte

	configDir   string
	entrypoint  string
	diagnostics bool
	sources     *sources
}

// Load evaluates the metadata without running the native builder. A relative
// entrypoint is resolved against configDir, as are relative probe CA paths.
func Load(ctx context.Context, configDir, entrypoint string, diagnostics bool) (*Generation, error) {
	dir, err := filepath.Abs(configDir)
	if err != nil {
		return nil, errInvalidEnvelope
	}
	if entrypoint == "" {
		entrypoint = DefaultEntrypoint
	}
	if !filepath.IsAbs(entrypoint) {
		entrypoint = filepath.Join(dir, entrypoint)
	}
	g := &Generation{configDir: dir, entrypoint: entrypoint, diagnostics: diagnostics, sources: newSources()}
	output, err := g.evaluate(ctx, metadataProjection, nil)
	if err != nil {
		return nil, err
	}
	if err := g.parseMetadata([]byte(output)); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return g, nil
}

// These fields are checked before any metadata values are manifested. In
// particular, the native builder is looked up without evaluating its body.
const metadataProjection = `
local sections = ['providers', 'selection', 'probes', 'runtime'];
if !std.isObject(config) then { status: 'invalid' }
else if std.length([
  key for key in std.objectFieldsAll(config)
  if key != 'sing_box' && key != 'schema_version' && !std.member(sections, key)
]) != 0 then { status: 'invalid' }
else if !std.objectHas(config, 'schema_version') || !std.isNumber(config.schema_version) then
  { status: 'invalid' }
else if config.schema_version != 1 then { status: 'unsupported' }
else if !std.objectHasAll(config, 'sing_box') || std.objectHas(config, 'sing_box') ||
        !std.isFunction(config.sing_box) || std.length(config.sing_box) != 1 then
  { status: 'builder' }
else if std.length([
  key for key in sections if std.objectHasAll(config, key) && !std.objectHas(config, key)
]) != 0 then { status: 'invalid' }
else {
  status: 'ok',
  sections: { [key]: config[key] for key in sections if std.objectHas(config, key) },
}
`

func (g *Generation) evaluate(ctx context.Context, projection string, merged map[string]any) (string, error) {
	entrypoint, _ := json.Marshal(g.entrypoint)
	snippet := "local config = import " + string(entrypoint) + ";\n" + projection
	return render.EvaluateBounded(ctx, g.diagnostics, func() (string, error) {
		vm := jsonnet.MakeVM()
		vm.SetTraceOut(io.Discard)
		if g.diagnostics {
			vm.SetTraceOut(os.Stderr)
		}
		vm.Importer(g.sources)
		vm.ExtVar("config_dir", g.configDir)
		if merged != nil {
			data, err := json.Marshal(merged)
			if err != nil {
				return "", err
			}
			vm.TLACode("subscriptions", string(data))
		}
		return vm.EvaluateAnonymousSnippet("<spoofskipper>", snippet)
	})
}

// Build composes native options, expands capture and checks the outbound
// graph. Managed builds flatten the configured selectors before expansion.
func (g *Generation) Build(ctx context.Context, merged map[string]any, managed bool) (render.Config, error) {
	if merged == nil {
		merged = map[string]any{"outbounds": []any{}, "groups": map[string]any{}}
	}
	output, err := g.evaluate(ctx, "function(subscriptions) config.sing_box(subscriptions)", merged)
	if err != nil {
		return nil, err
	}
	native, err := render.Decode([]byte(output))
	if err == nil && managed {
		err = render.FlattenManagedSelectors(native, g.Settings.ManagedSelectors)
	}
	if err == nil {
		err = render.ApplyCapture(native)
	}
	if err == nil {
		err = render.Validate(native)
	}
	for _, tag := range g.Settings.SubscriptionOutbounds {
		if err == nil && tag != settings.SubscriptionDirect && !hasOutbound(native, tag) {
			err = errors.New("runtime.subscription_outbounds names a missing outbound")
		}
	}
	if err == nil {
		native, _, _, err = capture.Compile(native, func(path string) ([]byte, error) {
			if !filepath.IsAbs(path) {
				path = filepath.Join(g.configDir, path)
			}
			contents, err := g.sources.captureLimited(filepath.Clean(path), capture.MaxSourceBytes)
			if err != nil {
				return nil, err
			}
			return contents.Data(), nil
		})
	}
	if err != nil && !g.diagnostics {
		err = errInvalidNative
	}
	if err != nil {
		return nil, err
	}
	return native, nil
}

// Verify checks that all sources used so far still resolve to their captured
// paths and bytes. Call it after Build and before accepting a candidate.
func (g *Generation) Verify() error {
	return g.sources.verify()
}

func (g *Generation) parseMetadata(data []byte) error {
	var projection struct {
		Status   string
		Sections map[string]any
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&projection); err != nil {
		return errInvalidEnvelope
	}
	switch projection.Status {
	case "ok":
		return g.parseSections(projection.Sections)
	case "unsupported":
		return errUnsupportedVersion
	case "builder":
		return errInvalidBuilder
	default:
		return errInvalidEnvelope
	}
}

func hasOutbound(config render.Config, tag string) bool {
	list, _ := config["outbounds"].([]any)
	for _, item := range list {
		if entry, ok := item.(map[string]any); ok && entry["tag"] == tag {
			return true
		}
	}
	return false
}
