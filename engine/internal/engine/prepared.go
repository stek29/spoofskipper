// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"reflect"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badjson"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/stek29/spoofskipper/engine/internal/capture"
	"github.com/stek29/spoofskipper/engine/internal/policy"
	"github.com/stek29/spoofskipper/engine/internal/render"
)

// PreparedConfig owns typed core options and their canonical rendered identities.
type PreparedConfig struct {
	capture            *capture.Plan
	options            option.Options
	raw                []byte
	graph              *render.Graph
	outbounds          map[string]int
	trafficDefinitions []policy.Candidate
	definitions        map[string]policy.Candidate
}

// PrepareConfig materializes typed options and traffic identities from a rendered
// configuration. The rendered tree and its outbound definitions must stay immutable.
func PrepareConfig(ctx context.Context, rendered render.Config) (*PreparedConfig, error) {
	graph, err := render.NewGraph(rendered)
	if err != nil {
		return nil, coreError(ctx, err, "invalid rendered outbound definitions")
	}
	raw, err := json.Marshal(rendered)
	if err != nil {
		return nil, coreError(ctx, err, "invalid rendered core configuration")
	}
	_, native, plan, err := capture.Compile(rendered, nil)
	if err != nil {
		return nil, coreError(ctx, err, "invalid kernel capture configuration")
	}
	coreRaw := raw
	if plan != nil {
		coreRaw, err = json.Marshal(native)
		if err != nil {
			return nil, coreError(ctx, err, "invalid native capture configuration")
		}
	}
	opts, err := Parse(ctx, coreRaw)
	if err != nil {
		return nil, err
	}
	// The engine already owns the durable native representation.
	opts.RawMessage = nil
	opts.CommentsSet = nil
	cfg := &PreparedConfig{
		capture: plan, options: opts, raw: raw, graph: graph,
		outbounds:   make(map[string]int, len(opts.Outbounds)),
		definitions: make(map[string]policy.Candidate, len(graph.Entries)),
	}
	for i, outbound := range opts.Outbounds {
		cfg.outbounds[outbound.Tag] = i
	}
	for tag := range render.ProxyTags(rendered) {
		definition, err := trafficDefinition(graph.Entries[tag])
		if err != nil {
			return nil, err
		}
		cfg.trafficDefinitions = append(cfg.trafficDefinitions, definition)
		cfg.definitions[tag] = definition
	}
	return cfg, nil
}

// Export returns the canonical bytes for durable storage.
func (c *PreparedConfig) Export() []byte { return bytes.Clone(c.raw) }

// MatchesExport reports whether the durable record is the same native configuration.
func (c *PreparedConfig) MatchesExport(raw []byte) bool { return bytes.Equal(c.raw, raw) }

// CapturePlan returns the read-only prepared classifier, or nil when disabled.
func (c *PreparedConfig) CapturePlan() *capture.Plan { return c.capture }

// Graph returns the prepared read-only graph.
func (c *PreparedConfig) Graph() *render.Graph { return c.graph }

// Definition returns the existing canonical identity for a selectable leaf.
// Its outbound definition is read-only.
func (c *PreparedConfig) Definition(tag string) policy.Candidate { return c.definitions[tag] }

// Options returns an owned option tree for a single box construction.
func (c *PreparedConfig) Options() option.Options {
	return cloneOptionValue(reflect.ValueOf(c.options)).Interface().(option.Options)
}

// Protocol registries wrap their concrete options in interfaces. Copy the
// decoded data tree, including mutable values behind those interfaces, while
// preserving immutable private state in value types such as netip.Addr.
func cloneOptionValue(value reflect.Value) reflect.Value {
	switch value.Kind() {
	case reflect.Pointer:
		if !value.IsNil() {
			// TypedMap stores a mutable linked map in private fields.
			switch typed := value.Interface().(type) {
			case *badjson.TypedMap[string, badoption.Listable[*badoption.Prefixable]]:
				return reflect.ValueOf(cloneOptionMap(typed))
			case *badjson.TypedMap[option.InterfaceType, badoption.Listable[*badoption.Prefixable]]:
				return reflect.ValueOf(cloneOptionMap(typed))
			case *badjson.TypedMap[string, option.ShadowTLSHandshakeOptions]:
				return reflect.ValueOf(cloneOptionMap(typed))
			case *badjson.TypedMap[string, string]:
				return reflect.ValueOf(cloneOptionMap(typed))
			case *badjson.TypedMap[string, badoption.Listable[netip.Addr]]:
				return reflect.ValueOf(cloneOptionMap(typed))
			}
			copy := reflect.New(value.Type().Elem())
			copy.Elem().Set(cloneOptionValue(value.Elem()))
			return copy
		}
	case reflect.Interface:
		if !value.IsNil() {
			return cloneOptionValue(value.Elem())
		}
	case reflect.Struct:
		copy := reflect.New(value.Type()).Elem()
		copy.Set(value)
		for i := range value.NumField() {
			if copy.Field(i).CanSet() {
				copy.Field(i).Set(cloneOptionValue(value.Field(i)))
			}
		}
		return copy
	case reflect.Array, reflect.Slice:
		if value.Kind() == reflect.Slice && value.IsNil() {
			return value
		}
		copy := reflect.New(value.Type()).Elem()
		if value.Kind() == reflect.Slice {
			copy.Set(reflect.MakeSlice(value.Type(), value.Len(), value.Len()))
		}
		for i := range value.Len() {
			copy.Index(i).Set(cloneOptionValue(value.Index(i)))
		}
		return copy
	case reflect.Map:
		if !value.IsNil() {
			copy := reflect.MakeMapWithSize(value.Type(), value.Len())
			for entry := value.MapRange(); entry.Next(); {
				copy.SetMapIndex(entry.Key(), cloneOptionValue(entry.Value()))
			}
			return copy
		}
	}
	return value
}

func cloneOptionMap[K comparable, V any](m *badjson.TypedMap[K, V]) *badjson.TypedMap[K, V] {
	copy := new(badjson.TypedMap[K, V])
	for _, entry := range m.Entries() {
		value := cloneOptionValue(reflect.ValueOf(&entry.Value).Elem())
		copy.Put(entry.Key, value.Interface().(V))
	}
	return copy
}
