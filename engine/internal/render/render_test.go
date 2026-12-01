// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/google/go-jsonnet"
)

func decode(t *testing.T, text string) Config {
	t.Helper()
	config, err := Decode([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return config
}

func tags(entry any) []string {
	var result []string
	for _, tag := range entry.([]any) {
		result = append(result, tag.(string))
	}
	return result
}

func outbound(config Config, tag string) map[string]any {
	for _, entry := range objects(config["outbounds"]) {
		if entry["tag"] == tag {
			return entry
		}
	}
	return nil
}

func TestValidateRejects(t *testing.T) {
	for name, outbounds := range map[string]string{
		"self cycle":     `[{"tag": "x", "type": "selector", "outbounds": ["x"]}]`,
		"missing member": `[{"tag": "x", "type": "selector", "outbounds": ["missing"]}]`,
		"empty group":    `[{"tag": "x", "type": "selector", "outbounds": []}]`,
		"detour cycle":   `[{"tag": "x", "type": "direct", "detour": "y"}, {"tag": "y", "type": "direct", "detour": "x"}]`,
		"duplicate tag":  `[{"tag": "x", "type": "direct"}, {"tag": "x", "type": "direct"}]`,
		"missing tag":    `[{"type": "direct"}]`,
		"numeric tag":    `[{"tag": 1, "type": "direct"}]`,
		"null entry":     `[null]`,
		"numeric member": `[{"tag": "a", "type": "direct"}, {"tag": "x", "type": "selector", "outbounds": ["a", 42]}]`,
		"member string":  `[{"tag": "a", "type": "direct"}, {"tag": "x", "type": "selector", "outbounds": "a"}]`,
		"numeric detour": `[{"tag": "a", "type": "direct", "detour": 1}]`,
		"bad default":    `[{"tag": "a", "type": "direct"}, {"tag": "b", "type": "direct"}, {"tag": "x", "type": "selector", "outbounds": ["a"], "default": "b"}]`,
	} {
		t.Run(name, func(t *testing.T) {
			if err := Validate(decode(t, `{"outbounds": `+outbounds+`}`)); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

const handoff = `{"outbounds": [
  {"type": "vless", "tag": "a"},
  {"type": "vless", "tag": "b"},
  {"type": "urltest", "tag": "p_best", "outbounds": ["a", "b"]},
  {"type": "selector", "tag": "proxy_main", "outbounds": ["p_best", "a"], "default": "p_best"},
  {"type": "selector", "tag": "proxy_deepmind", "outbounds": ["p_best", "a", "b"]},
  {"type": "direct", "tag": "direct"}
]}`

func TestValidateRejectsMalformedSections(t *testing.T) {
	for _, text := range []string{`{"outbounds": {}}`, `{"outbounds": null}`, `{"endpoints": [1]}`} {
		if err := Validate(decode(t, text)); err == nil {
			t.Errorf("%s: expected an error", text)
		}
	}
	if err := Validate(decode(t, `{"outbounds": [{"tag": "a", "type": "direct", "detour": null, "default": null}]}`)); err != nil {
		t.Errorf("null detour/default are fine: %v", err)
	}
	if err := Validate(decode(t, `{}`)); err != nil {
		t.Errorf("absent sections are fine: %v", err)
	}
}

func TestFlattenOnlyOwnedSelectors(t *testing.T) {
	native := decode(t, handoff)
	config := decode(t, handoff)
	if err := FlattenManagedSelectors(config, []string{"proxy_main"}); err != nil {
		t.Fatal(err)
	}
	main := outbound(config, "proxy_main")
	if got := tags(main["outbounds"]); !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Fatalf("proxy_main members %v", got)
	}
	if _, ok := main["default"]; ok {
		t.Fatal("default kept on a managed selector")
	}
	if got := tags(outbound(config, "proxy_deepmind")["outbounds"]); !reflect.DeepEqual(got, []string{"p_best", "a", "b"}) {
		t.Fatalf("native selector changed: %v", got)
	}
	unchanged := decode(t, handoff)
	if err := FlattenManagedSelectors(unchanged, nil); err != nil || !reflect.DeepEqual(unchanged, native) {
		t.Fatal("no managed selectors must leave the config unchanged")
	}
}

func TestFlattenRejects(t *testing.T) {
	for name, managed := range map[string][]string{
		"missing":    {"nope"},
		"not select": {"p_best"},
	} {
		if err := FlattenManagedSelectors(decode(t, handoff), managed); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	withDirect := decode(t, handoff)
	main := outbound(withDirect, "proxy_main")
	main["outbounds"] = append(main["outbounds"].([]any), "direct")
	if err := FlattenManagedSelectors(withDirect, []string{"proxy_main"}); err == nil {
		t.Error("direct member: expected an error")
	}
	numeric := decode(t, handoff)
	main = outbound(numeric, "proxy_main")
	main["outbounds"] = append(main["outbounds"].([]any), json.Number("42"))
	if err := FlattenManagedSelectors(numeric, []string{"proxy_main"}); err == nil {
		t.Error("numeric member: expected an error before rewriting")
	}
	untagged := decode(t, handoff)
	untagged["outbounds"] = append(untagged["outbounds"].([]any), map[string]any{"type": "vless"})
	if err := FlattenManagedSelectors(untagged, []string{"proxy_main"}); err == nil {
		t.Error("untagged proxy: expected an error")
	}
	cyclic := decode(t, handoff)
	best := outbound(cyclic, "p_best")
	best["outbounds"] = append(best["outbounds"].([]any), "proxy_main")
	if err := FlattenManagedSelectors(cyclic, []string{"proxy_main"}); err == nil {
		t.Error("cycle: expected an error")
	}
}

func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// These file-based fixtures exercise capture rewrites independently of the
// engine entrypoint. Production configuration is evaluated by package config.
type Input struct {
	Template string
}

func Evaluate(_ context.Context, in Input) (Config, error) {
	vm := jsonnet.MakeVM()
	output, err := vm.EvaluateFile(in.Template)
	if err != nil {
		return nil, err
	}
	return Decode([]byte(output))
}

func Render(ctx context.Context, in Input) (Config, error) {
	cfg, err := Evaluate(ctx, in)
	if err != nil {
		return nil, err
	}
	if err := ApplyCapture(cfg); err != nil {
		return nil, err
	}
	return cfg, Validate(cfg)
}
