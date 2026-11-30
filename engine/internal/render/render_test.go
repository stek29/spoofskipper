// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"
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

// Cases from sing-box/manager/tests/unit/test_compiler.py test_graph_validation.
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

// A config like test_compiler.py's handoff fixture.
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

const template = `local subs = std.parseJson(importstr 'local-subs.json');
local ext = std.extVar('subscription_outbounds');
{
  outbounds: [{type: 'selector', tag: 'all', outbounds: [o.tag for o in subs.outbounds]}] + subs.outbounds,
  ext_count: std.length(ext.outbounds),
  big: 12345678901234567890,
}`

func TestEvaluateServesSubscriptionsFromMemory(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		"sing.jsonnet":    template,
		"local-subs.json": `{"outbounds": [{"type": "direct", "tag": "on-disk"}], "groups": {}}`,
	})
	subs := map[string]any{"outbounds": []any{map[string]any{"type": "vless", "tag": "p_🇩🇪 x"}}, "groups": map[string]any{}}
	config, err := Render(context.Background(), Input{Template: filepath.Join(dir, "sing.jsonnet"), Subscriptions: subs, ManagedSelectors: []string{"all"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := tags(outbound(config, "all")["outbounds"]); !reflect.DeepEqual(got, []string{"p_🇩🇪 x"}) {
		t.Fatalf("overlay not used: %v", got)
	}
	if config["ext_count"] != json.Number("1") {
		t.Fatalf("ext var: %v", config["ext_count"])
	}
	// Without providers the directory renders as is and the ext var is empty.
	config, err = Render(context.Background(), Input{Template: filepath.Join(dir, "sing.jsonnet")})
	if err != nil {
		t.Fatal(err)
	}
	if got := tags(outbound(config, "all")["outbounds"]); !reflect.DeepEqual(got, []string{"on-disk"}) || config["ext_count"] != json.Number("0") {
		t.Fatalf("on-disk file not used: %v %v", got, config["ext_count"])
	}
}

func TestEvaluateHidesDiagnostics(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"sing.jsonnet": `{secret: 'hunter2'} + error 'hunter2'`})
	_, err := Evaluate(context.Background(), Input{Template: filepath.Join(dir, "sing.jsonnet")})
	if err != ErrRenderFailed {
		t.Fatalf("got %v", err)
	}
	if _, err := Evaluate(context.Background(), Input{Template: filepath.Join(dir, "sing.jsonnet"), Diagnostics: true}); err == nil || err == ErrRenderFailed {
		t.Fatalf("diagnostics: got %v", err)
	}
}

// std.trace writes to stderr from inside the VM; without diagnostics it must
// not reach the process's stderr even when evaluation succeeds.
func TestEvaluateHidesTraces(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"sing.jsonnet": `std.trace('hunter2', {outbounds: []})`})
	stderr := captureStderr(t, func() {
		if _, err := Evaluate(context.Background(), Input{Template: filepath.Join(dir, "sing.jsonnet")}); err != nil {
			t.Error(err)
		}
	})
	if stderr != "" {
		t.Fatalf("trace leaked: %q", stderr)
	}
	stderr = captureStderr(t, func() {
		if _, err := Evaluate(context.Background(), Input{Template: filepath.Join(dir, "sing.jsonnet"), Diagnostics: true}); err != nil {
			t.Error(err)
		}
	})
	if stderr == "" {
		t.Fatal("diagnostics: trace not shown")
	}
}

func captureStderr(t *testing.T, run func()) string {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stderr
	os.Stderr = writer
	defer func() { os.Stderr = saved }()
	run()
	writer.Close()
	data, _ := io.ReadAll(reader)
	return string(data)
}

func TestEvaluateHonoursCancellation(t *testing.T) {
	dir := t.TempDir()
	// Importing from a FIFO with no writer blocks the evaluation without
	// using CPU or memory, standing in for an expensive template.
	if err := syscall.Mkfifo(filepath.Join(dir, "blocked.json"), 0o600); err != nil {
		t.Skip("mkfifo:", err)
	}
	writeFiles(t, dir, map[string]string{"sing.jsonnet": `import 'blocked.json'`})
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := Evaluate(ctx, Input{Template: filepath.Join(dir, "sing.jsonnet")}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("returned after %v", elapsed)
	}
	// Unblock the abandoned evaluation so it does not outlive the test.
	if writer, err := os.OpenFile(filepath.Join(dir, "blocked.json"), os.O_WRONLY, 0); err == nil {
		writer.WriteString("{}")
		writer.Close()
	}
}
