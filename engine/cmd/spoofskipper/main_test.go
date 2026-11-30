// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// Cases from Python's load_settings: anything it rejects means no ownership.
func TestOwnershipMatchesLoadSettings(t *testing.T) {
	valid := map[string][]string{
		`{}`:                        {},
		`{"probes_enabled": false}`: {},
		`{"probes_enabled": true, "managed_selectors": ["a", "b"]}`: {"a", "b"},
		`{"managed_selectors": []}`:                                 {},
	}
	for text, want := range valid {
		got, ok := ownership([]byte(text))
		if !ok || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %v %v", text, got, ok)
		}
	}
	for _, text := range []string{
		`[]`, `null`, `nope`,
		`{"probes_enabled": "yes", "managed_selectors": []}`,
		`{"managed_selectors": ["a"]}`,
		`{"probes_enabled": true, "managed_selectors": ["a", "a"]}`,
		`{"probes_enabled": true, "managed_selectors": [""]}`,
		`{"probes_enabled": true, "managed_selectors": [1]}`,
		`{"probes_enabled": true, "managed_selectors": "a"}`,
		`{"probes_enabled": true, "managed_selectors": null}`,
	} {
		if got, ok := ownership([]byte(text)); ok {
			t.Errorf("%s: accepted as %v", text, got)
		}
	}
}

const selectorTemplate = `local subs = std.parseJson(importstr 'local-subs.json');
{
  outbounds: [
    {type: 'selector', tag: 'main', outbounds: ['best', 'a'], default: 'best'},
    {type: 'urltest', tag: 'best', outbounds: [o.tag for o in subs.outbounds]},
    {type: 'direct', tag: 'direct'},
  ] + subs.outbounds,
}`

func TestInvalidSettingsKeepNativeSelectors(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		"sing.jsonnet":       selectorTemplate,
		"local-subs.json":    `{"outbounds": [{"type": "vless", "tag": "a"}, {"type": "vless", "tag": "b"}], "groups": {}}`,
		"local-manager.json": `{"probes_enabled": true, "managed_selectors": ["main", "main"]}`,
	})
	config, err := renderConfig(context.Background(), renderFlags{configDir: dir, stateDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	main := config["outbounds"].([]any)[0].(map[string]any)
	if main["default"] != "best" || len(main["outbounds"].([]any)) != 2 {
		t.Fatalf("native selector changed: %v", main)
	}
}

// Python: Providers.configured is false for an empty list, so the on-disk
// local-subs.json is rendered rather than an empty overlay.
func TestEmptyProviderListRendersOnDiskSubscriptions(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		"sing.jsonnet":           selectorTemplate,
		"local-subs.json":        `{"outbounds": [{"type": "vless", "tag": "a"}], "groups": {}}`,
		"local-subs-config.json": `{"subscriptions": []}`,
	})
	config, err := renderConfig(context.Background(), renderFlags{configDir: dir, stateDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(config["outbounds"])
	if !bytes.Contains(encoded, []byte(`"tag":"a","type":"vless"`)) {
		t.Fatalf("on-disk subscriptions not used: %s", encoded)
	}
}

func TestRejectsPositionalArguments(t *testing.T) {
	for _, args := range [][]string{{"candidate", "-config-dir", "/staging"}, {"-diagnostics", "x"}} {
		if _, err := parseRenderFlags("check", args); err == nil {
			t.Errorf("%v: expected an error", args)
		}
	}
	if f, err := parseRenderFlags("check", []string{"-config-dir", "/staging"}); err != nil || f.configDir != "/staging" {
		t.Fatalf("got %v %v", f, err)
	}
}

// Relative core paths resolve against -config-dir, not the working directory.
func TestCheckResolvesRelativePathsAgainstConfigDir(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		"sing.jsonnet": `{
  log: {disabled: true},
  outbounds: [{type: 'direct', tag: 'direct'}],
  route: {
    rules: [{rule_set: ['local'], outbound: 'direct'}],
    rule_set: [{type: 'local', tag: 'local', format: 'source', path: 'local-rules.json'}],
  },
}`,
		"local-rules.json": `{"version": 3, "rules": [{"ip_cidr": ["192.0.2.0/24"]}]}`,
	})
	t.Chdir(t.TempDir())
	if err := cmdCheck([]string{"-config-dir", dir, "-diagnostics"}); err != nil {
		t.Fatal(err)
	}
}
