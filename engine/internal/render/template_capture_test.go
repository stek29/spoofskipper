// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestShippedTemplateCapture(t *testing.T) {
	template, err := os.ReadFile("../../../config/sing/sing.jsonnet")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"sing.jsonnet": string(template), "config.jsonnet": `{}`})
	in := Input{Template: filepath.Join(dir, "sing.jsonnet")}
	baseline, err := Render(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	writeFiles(t, dir, map[string]string{"config.jsonnet": `{capture: []}`})
	empty, err := Render(context.Background(), in)
	if err != nil || !reflect.DeepEqual(baseline, empty) {
		t.Fatalf("empty capture changed template output: %v", err)
	}
	writeFiles(t, dir, map[string]string{"config.jsonnet": `{
  extra_rule_sets: [{type: 'inline', tag: 'fixture', rules: [{ip_cidr: ['192.0.2.0/24']}]}],
  capture: [{rule_set: 'fixture', network: 'tcp', port: [443]}],
}`})
	config, err := Render(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := config["capture"]; exists {
		t.Fatal("capture metadata survived rendering")
	}
	rules := config["route"].(map[string]any)["rules"].([]any)
	oldRules := baseline["route"].(map[string]any)["rules"].([]any)
	if len(rules) != len(oldRules)+1 || !reflect.DeepEqual(rules[:3], oldRules[:3]) || !reflect.DeepEqual(rules[4:], oldRules[3:]) {
		t.Fatal("capture changed DNS/private rule precedence or TUN fallback")
	}
	generated := rules[3].(map[string]any)
	scope := generated["rules"].([]any)[0].(map[string]any)
	if generated["outbound"] != "direct" || scope["inbound"] != "tun" {
		t.Fatal("template capture defaults were not applied")
	}
}
