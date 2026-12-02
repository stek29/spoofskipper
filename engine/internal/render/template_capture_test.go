// SPDX-License-Identifier: GPL-3.0-or-later

package render_test

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/stek29/spoofskipper/engine/internal/config"
	"github.com/stek29/spoofskipper/engine/internal/render"
)

func TestShippedTemplateCapture(t *testing.T) {
	template, err := os.ReadFile("../../../config/sing/spoofskipper.jsonnet")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "spoofskipper.jsonnet"), template, 0600); err != nil {
		t.Fatal(err)
	}
	buildErr := func(site string) (render.Config, error) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "local-spoofskipper.jsonnet"), []byte(site), 0600); err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		generation, err := config.Load(ctx, dir, "", false)
		if err != nil {
			t.Fatal(err)
		}
		native, err := generation.Build(ctx, nil, true)
		if err != nil {
			return nil, err
		}
		if err := generation.Verify(); err != nil {
			t.Fatal(err)
		}
		return native, nil
	}
	build := func(site string) render.Config {
		t.Helper()
		native, err := buildErr(site)
		if err != nil {
			t.Fatal(err)
		}
		return native
	}
	baseline := build(`{}`)
	tun := baseline["inbounds"].([]any)[0].(map[string]any)
	if tun["auto_route"] != true || tun["strict_route"] != true || baseline["route"].(map[string]any)["auto_detect_interface"] != true {
		t.Fatal("container routing defaults changed")
	}
	router := build(`{ overrides(subscriptions):: {
 tun+: {interface_name:'ss-tun',stack:'system',auto_route:false,strict_route:false,auto_redirect:false,dns_mode:'disabled'},
 auto_detect_interface:false,
 extra_rule_sets: [{type: 'inline', tag: 'fixture', rules: [{ip_cidr: ['192.0.2.0/24']}]}],
 capture: {
  kernel:{ingress_interfaces:['lan-test'],mark:16,mask:16,table:181,priority:1200},
  rules:[{rule_set:'fixture',exclude_source:['192.0.2.9/32']}],
 },
 } }`)
	rt := router["inbounds"].([]any)[0].(map[string]any)
	if rt["auto_route"] != false || rt["strict_route"] != false || router["route"].(map[string]any)["auto_detect_interface"] != false {
		t.Fatal("router overrides were overwritten")
	}
	if router["capture"] == nil {
		t.Fatal("kernel capture block was consumed")
	}
	kernelRules := router["route"].(map[string]any)["rules"].([]any)
	if len(kernelRules) != 6 || kernelRules[1].(map[string]any)["outbound"] != "direct" || kernelRules[2].(map[string]any)["outbound"] != "direct" || kernelRules[3].(map[string]any)["action"] != "hijack-dns" {
		t.Fatal("kernel capture did not generate its exclusion and capture rules")
	}
	for name, site := range map[string]string{
		"capture list":         `{ overrides(subscriptions):: { capture: [] } }`,
		"kernel_capture":       `{ overrides(subscriptions):: { kernel_capture: {} } }`,
		"annotated rule":       `{ overrides(subscriptions):: { extra_route_rules: [{kernel_capture: true, inbound: 'tun', outbound: 'direct'}] } }`,
		"kernel without rules": `{ overrides(subscriptions):: { capture: { kernel: {} } } }`,
	} {
		if _, err := buildErr(site); err == nil {
			t.Errorf("%s: stale or incomplete capture profile built", name)
		}
	}
	empty := build(`{ overrides(subscriptions):: { capture: { rules: [] } } }`)
	if !reflect.DeepEqual(baseline, empty) {
		t.Fatal("empty capture changed template output")
	}
	captured := build(`{ overrides(subscriptions):: {
  extra_rule_sets: [{type: 'inline', tag: 'fixture', rules: [{ip_cidr: ['192.0.2.0/24']}]}],
  capture: {rules: [{rule_set: 'fixture', match: [{network: 'tcp', port: [443]}]}]},
} }`)
	if _, exists := captured["capture"]; exists {
		t.Fatal("capture metadata survived rendering")
	}
	rules := captured["route"].(map[string]any)["rules"].([]any)
	oldRules := baseline["route"].(map[string]any)["rules"].([]any)
	if len(rules) != len(oldRules)+1 || !reflect.DeepEqual(rules[:1], oldRules[:1]) || !reflect.DeepEqual(rules[2:], oldRules[1:]) {
		t.Fatal("capture must follow the sniff rule and precede hijack-dns, the private rule and the TUN fallback")
	}
	generated := rules[1].(map[string]any)
	scope := generated["rules"].([]any)[0].(map[string]any)
	if generated["outbound"] != "direct" || scope["inbound"] != "tun" {
		t.Fatal("template capture defaults were not applied")
	}
}
