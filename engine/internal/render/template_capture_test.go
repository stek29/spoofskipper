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
	build := func(site string) render.Config {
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
			t.Fatal(err)
		}
		if err := generation.Verify(); err != nil {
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
 kernel_capture:{inbound:'tun',ingress_interfaces:['lan-test'],mark:16,mask:16,table:181,priority:1200},
 extra_route_rules:[{kernel_capture:true,inbound:'tun',outbound:'direct',ip_cidr:'192.0.2.0/24'}]
 } }`)
	rt := router["inbounds"].([]any)[0].(map[string]any)
	if rt["auto_route"] != false || rt["strict_route"] != false || router["route"].(map[string]any)["auto_detect_interface"] != false {
		t.Fatal("router overrides were overwritten")
	}
	empty := build(`{ overrides(subscriptions):: { capture: [] } }`)
	if !reflect.DeepEqual(baseline, empty) {
		t.Fatal("empty capture changed template output")
	}
	captured := build(`{ overrides(subscriptions):: {
  extra_rule_sets: [{type: 'inline', tag: 'fixture', rules: [{ip_cidr: ['192.0.2.0/24']}]}],
  capture: [{rule_set: 'fixture', network: 'tcp', port: [443]}],
} }`)
	if _, exists := captured["capture"]; exists {
		t.Fatal("capture metadata survived rendering")
	}
	rules := captured["route"].(map[string]any)["rules"].([]any)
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
