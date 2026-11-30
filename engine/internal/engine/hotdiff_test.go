// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"reflect"
	"testing"

	"github.com/stek29/spoofskipper/engine/internal/render"
)

func hotFixture(t *testing.T) HotConfig {
	t.Helper()
	cfg, err := render.Decode([]byte(`{"outbounds":[
	{"type":"selector","tag":"fast","outbounds":["node","spare"]},
	{"type":"selector","tag":"backup","outbounds":["node","spare"]},
	{"type":"vless","tag":"node","server":"before.invalid"},
	{"type":"trojan","tag":"spare","server":"localhost"}],
	"endpoints":[{"type":"wireguard","tag":"warp","detour":"fast"}],
	"route":{"final":"fast","rules":[{"outbound":"warp"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	return HotConfig{Config: cfg, ManagedSelectors: []string{"fast", "backup"}, SubscriptionTags: map[string]bool{"node": true, "spare": true}}
}

func hotEntry(cfg HotConfig, n int) map[string]any {
	return cfg.Config["outbounds"].([]any)[n].(map[string]any)
}

func TestHotUpdateRebindSharedLeaf(t *testing.T) {
	old, next := hotFixture(t), hotFixture(t)
	if _, ok := ClassifyHotUpdate(old, next); ok {
		t.Fatal("unchanged graph needs no transaction")
	}
	hotEntry(next, 2)["server"] = "after.invalid"
	d, ok := ClassifyHotUpdate(old, next)
	if !ok || !reflect.DeepEqual(d, HotDelta{
		Put: []string{"node"}, Order: []string{"fast", "backup", "node", "spare"},
		Members: map[string][]string{"fast": {"node", "spare"}, "backup": {"node", "spare"}},
	}) {
		t.Fatalf("shared-leaf delta: %#v, eligible=%v", d, ok)
	}
}

func TestHotUpdateMemberChanges(t *testing.T) {
	old, next := hotFixture(t), hotFixture(t)
	hotEntry(next, 3)["tag"] = "replacement"
	next.SubscriptionTags["replacement"] = true
	for _, n := range []int{0, 1} {
		hotEntry(next, n)["outbounds"] = []any{"replacement", "node"}
	}
	d, ok := ClassifyHotUpdate(old, next)
	if !ok || !reflect.DeepEqual(d.Put, []string{"replacement"}) || !reflect.DeepEqual(d.Remove, []string{"spare"}) || len(d.Members) != 2 {
		t.Fatalf("add/remove: %#v", d)
	}
	next = hotFixture(t)
	hotEntry(next, 0)["outbounds"] = []any{"spare", "node"}
	d, ok = ClassifyHotUpdate(old, next)
	if !ok || len(d.Put)+len(d.Remove) != 0 || !reflect.DeepEqual(d.Members, map[string][]string{"fast": {"spare", "node"}}) {
		t.Fatalf("membership reorder: %#v", d)
	}
}

func TestHotUpdateRecreates(t *testing.T) {
	tests := map[string]func(*HotConfig){
		"explicit default leaf": func(c *HotConfig) { c.Config["route"].(map[string]any)["final"] = "node" },
		"implicit default leaf": func(c *HotConfig) {
			delete(c.Config["route"].(map[string]any), "final")
			o := c.Config["outbounds"].([]any)
			o[0], o[2] = o[2], o[0]
		},
		"native selector": func(c *HotConfig) { c.ManagedSelectors = []string{"fast"} },
		"native URLTest through managed selector": func(c *HotConfig) {
			c.Config["outbounds"] = append(c.Config["outbounds"].([]any),
				map[string]any{"type": "urltest", "tag": "native", "outbounds": []any{"fast"}})
		},
		"opaque reference": func(c *HotConfig) {
			c.Config["future_feature"] = map[string]any{"items": []any{map[string]any{"via": "node"}}}
		},
		"nested route action": func(c *HotConfig) {
			c.Config["route"].(map[string]any)["rules"] = []any{map[string]any{"rules": []any{map[string]any{"outbound": "node"}}}}
		},
		"DNS HTTP detour": func(c *HotConfig) {
			c.Config["dns"] = map[string]any{"servers": []any{map[string]any{"http_client": map[string]any{"detour": "node"}}}}
		},
		"endpoint detour":       func(c *HotConfig) { c.Config["endpoints"].([]any)[0].(map[string]any)["detour"] = "node" },
		"static leaf detour":    func(c *HotConfig) { hotEntry(*c, 3)["detour"] = "node" },
		"missing ownership":     func(c *HotConfig) { delete(c.SubscriptionTags, "node") },
		"explicit DNS resolver": func(c *HotConfig) { hotEntry(*c, 2)["domain_resolver"] = "resolver" },
		"unsupported leaf":      func(c *HotConfig) { hotEntry(*c, 2)["type"] = "future_proxy" },
		"second mutable hop": func(c *HotConfig) {
			hotEntry(*c, 1)["outbounds"] = []any{"spare"}
			hotEntry(*c, 0)["outbounds"] = []any{"node"}
			hotEntry(*c, 2)["detour"] = "backup"
		},
		"opaque hop": func(c *HotConfig) { hotEntry(*c, 2)["nested"] = map[string]any{"resolver_via": "backup"} },
	}
	for name, edit := range tests {
		t.Run(name, func(t *testing.T) {
			old, next := hotFixture(t), hotFixture(t)
			edit(&old)
			edit(&next)
			hotEntry(next, 2)["server"] = "after.invalid"
			if name == "second mutable hop" {
				hotEntry(next, 3)["server"] = "also-changed.invalid"
			}
			if _, ok := ClassifyHotUpdate(old, next); ok {
				t.Fatal("unsafe diff accepted")
			}
		})
	}
}

func TestHotUpdateStaticChanges(t *testing.T) {
	for name, change := range map[string]func(*HotConfig){
		"route change":            func(c *HotConfig) { c.Config["route"].(map[string]any)["rules"] = []any{} },
		"group ownership change":  func(c *HotConfig) { c.ManagedSelectors = []string{"fast"} },
		"selector options change": func(c *HotConfig) { hotEntry(*c, 0)["interrupt_exist_connections"] = true },
		"endpoint change":         func(c *HotConfig) { c.Config["endpoints"].([]any)[0].(map[string]any)["mtu"] = float64(1337) },
		"static order change":     func(c *HotConfig) { o := c.Config["outbounds"].([]any); o[0], o[1] = o[1], o[0] },
		"target-only provenance":  func(c *HotConfig) { delete(c.SubscriptionTags, "node") },
	} {
		t.Run(name, func(t *testing.T) {
			old, next := hotFixture(t), hotFixture(t)
			hotEntry(next, 2)["server"] = "after.invalid"
			change(&next)
			if _, ok := ClassifyHotUpdate(old, next); ok {
				t.Fatal("static change accepted")
			}
			if _, ok := ClassifyHotUpdate(next, old); ok {
				t.Fatal("old-side static change accepted")
			}
		})
	}
}

func TestHotUpdateRejectsResolverHop(t *testing.T) {
	for _, detour := range []string{"direct", "backup", "via-backup"} {
		t.Run(detour, func(t *testing.T) {
			old, next := hotFixture(t), hotFixture(t)
			for _, cfg := range []HotConfig{old, next} {
				hotEntry(cfg, 0)["outbounds"] = []any{"node"}
				hotEntry(cfg, 1)["outbounds"] = []any{"spare"}
				cfg.Config["outbounds"] = append(cfg.Config["outbounds"].([]any),
					map[string]any{"type": "direct", "tag": "direct"},
					map[string]any{"type": "selector", "tag": "via-backup", "outbounds": []any{"backup"}},
				)
				cfg.Config["route"].(map[string]any)["default_domain_resolver"] = "resolver"
				cfg.Config["dns"] = map[string]any{"servers": []any{map[string]any{
					"type": "udp", "tag": "resolver", "server": "192.0.2.53", "detour": detour,
				}}}
			}
			hotEntry(next, 2)["server"] = "after.invalid"
			hotEntry(next, 3)["server"] = "192.0.2.11"
			if _, ok := ClassifyHotUpdate(old, next); ok != (detour == "direct") {
				t.Fatalf("eligible = %v", ok)
			}
		})
	}
}

func TestHotUpdateRejectsRealmHop(t *testing.T) {
	old, next := hotFixture(t), hotFixture(t)
	for _, cfg := range []HotConfig{old, next} {
		entry := hotEntry(cfg, 3)
		entry["type"] = "hysteria2"
		entry["realm"] = map[string]any{"http_client": "fixture-client"}
	}
	// The unchanged Realm leaf is still reachable from a changing selector.
	hotEntry(next, 2)["server"] = "after.invalid"
	if _, ok := ClassifyHotUpdate(old, next); ok {
		t.Fatal("accepted an opaque Realm client hop")
	}
}
