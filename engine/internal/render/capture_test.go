// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"context"
	"encoding/json"
	"reflect"
	stdstrings "strings"
	"testing"
)

func TestRenderCapture(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"capture.jsonnet": `{
  inbounds: [{type: 'tun', tag: 'tun'}, {type: 'tun', tag: 'other'}, {type: 'mixed', tag: 'dns'}],
  outbounds: [{type: 'direct', tag: 'direct'}, {type: 'direct', tag: 'proxy'}],
  route: {
    final: 'direct',
    rule_set: [
      {type: 'local', tag: 'local', path: 'cidrs.json', format: 'source'},
      {type: 'remote', tag: 'remote', url: 'https://example.invalid/fixture.srs'},
    ],
    rules: [
      {inbound: 'dns', action: 'sniff'},
      {inbound: 'dns', protocol: 'dns', action: 'hijack-dns'},
      {ip_is_private: true, outbound: 'direct'},
      {inbound: 'dns', outbound: 'direct'},
      {inbound: 'other', network: 'tcp', outbound: 'direct'},
      {inbound: ['other', 'tun'], outbound: 'direct'},
      {outbound: 'direct'},
    ],
  },
  capture: [
    {rule_set: 'local', network: 'tcp', port: [80, 443], outbound: 'proxy'},
    {rule_set: ['local', 'remote'], network: ['udp'], port: [443], outbound: 'proxy'},
    {rule_set: 'remote', inbound: 'other', outbound: 'proxy'},
  ],
}`})
	in := Input{Template: dir + "/capture.jsonnet"}
	before, err := Evaluate(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Render(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := got["capture"]; exists {
		t.Fatal("capture metadata survived rendering")
	}
	route := got["route"].(map[string]any)
	originalRoute := before["route"].(map[string]any)
	if route["final"] != originalRoute["final"] || !reflect.DeepEqual(route["rule_set"], originalRoute["rule_set"]) {
		t.Fatal("capture changed the route fallback or rule set declarations")
	}
	rules := route["rules"].([]any)
	oldRules := originalRoute["rules"].([]any)
	if len(rules) != len(oldRules)+3 || !reflect.DeepEqual(rules[:5], oldRules[:5]) || !reflect.DeepEqual(rules[8:], oldRules[5:]) {
		t.Fatal("capture must preserve explicit rules before both inbound catchalls")
	}
	for i, scope := range []map[string]any{
		{"inbound": "tun", "network": "tcp", "port": []any{json.Number("80"), json.Number("443")}},
		{"inbound": "tun", "network": []any{"udp"}, "port": []any{json.Number("443")}},
	} {
		set := before["capture"].([]any)[i].(map[string]any)["rule_set"]
		want := map[string]any{
			"type": "logical", "mode": "and", "action": "route", "outbound": "proxy",
			"rules": []any{scope, map[string]any{"rule_set": set}},
		}
		if !reflect.DeepEqual(rules[5+i], want) {
			t.Errorf("capture rule %d lost the AND constraint between scope and rule sets", i)
		}
	}
	want := map[string]any{"inbound": "other", "rule_set": "remote", "outbound": "proxy", "action": "route"}
	if !reflect.DeepEqual(rules[7], want) {
		t.Error("all-port capture did not use the requested inbound, rule set and outbound")
	}
}

const captureBase = `{
  "inbounds":[{"type":"tun","tag":"tun"},{"type":"mixed","tag":"mixed"}],
  "outbounds":[{"type":"direct","tag":"direct"}],
  "endpoints":[{"type":"wireguard","tag":"warp"}],
  "route":{"rule_set":[{"type":"local","tag":"known","path":"fixture.json"}],"final":"direct"}
}`

func TestCaptureFallbackAndEmpty(t *testing.T) {
	for _, value := range []string{"", "[]"} {
		config := decode(t, captureBase)
		if value != "" {
			config["capture"] = decode(t, `{"capture":`+value+`}`)["capture"]
		}
		if err := ApplyCapture(config); err != nil || !reflect.DeepEqual(config, decode(t, captureBase)) {
			t.Fatalf("absent or empty capture changed config: %v", err)
		}
	}
	for name, rules := range map[string]string{
		"final only":      `[]`,
		"global catchall": `[{"action":"route","outbound":"direct","override_port":443}]`,
		"conditional":     `[{"inbound":"tun","action":"reject","protocol":"quic"}]`,
		"explicit reject": `[{"type":"default","inbound":["tun"],"action":"reject","method":"drop"}]`,
	} {
		t.Run(name, func(t *testing.T) {
			config := decode(t, captureBase)
			config["capture"] = decode(t, `{"capture":[{"rule_set":"known","outbound":"warp"}]}`)["capture"]
			route := config["route"].(map[string]any)
			route["rules"] = decode(t, `{"rules":`+rules+`}`)["rules"]
			if err := ApplyCapture(config); err != nil {
				t.Fatal(err)
			}
			position := 0
			if name == "conditional" {
				position = 1
			}
			generated := route["rules"].([]any)[position].(map[string]any)
			if generated["outbound"] != "warp" || route["final"] != "direct" {
				t.Fatal("capture placement changed the fallback or lost the endpoint")
			}
		})
	}
}

func TestCaptureFallbackWithInvertedInboundOrInactiveMatchers(t *testing.T) {
	for _, tc := range []struct {
		name     string
		rule     string
		position int
	}{
		{"inverted unrelated inbound", `{"inbound":"dns","invert":true,"outbound":"direct"}`, 0},
		{"inverted captured inbound", `{"inbound":"tun","invert":true,"outbound":"direct"}`, 1},
		{"empty network", `{"inbound":"tun","network":[],"outbound":"direct"}`, 0},
		{"nonempty network", `{"inbound":"tun","network":["tcp"],"outbound":"direct"}`, 1},
		{"empty port and domain lists", `{"inbound":"tun","port":[],"domain_suffix":[],"outbound":"direct"}`, 0},
		{"nonempty port list", `{"inbound":"tun","port":[443],"outbound":"direct"}`, 1},
		{"disabled private match", `{"inbound":"tun","ip_is_private":false,"outbound":"direct"}`, 0},
		{"enabled private match", `{"inbound":"tun","ip_is_private":true,"outbound":"direct"}`, 1},
		{"empty interface maps", `{"inbound":"tun","interface_address":{},"network_interface_address":{},"outbound":"direct"}`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := decode(t, captureBase)
			config["capture"] = decode(t, `{"capture":[{"rule_set":"known","outbound":"warp"}]}`)["capture"]
			route := config["route"].(map[string]any)
			route["rules"] = []any{decode(t, tc.rule)}
			if err := ApplyCapture(config); err != nil {
				t.Fatal(err)
			}
			rules := route["rules"].([]any)
			if got := rules[tc.position].(map[string]any)["outbound"]; got != "warp" {
				t.Errorf("capture missing at position %d: outbound = %v", tc.position, got)
			}
		})
	}
}

func TestCaptureRejectsInvalidInput(t *testing.T) {
	for name, value := range map[string]string{
		"null":              `null`,
		"wrong shape":       `{}`,
		"null entry":        `[null]`,
		"unknown field":     `[{"rule_set":"known","outbound":"direct","private-value":true}]`,
		"unknown ruleset":   `[{"rule_set":"private-value","outbound":"direct"}]`,
		"invalid ruleset":   `[{"rule_set":["known",null],"outbound":"direct"}]`,
		"duplicate ruleset": `[{"rule_set":["known","known"],"outbound":"direct"}]`,
		"unknown outbound":  `[{"rule_set":"known","outbound":"private-value"}]`,
		"no outbound":       `[{"rule_set":"known"}]`,
		"unknown inbound":   `[{"rule_set":"known","outbound":"direct","inbound":"private-value"}]`,
		"non-tun inbound":   `[{"rule_set":"known","outbound":"direct","inbound":"mixed"}]`,
		"null inbound":      `[{"rule_set":"known","outbound":"direct","inbound":null}]`,
		"bad network":       `[{"rule_set":"known","outbound":"direct","network":"private-value"}]`,
		"duplicate network": `[{"rule_set":"known","outbound":"direct","network":["tcp","tcp"]}]`,
		"empty network":     `[{"rule_set":"known","outbound":"direct","network":[]}]`,
		"non-array port":    `[{"rule_set":"known","outbound":"direct","port":443}]`,
		"duplicate port":    `[{"rule_set":"known","outbound":"direct","port":[443,443]}]`,
		"float port":        `[{"rule_set":"known","outbound":"direct","port":[443.5]}]`,
		"oversized port":    `[{"rule_set":"known","outbound":"direct","port":[65536]}]`,
		"zero port":         `[{"rule_set":"known","outbound":"direct","port":[0]}]`,
	} {
		t.Run(name, func(t *testing.T) {
			config := decode(t, captureBase)
			config["capture"] = decode(t, `{"capture":`+value+`}`)["capture"]
			err := ApplyCapture(config)
			if err == nil || stdstrings.Contains(err.Error(), "private-value") {
				t.Fatal("invalid capture must return a generic error")
			}
			if _, present := config["route"].(map[string]any)["rules"]; present {
				t.Fatal("invalid capture modified route rules")
			}
		})
	}
}

func TestCaptureRejectsMalformedRouteRules(t *testing.T) {
	for _, value := range []string{
		`null`, `{}`, `[null]`,
		`[{"outbound":"direct"},"private-value"]`,
		`[{"type":"logical","mode":"and","rules":[null],"outbound":"direct"}]`,
		`[{"inbound":[1],"outbound":"direct"}]`,
		`[{"inbound":"tun","outbound":"direct","private-value":[]}]`,
	} {
		config := decode(t, captureBase)
		config["capture"] = decode(t, `{"capture":[{"rule_set":"known","outbound":"direct"}]}`)["capture"]
		config["route"].(map[string]any)["rules"] = decode(t, `{"rules":`+value+`}`)["rules"]
		if err := ApplyCapture(config); err != errCaptureRouteRules {
			t.Fatalf("malformed test rule %s returned %v", value, err)
		}
	}
}
