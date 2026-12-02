// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"context"
	"reflect"
	stdstrings "strings"
	"testing"

	"github.com/stek29/spoofskipper/engine/internal/capture"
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
  capture: {
    inbound: 'other',
    rules: [
      {rule_set: 'local', outbound: 'proxy', exclude_source: ['192.0.2.9/32'], match: [{network: 'tcp', port: [80, 443]}, {network: 'udp', port: [443]}]},
      {rule_set: ['local', 'remote'], outbound: 'proxy', match: [{network: 'udp'}]},
      {rule_set: 'remote', outbound: 'proxy'},
    ],
  },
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
		t.Fatal("capture metadata survived rendering without a kernel block")
	}
	route := got["route"].(map[string]any)
	originalRoute := before["route"].(map[string]any)
	if route["final"] != originalRoute["final"] || !reflect.DeepEqual(route["rule_set"], originalRoute["rule_set"]) {
		t.Fatal("capture changed the route fallback or rule set declarations")
	}
	spec, err := capture.Parse(before["capture"])
	if err != nil {
		t.Fatal(err)
	}
	generated := spec.RouteRules()
	rules := route["rules"].([]any)
	oldRules := originalRoute["rules"].([]any)
	// The block lands before the first catchall covering the captured inbound.
	if len(rules) != len(oldRules)+len(generated) || len(generated) != 4 ||
		!reflect.DeepEqual(rules[:5], oldRules[:5]) || !reflect.DeepEqual(rules[5:9], generated) || !reflect.DeepEqual(rules[9:], oldRules[5:]) {
		t.Fatal("capture must preserve explicit rules before both inbound catchalls")
	}
	exclusion := rules[5].(map[string]any)
	if exclusion["outbound"] != "direct" || exclusion["rules"].([]any)[0].(map[string]any)["inbound"] != "other" {
		t.Error("source exclusion must route directly and precede the capture rules")
	}
	want := map[string]any{"inbound": "other", "rule_set": "remote", "outbound": "proxy", "action": "route"}
	if !reflect.DeepEqual(rules[8], want) {
		t.Error("wildcard capture did not use the requested inbound, rule set and outbound")
	}
}

func TestCaptureKernelBlockKeepsCapture(t *testing.T) {
	config := decode(t, captureBase)
	config["capture"] = decode(t, `{"capture":{"kernel":{"ingress_interfaces":["lan"],"mark":16,"mask":16,"table":181,"priority":1200},"rules":[{"rule_set":"known","outbound":"warp"}]}}`)["capture"]
	if err := ApplyCapture(config); err != nil {
		t.Fatal(err)
	}
	if config["capture"] == nil {
		t.Fatal("kernel capture block was consumed")
	}
	rules := config["route"].(map[string]any)["rules"].([]any)
	if len(rules) != 1 || rules[0].(map[string]any)["outbound"] != "warp" {
		t.Fatal("kernel capture did not generate route rules")
	}
}

func TestCaptureRejectsLegacyForms(t *testing.T) {
	for name, mutate := range map[string]func(Config){
		"array": func(c Config) { c["capture"] = []any{} },
		"list": func(c Config) {
			c["capture"] = decode(t, `{"capture":[{"rule_set":"known","outbound":"direct"}]}`)["capture"]
		},
		"host block": func(c Config) { c["kernel_capture"] = map[string]any{} },
		"annotation": func(c Config) {
			c["route"].(map[string]any)["rules"] = decode(t, `{"rules":[{"kernel_capture":true,"outbound":"direct"}]}`)["rules"]
		},
	} {
		t.Run(name, func(t *testing.T) {
			config := decode(t, captureBase)
			mutate(config)
			if err := ApplyCapture(config); err == nil || !stdstrings.Contains(err.Error(), "capture: {kernel, rules}") {
				t.Fatalf("legacy capture form accepted: %v", err)
			}
		})
	}
}

const captureBase = `{
  "inbounds":[{"type":"tun","tag":"tun"},{"type":"mixed","tag":"mixed"}],
  "outbounds":[{"type":"direct","tag":"direct"}],
  "endpoints":[{"type":"wireguard","tag":"warp"}],
  "route":{"rule_set":[{"type":"local","tag":"known","path":"fixture.json"}],"final":"direct"}
}`

func TestCaptureFallbackAndAbsent(t *testing.T) {
	config := decode(t, captureBase)
	if err := ApplyCapture(config); err != nil || !reflect.DeepEqual(config, decode(t, captureBase)) {
		t.Fatalf("absent capture changed config: %v", err)
	}
	for name, rules := range map[string]string{
		"final only":      `[]`,
		"global catchall": `[{"action":"route","outbound":"direct","override_port":443}]`,
		"conditional":     `[{"inbound":"tun","action":"reject","protocol":"quic"}]`,
		"explicit reject": `[{"type":"default","inbound":["tun"],"action":"reject","method":"drop"}]`,
	} {
		t.Run(name, func(t *testing.T) {
			config := decode(t, captureBase)
			config["capture"] = decode(t, `{"capture":{"rules":[{"rule_set":"known","outbound":"warp"}]}}`)["capture"]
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
			config["capture"] = decode(t, `{"capture":{"rules":[{"rule_set":"known","outbound":"warp"}]}}`)["capture"]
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
	const rule = `{"rule_set":"known","outbound":"direct"`
	for name, value := range map[string]string{
		"null":              `null`,
		"empty object":      `{}`,
		"empty rules":       `{"rules":[]}`,
		"null entry":        `{"rules":[null]}`,
		"unknown field":     `{"rules":[` + rule + `,"private-value":true}]}`,
		"unknown top field": `{"private-value":1,"rules":[` + rule + `}]}`,
		"unknown ruleset":   `{"rules":[{"rule_set":"private-value","outbound":"direct"}]}`,
		"invalid ruleset":   `{"rules":[{"rule_set":["known",null],"outbound":"direct"}]}`,
		"duplicate ruleset": `{"rules":[{"rule_set":["known","known"],"outbound":"direct"}]}`,
		"unknown outbound":  `{"rules":[{"rule_set":"known","outbound":"private-value"}]}`,
		"no outbound":       `{"rules":[{"rule_set":"known"}]}`,
		"unknown exclude":   `{"rules":[` + rule + `,"exclude_source":"192.0.2.1","exclude_outbound":"private-value"}]}`,
		"unknown inbound":   `{"inbound":"private-value","rules":[` + rule + `}]}`,
		"non-tun inbound":   `{"inbound":"mixed","rules":[` + rule + `}]}`,
		"null inbound":      `{"inbound":null,"rules":[` + rule + `}]}`,
		"bad network":       `{"rules":[` + rule + `,"match":[{"network":"private-value"}]}]}`,
		"list network":      `{"rules":[` + rule + `,"match":[{"network":["tcp"]}]}]}`,
		"empty match":       `{"rules":[` + rule + `,"match":[]}]}`,
		"port no network":   `{"rules":[` + rule + `,"match":[{"port":[443]}]}]}`,
		"non-array port":    `{"rules":[` + rule + `,"match":[{"network":"tcp","port":443}]}]}`,
		"duplicate port":    `{"rules":[` + rule + `,"match":[{"network":"tcp","port":[443,443]}]}]}`,
		"float port":        `{"rules":[` + rule + `,"match":[{"network":"tcp","port":[443.5]}]}]}`,
		"oversized port":    `{"rules":[` + rule + `,"match":[{"network":"tcp","port":[65536]}]}]}`,
		"zero port":         `{"rules":[` + rule + `,"match":[{"network":"tcp","port":[0]}]}]}`,
		"bad exclusion":     `{"rules":[` + rule + `,"exclude_source":["private-value"]}]}`,
		"bad kernel":        `{"kernel":{"private-value":1},"rules":[` + rule + `}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			config := decode(t, captureBase)
			config["capture"] = decode(t, `{"capture":`+value+`}`)["capture"]
			err := ApplyCapture(config)
			if err == nil || stdstrings.Contains(err.Error(), "private-value") {
				t.Fatalf("invalid capture must return a generic error: %v", err)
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
		config["capture"] = decode(t, `{"capture":{"rules":[{"rule_set":"known","outbound":"direct"}]}}`)["capture"]
		config["route"].(map[string]any)["rules"] = decode(t, `{"rules":`+value+`}`)["rules"]
		if err := ApplyCapture(config); err != errCaptureRouteRules {
			t.Fatalf("malformed test rule %s returned %v", value, err)
		}
	}
}
