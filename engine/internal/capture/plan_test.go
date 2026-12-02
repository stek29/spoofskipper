// SPDX-License-Identifier: GPL-3.0-or-later

package capture

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

const host = `{"ingress_interfaces":["wg-test","br-test"],"output":true,"mark":1024,"mask":3072,"bypass_mark":4096,"table":180,"priority":1200}`

func fixture(t *testing.T, capture string) object {
	t.Helper()
	var cfg object
	err := json.Unmarshal([]byte(`{"inbounds":[{"type":"tun","tag":"tun","interface_name":"ss-tun","dns_mode":"disabled"}],
 "capture":`+capture+`,
 "route":{"rules":[],"rule_set":[{"type":"inline","tag":"web","rules":[{"ip_cidr":["192.0.2.0/24","2001:db8::/32"]}]}]}}`), &cfg)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func withKernel(rules string) string {
	return `{"kernel":` + host + `,"rules":` + rules + `}`
}

const admit = `[{"rule_set":"web","outbound":"proxy"}]`

func TestRejectsLegacyForms(t *testing.T) {
	for name, mutate := range map[string]func(object){
		"array":      func(c object) { c["capture"] = []any{} },
		"nonempty":   func(c object) { c["capture"] = []any{map[string]any{"rule_set": "web"}} },
		"host block": func(c object) { c["kernel_capture"] = map[string]any{} },
		"annotation": func(c object) {
			c["route"].(object)["rules"] = []any{map[string]any{"kernel_capture": true, "outbound": "direct"}}
		},
		"annotation false": func(c object) {
			c["route"].(object)["rules"] = []any{map[string]any{"kernel_capture": false, "outbound": "direct"}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := fixture(t, withKernel(admit))
			mutate(cfg)
			if err := RejectLegacy(cfg); err == nil || !strings.Contains(err.Error(), "capture: {kernel, rules}") {
				t.Fatalf("legacy form accepted: %v", err)
			}
			if _, _, _, err := Compile(cfg, nil); err == nil {
				t.Fatal("Compile accepted legacy form")
			}
		})
	}
}

func TestRejectInvalidCapture(t *testing.T) {
	for _, tc := range []struct{ name, capture, want string }{
		{"not object", `"x"`, "capture must be an object"},
		{"unknown field", `{"rules":` + admit + `,"extra":1}`, "unsupported field"},
		{"no rules", `{"rules":[]}`, "rules must be a non-empty array"},
		{"rule unknown field", `{"rules":[{"rule_set":"web","outbound":"p","inbound":"tun"}]}`, "unsupported field"},
		{"no outbound", `{"rules":[{"rule_set":"web"}]}`, "outbound is required"},
		{"no rule_set", `{"rules":[{"outbound":"p"}]}`, "rule_set"},
		{"duplicate rule_set", `{"rules":[{"rule_set":["web","web"],"outbound":"p"}]}`, "duplicate rule_set"},
		{"empty match", `{"rules":[{"rule_set":"web","outbound":"p","match":[]}]}`, "match must be"},
		{"empty match entry", `{"rules":[{"rule_set":"web","outbound":"p","match":[{}]}]}`, "non-empty object"},
		{"bad network", `{"rules":[{"rule_set":"web","outbound":"p","match":[{"network":"icmp"}]}]}`, "network must be"},
		{"empty port", `{"rules":[{"rule_set":"web","outbound":"p","match":[{"port":[]}]}]}`, "port must not be empty"},
		{"reversed range", `{"rules":[{"rule_set":"web","outbound":"p","match":[{"network":"tcp","port_range":["9:1"]}]}]}`, "invalid port_range"},
		{"range without colon", `{"rules":[{"rule_set":"web","outbound":"p","match":[{"network":"tcp","port_range":["9"]}]}]}`, "invalid port_range"},
		{"zero range end", `{"rules":[{"rule_set":"web","outbound":"p","match":[{"network":"tcp","port_range":["0:9"]}]}]}`, "invalid port_range"},
		{"zero port", `{"rules":[{"rule_set":"web","outbound":"p","match":[{"network":"tcp","port":[0]}]}]}`, "port must list"},
		{"big port", `{"rules":[{"rule_set":"web","outbound":"p","match":[{"network":"tcp","port":[65536]}]}]}`, "port must list"},
		{"float port", `{"rules":[{"rule_set":"web","outbound":"p","match":[{"network":"tcp","port":[1.5]}]}]}`, "port must list"},
		{"bad exclusion", `{"rules":[{"rule_set":"web","outbound":"p","exclude_source":["nope"]}]}`, "exclude_source"},
		{"mapped exclusion", `{"rules":[{"rule_set":"web","outbound":"p","exclude_source":["::ffff:192.0.2.1"]}]}`, "exclude_source"},
		{"kernel not object", `{"kernel":[],"rules":` + admit + `}`, "kernel must be an object"},
		{"kernel unknown", `{"kernel":{"unknown":true},"rules":` + admit + `}`, "unsupported field"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var raw any
			if err := json.Unmarshal([]byte(tc.capture), &raw); err != nil {
				t.Fatal(err)
			}
			if _, err := Parse(raw); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %q, got %v", tc.want, err)
			}
		})
	}
}

func TestCaptureHostValidation(t *testing.T) {
	for _, tc := range []struct {
		key string
		val any
	}{{"mark", 0}, {"mask", 1}, {"bypass_mark", 1024}, {"bypass_mark", 12}, {"bypass_mark", 0}, {"ingress_interfaces", []any{"ss-tun"}}, {"ingress_interfaces", []any{"br-test", "br-test"}}, {"ingress_interfaces", []any{}}, {"table", 254}, {"table", 2022}, {"priority", 0}, {"priority", 32766}, {"mark", -1}, {"unknown", true}} {
		cfg := fixture(t, withKernel(admit))
		cfg["capture"].(object)["kernel"].(object)[tc.key] = tc.val
		if _, _, _, err := Compile(cfg, nil); err == nil {
			t.Errorf("accepted invalid %s", tc.key)
		}
	}
	for _, key := range []string{"auto_route", "strict_route", "auto_redirect"} {
		cfg := fixture(t, withKernel(admit))
		cfg["inbounds"].([]any)[0].(object)[key] = true
		if _, _, _, err := Compile(cfg, nil); err == nil {
			t.Errorf("accepted %s", key)
		}
	}
	cfg := fixture(t, withKernel(admit))
	cfg["capture"].(object)["inbound"] = "missing"
	if _, _, _, err := Compile(cfg, nil); err == nil {
		t.Error("accepted missing TUN inbound")
	}
	cfg = fixture(t, `{"rules":`+admit+`}`)
	if _, _, _, err := Compile(cfg, nil); err == nil {
		t.Error("compiled a capture without a kernel block")
	}
	// Bypass mark is optional while output capture is off.
	cfg = fixture(t, withKernel(admit))
	k := cfg["capture"].(object)["kernel"].(object)
	delete(k, "bypass_mark")
	k["output"] = false
	if _, _, p, err := Compile(cfg, nil); err != nil || p.Host.BypassMark != 0 {
		t.Errorf("optional bypass_mark: %v", err)
	}
}

func TestCompilePlan(t *testing.T) {
	cfg := fixture(t, withKernel(`[
 {"rule_set":"web","outbound":"proxy","exclude_source":["192.0.2.9","2001:db8::9/128"],
  "match":[{"network":"tcp","port":[443,80,81]},{"network":"udp","port":[443]}]},
 {"rule_set":["web"],"outbound":"proxy","match":[{"network":"tcp"}]},
 {"rule_set":"web","outbound":"proxy"}]`))
	snap, native, p, err := Compile(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := native["capture"]; ok {
		t.Fatal("native view kept capture")
	}
	if _, ok := snap["capture"]; !ok {
		t.Fatal("snapshot lost capture")
	}
	if p.Interface != "ss-tun" || p.Host.IngressInterfaces[0] != "br-test" || len(p.Rules) != 3 || p.Summary().Alternatives != 4 {
		t.Fatalf("unexpected plan: %+v %+v", p, p.Summary())
	}
	r := p.Rules[0]
	wantDst := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/32")}
	if !reflect.DeepEqual(r.Destination, wantDst) || len(r.ExcludeSource) != 2 {
		t.Fatalf("destination or exclusion: %+v", r)
	}
	if got := r.Match[0]; got.Network != "tcp" || !reflect.DeepEqual(got.Ports, []PortRange{{80, 81}, {443, 443}}) {
		t.Fatalf("ports not normalized: %+v", got)
	}
	if got := p.Rules[2].Match; len(got) != 1 || got[0].Network != "" || got[0].Ports != nil {
		t.Fatalf("wildcard match: %+v", got)
	}
	if len(p.Digest) != 64 {
		t.Fatal("missing digest")
	}
	// Inputs are never mutated.
	if cfg["route"].(object)["rule_set"].([]any)[0].(object)["type"] != "inline" {
		t.Fatal("input mutated")
	}
}

func TestRouteRules(t *testing.T) {
	var raw any
	err := json.Unmarshal([]byte(`{"rules":[
 {"rule_set":"route-subnets","outbound":"proxy_main","exclude_source":["192.0.2.9/32"],
  "match":[{"network":"tcp","port":[80,443]},{"network":"udp","port":[443]}]},
 {"rule_set":"telegram-subnets","outbound":"proxy_main","exclude_source":["192.0.2.9/32","2001:db8::9/128"],"match":[{"network":"tcp"}]},
 {"rule_set":["a","b"],"outbound":"other"}]}`), &raw)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	var want []any
	if err := json.Unmarshal([]byte(`[
 {"type":"logical","mode":"and","action":"route","outbound":"direct","rules":[{"inbound":"tun","source_ip_cidr":["192.0.2.9/32"]},{"rule_set":"route-subnets"}]},
 {"type":"logical","mode":"and","action":"route","outbound":"direct","rules":[{"inbound":"tun","source_ip_cidr":["192.0.2.9/32","2001:db8::9/128"]},{"rule_set":"telegram-subnets"}]},
 {"type":"logical","mode":"and","action":"route","outbound":"proxy_main","rules":[{"inbound":"tun"},
   {"type":"logical","mode":"or","rules":[{"network":"tcp","port":[80,443]},{"network":"udp","port":[443]}]},{"rule_set":"route-subnets"}]},
 {"type":"logical","mode":"and","action":"route","outbound":"proxy_main","rules":[{"inbound":"tun"},{"network":"tcp"},{"rule_set":"telegram-subnets"}]},
 {"inbound":"tun","rule_set":["a","b"],"action":"route","outbound":"other"}]`), &want); err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(spec.RouteRules())
	if err != nil {
		t.Fatal(err)
	}
	wantJSON, _ := json.Marshal(want)
	if string(got) != string(wantJSON) {
		t.Fatalf("route rules differ:\n got %s\nwant %s", got, wantJSON)
	}
}

func TestRejectUnprojectableSets(t *testing.T) {
	for name, rules := range map[string]string{
		"domain":           `[{"domain":"example.test"}]`,
		"icmp":             `[{"ip_cidr":"192.0.2.0/24","network":"icmp"}]`,
		"range":            `[{"ip_cidr":"192.0.2.0/24","port_range":"9:1"}]`,
		"no cidr and port": `[{"port":80}]`,
		"source port":      `[{"ip_cidr":"192.0.2.0/24","source_port":80}]`,
		"inverted":         `[{"ip_cidr":"192.0.2.0/24","invert":true}]`,
		"logical":          `[{"type":"logical","mode":"or","rules":[{"ip_cidr":"192.0.2.0/24"}]}]`,
		"source":           `[{"source_ip_cidr":"192.0.2.0/24"}]`,
		"empty":            `[]`,
		"no cidr":          `[{"ip_cidr":[]}]`,
		"invalid":          `[{"ip_cidr":"nope"}]`,
		"mapped":           `[{"ip_cidr":"::ffff:192.0.2.1"}]`,
	} {
		t.Run(name, func(t *testing.T) {
			cfg := fixture(t, withKernel(admit))
			var decoded []any
			if err := json.Unmarshal([]byte(rules), &decoded); err != nil {
				t.Fatal(err)
			}
			cfg["route"].(object)["rule_set"].([]any)[0].(object)["rules"] = decoded
			if _, _, _, err := Compile(cfg, nil); err == nil {
				t.Fatal("accepted unprojectable set")
			}
		})
	}
	cfg := fixture(t, withKernel(`[{"rule_set":"missing","outbound":"p"}]`))
	if _, _, _, err := Compile(cfg, nil); err == nil || !strings.Contains(err.Error(), "unknown tag") {
		t.Fatal(err)
	}
	cfg = fixture(t, withKernel(admit))
	cfg["route"].(object)["rule_set"] = []any{object{"type": "remote", "format": "binary", "url": "https://example.test/x.srs", "tag": "web"}}
	if _, _, _, err := Compile(cfg, nil); err == nil {
		t.Fatal("accepted remote set")
	}
}

func TestBoundsAndLocalRefresh(t *testing.T) {
	cfg := fixture(t, withKernel(`[{"rule_set":"list","outbound":"direct"}]`))
	route := cfg["route"].(object)
	decl := object{"tag": "list", "type": "local", "path": "input.json"}
	route["rule_set"] = []any{decl, object{"type": "remote", "format": "binary", "url": "https://example.test/other.srs", "tag": "unrelated"}}
	raw := `{"version":4,"rules":[{"ip_cidr":"192.0.2.1"}]}`
	read := func(path string) ([]byte, error) {
		if path != "input.json" {
			t.Fatal(path)
		}
		return []byte(raw), nil
	}
	snap, native, p, err := Compile(cfg, read)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Sources) != 1 || len(p.Sources[0].Digest) != 64 || p.Summary().Alternatives != 1 || p.Host.IngressInterfaces[0] != "br-test" {
		t.Fatal(p.Summary())
	}
	if decl[snapshotKey] != nil || native["capture"] != nil || native["route"].(object)["rule_set"].([]any)[0].(object)["type"] != "inline" {
		t.Fatal("snapshot isolation")
	}
	if _, _, _, err := Compile(snap, read); err == nil {
		t.Fatal("accepted authored snapshot")
	}
	raw = strings.ReplaceAll(raw, "192.0.2.1", "203.0.113.1")
	_, _, updated, err := Refresh(snap, read)
	if err != nil || updated.Digest == p.Digest {
		t.Fatal("changed source did not advance generation", err)
	}
	_, _, old, err := Compile(snap, nil)
	if err != nil || old.Digest != p.Digest {
		t.Fatal("old snapshot changed", err)
	}
	nested := `{"ip_cidr":"192.0.2.1"}`
	for range maxDepth + 1 {
		nested = `{"type":"logical","mode":"or","rules":[` + nested + `]}`
	}
	for _, invalid := range []string{`{"version":4,"rules":[` + nested + `]}`, strings.Repeat(" ", MaxSourceBytes+1), `{"version":4,"rules":[]}`, `{"version":4,"rules":[{"domain":"example.test"}]}`, raw + " trailing", `{}`} {
		raw = invalid
		if _, _, _, err := Refresh(snap, read); err == nil {
			t.Error("accepted invalid or oversized refresh")
		}
	}
}

func TestPrivateRangesAreCaptured(t *testing.T) {
	cfg := fixture(t, withKernel(admit))
	cfg["route"].(object)["rule_set"].([]any)[0].(object)["rules"] = []any{object{"ip_cidr": []any{"10.0.0.0/8", "fe80::/10", "224.0.0.1"}}}
	_, _, p, err := Compile(cfg, nil)
	if err != nil || len(p.Rules) != 1 || len(p.Rules[0].Destination) != 3 {
		t.Fatalf("private destinations were altered: %+v %v", p, err)
	}
}

func TestRuleSetTransportIntersection(t *testing.T) {
	cfg := fixture(t, withKernel(`[
 {"rule_set":"web","outbound":"p","exclude_source":["192.0.2.9"],"match":[{"network":"tcp","port_range":["1000:2000"]},{"port":[53,3000]},{"network":"udp"}]}]`))
	cfg["route"].(object)["rule_set"].([]any)[0].(object)["rules"] = []any{
		object{"ip_cidr": "192.0.2.0/24", "network": "tcp", "port_range": []any{"1500:1600", "5000:"}, "port": []any{80, 1999}},
		object{"ip_cidr": "198.51.100.0/24", "port": []any{53}},
		object{"ip_cidr": "203.0.113.0/24"},
		object{"ip_cidr": "203.0.113.128/25", "network": []any{"udp"}},
	}
	_, _, p, err := Compile(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	show := func(m Match) string { return m.Network + ":" + fmtRanges(m.Ports) }
	// Each set rule intersects every capture alternative (tcp and udp for the
	// port-only one). Disjoint transports drop out; the exclusion keeps the
	// set rule's own transport.
	want := []struct{ scope, matches string }{
		{"tcp:80,1500-1600,1999,5000-65535", "tcp:1500-1600,1999"},
		{"tcp:53", "tcp:53"},
		{"udp:53", "udp:53"},
		{":", "tcp:1000-2000 tcp:53,3000 udp:53,3000 udp:"},
		{"udp:", "udp:53,3000 udp:"},
	}
	if len(p.Rules) != len(want) {
		t.Fatalf("rules: %+v", p.Rules)
	}
	for i, w := range want {
		var got []string
		for _, m := range p.Rules[i].Match {
			got = append(got, show(m))
		}
		if show(p.Rules[i].Scope) != w.scope || strings.Join(got, " ") != w.matches || len(p.Rules[i].ExcludeSource) != 1 {
			t.Errorf("rule %d: scope %s matches %v", i, show(p.Rules[i].Scope), got)
		}
	}
}

func fmtRanges(ranges []PortRange) string {
	var parts []string
	for _, r := range ranges {
		if r.First == r.Last {
			parts = append(parts, strconv.Itoa(int(r.First)))
		} else {
			parts = append(parts, strconv.Itoa(int(r.First))+"-"+strconv.Itoa(int(r.Last)))
		}
	}
	return strings.Join(parts, ",")
}

func TestPortRangesInRouteRule(t *testing.T) {
	var raw any
	if err := json.Unmarshal([]byte(`{"rules":[{"rule_set":"a","outbound":"p","match":[{"network":"tcp","port":[443,80],"port_range":["1000:2000",":10"]},{"port":[53]}]}]}`), &raw); err != nil {
		t.Fatal(err)
	}
	spec, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(spec.RouteRules())
	const want = `[{"action":"route","mode":"and","outbound":"p","rules":[{"inbound":"tun"},{"mode":"or","rules":[{"network":"tcp","port":[80,443],"port_range":["1:10","1000:2000"]},{"port":[53]}],"type":"logical"},{"rule_set":"a"}],"type":"logical"}]`
	if string(got) != want {
		t.Fatalf("got %s", got)
	}
}
