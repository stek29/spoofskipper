// SPDX-License-Identifier: GPL-3.0-or-later

package capture

import (
	"encoding/json"
	"strings"
	"testing"
)

func fixture(t *testing.T, rules string) object {
	t.Helper()
	var cfg object
	err := json.Unmarshal([]byte(`{"inbounds":[{"type":"tun","tag":"tun","interface_name":"ss-tun","dns_mode":"disabled"}],
 "kernel_capture":{"inbound":"tun","ingress_interfaces":["wg-test","br-test"],"output":true,"mark":1024,"mask":3072,"bypass_mark":4096,"table":180,"priority":1200},
 "route":{"rules":[`+rules+`]}}`), &cfg)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

const admit = `{"outbound":"direct","kernel_capture":true,"ip_cidr":"192.0.2.0/24"}`

func TestRejectUnprojectableRules(t *testing.T) {
	for _, tc := range []struct{ name, rules, want string }{
		{"sniff", `{"inbound":"tun","action":"sniff"},` + admit, "route.rules[0]: unsupported action"},
		{"reject", `{"ip_cidr":"192.0.2.1","action":"reject"},` + admit, "unsupported action"},
		{"domain", `{"outbound":"direct","domain":"example.test"},` + admit, "domain"},
		{"invert", `{"outbound":"direct","source_ip_cidr":"10.1.0.0/16","invert":true},` + admit, "inverted"},
		{"or-unbounded", `{"kernel_capture":true,"outbound":"direct","type":"logical","mode":"or","rules":[{"network":"tcp"},{"ip_cidr":"192.0.2.0/24"}]}`, "destination"},
		{"port-wildcard", `{"kernel_capture":true,"outbound":"direct","ip_cidr":"::/0","port":443}`, "tcp or udp"},
		{"reverse-range", `{"kernel_capture":true,"outbound":"direct","ip_cidr":"::/0","network":"udp","port_range":"100:50"}`, "invalid port_range"},
		{"family-empty", `{"kernel_capture":true,"outbound":"direct","ip_cidr":"::/0","source_ip_cidr":"10.0.0.0/8"}`, "matches no"},
		{"unknown", `{"kernel_capture":true,"outbound":"direct","rule_set":"missing"}`, "unknown tag"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, err := Compile(fixture(t, tc.rules), nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %q, got %v", tc.want, err)
			}
		})
	}
}
func TestCaptureHostValidation(t *testing.T) {
	for _, tc := range []struct {
		key string
		val any
	}{{"mark", 0}, {"mask", 1}, {"bypass_mark", 1024}, {"bypass_mark", 12}, {"bypass_mark", 0}, {"ingress_interfaces", []string{"ss-tun"}}, {"ingress_interfaces", []string{"br-test", "br-test"}}, {"table", 254}, {"table", 2022}, {"priority", 0}, {"unknown", true}} {
		cfg := fixture(t, admit)
		cfg["kernel_capture"].(object)[tc.key] = tc.val
		if _, _, _, err := Compile(cfg, nil); err == nil {
			t.Errorf("accepted invalid %s", tc.key)
		}
	}
	for _, key := range []string{"auto_route", "strict_route", "auto_redirect"} {
		cfg := fixture(t, admit)
		cfg["inbounds"].([]any)[0].(object)[key] = true
		if _, _, _, err := Compile(cfg, nil); err == nil {
			t.Errorf("accepted %s", key)
		}
	}
}
func TestBoundsAndLocalRefresh(t *testing.T) {
	cfg := fixture(t, `{"kernel_capture":true,"outbound":"direct","rule_set":"list"}`)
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
	if decl[snapshotKey] != nil || native["kernel_capture"] != nil || native["route"].(object)["rule_set"].([]any)[0].(object)["type"] != "inline" {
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
func TestExpansionLimit(t *testing.T) {
	// Two small OR expressions must not allocate an unbounded AND product.
	branch := `{"type":"logical","mode":"or","rules":[` + strings.TrimSuffix(strings.Repeat(`{"ip_cidr":"192.0.2.1"},`, 65), ",") + `]}`
	cfg := fixture(t, `{"kernel_capture":true,"outbound":"direct","type":"logical","mode":"and","rules":[`+branch+","+branch+`]}`)
	if _, _, _, err := Compile(cfg, nil); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatal(err)
	}
}
