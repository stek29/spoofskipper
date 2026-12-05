// SPDX-License-Identifier: GPL-3.0-or-later

package transform

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// Ported from test_invalid_headers_are_rejected_without_values_in_errors.
func TestInvalidHeadersAreRejectedWithoutValuesInErrors(t *testing.T) {
	for i, headers := range []any{
		[]any{},
		map[string]any{"bad\nname": "private"},
		map[string]any{"x-private": "private\r\ninjected: yes"},
		map[string]any{"x-private": 42},
		map[string]any{"X-Private": "private", "x-private": "private"},
	} {
		_, err := ReadHeaders(headers)
		if err == nil {
			t.Fatalf("case %d: accepted", i)
		}
		if strings.Contains(strings.ToLower(err.Error()), "private") {
			t.Errorf("case %d: error reveals input", i)
		}
	}
}

func TestConfigErrorsDoNotQuoteInput(t *testing.T) {
	for _, spec := range []map[string]any{
		{"name_regex": "private("},
		{"name_regex": "private(?=x)"},
		{"name_regex": `private\b`},
		{"name_regex": "[z-aprivate]"},
		{"name_regex": "(private){1000}{1000}"},
		{"tag_template": "{private}"},
		{"tag_template": "{private!r}"},
	} {
		spec["url"] = "https://invalid.test/private"
		o, err := ParseOptions(spec)
		if err == nil {
			_, err = Transform([]map[string]any{{"tag": "private", "type": "vless"}}, o)
		}
		if err == nil || strings.Contains(err.Error(), "private") {
			t.Errorf("want an error without input, got %v", err)
		}
	}
	_, _, err := ReadOutboundSettings(map[string]any{"outbound_settings": map[string]any{
		"types": map[string]any{"private": "private"}}})
	if err == nil || strings.Contains(err.Error(), "private") {
		t.Errorf("want an error without input, got %v", err)
	}
}

// Ported from test_fingerprint_pool_is_spread_by_tag_and_overrides_links.
func TestFingerprintPoolIsSpreadByTagAndOverridesLinks(t *testing.T) {
	utls := map[string]any{"enabled": true, "fingerprint": "firefox"}
	tls := map[string]any{"enabled": true, "utls": utls}
	out := Output{Groups: map[string][]string{}}
	for i := range 40 {
		out.Outbounds = append(out.Outbounds, map[string]any{"type": "vless", "tag": fmt.Sprintf("a_%d", i), "tls": tls})
	}
	out.Outbounds = append(out.Outbounds, map[string]any{"type": "shadowsocks", "tag": "a_ss"})
	pool := []string{"chrome", "safari", "randomized"}

	first := AssignFingerprints(out, pool)
	if !reflect.DeepEqual(first, AssignFingerprints(out, pool)) {
		t.Error("not stable across refreshes")
	}
	var used []string
	for _, outbound := range first.Outbounds[:40] {
		used = append(used, outbound["tls"].(map[string]any)["utls"].(map[string]any)["fingerprint"].(string))
	}
	slices.Sort(used)
	if got := slices.Compact(used); !slices.Equal(got, []string{"chrome", "randomized", "safari"}) {
		t.Errorf("used %v", got)
	}
	if _, ok := first.Outbounds[40]["tls"]; ok {
		t.Error("added tls to a non-TLS outbound")
	}
	if utls["fingerprint"] != "firefox" || out.Outbounds[0]["tls"].(map[string]any)["utls"].(map[string]any)["fingerprint"] != "firefox" {
		t.Error("input was modified")
	}
	if !reflect.DeepEqual(AssignFingerprints(out, nil), out) {
		t.Error("an empty pool changed the output")
	}
	for _, invalid := range []any{[]any{"android"}, []any{"360"}, []any{"chrome", "chrome"}, "chrome", []any{1}} {
		if _, err := ReadFingerprints(map[string]any{"outbound_settings": map[string]any{"fingerprints": invalid}}); err == nil {
			t.Errorf("accepted %v", invalid)
		}
	}
}

func TestFingerprintPoolSkipsIncompatibleTLS(t *testing.T) {
	for _, outbound := range []map[string]any{
		{"type": "hysteria"}, {"type": "hysteria2"}, {"type": "tuic"}, {"type": "naive"},
		{"type": "vless", "transport": map[string]any{"type": "quic"}},
		{"type": "trojan", "tls": map[string]any{"enabled": true, "engine": "apple"}},
		{"type": "http", "tls": map[string]any{"enabled": true, "engine": "windows"}},
	} {
		if outbound["tls"] == nil {
			outbound["tls"] = map[string]any{"enabled": true}
		}
		input := Output{Outbounds: []map[string]any{outbound}}
		if got := AssignFingerprints(input, []string{"chrome"}); !reflect.DeepEqual(got, input) {
			t.Errorf("added uTLS to incompatible outbound: %v", got.Outbounds)
		}
	}
}

func TestSettingsResultSharesNothingWithInputs(t *testing.T) {
	global := map[string]any{"tls": map[string]any{"alpn": []any{"h2"}}}
	out := Output{Outbounds: []map[string]any{{"type": "vless", "tag": "a"}, {"type": "vless", "tag": "b"}}}
	got, err := ApplyOutboundSettings(out, global, nil)
	if err != nil {
		t.Fatal(err)
	}
	got.Outbounds[0]["tls"].(map[string]any)["alpn"].([]any)[0] = "changed"
	if got.Outbounds[1]["tls"].(map[string]any)["alpn"].([]any)[0] != "h2" || global["tls"].(map[string]any)["alpn"].([]any)[0] != "h2" {
		t.Error("shared nested values")
	}
}

func TestTransform(t *testing.T) {
	o, err := ParseOptions(map[string]any{
		"url": "u", "prefix": "p",
		"name_regex":          `^(?P<flag>\S+)\s+(\w+)`,
		"tag_template":        "{prefix}_{name}",
		"group_template":      "{flag} {2}",
		"ignore_regex":        `(?i)трафик`,
		"group_exclude_regex": `^p_🇷🇺`,
	})
	if err != nil {
		t.Fatal(err)
	}
	in := []map[string]any{
		{"type": "vless", "tag": "🇩🇪 Германия 1"},
		{"type": "vless", "tag": "🇩🇪 Германия 2"},
		{"type": "vless", "tag": "🇷🇺 Москва"},
		{"type": "vless", "tag": "Остаток ТРАФИКА"},
		{"type": "vless", "tag": "xhttp", "transport": map[string]any{"type": "xhttp"}},
	}
	out, err := Transform(in, o)
	if err != nil {
		t.Fatal(err)
	}
	var tags []string
	for _, outbound := range out.Outbounds {
		tags = append(tags, outbound["tag"].(string))
	}
	if want := []string{"p_🇩🇪 Германия 1", "p_🇩🇪 Германия 2", "p_🇷🇺 Москва"}; !slices.Equal(tags, want) {
		t.Errorf("tags %q", tags)
	}
	// \w matches Cyrillic, as in Python.
	want := map[string][]string{"🇩🇪 Германия": {"p_🇩🇪 Германия 1", "p_🇩🇪 Германия 2"}}
	if !reflect.DeepEqual(out.Groups, want) {
		t.Errorf("groups %v", out.Groups)
	}
	if in[0]["tag"] != "🇩🇪 Германия 1" {
		t.Error("input modified")
	}
}

func TestTemplates(t *testing.T) {
	context := map[string]string{"a": "x", "0": "whole"}
	for template, want := range map[string]string{
		"{a}-{0}": "x-whole", "{{a}}": "{a}", "  ": "fb", "{fallback}!": "fb!", "{a}}}": "x}",
	} {
		if got, err := renderTemplate(template, context, "fb"); err != nil || got != want {
			t.Errorf("%q: %q %v", template, got, err)
		}
	}
	for _, template := range []string{"{missing}", "{a", "a}", "{a!r}"} {
		if _, err := renderTemplate(template, context, "fb"); err == nil {
			t.Errorf("%q: accepted", template)
		}
	}
}

func TestRegexClasses(t *testing.T) {
	for pattern, matches := range map[string][]string{
		`^\w+$`:    {"Москва", "abc_1", "٣"},
		`^[\w ]+$`: {"Нью Йорк"},
		`^\d+$`:    {"123", "٣"},
		`^\W+$`:    {"🇩🇪"},
		`^[]a]+$`:  {"]a"},
		`^[^]a]+$`: {"bc"},
		`^\[x\]$`:  {"[x]"},
	} {
		re, err := compileRegex(pattern)
		if err != nil {
			t.Fatalf("%s: %v", pattern, err)
		}
		for _, s := range matches {
			if !re.MatchString(s) {
				t.Errorf("%s does not match %q", pattern, s)
			}
		}
	}
	for _, pattern := range []string{`\bx`, `[\W]`, `(?=x)`, `(`} {
		if _, err := compileRegex(pattern); err == nil {
			t.Errorf("%s: accepted", pattern)
		}
	}
}

func TestAssignFingerprintsKeepsSuppliedFingerprints(t *testing.T) {
	outbound := func(tag, fingerprint string, reality, supplied bool) map[string]any {
		tls := map[string]any{"enabled": true}
		if fingerprint != "" {
			tls["utls"] = map[string]any{"enabled": true, "fingerprint": fingerprint}
		}
		if reality {
			tls["reality"] = map[string]any{"enabled": true}
		}
		o := map[string]any{"type": "vless", "tag": tag, "tls": tls}
		if supplied {
			o[SuppliedFingerprintKey] = true
		}
		return o
	}
	in := Output{Outbounds: []map[string]any{
		outbound("edge", "edge", false, true),
		outbound("android", "android", false, true),
		outbound("reality_ios", "ios", true, true),
		outbound("reality_android", "android", true, true),
		outbound("reality_360", "360", true, true),
		outbound("unmarked", "qq", false, false),
		outbound("no_utls", "", false, true),
	}}
	want := []string{"edge", "android", "ios", "safari", "safari", "safari", "safari"}
	for _, pool := range [][]string{{"safari"}, nil} {
		got := AssignFingerprints(in, pool)
		for i, o := range got.Outbounds {
			if _, marked := o[SuppliedFingerprintKey]; marked {
				t.Errorf("pool %v: mark left on %v", pool, o["tag"])
			}
			fingerprint, expected := fingerprintOf(o), want[i]
			if pool == nil {
				expected = fingerprintOf(in.Outbounds[i])
			}
			if fingerprint != expected {
				t.Errorf("pool %v: %v got %q, want %q", pool, o["tag"], fingerprint, expected)
			}
		}
	}
	if _, marked := in.Outbounds[0][SuppliedFingerprintKey]; !marked {
		t.Error("input was modified")
	}
}

func fingerprintOf(outbound map[string]any) string {
	utls, _ := outbound["tls"].(map[string]any)["utls"].(map[string]any)
	fingerprint, _ := utls["fingerprint"].(string)
	return fingerprint
}

func TestSubscriptionFingerprintPolicy(t *testing.T) {
	global := []string{"chrome"}
	for _, c := range []struct {
		raw      any
		preserve bool
		pool     []string
	}{
		{nil, false, global},
		{"inherit", false, global},
		{"preserve", true, global},
		{[]any{"firefox", "qq"}, false, []string{"firefox", "qq"}},
		{[]any{}, false, []string{}},
	} {
		o, err := ParseOptions(map[string]any{"url": "https://example.test", "fingerprints": c.raw})
		if err != nil {
			t.Fatalf("%v: %v", c.raw, err)
		}
		if o.Fingerprints.Preserve() != c.preserve || !slices.Equal(o.Fingerprints.Resolve(global), c.pool) {
			t.Errorf("%v: got %+v", c.raw, o.Fingerprints)
		}
	}
	for _, invalid := range []any{"private", "own", []any{"android"}, []any{"private"}, []any{"qq", "qq"}, true} {
		_, err := ParseOptions(map[string]any{"url": "https://example.test", "fingerprints": invalid})
		if err == nil || strings.Contains(err.Error(), "private") {
			t.Errorf("%v: want an error without input, got %v", invalid, err)
		}
	}
}
