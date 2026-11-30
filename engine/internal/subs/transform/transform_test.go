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
		{"name_regex": "(?P<private>a)(?P<private>b)"},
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

// Without json.Decoder.UseNumber an integral float is written as an int.
func TestPrefixFromFloat64(t *testing.T) {
	for value, want := range map[float64]string{7: "7", 2.5: "2.5", 1e-05: "1e-05", 1e300: "1e+300"} {
		o, err := ParseOptions(map[string]any{"url": "u", "prefix": value})
		if err != nil || o.Prefix != want {
			t.Errorf("%v: got %q, %v; want %q", value, o.Prefix, err, want)
		}
	}
}
