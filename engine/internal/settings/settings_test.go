// SPDX-License-Identifier: GPL-3.0-or-later

package settings

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestDefaults(t *testing.T) {
	s, err := ParseConfig(nil)
	if err != nil || s.ProbesEnabled || len(s.ManagedSelectors) > 0 {
		t.Fatalf("unexpected defaults: %v", err)
	}
}

func TestParseSettings(t *testing.T) {
	raw := `{"probes_enabled":true,"managed_selectors":["choice"],"selector_priorities":{"choice":[["a","b"],["local"]]},"selector_provider_weights":{"choice":{"a":1.4}},"provider_shortlist_sizes":{"a":0},"provider_rotation_seconds":{"a":100.5},"dashboard_listen":"[::]:9091","subscription_outbounds":["proxy_main","direct"]}`
	s, err := parseFixture(t, raw)
	if err != nil {
		t.Fatal(err)
	}
	skip, evidence, maxBytes := s.ThroughputBytes()
	weight, override := s.WeightFor("choice", "a", nil, 2)
	other, changed := s.WeightFor("other", "a", nil, 2)
	if weight != 1.4 || !override || other != 2 || changed ||
		s.ShortlistFor("a") != 0 || s.RotationFor("a") != 100.5 ||
		skip != 4<<20 || evidence != 16<<20 || maxBytes != 32<<20 || !reflect.DeepEqual(s.SubscriptionOutbounds, []string{"proxy_main", "direct"}) {
		t.Fatal("configured values or defaults were not retained")
	}
}

func TestInvalidSettingsRevokeOwnership(t *testing.T) {
	for name, raw := range map[string]string{
		"requires probes":                `{"managed_selectors":["choice"]}`,
		"duplicate tier provider":        `{"selector_priorities":{"choice":[["a"],["a"]]}}`,
		"null weight":                    `{"provider_weights":{"a":null}}`,
		"fixed worker key":               `{"probe_workers":2}`,
		"fixed timing key":               `{"gate_active_seconds":10}`,
		"fixed rotation key":             `{"throughput_rotation_seconds":10}`,
		"unknown key":                    `{"typo":1}`,
		"invalid dashboard":              `{"dashboard_listen":"example.test:9090"}`,
		"invalid TLS URL":                `{"probes_enabled":true,"probe_urls":["http://example.test/fixture-secret"]}`,
		"invalid HTTPS user":             `{"probes_enabled":true,"probe_urls":["https://fixture-secret@example.test/"]}`,
		"fixed budget key":               `{"throughput_evidence_mib":8}`,
		"empty subscription outbounds":   `{"subscription_outbounds":[]}`,
		"blank subscription outbound":    `{"subscription_outbounds":[""]}`,
		"repeated subscription outbound": `{"subscription_outbounds":["a","a"]}`,
	} {
		t.Run(name, func(t *testing.T) {
			s, err := parseFixture(t, raw)
			if err == nil || len(s.ManagedSelectors) != 0 || s.ProbesEnabled || strings.Contains(err.Error(), "fixture-secret") {
				t.Fatal("invalid settings retained ownership or exposed private values")
			}
		})
	}
}

func parseFixture(t *testing.T, data string) (Settings, error) {
	t.Helper()
	var values map[string]json.RawMessage
	if err := json.Unmarshal([]byte(data), &values); err != nil {
		t.Fatal(err)
	}
	return ParseConfig(values)
}

func TestEgressPolicyValidation(t *testing.T) {
	for _, body := range []string{
		`null`, `{}`, `{"mode":"legacy","dns_server":"192.0.2.1:53"}`,
		`{"mode":"system","dns_server":"resolver.example:53"}`,
		`{"mode":"system","dns_server":"192.0.2.1"}`,
		`{"mode":"system","dns_server":"[::]:53"}`,
		`{"mode":"system","dns_server":"[fe80::1%wan]:53"}`,
		`{"mode":"system","dns_server":"224.0.0.1:53"}`,
		`{"mode":"system","dns_server":"192.0.2.1:0"}`,
		`{"mode":"system","dns_server":"192.0.2.1:53","bypass_mark":0}`,
		`{"mode":"system","dns_server":"192.0.2.1:53","bypass_mark":4294967296}`,
		`{"mode":"system","dns_server":"192.0.2.1:53","bypass_mark":null}`,
		`{"mode":"system","dns_server":"192.0.2.1:53","interface":"wan"}`,
		`{"mode":"system"}`,
	} {
		if _, err := ParseConfig(map[string]json.RawMessage{"egress": json.RawMessage(body)}); err == nil || err.Error() != "invalid runtime.egress policy" {
			t.Errorf("invalid egress %s: %v", body, err)
		}
	}
	s, err := ParseConfig(map[string]json.RawMessage{"egress": json.RawMessage(`{"mode":"system","dns_server":"[2001:db8::1]:53","bypass_mark":4294967295}`)})
	if err != nil || !s.Egress.SystemRouting() || s.Egress.BypassMark != ^uint32(0) || s.Egress.DNSServer.String() != "[2001:db8::1]:53" {
		t.Fatalf("valid egress = %#v, %v", s.Egress, err)
	}
	if s, err := ParseConfig(map[string]json.RawMessage{"egress": json.RawMessage(`{"dns_server":"192.0.2.1:53"}`)}); err != nil || !s.Egress.SystemRouting() {
		t.Fatalf("omitted mode = %#v, %v", s.Egress, err)
	}
	if Defaults().Egress.SystemRouting() {
		t.Fatal("defaults carry no egress policy")
	}
}

func TestProviderGroupPrecedence(t *testing.T) {
	cfg, err := parseFixture(t, `{
	  "provider_groups": [
	    {"name": "country", "provider": "base", "tag_regex": "🇹🇷"},
	    {"name": "outside", "provider": "base", "tag_regex": "🇹🇷|🇰🇿"},
	    {"name": "region", "tag_regex": "🇹🇷|🇫🇮"}
	  ],
	  "provider_weights": {"base": 2, "outside": 3, "region": 4},
	  "selector_provider_weights": {"video": {"base": 5, "country": 6, "outside": 7}, "other": {"base": 8}},
	  "provider_shortlist_sizes": {"base": 15, "outside": 8, "region": 0},
	  "provider_rotation_seconds": {"base": 1800, "country": 1200}
	}`)
	if err != nil {
		t.Fatal(err)
	}
	groups, bucket := cfg.Classify("base", "🇹🇷")
	if strings.Join(groups, ",") != "country,outside,region" || bucket != "country" {
		t.Fatalf("groups %v, bucket %s", groups, bucket)
	}
	if cfg.ShortlistFor(bucket) != 15 || cfg.RotationFor(bucket) != 1200 ||
		cfg.ShortlistFor("outside") != 8 || cfg.RotationFor("outside") != 1800 ||
		cfg.ShortlistFor("region") != 0 || cfg.RotationFor("region") != cfg.ThroughputRotationSeconds {
		t.Fatal("incorrect probe inheritance or override")
	}
	if cfg.ProviderWeight("base", groups) != 3 || cfg.ProviderWeight("base", nil) != 2 {
		t.Fatal("incorrect global weight")
	}
	for selector, want := range map[string]float64{"video": 6, "other": 8, "default": 3} {
		got, changed := cfg.WeightFor(selector, "base", groups, 3)
		if got != want || changed != (selector != "default") {
			t.Fatalf("%s got %v, changed %t", selector, got, changed)
		}
	}
	if names, probe := cfg.Classify("another", "🇹🇷"); strings.Join(names, ",") != "region" || probe != "region" {
		t.Fatalf("scope %v %q", names, probe)
	}
}

func TestInvalidProviderGroups(t *testing.T) {
	for _, groups := range []string{
		`{}`, `[null]`, `[{}]`, `[{"name":"a"}]`, `[{"name":" ", "tag_regex":"x"}]`,
		`[{"name":"a","provider":"","tag_regex":"x"}]`,
		`[{"name":"a","provider":"a","tag_regex":"x"}]`,
		`[{"name":"alias","tag_regex":"x"}]`,
		`[{"name":"a","tag_regex":"x","typo":1}]`,
		`[{"name":"a","tag_regex":"x","Provider":"a"}]`,
		`[{"name":"a","tag_regex":null}]`, `[{"name":"a","tag_regex":""}]`,
		`[{"name":"a","tag_regex":"secret-fixture(?=x)"}]`,
		`[{"name":"a","tag_regex":"x","exclude_regex":"secret-fixture("}]`,
		`[{"name":"a","tag_regex":"x"},{"name":"a","tag_regex":"y"}]`,
		`[{"name":"a","provider":"b","tag_regex":"x"},{"name":"b","tag_regex":"y"}]`,
	} {
		_, err := parseFixture(t, `{"outbound_providers":{"node":"alias"},"provider_groups":`+groups+`}`)
		if err == nil || strings.Contains(err.Error(), "secret-fixture") {
			t.Errorf("expected redacted error for %s, got %v", groups, err)
		}
	}
}
