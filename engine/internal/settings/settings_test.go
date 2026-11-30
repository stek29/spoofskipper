// SPDX-License-Identifier: GPL-3.0-or-later

package settings

import (
	"strings"
	"testing"
)

func TestLoadMissing(t *testing.T) {
	s, err := Load(t.TempDir())
	if err != nil || s.ProbesEnabled || len(s.ManagedSelectors) > 0 {
		t.Fatalf("unexpected defaults: %v", err)
	}
}

func TestParseSettings(t *testing.T) {
	raw := `{"probes_enabled":true,"managed_selectors":["choice"],"selector_priorities":{"choice":[["a","b"],["local"]]},"selector_provider_weights":{"choice":{"a":1.4}},"provider_shortlist_sizes":{"a":0},"provider_rotation_seconds":{"a":100.5},"dashboard_listen":"[::]:9091"}`
	s, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	skip, evidence, maxBytes := s.ThroughputBytes()
	if s.WeightFor("choice", "a", 2) != 1.4 || s.WeightFor("other", "a", 2) != 2 ||
		s.ShortlistFor("a") != 0 || s.RotationFor("a") != 100.5 ||
		skip != 4<<20 || evidence != 16<<20 || maxBytes != 32<<20 {
		t.Fatal("configured values or defaults were not retained")
	}
}

func TestInvalidSettingsRevokeOwnership(t *testing.T) {
	for name, raw := range map[string]string{
		"requires probes":         `{"managed_selectors":["choice"]}`,
		"duplicate tier provider": `{"selector_priorities":{"choice":[["a"],["a"]]}}`,
		"null weight":             `{"provider_weights":{"a":null}}`,
		"worker limit":            `{"probe_workers":5}`,
		"invalid dashboard":       `{"dashboard_listen":"example.test:9090"}`,
		"invalid TLS URL":         `{"probes_enabled":true,"probe_urls":["http://example.test/fixture-secret"]}`,
		"invalid HTTPS user":      `{"probes_enabled":true,"probe_urls":["https://fixture-secret@example.test/"]}`,
		"invalid CA":              `{"probes_enabled":true,"probe_ca_bundle":"fixture-secret.pem"}`,
		"invalid budget":          `{"throughput_evidence_mib":40}`,
	} {
		t.Run(name, func(t *testing.T) {
			s, err := Parse([]byte(raw))
			if err == nil || len(s.ManagedSelectors) != 0 || s.ProbesEnabled || strings.Contains(err.Error(), "fixture-secret") {
				t.Fatal("invalid settings retained ownership or exposed private values")
			}
		})
	}
}
