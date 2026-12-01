// SPDX-License-Identifier: GPL-3.0-or-later

package config

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"

	"github.com/stek29/spoofskipper/engine/internal/settings"
	"github.com/stek29/spoofskipper/engine/internal/subs"
)

var errInvalidCA = errors.New("invalid probe CA bundle")

func (g *Generation) parseSections(sections map[string]any) error {
	providers, err := metadataSection(sections, "providers", "subscriptions", "refresh_seconds", "outbound_settings")
	if err != nil {
		return err
	}
	selection, err := metadataSection(sections, "selection", "managed_selectors", "provider_weights", "outbound_providers",
		"selector_provider_weights", "selector_priorities", "shortlist_size", "provider_shortlist_sizes",
		"throughput_rotation_seconds", "provider_rotation_seconds")
	if err != nil {
		return err
	}
	probes, err := metadataSection(sections, "probes", "enabled", "gate_active_seconds", "gate_standby_seconds",
		"throttle_seconds", "throughput_active_seconds", "throughput_shortlist_seconds", "probe_timeout",
		"probe_stall_timeout", "throughput_seconds", "rate_cap_mbps", "throughput_skip_mib", "throughput_evidence_mib",
		"throughput_max_mib", "probe_workers", "probe_urls", "uplink_urls", "probe_ca_bundle")
	if err != nil {
		return err
	}
	runtime, err := metadataSection(sections, "runtime", "revision_timeout", "shutdown_timeout",
		"bootstrap_backoff_seconds", "bootstrap_backoff_max_seconds", "dashboard_listen", "egress")
	if err != nil {
		return err
	}
	values := make(map[string]json.RawMessage)
	for _, section := range []map[string]any{selection, probes, runtime} {
		for key, value := range section {
			if key == "enabled" {
				key = "probes_enabled"
			}
			values[key], err = json.Marshal(value)
			if err != nil {
				return errInvalidEnvelope
			}
		}
	}
	if value, ok := providers["refresh_seconds"]; ok {
		values["refresh_seconds"], err = json.Marshal(value)
		if err != nil {
			return errInvalidEnvelope
		}
	}
	g.Settings, err = settings.ParseConfig(values)
	if err != nil {
		return err
	}
	g.Providers, err = subs.ParseConfig(providers)
	if err != nil {
		return err
	}
	if _, ok := probes["probe_ca_bundle"]; !ok {
		return nil
	}
	path := g.Settings.ProbeCABundle
	if path == "" {
		return errInvalidCA
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(g.configDir, path)
	}
	contents, err := g.sources.capture(filepath.Clean(path))
	if err != nil || !x509.NewCertPool().AppendCertsFromPEM(contents.Data()) {
		return errInvalidCA
	}
	g.ProbeCAPEM = bytes.Clone(contents.Data())
	return nil
}

func metadataSection(sections map[string]any, name string, allowed ...string) (map[string]any, error) {
	raw, present := sections[name]
	if !present {
		return nil, nil
	}
	section, ok := raw.(map[string]any)
	if !ok || !knownFields(section, allowed) {
		return nil, errors.New("invalid configuration section " + name)
	}
	return section, nil
}

func knownFields(fields map[string]any, allowed []string) bool {
	for key, value := range fields {
		if value == nil || !slices.Contains(allowed, key) {
			return false
		}
	}
	return true
}
