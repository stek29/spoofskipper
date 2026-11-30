// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stek29/spoofskipper/engine/internal/subs"
)

func TestRenderShippedTemplateFromSnapshots(t *testing.T) {
	template, err := os.ReadFile("../../../config/sing/sing.jsonnet")
	if err != nil {
		t.Fatal(err)
	}
	configDir, stateDir := t.TempDir(), t.TempDir()
	writeFiles(t, configDir, map[string]string{
		"sing.jsonnet": string(template),
		"config.jsonnet": `local imported = std.parseJson(importstr 'local-subs.json');
local injected = std.extVar('subscription_outbounds');
assert imported == injected : 'subscription inputs disagree';
{
  tun_outbound: 'main',
  outbounds: [
    {type: 'selector', tag: 'main', outbounds: ['best', 'first'], default: 'best'},
    {type: 'urltest', tag: 'best', outbounds: imported.groups.regional},
  ] + injected.outbounds,
  extra_rule_sets: [{type: 'local', tag: 'fixture', format: 'source', path: 'local-rules.json'}],
  proxy_rule_sets: ['fixture'],
  extra_route_rules: [{inbound: 'tun', rule_set: 'fixture', outbound: 'best'}],
}`,
		"local-manager.json": `{"probes_enabled":true,"managed_selectors":["main"]}`,
		"local-subs.json":    `{"outbounds":[],"groups":{}}`,
		"local-subs-config.json": `{"subscriptions":[
  {"prefix":"a","url":"https://provider.test/a"},
  {"prefix":"missing","url":"https://provider.test/missing"},
  {"prefix":"b","url":"https://provider.test/b"}
]}`,
	})
	providers := filepath.Join(stateDir, "providers")
	if err := os.Mkdir(providers, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFiles(t, providers, map[string]string{
		filepath.Base(subs.SnapshotPath(stateDir, "a")): `{"provider":"a","fetched_at":1,"output":{
  "outbounds":[{"type":"vless","tag":"first","server":"192.0.2.1"}],
  "groups":{"regional":["first"]}
}}`,
		filepath.Base(subs.SnapshotPath(stateDir, "b")): `{"provider":"b","fetched_at":2,"output":{
  "outbounds":[{"type":"trojan","tag":"second","server":"192.0.2.2"}],
  "groups":{"regional":["second"]}
}}`,
	})

	var out bytes.Buffer
	if err := cmdRender([]string{"-config-dir", configDir, "-state-dir", stateDir}, &out); err != nil {
		t.Fatal(err)
	}
	type outbound struct {
		Type    string
		Tag     string
		Default *string
		Members []string `json:"outbounds"`
	}
	var config struct {
		Outbounds []outbound
		Route     struct {
			Rules []struct {
				Inbound, Outbound string
				RuleSet           string `json:"rule_set"`
			}
			RuleSets []struct {
				Tag, Type, Path string
			} `json:"rule_set"`
		}
	}
	if err := json.Unmarshal(out.Bytes(), &config); err != nil {
		t.Fatal(err)
	}
	var tags []string
	byTag := make(map[string]outbound)
	for _, entry := range config.Outbounds {
		tags = append(tags, entry.Tag)
		byTag[entry.Tag] = entry
	}
	if !slices.Equal(tags, []string{"main", "best", "first", "second", "direct"}) {
		t.Fatalf("outbounds in render order: %v", tags)
	}
	wantMembers := []string{"first", "second"}
	if main := byTag["main"]; main.Type != "selector" || main.Default != nil || !slices.Equal(main.Members, wantMembers) {
		t.Errorf("managed selector: %+v", main)
	}
	if best := byTag["best"]; best.Type != "urltest" || !slices.Equal(best.Members, wantMembers) {
		t.Errorf("native group: %+v", best)
	}
	if rules := config.Route.Rules; len(rules) < 2 {
		t.Errorf("missing fixture route and TUN fallback: %+v", rules)
	} else {
		extra, fallback := rules[len(rules)-2], rules[len(rules)-1]
		if extra.Inbound != "tun" || extra.RuleSet != "fixture" || extra.Outbound != "best" ||
			fallback.Inbound != "tun" || fallback.RuleSet != "" || fallback.Outbound != "main" {
			t.Errorf("fixture route and TUN fallback: %+v, %+v", extra, fallback)
		}
	}
	if sets := config.Route.RuleSets; len(sets) == 0 || sets[0].Tag != "fixture" ||
		sets[0].Type != "local" || sets[0].Path != "local-rules.json" {
		t.Errorf("local rule-set: %+v", sets)
	}
}

func TestSubsParseAppliesProviderTransforms(t *testing.T) {
	configDir := t.TempDir()
	writeFiles(t, configDir, map[string]string{
		"local-subs-config.json": `{
  "subscriptions": [{
    "prefix":"fixture", "url":"https://provider.test/subscription",
    "tag_template":"{prefix}_{name}", "group_template":"regional",
    "ignore_regex":"^fixture_ignored$"
  }],
  "outbound_settings": {"global":{"tcp_fast_open":true},"fingerprints":["chrome"]}
}`,
	})
	const links = "vless://00000000-0000-4000-8000-000000000001@192.0.2.1:443?security=tls&sni=proxy.test&fp=firefox#kept\n" +
		"trojan://synthetic@192.0.2.2:443#ignored\n"
	body := base64.StdEncoding.EncodeToString([]byte(links))
	var out bytes.Buffer
	if err := cmdSubsParse([]string{"-config-dir", configDir, "-prefix", "fixture"}, strings.NewReader(body), &out); err != nil {
		t.Fatal(err)
	}
	var result struct {
		Outbounds []struct {
			Tag, Type, Server string
			FastOpen          bool `json:"tcp_fast_open"`
			TLS               struct {
				ServerName string `json:"server_name"`
				UTLS       struct {
					Fingerprint string
				}
			}
		}
		Groups map[string][]string
	}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	const tag = "fixture_kept"
	if len(result.Outbounds) != 1 || len(result.Groups) != 1 || !slices.Equal(result.Groups["regional"], []string{tag}) {
		t.Fatalf("expected one outbound and one group, got %+v", result)
	}
	got := result.Outbounds[0]
	if got.Tag != tag || got.Type != "vless" || got.Server != "192.0.2.1" || !got.FastOpen ||
		got.TLS.ServerName != "proxy.test" || got.TLS.UTLS.Fingerprint != "chrome" {
		t.Errorf("transformed outbound: %+v", got)
	}
}
