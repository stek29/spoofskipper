// SPDX-License-Identifier: GPL-3.0-or-later

package config

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/stek29/spoofskipper/engine/internal/render"
	"github.com/stek29/spoofskipper/engine/internal/settings"
)

func writeFixture(t *testing.T, dir, path, source string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, path), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
}

func loadFixture(t *testing.T, dir, entry string) *Generation {
	t.Helper()
	g, err := Load(t.Context(), dir, entry, false)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestLoadBuildAndVerify(t *testing.T) {
	dir := t.TempDir()
	writeFixture(t, dir, "fixture.json", `{"subscriptions": [
	  {"url": "https://example.test/fixture-token", "prefix": "primary", "refresh_seconds": 55.5,
	   "headers": {"Host": "example.test", "X-HWID": "fixture-hwid"}, "tag_template": "{prefix}_{name}"},
	  {"url": "https://example.test/second"}
	]}`)
	writeFixture(t, dir, DefaultEntrypoint, `
	{
	  schema_version: 1,
	  providers: (import 'fixture.json') + {refresh_seconds: 89},
	  selection: {
	    managed_selectors: ['choice'],
	    provider_weights: {primary: 1.5},
	    selector_priorities: {choice: [['primary'], ['static']]},
	  },
	  probes: {enabled: true},
	  runtime: {dashboard_listen: '127.0.0.1:19090'},
	  sing_box(subscriptions):: {
	    outbounds: subscriptions.outbounds + [
	      {type: 'direct', tag: 'direct'},
	      {type: 'selector', tag: 'nested', outbounds: subscriptions.groups.primary},
	      {type: 'selector', tag: 'choice', outbounds: ['nested'], default: 'nested'},
	    ],
	    route: {final: 'choice'},
	    experimental: {clash_api: {external_controller: '127.0.0.1:8080'}},
	  },
	}`)
	g := loadFixture(t, dir, "")
	if g.Settings.RefreshSeconds != 89 || !g.Settings.ProbesEnabled ||
		g.Settings.ProviderWeights["primary"] != 1.5 || g.Settings.DashboardListen != "127.0.0.1:19090" ||
		!reflect.DeepEqual(g.Settings.SelectorPriorities["choice"], [][]string{{"primary"}, {"static"}}) {
		t.Fatal("metadata mismatch")
	}
	if specs := g.Providers.Subscriptions; len(specs) != 2 || specs[0].Prefix != "primary" ||
		specs[0].RefreshSeconds != 55.5 || specs[1].Prefix != "" {
		t.Fatal("ordered subscription metadata mismatch")
	}
	merged := map[string]any{
		"outbounds": []map[string]any{{"type": "socks", "tag": "primary_node", "server": "example.test"}},
		"groups":    map[string][]string{"primary": {"primary_node"}},
	}
	for _, managed := range []bool{false, true} {
		cfg, err := g.Build(t.Context(), merged, managed)
		if err != nil {
			t.Fatal(err)
		}
		choice := cfg["outbounds"].([]any)[3].(map[string]any)
		members := choice["outbounds"].([]any)
		if managed && (len(members) != 1 || members[0] != "primary_node" || choice["default"] != nil) {
			t.Fatal("managed flattening mismatch")
		}
		if !managed && (len(members) != 1 || members[0] != "nested" || choice["default"] != "nested") {
			t.Fatal("native selector changed")
		}
		raw, err := json.Marshal(cfg)
		if err != nil || bytes.Contains(raw, []byte("fixture-token")) || bytes.Contains(raw, []byte("fixture-hwid")) ||
			!bytes.Contains(raw, []byte("external_controller")) {
			t.Fatal("native fields or fetch credential isolation failed")
		}
	}
	if err := g.Verify(); err != nil {
		t.Fatal(err)
	}
}

func TestMetadataAndBuildAreLazy(t *testing.T) {
	dir := t.TempDir()
	writeFixture(t, dir, "shared.libsonnet", `{native: import 'late.libsonnet'}`)
	writeFixture(t, dir, "late.libsonnet", `{tag: 'old', type: 'direct'}`)
	writeFixture(t, dir, "alternate.jsonnet", `
	  local data = importstr 'shared.libsonnet';
	  local helper = import 'shared.libsonnet';
	  {
	    schema_version: 1,
	    runtime: {revision_timeout: if data != '' then 20 else import 'missing-metadata.json'},
	    sing_box(s):: {
	      outbounds: if std.length(s.outbounds) == 0 && std.length(s.groups) == 0
	                 then [helper.native] else import 'missing-native.json',
	    },
	  }`)
	g := loadFixture(t, dir, "alternate.jsonnet")
	if g.Settings.RevisionTimeout != 20 {
		t.Fatal("metadata import not used")
	}
	writeFixture(t, dir, "shared.libsonnet", `error 'must use pinned contents'`)
	writeFixture(t, dir, "late.libsonnet", `{tag: 'build', type: 'direct'}`)
	cfg, err := g.Build(t.Context(), nil, false)
	if err != nil || cfg["outbounds"].([]any)[0].(map[string]any)["tag"] != "build" {
		t.Fatalf("build did not preserve the first shared input and use the lazy input: %v", err)
	}
	if err := g.Verify(); !errors.Is(err, ErrInputsChanged) {
		t.Fatalf("shared import change not detected: %v", err)
	}

	writeFixture(t, dir, "shared.libsonnet", `{native: import 'late.libsonnet'}`)
	g = loadFixture(t, dir, "alternate.jsonnet")
	if _, err := g.Build(t.Context(), nil, false); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, dir, "late.libsonnet", `{tag: 'after', type: 'direct'}`)
	if err := g.Verify(); !errors.Is(err, ErrInputsChanged) {
		t.Fatalf("build-only import change not detected: %v", err)
	}
}

func TestVerifyDetectsSymlinkRetargetWithIdenticalBytes(t *testing.T) {
	dir := t.TempDir()
	const source = `{schema_version: 1, sing_box(s):: {outbounds: s.outbounds}}`
	writeFixture(t, dir, "first.jsonnet", source)
	writeFixture(t, dir, "second.jsonnet", source)
	link := filepath.Join(dir, DefaultEntrypoint)
	if err := os.Symlink("first.jsonnet", link); err != nil {
		t.Fatal(err)
	}
	g := loadFixture(t, dir, "")
	if !reflect.DeepEqual(g.Settings, settings.Defaults()) || g.Providers.Configured() {
		t.Fatal("default metadata changed")
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("second.jsonnet", link); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Build(t.Context(), nil, false); err != nil {
		t.Fatal(err)
	}
	if err := g.Verify(); !errors.Is(err, ErrInputsChanged) {
		t.Fatalf("symlink retarget not detected: %v", err)
	}
}

func TestProbeCAUsesCapturedBytesRelativeToConfigDir(t *testing.T) {
	dir := t.TempDir()
	entries := t.TempDir()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, public, private)
	if err != nil {
		t.Fatal(err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	writeFixture(t, dir, "ca.pem", string(data))
	writeFixture(t, entries, "alternate.jsonnet", `{
	  schema_version: 1,
	  probes: {enabled: true, probe_ca_bundle: 'ca.pem'},
	  sing_box(s):: {},
	}`)
	g := loadFixture(t, dir, filepath.Join(entries, "alternate.jsonnet"))
	if !bytes.Equal(g.ProbeCAPEM, data) {
		t.Fatal("captured probe CA differs")
	}
	writeFixture(t, dir, "ca.pem", "changed")
	if !bytes.Equal(g.ProbeCAPEM, data) || !errors.Is(g.Verify(), ErrInputsChanged) {
		t.Fatal("CA was not pinned or its change was not detected")
	}
}

func TestStrictMetadata(t *testing.T) {
	const rest = "schema_version: 1, sing_box(s):: {}, "
	for _, fixture := range []string{
		`{}`,
		`{schema_version: null, sing_box(s):: {}}`,
		`{schema_version: 2, sing_box(s):: error 'secret-fixture'}`,
		`{schema_version: 1, sing_box(s): {}}`,
		`{schema_version: 1, sing_box(s, second):: {}}`,
		`{schema_version: 1, sing_box:: 'secret-fixture'}`,
		`{ ` + rest + `['secret-fixture']: true}`,
		`{ ` + rest + `providers:: {}}`,
		`{ ` + rest + `runtime: null}`,
		`{ ` + rest + `runtime: {probe_port: 19090}}`,
		`{ ` + rest + `runtime: {dashboard_listen: 'secret-fixture'}}`,
		`{ ` + rest + `selection: {selector_provider_weights: {choice: {'secret-fixture': null}}}}`,
		`{ ` + rest + `selection: {managed_selectors: ['choice']}}`,
		`{ ` + rest + `providers: {subscriptions: [{prefix:'a', url:'https://example.test/'}]}, selection: {provider_groups: [{name:'a', tag_regex:'x'}]}}`,
		`{ ` + rest + `probes: {probes_enabled: true}}`,
		`{ ` + rest + `probes: {probe_timeout: 10}}`,
		`{ ` + rest + `runtime: {shutdown_timeout: 10}}`,
		`{ ` + rest + `selection: {throughput_rotation_seconds: 800}}`,
		`{ ` + rest + `probes: {probe_ca_bundle: 'secret-fixture'}}`,
		`{ ` + rest + `providers: {refresh_seconds: null}}`,
		`{ ` + rest + `providers: {subscriptions: [null]}}`,
		`{ ` + rest + `providers: {subscriptions: [{}]}}`,
		`{ ` + rest + `providers: {subscriptions: [{url: 'file:///secret-fixture'}]}}`,
		`{ ` + rest + `providers: {subscriptions: [{url: 'https://example.test:70000/secret-fixture'}]}}`,
		`{ ` + rest + `providers: {subscriptions: [{url: 'https://example.test/secret-fixture', typo: true}]}}`,
		`{ ` + rest + `providers: {subscriptions: [{url: 'https://example.test/secret-fixture', headers: null}]}}`,
		`{ ` + rest + `providers: {subscriptions: [{url: 'https://example.test/secret-fixture', headers: {'secret-fixture': null}}]}}`,
		`{ ` + rest + `providers: {subscriptions: [{url: 'https://example.test/secret-fixture', name_regex: '[secret-fixture'}]}}`,
		`{ ` + rest + `providers: {subscriptions: [{url: 'https://example.test/secret-fixture', group_template: '{secret-fixture}'}]}}`,
		`{ ` + rest + `providers: {outbound_settings: {extra: 'secret-fixture'}}}`,
		`{ ` + rest + `providers: {outbound_settings: {types: {'secret-fixture': null}}}}`,
	} {
		dir := t.TempDir()
		writeFixture(t, dir, DefaultEntrypoint, fixture)
		if _, err := Load(t.Context(), dir, "", false); err == nil || strings.Contains(err.Error(), "secret-fixture") {
			t.Errorf("expected a redacted schema error for %s, got %v", fixture, err)
		}
	}
}

func TestBuildDoesNotUseLegacyInputs(t *testing.T) {
	dir := t.TempDir()
	writeFixture(t, dir, "sing.jsonnet", `{outbounds: []}`)
	writeFixture(t, dir, "local-subs.json", `{outbounds: [{type: 'direct', tag: 'legacy'}]}`)
	if _, err := Load(t.Context(), dir, "", false); !errors.Is(err, render.ErrRenderFailed) {
		t.Fatalf("expected missing entrypoint to fail, got %v", err)
	}
	writeFixture(t, dir, DefaultEntrypoint, `{
	  schema_version: 1,
	  sing_box(s):: {
	    outbounds: if std.length(s.outbounds) == 0 && std.length(s.groups) == 0 then []
	               else error 'secret-fixture',
	  },
	}`)
	g := loadFixture(t, dir, "")
	cfg, err := g.Build(t.Context(), nil, false)
	if err != nil || len(cfg["outbounds"].([]any)) != 0 {
		t.Fatalf("empty subscriptions: %v", err)
	}
	if _, err := g.Build(t.Context(), map[string]any{"outbounds": []int{1}, "groups": map[string]any{}}, false); !errors.Is(err, render.ErrRenderFailed) {
		t.Fatalf("expected redacted build error, got %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Load(ctx, dir, "", false); !errors.Is(err, context.Canceled) {
		t.Fatalf("load after cancellation: %v", err)
	}
}

func TestJsonnetDiagnosticsAreOptIn(t *testing.T) {
	dir := t.TempDir()
	writeFixture(t, dir, DefaultEntrypoint, `std.trace('metadata-sentinel', {
	  schema_version: 1,
	  sing_box(s):: std.trace('build-sentinel', {outbounds: error 'error-sentinel'}),
	})`)
	for _, diagnostics := range []bool{false, true} {
		reader, writer, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		g, buildErr := func() (*Generation, error) {
			saved := os.Stderr
			os.Stderr = writer
			defer func() {
				os.Stderr = saved
				writer.Close()
			}()
			g, err := Load(t.Context(), dir, "", diagnostics)
			if err != nil {
				return nil, err
			}
			_, err = g.Build(t.Context(), nil, false)
			return g, err
		}()
		stderr, err := io.ReadAll(reader)
		reader.Close()
		if err != nil || g == nil || buildErr == nil {
			t.Fatalf("diagnostic fixture failed: %v, %v", err, buildErr)
		}
		if diagnostics {
			if !bytes.Contains(stderr, []byte("metadata-sentinel")) || !bytes.Contains(stderr, []byte("build-sentinel")) ||
				!strings.Contains(buildErr.Error(), "error-sentinel") {
				t.Fatal("explicit diagnostics hid Jsonnet details")
			}
		} else if len(stderr) != 0 || !errors.Is(buildErr, render.ErrRenderFailed) {
			t.Fatal("default diagnostics disclosed Jsonnet details")
		}
	}
}

func TestSubscriptionOutboundsMustExist(t *testing.T) {
	for list, ok := range map[string]bool{"['main', 'direct']": true, "['direct']": true, "['main', 'missing']": false} {
		dir := t.TempDir()
		writeFixture(t, dir, DefaultEntrypoint, `{
		  schema_version: 1,
		  runtime: {subscription_outbounds: `+list+`},
		  sing_box(subscriptions):: {outbounds: [{type: 'socks', tag: 'main', server: '127.0.0.1', server_port: 1}]},
		}`)
		g := loadFixture(t, dir, "")
		if len(g.Settings.SubscriptionOutbounds) == 0 {
			t.Fatal("subscription outbounds not loaded")
		}
		if _, err := g.Build(t.Context(), nil, true); (err == nil) != ok {
			t.Fatalf("%s: build error %v", list, err)
		}
	}
}
