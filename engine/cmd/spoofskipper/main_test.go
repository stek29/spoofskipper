// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

const selectorTemplate = `{
  schema_version: 1,
  sing_box(subscriptions):: {
    outbounds: [
      {type: 'selector', tag: 'main', outbounds: ['direct'], default: 'direct'},
      {type: 'direct', tag: 'direct'},
    ] + subscriptions.outbounds,
  },
}`

func TestInvalidMetadataFailsRender(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		"spoofskipper.jsonnet": selectorTemplate + ` + {selection: {managed_selectors: ['main', 'main']}}`,
	})
	if _, err := renderConfig(t.Context(), renderFlags{configDir: dir, stateDir: t.TempDir()}); err == nil {
		t.Fatal("render accepted invalid metadata")
	}
}

func TestEmptyProvidersIgnoreUnimportedFiles(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		"spoofskipper.jsonnet":   selectorTemplate,
		"local-subs.json":        `{"outbounds":[{"type":"vless","tag":"unexpected"}],"groups":{}}`,
		"local-subs-config.json": "invalid legacy provider file",
		"local-manager.json":     "invalid legacy manager file",
	})
	config, err := renderConfig(t.Context(), renderFlags{configDir: dir, stateDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	outbounds := config["outbounds"].([]any)
	main := outbounds[0].(map[string]any)
	if len(outbounds) != 2 || main["default"] != "direct" {
		t.Fatalf("unexpected native outbounds: %v", outbounds)
	}
}

func TestCheckRequiresConfiguredProviderSnapshots(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		"spoofskipper.jsonnet": selectorTemplate + ` + {
  providers: {subscriptions: [{prefix: 'fixture', url: 'https://provider.test/sub'}]},
}`,
	})
	if err := cmdCheck([]string{"-config-dir", dir, "-state-dir", t.TempDir()}); err == nil {
		t.Fatal("check accepted a managed configuration that serve cannot activate without snapshots")
	}
}

func TestConfigOverrideUsesSelectedFilesImports(t *testing.T) {
	dir := t.TempDir()
	staging := filepath.Join(dir, "staging")
	if err := os.Mkdir(staging, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFiles(t, staging, map[string]string{
		"candidate.jsonnet": "(import 'helper.libsonnet')",
		"helper.libsonnet":  selectorTemplate,
	})
	var out bytes.Buffer
	args := []string{"-config-dir", dir, "-config", "staging/candidate.jsonnet", "-state-dir", t.TempDir()}
	if err := cmdRender(args, &out); err != nil {
		t.Fatal(err)
	}
	var native map[string]any
	if err := json.Unmarshal(out.Bytes(), &native); err != nil || len(native) != 1 || native["outbounds"] == nil {
		t.Fatalf("expected native config, got %s (%v)", out.Bytes(), err)
	}
	if err := cmdRender([]string{"-config-dir", dir}, &out); err == nil {
		t.Fatal("render accepted a missing default entrypoint")
	}
}

func TestRejectsPositionalArguments(t *testing.T) {
	for _, args := range [][]string{{"candidate", "-config-dir", "/staging"}, {"-diagnostics", "x"}} {
		if _, err := parseRenderFlags("check", args); err == nil {
			t.Errorf("%v: expected an error", args)
		}
	}
	if f, err := parseRenderFlags("check", []string{"-config-dir", "/staging"}); err != nil || f.configDir != "/staging" {
		t.Fatalf("got %v %v", f, err)
	}
}

// Relative core paths resolve against -config-dir, not the working directory.
func TestCheckResolvesRelativePathsAgainstConfigDir(t *testing.T) {
	dir := t.TempDir()
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	writeFiles(t, dir, map[string]string{
		"probe-ca.pem": string(ca),
		"spoofskipper.jsonnet": `{schema_version: 1, probes: {enabled:true,probe_ca_bundle:"probe-ca.pem"}, sing_box(subscriptions):: {
  log: {disabled: true},
  outbounds: [{type: 'direct', tag: 'direct'}],
  route: {
    rules: [{rule_set: ['local'], outbound: 'direct'}],
    rule_set: [{type: 'local', tag: 'local', format: 'source', path: 'local-rules.json'}],
  },
}}`,
		"local-rules.json": `{"version": 3, "rules": [{"ip_cidr": ["192.0.2.0/24"]}]}`,
	})
	t.Chdir(t.TempDir())
	if err := cmdCheck([]string{"-config-dir", dir, "-diagnostics"}); err != nil {
		t.Fatal(err)
	}
}

func TestRunUsesUnmanagedConfiguration(t *testing.T) {
	const configEnv = "SPOOFSKIPPER_TEST_RUN_CONFIG_DIR"
	if dir := os.Getenv(configEnv); dir != "" {
		if err := runCore([]string{"-config-dir", dir, "-config", "staged.jsonnet", "-diagnostics"}, func() {
			if err := os.WriteFile(filepath.Join(dir, "ready"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}); err != nil {
			t.Fatal(err)
		}
		return
	}

	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		"staged.jsonnet": fmt.Sprintf(`{
  schema_version:1,
  probes:{enabled:true},
  selection:{managed_selectors:['native']},
  sing_box(subscriptions):: {
    log:{disabled:true},
    inbounds:[{type:'mixed', tag:'local', listen:'127.0.0.1', listen_port:%d}],
    outbounds:[
      {type:'selector',tag:'native',outbounds:['direct'],default:'direct'},
      {type:'direct',tag:'direct'},
    ],
    route:{final:'native'},
  },
}`, port),
	})
	if err := cmdCheck([]string{"-config-dir", dir, "-config", "staged.jsonnet"}); err == nil {
		t.Fatal("managed check accepted a selector with no proxy leaves")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRunUsesUnmanagedConfiguration$")
	cmd.Env = append(os.Environ(), configEnv+"="+dir)
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	for {
		conn, err := net.DialTimeout("tcp", addr, 50*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			if _, err := os.Stat(filepath.Join(dir, "ready")); err == nil {
				break
			}
		}
		select {
		case err := <-exited:
			t.Fatalf("run exited before the native listener started: %v\n%s", err, output.Bytes())
		case <-ctx.Done():
			t.Fatalf("native listener did not start: %v\n%s", <-exited, output.Bytes())
		case <-time.After(10 * time.Millisecond):
		}
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := <-exited; err != nil {
		t.Fatalf("run failed: %v\n%s", err, output.Bytes())
	}
}
