// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"

	"github.com/stek29/spoofskipper/engine/internal/config"
	"github.com/stek29/spoofskipper/engine/internal/engine"
)

func TestKernelCaptureCheckRenderAndRecoveryInputs(t *testing.T) {
	dir := t.TempDir()
	const site = `{schema_version:1,runtime:{egress:{mode:'system',dns_server:'192.0.2.53:53'}},sing_box(subs):: {
 kernel_capture:{inbound:'tun',ingress_interfaces:['lan-test'],mark:16,mask:16,table:181,priority:1200},
 inbounds:[{type:'tun',tag:'tun',interface_name:'ss-tun',address:['172.31.0.1/30'],stack:'system',dns_mode:'disabled'}],
 outbounds:[{type:'direct',tag:'direct'}],
 route:{auto_detect_interface:false,rules:[{inbound:'tun',outbound:'direct',kernel_capture:true,rule_set:'list'}],rule_set:[{type:'local',tag:'list',path:'members.json'}]}
 }}`
	writeFiles(t, dir, map[string]string{"spoofskipper.jsonnet": site, "members.json": `{"version":4,"rules":[{"ip_cidr":"192.0.2.0/24"}]}`})
	t.Chdir(t.TempDir())
	args := []string{"-config-dir", dir, "-state-dir", t.TempDir(), "-diagnostics"}
	if err := cmdCheck(args); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := cmdRender(args, &out); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out.Bytes(), []byte("kernel_capture")) || !bytes.Contains(out.Bytes(), []byte("192.0.2.0/24")) {
		t.Fatal("render did not produce native-only inline rules")
	}
	if err := cmdRun(args); !errors.Is(err, engine.ErrCaptureUnavailable) {
		t.Fatalf("unmanaged run: %v", err)
	}
	gen, err := config.Load(t.Context(), dir, "", true)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := gen.Build(t.Context(), nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if err = gen.Verify(); err != nil {
		t.Fatal(err)
	}
	writeFiles(t, dir, map[string]string{"members.json": `{"version":4,"rules":[{"domain":"example.test"}]}`})
	if !errors.Is(gen.Verify(), config.ErrInputsChanged) {
		t.Fatal("changed source accepted")
	}
	ctx := engine.RuntimeContext(t.Context(), true)
	prepared, err := engine.PrepareConfig(ctx, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	p := prepared.CapturePlan()
	if len(p.Sources) != 1 || filepath.Join(dir, p.Sources[0].Path) != filepath.Join(dir, "members.json") {
		t.Fatal("missing source identity")
	}
	if _, err := engine.StartPrepared(ctx, prepared); !errors.Is(err, engine.ErrCaptureUnavailable) {
		t.Fatal(err)
	}
	if _, err := engine.StartBootstrap(ctx, ctx, prepared, nil); !errors.Is(err, engine.ErrCaptureUnavailable) {
		t.Fatal(err)
	}
	if err := cmdCheck(args); err == nil {
		t.Fatal("check accepted unprojectable set")
	}
}
