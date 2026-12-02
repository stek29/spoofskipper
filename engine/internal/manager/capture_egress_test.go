// SPDX-License-Identifier: GPL-3.0-or-later

package manager

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/stek29/spoofskipper/engine/internal/engine"
	"github.com/stek29/spoofskipper/engine/internal/render"
	"github.com/stek29/spoofskipper/engine/internal/settings"
)

func TestCaptureEgressOwnershipBeforeRecovery(t *testing.T) {
	tree, err := render.Decode([]byte(`{
  "capture":{"kernel":{"ingress_interfaces":["test-lan"],"output":true,"mark":16,"mask":16,"bypass_mark":32,"table":181,"priority":1200},"rules":[{"rule_set":"known","outbound":"direct"}]},
  "inbounds":[{"type":"tun","tag":"tun","interface_name":"ss-tun","stack":"system","dns_mode":"disabled"}],
  "outbounds":[{"type":"direct","tag":"direct"}],
  "route":{"auto_detect_interface":false,"rule_set":[{"type":"inline","tag":"known","rules":[{"ip_cidr":"192.0.2.0/24"}]}],"rules":[]}
 }`))
	if err != nil {
		t.Fatal(err)
	}
	if err := render.ApplyCapture(tree); err != nil {
		t.Fatal(err)
	}
	policy := settings.EgressPolicy{Mode: "system", BypassMark: 32, DNSServer: netip.MustParseAddrPort("192.0.2.53:53")}
	if err := runtimeConfig(tree, policy); err != nil {
		t.Fatal(err)
	}
	ctx := engine.RuntimeContext(t.Context(), true)
	core, err := engine.PrepareConfig(ctx, tree)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		policy settings.EgressPolicy
		valid  bool
	}{
		{"matching", policy, true},
		{"missing", settings.EgressPolicy{}, false},
		{"different_mark", settings.EgressPolicy{Mode: "system", BypassMark: 64, DNSServer: policy.DNSServer}, false},
		{"unmarked", settings.EgressPolicy{Mode: "system", DNSServer: policy.DNSServer}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validatePreparedEgress(core, tc.policy); (err == nil) != tc.valid {
				t.Fatalf("ownership validation: %v", err)
			}
			factory := coreFactory{ctx: ctx, egress: tc.policy}
			_, err := factory.PrepareSaved(core.Export())
			if tc.valid && err != nil {
				t.Fatal(err)
			}
			if !tc.valid && !errors.Is(err, errSavedEgress) {
				t.Fatalf("incompatible saved core was accepted: %v", err)
			}
		})
	}
	// A saved plan can disagree even when the reserved outbound and route mark
	// match current metadata. Recovery must inspect the plan itself before Start.
	tree["capture"].(map[string]any)["kernel"].(map[string]any)["bypass_mark"] = 64
	changed, err := engine.PrepareConfig(ctx, tree)
	if err != nil {
		t.Fatal(err)
	}
	_, err = (coreFactory{ctx: ctx, egress: policy}).PrepareSaved(changed.Export())
	if !errors.Is(err, errSavedEgress) {
		t.Fatalf("saved plan ownership mismatch: %v", err)
	}
}
