// SPDX-License-Identifier: GPL-3.0-or-later

package capture

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestNFTExtra(t *testing.T) {
	const input = `[{"rule_set":"web","outbound":"proxy","match":[{"network":"udp","port":3478,"nft_extra":{"payload":[{"offset":4,"hex":"2112a442"}],"flow_timeout":"90s"}}]}]`
	cfg := fixture(t, withKernel(input))
	spec, err := Parse(cfg["capture"])
	if err != nil {
		t.Fatal(err)
	}
	routes, _ := json.Marshal(spec.RouteRules())
	if strings.Contains(string(routes), "nft_extra") || !strings.Contains(string(routes), `"port":[3478]`) || !strings.Contains(string(routes), `"network":"udp"`) {
		t.Fatalf("unexpected TUN route %s", routes)
	}
	_, native, plan, err := Compile(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := native["capture"]; ok {
		t.Fatal("capture leaked to core")
	}
	extra := plan.Rules[0].Match[0].NFTExtra
	if extra == nil || extra.FlowTimeout != 90*time.Second || extra.Payload[0].Offset != 4 || string(extra.Payload[0].Bytes) != "\x21\x12\xa4\x42" {
		t.Fatal("missing payload or timeout")
	}
	changed := fixture(t, withKernel(strings.Replace(input, "2112a442", "2112a443", 1)))
	_, _, other, err := Compile(changed, nil)
	if err != nil || other.Digest == plan.Digest {
		t.Fatalf("changed fingerprint must change plan digest: %v", err)
	}
	if _, err := Parse(fixture(t, `{"rules":`+input+`}`)["capture"]); err == nil {
		t.Fatal("accepted kernel-only match without kernel")
	}
	for _, pair := range [][2]string{
		{"udp", "tcp"},
		{"3478", "[3478,3479]"},
		{"90s", "0s"},
		{"90s", "2h"},
		{"90s", "0.1s"},
		{"2112a442", "zz"},
		{"2112a442", "a"},
		{`"offset":4`, `"offset":248`},
		{`"hex"`, `"typo"`},
		{`"payload"`, `"bogus"`},
		{`[{"offset":4,"hex":"2112a442"}]`, `[]`},
	} {
		invalid := fixture(t, withKernel(strings.Replace(input, pair[0], pair[1], 1)))
		if _, err := Parse(invalid["capture"]); err == nil {
			t.Errorf("accepted %v", pair)
		}
	}
}
