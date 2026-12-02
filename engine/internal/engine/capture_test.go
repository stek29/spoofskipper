// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
	"github.com/stek29/spoofskipper/engine/internal/render"
)

func TestCaptureScopesSurviveRuleSetMatching(t *testing.T) {
	config, err := render.Decode([]byte(`{
      "inbounds": [{"type":"tun","tag":"tun"}],
      "outbounds": [{"type":"direct","tag":"direct"}],
      "capture": {"rules":[{"rule_set":"fixture","outbound":"direct","match":[{"network":"tcp","port":[443]}]}]},
      "route": {
        "rule_set": [{"type":"inline","tag":"fixture","rules":[{"ip_cidr":["198.51.100.0/24"],"port":[80,443]}]}],
        "rules": [{"inbound":"tun","outbound":"direct"}]
      }
    }`))
	if err != nil {
		t.Fatal(err)
	}
	if err := render.ApplyCapture(config); err != nil {
		t.Fatal(err)
	}
	// Exercise actual compiled matchers without opening a TUN device or sockets.
	delete(config, "inbounds")
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	ctx := RuntimeContext(context.Background(), false)
	opts, err := Parse(ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	i, err := Start(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer i.Close()
	rules := service.FromContext[adapter.Router](i.Context()).Rules()
	if len(rules) != 2 {
		t.Fatalf("got %d rules", len(rules))
	}
	for _, tc := range []struct {
		inbound, network, destination string
		want                          bool
	}{
		{"tun", "tcp", "198.51.100.2:443", true},
		{"tun", "tcp", "198.51.100.2:80", false},
		{"tun", "udp", "198.51.100.2:443", false},
		{"other", "tcp", "198.51.100.2:443", false},
		{"tun", "tcp", "203.0.113.2:443", false},
	} {
		metadata := adapter.InboundContext{Inbound: tc.inbound, Network: tc.network, Destination: M.ParseSocksaddr(tc.destination)}
		if got := rules[0].Match(&metadata); got != tc.want {
			t.Errorf("scope %s %s %s: got %v", tc.inbound, tc.network, tc.destination, got)
		}
	}
}
