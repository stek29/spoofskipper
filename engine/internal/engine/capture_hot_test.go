// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"slices"
	"testing"

	"github.com/stek29/spoofskipper/engine/internal/render"
)

func TestHotUpdateWithPortScopedCapture(t *testing.T) {
	captureConfig := func() HotConfig {
		config, err := render.Decode([]byte(`{
		  "inbounds": [{"type":"tun","tag":"tun"}],
		  "outbounds": [
		    {"type":"selector","tag":"fast","outbounds":["node"]},
		    {"type":"trojan","tag":"node","server":"192.0.2.1","server_port":443,"password":"fixture"}
		  ],
		  "route": {"rule_set":[{"type":"inline","tag":"sites","rules":[{"ip_cidr":["198.51.100.0/24"]}]}]},
		  "capture": {"rules":[{"rule_set":"sites","outbound":"fast","match":[{"network":"tcp","port":[80,443]}]}]}
		}`))
		if err != nil {
			t.Fatal(err)
		}
		if err := render.ApplyCapture(config); err != nil {
			t.Fatal(err)
		}
		return HotConfig{Config: config, ManagedSelectors: []string{"fast"}, SubscriptionTags: map[string]bool{"node": true}}
	}
	old, next := captureConfig(), captureConfig()
	hotEntry(next, 1)["server"] = "192.0.2.2"
	delta, ok := ClassifyHotUpdate(old, next)
	if !ok || !slices.Equal(delta.Put, []string{"node"}) || !slices.Equal(delta.Members["fast"], []string{"node"}) {
		t.Fatal("an unchanged port-scoped capture must allow the managed proxy replacement")
	}
}
