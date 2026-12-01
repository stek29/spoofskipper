// SPDX-License-Identifier: GPL-3.0-or-later

package manager

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stek29/spoofskipper/engine/internal/engine"
	"github.com/stek29/spoofskipper/engine/internal/render"
	"github.com/stek29/spoofskipper/engine/internal/settings"
)

func TestTunUsesSupportedSystemOptions(t *testing.T) {
	config, err := render.Decode([]byte(`{"inbounds":[{"type":"tun","tag":"tun","address":["10.8.0.1/30"],"stack":"mixed","gso":true}],"outbounds":[{"type":"direct","tag":"direct"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := runtimeConfig(config, settings.EgressPolicy{}); err != nil {
		t.Fatal(err)
	}
	inbound := config["inbounds"].([]any)[0].(map[string]any)
	if _, exists := inbound["gso"]; exists || inbound["stack"] != "system" {
		t.Fatal("unsupported tun options")
	}
	raw, _ := json.Marshal(config)
	ctx := engine.RuntimeContext(context.Background(), false)
	opts, err := engine.Parse(ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Check(ctx, opts); err != nil {
		t.Fatal(err)
	}
}
