// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/option"
	"github.com/stek29/spoofskipper/engine/internal/policy"
	"github.com/stek29/spoofskipper/engine/internal/render"
)

func TestPreparedConfigPreservesIdentityAndOwnsOptions(t *testing.T) {
	ctx := BaseContext(context.Background())
	cfg := preparedFixture(t, ctx, []byte(`{"outbounds":[{"type":"selector","tag":"group","outbounds":["proxy"]},{"type":"trojan","tag":"proxy","server":"proxy.invalid","server_port":443,"password":"synthetic","tls":{"enabled":true,"alpn":["h2"]}}]}`))
	raw := cfg.Export()
	decoded, err := render.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	graph, err := render.NewGraph(decoded)
	if err != nil {
		t.Fatal(err)
	}
	key, err := policy.SampleKey(graph.Entries["proxy"])
	if err != nil || cfg.Definition("proxy").Key != key {
		t.Fatal("prepared identity differs from durable native JSON")
	}

	first := cfg.Options()
	first.Outbounds[0].Options.(*option.SelectorOutboundOptions).Outbounds[0] = "changed"
	first.Outbounds[1].Options.(*option.TrojanOutboundOptions).TLS.ALPN[0] = "changed"
	raw[0] = '!'
	second := cfg.Options()
	if second.Outbounds[0].Options.(*option.SelectorOutboundOptions).Outbounds[0] != "proxy" ||
		second.Outbounds[1].Options.(*option.TrojanOutboundOptions).TLS.ALPN[0] != "h2" ||
		bytes.Equal(raw, cfg.Export()) {
		t.Fatal("mutable options or durable JSON escaped the prepared configuration")
	}
	update, _, err := cfg.hotDefinitions(HotDelta{Put: []string{"proxy"}})
	if err != nil {
		t.Fatal(err)
	}
	update.Put[0].Options.(*option.TrojanOutboundOptions).TLS.ALPN[0] = "stage"
	if got := cfg.Options().Outbounds[1].Options.(*option.TrojanOutboundOptions).TLS.ALPN[0]; got != "h2" {
		t.Fatal("staged outbound aliases prepared options")
	}
}

func TestPreparedConfigOwnsDNSPredefinedMap(t *testing.T) {
	cfg := preparedFixture(t, BaseContext(context.Background()), []byte(`{"dns":{"servers":[{"type":"hosts","tag":"static","predefined":{"one.invalid":"192.0.2.1"}}]}}`))
	first := cfg.Options().DNS.Servers[0].Options.(*option.HostsDNSServerOptions).Predefined
	ips, _ := first.Get("one.invalid")
	ips[0] = netip.MustParseAddr("192.0.2.2")
	first.Remove("one.invalid")
	second := cfg.Options().DNS.Servers[0].Options.(*option.HostsDNSServerOptions).Predefined
	ips, ok := second.Get("one.invalid")
	if !ok || len(ips) != 1 || ips[0].String() != "192.0.2.1" {
		t.Fatal("DNS predefined map or its entries alias prepared options")
	}
}

func BenchmarkPreparedConfig(b *testing.B) {
	ctx := BaseContext(context.Background())
	var entries []string
	for i := range 150 {
		entries = append(entries, fmt.Sprintf(`{"type":"trojan","tag":"proxy-%d","server":"proxy.invalid","server_port":443,"password":"synthetic","tls":{"enabled":true,"alpn":["h2"]}}`, i))
	}
	native, err := render.Decode([]byte(`{"outbounds":[` + strings.Join(entries, ",") + `]}`))
	if err != nil {
		b.Fatal(err)
	}
	cfg, err := PrepareConfig(ctx, native)
	if err != nil {
		b.Fatal(err)
	}
	raw := cfg.Export()
	b.Run("prepare", func(b *testing.B) {
		for b.Loop() {
			if _, err := PrepareConfig(ctx, native); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("options", func(b *testing.B) {
		for b.Loop() {
			cfg.Options()
		}
	})
	b.Run("parse", func(b *testing.B) {
		for b.Loop() {
			if _, err := Parse(ctx, raw); err != nil {
				b.Fatal(err)
			}
		}
	})
}
