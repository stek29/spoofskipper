// SPDX-License-Identifier: GPL-3.0-or-later

package links

import (
	"errors"
	"strings"
	"testing"
)

func TestValidateOutboundRuntimeSchema(t *testing.T) {
	for _, outbound := range []map[string]any{
		{"type": "vless", "server": "proxy.test", "server_port": 443, "transport": map[string]any{"type": "bogus"}},
		{"type": "vless", "transport": map[string]any{"type": "grpc", "path": "/private"}},
		{"type": "unknown-private-type"},
		{"type": "shadowsocksr"},
		{"type": "wireguard"},
		{"type": "http", "server_port": "private-value"},
	} {
		err := ValidateOutbound(outbound)
		if err == nil || strings.Contains(err.Error(), "private") || strings.Contains(err.Error(), "proxy.test") {
			t.Errorf("want redacted validation failure, got %v", err)
		}
	}
	if err := ValidateOutbound(map[string]any{"type": "http", "server": "proxy.test", "server_port": 443, "detour": "configured-elsewhere"}); err != nil {
		t.Fatal(err)
	}
}

func TestParseLinkRuntimeCapabilities(t *testing.T) {
	for _, tc := range []struct {
		link string
		kind string
	}{
		{"naive+https://user:password@proxy.test:443", "naive"},
		{"hysteria2://password@proxy.test:443", "hysteria2"},
	} {
		outbound, warnings, err := ParseLinkWithWarnings(tc.link)
		if unsupportedOutboundTypes[tc.kind] {
			if !errors.Is(err, ErrUnsupportedOutbound) || outbound != nil || warnings != 0 {
				t.Fatalf("uncompiled %s accepted: warnings=%d err=%v", tc.kind, warnings, err)
			}
		} else if err != nil {
			t.Fatalf("compiled %s rejected: %v", tc.kind, err)
		}
	}
	err := ValidateOutbound(map[string]any{"type": "vless", "transport": map[string]any{"type": "quic"}})
	if quicIncluded && err != nil || !quicIncluded && !errors.Is(err, ErrUnsupportedOutbound) {
		t.Fatalf("QUIC transport support does not match build: %v", err)
	}
}
