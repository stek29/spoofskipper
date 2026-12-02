// SPDX-License-Identifier: GPL-3.0-or-later

package kernelcapture

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/stek29/spoofskipper/engine/internal/capture"
	"github.com/stek29/spoofskipper/engine/internal/kernelcapture/nfnl"
)

func prefixes(values ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, v := range values {
		out = append(out, netip.MustParsePrefix(v))
	}
	return out
}

func TestProgramOrderAndSharing(t *testing.T) {
	dst := prefixes("192.0.2.0/24", "198.51.100.0/24", "2001:db8::/32")
	plan := &capture.Plan{
		Interface: "tun0",
		Host:      capture.Host{IngressInterfaces: []string{"br-lan", "wg0"}, Mark: 16, Mask: 16, Table: 180, Priority: 1200},
		Rules: []capture.Rule{
			{Destination: dst, ExcludeSource: prefixes("10.0.0.9/32"), Match: []capture.Match{
				{Network: "tcp", Ports: []capture.PortRange{{First: 80, Last: 80}, {First: 443, Last: 443}}},
				{Network: "udp", Ports: []capture.PortRange{{First: 443, Last: 443}}},
			}},
			{Destination: dst, ExcludeSource: prefixes("10.0.0.9/32", "2001:db8:1::9/128"), Match: []capture.Match{{Network: "tcp"}}},
			{Destination: prefixes("203.0.113.0/24"), Match: []capture.Match{{}}},
		},
	}
	p, hook, err := build(plan, "t", "tok")
	if err != nil {
		t.Fatal(err)
	}
	p.flush()
	if !slices.Equal(p.hookText[:1], []string{"iifname @ingress meta nfproto @lease jump classify"}) {
		t.Fatalf("hook: %v", p.hookText)
	}
	sets := 0
	for _, o := range hook {
		if o.Type == nfnl.NewSet && o.Object == "ingress" {
			sets++
		}
	}
	if sets != 1 {
		t.Fatal("ingress interface set missing from the hook transaction")
	}
	// Destination and port sets are declared once and shared by every rule.
	if len(p.expected) != 2 {
		t.Fatalf("expected one shared destination set and one port set, got %d", len(p.expected))
	}
	const steer = "counter name captured meta mark set meta mark & 0xffffffef | 0x10 return"
	want := []string{
		// Exclusions first, in rule order and per family.
		"ip daddr @s1 ip saddr 10.0.0.9/32 counter return",
		"ip daddr @s1 ip saddr 10.0.0.9/32 counter return",
		"ip6 daddr 2001:db8::/32 ip6 saddr 2001:db8:1::9/128 counter return",
		// Then every capture rule, one rule per family and transport alternative.
		"ip daddr @s1 meta l4proto tcp tcp dport @s2 " + steer,
		"ip daddr @s1 meta l4proto udp udp dport 443 " + steer,
		"ip6 daddr 2001:db8::/32 meta l4proto tcp tcp dport @s2 " + steer,
		"ip6 daddr 2001:db8::/32 meta l4proto udp udp dport 443 " + steer,
		"ip daddr @s1 meta l4proto tcp " + steer,
		"ip6 daddr 2001:db8::/32 meta l4proto tcp " + steer,
		"ip daddr 203.0.113.0/24 " + steer,
	}
	if !slices.Equal(p.ruleText, want) {
		t.Fatalf("rules:\n%s\nwant:\n%s", strings.Join(p.ruleText, "\n"), strings.Join(want, "\n"))
	}
	for _, ops := range p.batches {
		if batchBytes(ops) > batchSize {
			t.Fatal("batch exceeds budget")
		}
	}
}

func TestProgramRejectsInvalidMatch(t *testing.T) {
	plan := &capture.Plan{Host: capture.Host{IngressInterfaces: []string{"lan"}, Mark: 1, Mask: 1}, Rules: []capture.Rule{
		{Destination: prefixes("192.0.2.0/24"), Match: []capture.Match{{Ports: []capture.PortRange{{First: 1, Last: 1}}}}},
	}}
	if _, _, err := build(plan, "t", "tok"); err == nil {
		t.Fatal("port without transport accepted")
	}
	plan.Rules[0].Match = []capture.Match{{Network: "icmp"}}
	if _, _, err := build(plan, "t", "tok"); err == nil {
		t.Fatal("unknown transport accepted")
	}
}

func TestIntervalElementsRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		kind   string
		values []string
	}{
		{kindV4, []string{"10.0.0.0/8", "11.0.0.0/8", "192.0.2.5/32", "255.255.255.0/24"}},
		{kindV6, []string{"2001:db8::/32", "fe80::/10"}},
		{kindPort, []string{"80", "443", "1000-2000", "65000-65535"}},
	} {
		set, err := intervals(tc.values, tc.kind)
		if err != nil {
			t.Fatal(err)
		}
		var observed []nfnl.ElemInfo
		for _, e := range setElements(set, tc.kind) {
			observed = append(observed, nfnl.ElemInfo{Key: e.Key, End: e.End})
		}
		slices.Reverse(observed)
		got, err := observedRanges(observed)
		if err != nil || !got.Equal(set) {
			t.Fatalf("%s: %v\n%v\n%v", tc.kind, err, got, set)
		}
	}
}
