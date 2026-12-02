// SPDX-License-Identifier: GPL-3.0-or-later

package kernelcapture

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/stek29/spoofskipper/engine/internal/capture"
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
	p, hooks, err := build(plan, "t", "tok")
	if err != nil {
		t.Fatal(err)
	}
	p.flush()
	script := strings.Join(p.batches, "")
	if !strings.Contains(hooks, "iifname { \"br-lan\", \"wg0\" } meta nfproto @lease jump classify") {
		t.Fatalf("hook: %s", hooks)
	}
	var rules []string
	for _, line := range strings.Split(script, "\n") {
		if strings.HasPrefix(line, "add rule inet t classify ") {
			rules = append(rules, strings.SplitN(strings.TrimPrefix(line, "add rule inet t classify "), " comment ", 2)[0])
		}
	}
	// Destination and port sets are declared once and shared by every rule.
	if n := strings.Count(script, "add set "); n != 2 {
		t.Fatalf("expected one shared destination set and one port set, got %d:\n%s", n, script)
	}
	const steer = "counter name captured meta mark set meta mark & 0xffffffef | 0x10 return"
	want := []string{
		// Exclusions first, in rule order and per family.
		"ip daddr @s1 ip saddr 10.0.0.9/32 counter return",
		"ip daddr @s1 ip saddr 10.0.0.9/32 counter return",
		"ip6 daddr 2001:db8::/32 ip6 saddr 2001:db8:1::9/128 counter return",
		// Then every capture rule, one nft rule per family and transport alternative.
		"ip daddr @s1 meta l4proto tcp tcp dport @s2 " + steer,
		"ip daddr @s1 meta l4proto udp udp dport 443 " + steer,
		"ip6 daddr 2001:db8::/32 meta l4proto tcp tcp dport @s2 " + steer,
		"ip6 daddr 2001:db8::/32 meta l4proto udp udp dport 443 " + steer,
		"ip daddr @s1 meta l4proto tcp " + steer,
		"ip6 daddr 2001:db8::/32 meta l4proto tcp " + steer,
		"ip daddr 203.0.113.0/24 " + steer,
	}
	if !slices.Equal(rules, want) {
		t.Fatalf("rules:\n%s\nwant:\n%s", strings.Join(rules, "\n"), strings.Join(want, "\n"))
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
