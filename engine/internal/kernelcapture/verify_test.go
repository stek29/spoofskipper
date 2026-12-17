// SPDX-License-Identifier: GPL-3.0-or-later

package kernelcapture

import (
	"slices"
	"testing"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/capture"
	"github.com/stek29/spoofskipper/engine/internal/kernelcapture/nfnl"
)

func liveInventory(t *testing.T, p *program, ingress ...string) *nfnl.Inventory {
	t.Helper()
	inv := &nfnl.Inventory{
		Table:   nfnl.Table{Name: p.table, Comment: "ss-owner-" + p.token},
		Objects: []nfnl.Object{{Name: "captured", Type: 1, Packets: 7}},
		Chains: []nfnl.Chain{{Name: "classify"}, {Name: "owner_" + p.token},
			{Name: "ingress", Type: "filter", Hooked: true, Hook: 0, Prio: -99, Policy: 1}},
		Sets: []nfnl.SetInfo{
			{Name: "lease", KeyType: nfnl.TypeNFProto, KeyLn: 1, Flags: 0x10, TimeoutMs: 60000,
				Elems: []nfnl.ElemInfo{{Key: []byte{2}, Expires: 59000}, {Key: []byte{10}, Expires: 58000}}},
			{Name: "ingress", KeyType: nfnl.TypeIFName, KeyLn: 16},
		},
	}
	for _, n := range ingress {
		inv.Sets[1].Elems = append(inv.Sets[1].Elems, nfnl.ElemInfo{Key: ifnameKey(n)})
	}
	for _, r := range p.compiled {
		inv.Rules = append(inv.Rules, nfnl.Rule{Chain: "classify", Comment: r.label, Exprs: r.exprs})
	}
	h := p.hooks["ingress"]
	inv.Rules = append(inv.Rules, nfnl.Rule{Chain: "ingress", Comment: h.label, Exprs: h.exprs})
	return inv
}

func TestIngressSetOrderInVerification(t *testing.T) {
	plan := &capture.Plan{Host: capture.Host{IngressInterfaces: []string{"br-lan", "wghome"}, Mark: 1, Mask: 1}, Rules: []capture.Rule{
		{Destination: prefixes("192.0.2.0/24"), Match: []capture.Match{{}}},
		{Destination: prefixes("198.51.100.0/24"), Match: []capture.Match{{Network: "udp"}}},
	}}
	p, _, err := build(plan, "capture", "test")
	if err != nil {
		t.Fatal(err)
	}
	base := liveInventory(t, p, "br-lan", "wghome")
	if err := p.verify(base, true); err != nil {
		t.Fatal(err)
	}
	want := inventoryDigest(base)
	for _, tc := range []struct {
		name  string
		edit  func(*nfnl.Inventory)
		equal bool
	}{
		{"reordered interface set", func(i *nfnl.Inventory) { slices.Reverse(i.Sets[1].Elems) }, true},
		{"different member", func(i *nfnl.Inventory) { i.Sets[1].Elems[1] = nfnl.ElemInfo{Key: ifnameKey("guest")} }, false},
		{"missing member", func(i *nfnl.Inventory) { i.Sets[1].Elems = i.Sets[1].Elems[:1] }, false},
		{"reordered rules", func(i *nfnl.Inventory) { i.Rules[0], i.Rules[1] = i.Rules[1], i.Rules[0] }, false},
		{"reordered statements", func(i *nfnl.Inventory) {
			e := slices.Clone(i.Rules[0].Exprs)
			e[0], e[1] = e[1], e[0]
			i.Rules[0].Exprs = e
		}, false},
		{"counter and lease noise", func(i *nfnl.Inventory) { i.Objects[0].Packets = 99; i.Sets[0].Elems[0].Expires = 1 }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inv := liveInventory(t, p, "br-lan", "wghome")
			tc.edit(inv)
			if err := p.verify(inv, true); (err == nil) != tc.equal {
				t.Fatalf("verification: %v, want ok %v", err, tc.equal)
			}
			if (inventoryDigest(inv) == want) != tc.equal {
				t.Fatalf("digest equality, want %v", tc.equal)
			}
		})
	}
}

func TestFlowSetVerification(t *testing.T) {
	plan := &capture.Plan{Host: capture.Host{IngressInterfaces: []string{"lan"}, Mark: 1, Mask: 1}, Rules: []capture.Rule{{
		Destination: prefixes("192.0.2.0/24"),
		Match: []capture.Match{{Network: "udp", Ports: []capture.PortRange{{First: 3478, Last: 3478}}, NFTExtra: &capture.NFTExtra{
			FlowTimeout: 90 * time.Second, Payload: []capture.PayloadCheck{{Offset: 4, Bytes: []byte{0x21, 0x12, 0xa4, 0x42}}},
		}}},
	}}}
	p, _, err := build(plan, "test", "token")
	if err != nil {
		t.Fatal(err)
	}
	inv := liveInventory(t, p, "lan")
	if p.verify(inv, true) == nil {
		t.Fatal("missing flow set accepted")
	}
	inv.Sets = append(inv.Sets, nfnl.SetInfo{Name: "flows0", KeyType: 7<<12 | 7<<6 | 13, KeyLn: 12, Size: 128, Flags: nfnl.SetEval | setTimeout, TimeoutMs: 90000})
	if err := p.verify(inv, true); err != nil {
		t.Fatal(err)
	}
	digest := inventoryDigest(inv)
	flow := &inv.Sets[len(inv.Sets)-1]
	flow.Elems = []nfnl.ElemInfo{{Key: make([]byte, 12)}}
	if digest != inventoryDigest(inv) {
		t.Fatal("learned flow changed policy digest")
	}
	flow.Size++
	if digest == inventoryDigest(inv) || p.verify(inv, true) == nil {
		t.Fatal("flow set capacity drift undetected")
	}
	flow.Size--
	flow.TimeoutMs++
	if digest == inventoryDigest(inv) || p.verify(inv, true) == nil {
		t.Fatal("flow lifetime drift undetected")
	}
}
