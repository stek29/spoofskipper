// SPDX-License-Identifier: GPL-3.0-or-later

package kernelcapture

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"
	"strings"

	"github.com/stek29/spoofskipper/engine/internal/kernelcapture/nfnl"
)

const (
	leaseMs      = 60000
	setIntervals = 4
	setTimeout   = 0x10
	chainAccept  = 1
)

func exprBytes(exprs []nfnl.Expr) []byte {
	var b []byte
	for _, e := range exprs {
		m := e.Marshal()
		b = binary.BigEndian.AppendUint32(b, uint32(len(m)))
		b = append(b, m...)
	}
	return b
}

func sameRule(r nfnl.Rule, want rule) bool {
	return r.Comment == want.label && len(r.Exprs) > 0 && bytes.Equal(exprBytes(r.Exprs), exprBytes(want.exprs))
}

func ifnames(elems []nfnl.ElemInfo) []string {
	var out []string
	for _, e := range elems {
		out = append(out, strings.TrimRight(string(e.Key), "\x00"))
	}
	slices.Sort(out)
	return out
}

func isHookChain(p *program, name string, live bool) bool {
	return live && (name == "ingress" || name == "output" && p.output)
}

// verify validates one observed generation against the program. The kernel
// stores the submitted expressions verbatim, so rules are compared by their
// canonical expression bytes, element sets as interval unions. Interface
// names compare order-independently.
func (p *program) verify(inv *nfnl.Inventory, live bool) error {
	t := inv.Table
	if t.Name != p.table || t.Comment != "ss-owner-"+p.token || t.Flags != 0 {
		return errors.New("incomplete staged classifier")
	}
	if len(inv.Objects) != 1 || inv.Objects[0].Name != "captured" || inv.Objects[0].Type != 1 {
		return errors.New("unexpected staged counter")
	}
	var chains []string
	for _, c := range inv.Chains {
		if isHookChain(p, c.Name, live) {
			hook, kind := uint32(0), "filter"
			if c.Name == "output" {
				hook, kind = 3, "route"
			}
			if !c.Hooked || c.Hook != hook || c.Type != kind || c.Prio != hookPrio || c.Policy != chainAccept {
				return errors.New("incorrect live capture hook")
			}
		} else if c.Hooked || c.Type != "" {
			return errors.New("staged chain already hooked")
		}
		chains = append(chains, c.Name)
	}
	expectedChains := []string{"classify", "owner_" + p.token}
	if live {
		expectedChains = append(expectedChains, "ingress")
		if p.output {
			expectedChains = append(expectedChains, "output")
		}
	}
	slices.Sort(chains)
	slices.Sort(expectedChains)
	if !slices.Equal(chains, expectedChains) {
		return errors.New("incomplete staged classifier")
	}

	seen, lease, ingress := 0, false, false
	flows := 0
	for _, s := range inv.Sets {
		switch {
		case s.Flags&nfnl.SetEval != 0:
			want, ok := p.flows[s.Name]
			if !ok || s.Flags != nfnl.SetEval|setTimeout || s.KeyType != want.KeyType || s.KeyLn != want.KeyLen || s.Size != want.DynamicSize || s.TimeoutMs != want.TimeoutMs {
				return errors.New("incorrect dynamic capture set")
			}
			flows++
		case live && s.Name == "lease":
			if lease || s.KeyType != nfnl.TypeNFProto || s.KeyLn != 1 || s.Flags != setTimeout || s.TimeoutMs != leaseMs || len(s.Elems) != 2 {
				return errors.New("invalid live capture lease")
			}
			var families []byte
			for _, e := range s.Elems {
				if e.End || len(e.Key) != 1 || e.Expires > leaseMs || e.HasTimeout && e.Timeout != leaseMs {
					return errors.New("incorrect live capture lease duration")
				}
				families = append(families, e.Key[0])
			}
			slices.Sort(families)
			if !slices.Equal(families, []byte{2, 10}) {
				return errors.New("incomplete live capture lease")
			}
			lease = true
		case live && s.Name == "ingress":
			if ingress || s.KeyType != nfnl.TypeIFName || s.KeyLn != 16 || s.Flags != 0 {
				return errors.New("invalid live ingress set")
			}
			want := slices.Clone(p.ingress)
			slices.Sort(want)
			if !slices.Equal(ifnames(s.Elems), want) {
				return errors.New("incorrect live ingress interfaces")
			}
			ingress = true
		default:
			want, ok := p.expected[s.Name]
			if !ok || s.KeyLn != keyLen(want.kind) || s.Flags != setIntervals || s.TimeoutMs != 0 {
				return errors.New("unexpected staged nft set")
			}
			a, err := intervals(want.values, want.kind)
			if err != nil {
				return err
			}
			b, err := observedRanges(slices.Clone(s.Elems))
			if err != nil {
				return err
			}
			if !a.Equal(b) {
				return errors.New("incomplete staged nft membership")
			}
			seen++
		}
	}
	if live && (!lease || !ingress) {
		return errors.New("live capture hooks incomplete")
	}
	if seen != len(p.expected) || flows != len(p.flows) {
		return errors.New("staged nft set missing")
	}

	var classify []nfnl.Rule
	hooks := map[string]int{}
	for _, r := range inv.Rules {
		switch {
		case r.Chain == "classify":
			classify = append(classify, r)
		case isHookChain(p, r.Chain, live):
			hooks[r.Chain]++
			if hooks[r.Chain] > 1 || !sameRule(r, p.hooks[r.Chain]) {
				return errors.New("incorrect live capture hook rule")
			}
		default:
			return errors.New("unexpected staged classifier rule")
		}
	}
	if live && (hooks["ingress"] != 1 || p.output && hooks["output"] != 1) {
		return errors.New("live capture hooks incomplete")
	}
	if len(classify) != len(p.compiled) {
		return errors.New("incomplete staged classifier")
	}
	for i, r := range classify {
		if !sameRule(r, p.compiled[i]) {
			return errors.New("staged classifier rule differs from program")
		}
	}
	return nil
}

func counterPackets(inv *nfnl.Inventory) (uint64, bool) {
	for _, o := range inv.Objects {
		if o.Name == "captured" {
			return o.Packets, true
		}
	}
	return 0, false
}

func hashField(h interface{ Write([]byte) (int, error) }, b []byte) {
	h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(b))))
	h.Write(b)
}

// inventoryDigest summarizes everything but runtime counters, element
// lifetimes and kernel handles, so it changes only when the ruleset does.
// Interval sets hash as merged ranges and interface sets sorted, making the
// digest independent of kernel dump order.
func inventoryDigest(inv *nfnl.Inventory) [32]byte {
	h := sha256.New()
	str := func(s string) { hashField(h, []byte(s)) }
	t := inv.Table
	str(t.Name)
	str(t.Comment)
	hashField(h, binary.BigEndian.AppendUint32(nil, t.Flags))
	chains := slices.Clone(inv.Chains)
	slices.SortFunc(chains, func(a, b nfnl.Chain) int { return strings.Compare(a.Name, b.Name) })
	for _, c := range chains {
		str(c.Name)
		str(c.Type)
		hashField(h, binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, c.Hook), uint32(c.Prio)), c.Policy))
		if c.Hooked {
			str("hooked")
		}
	}
	for _, o := range inv.Objects {
		str(o.Name)
	}
	sets := slices.Clone(inv.Sets)
	slices.SortFunc(sets, func(a, b nfnl.SetInfo) int { return strings.Compare(a.Name, b.Name) })
	for _, s := range sets {
		str(s.Name)
		hashField(h, binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, s.KeyType), s.KeyLn), s.Flags))
		hashField(h, binary.BigEndian.AppendUint64(nil, s.TimeoutMs))
		switch {
		case s.Flags&nfnl.SetEval != 0:
			hashField(h, binary.BigEndian.AppendUint32(nil, s.Size))
		case s.Flags&setIntervals != 0:
			if set, err := observedRanges(slices.Clone(s.Elems)); err == nil {
				for _, r := range set.Ranges() {
					a, b := r.From().AsSlice(), r.To().AsSlice()
					hashField(h, a)
					hashField(h, b)
				}
			} else {
				str("invalid")
			}
		default:
			var keys [][]byte
			for _, e := range s.Elems {
				keys = append(keys, e.Key)
			}
			slices.SortFunc(keys, bytes.Compare)
			for _, k := range keys {
				hashField(h, k)
			}
		}
	}
	for _, r := range inv.Rules {
		str(r.Chain)
		str(r.Comment)
		hashField(h, exprBytes(r.Exprs))
	}
	return [32]byte(h.Sum(nil))
}
