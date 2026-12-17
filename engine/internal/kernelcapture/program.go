// SPDX-License-Identifier: GPL-3.0-or-later

// Package kernelcapture steers configured Linux packet tuples into a serving TUN.
package kernelcapture

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/stek29/spoofskipper/engine/internal/capture"
	"github.com/stek29/spoofskipper/engine/internal/kernelcapture/nfnl"
	"go4.org/netipx"
)

// Each batch is one nf_tables transaction. Large generations populate an
// unhooked table; the final transaction attaches both hooks and removes the
// old table.
const batchSize = 32 << 10
const maxProgramSize = 12 << 20
const maxElements = 131072

const (
	kindV4   = "ipv4_addr"
	kindV6   = "ipv6_addr"
	kindPort = "inet_service"
	hookPrio = -99
)

type setSpec struct {
	kind   string
	values []string
}

// frag is one match or verdict term: its text form (which labels the rule)
// and the expressions it compiles to.
type frag struct {
	text  string
	exprs []nfnl.Expr
}

type rule struct {
	label string
	exprs []nfnl.Expr
}

type program struct {
	verified              [32]byte
	output                bool
	expected              map[string]setSpec
	flows                 map[string]nfnl.SetDef
	named                 map[string]string
	token                 string
	rules                 []string // labels of classify rules, in order
	ruleText              []string
	compiled              []rule
	hooks                 map[string]rule // live hook chain -> its single rule
	hookText              []string
	ingress               []string
	batches               [][]nfnl.Op
	pending               []nfnl.Op
	pendingSize           int
	total, elements, sets int
	table                 string
}

func (p *program) add(o nfnl.Op) error {
	n := o.Size()
	p.total += n
	if n > batchSize || p.total > maxProgramSize {
		return errors.New("capture exceeds nft transaction budget")
	}
	if p.pendingSize+n > batchSize {
		p.flush()
	}
	p.pending = append(p.pending, o)
	p.pendingSize += n
	return nil
}
func (p *program) flush() {
	if len(p.pending) > 0 {
		p.batches = append(p.batches, p.pending)
		p.pending, p.pendingSize = nil, 0
	}
}

func endpoint(value, kind string) (netip.Addr, error) {
	if kind != kindPort {
		return netip.ParseAddr(value)
	}
	n, err := strconv.ParseUint(value, 10, 16)
	return netip.AddrFrom4([4]byte{0, 0, byte(n >> 8), byte(n)}), err
}

func extent(value, kind string) (netipx.IPRange, error) {
	if strings.Contains(value, "/") {
		p, err := netip.ParsePrefix(value)
		if err != nil {
			return netipx.IPRange{}, err
		}
		return netipx.RangeOfPrefix(p), nil
	}
	first, last, ranged := strings.Cut(value, "-")
	if !ranged {
		last = first
	}
	a, err := endpoint(first, kind)
	if err != nil {
		return netipx.IPRange{}, err
	}
	z, err := endpoint(last, kind)
	if err != nil {
		return netipx.IPRange{}, err
	}
	r := netipx.IPRangeFrom(a, z)
	if !r.IsValid() {
		return netipx.IPRange{}, errors.New("invalid nft interval")
	}
	return r, nil
}

func intervals(values []string, kind string) (*netipx.IPSet, error) {
	var builder netipx.IPSetBuilder
	for _, value := range values {
		r, err := extent(value, kind)
		if err != nil {
			return nil, err
		}
		builder.AddRange(r)
	}
	return builder.IPSet()
}

func keyLen(kind string) uint32 {
	switch kind {
	case kindV4:
		return 4
	case kindV6:
		return 16
	}
	return 2
}

func keyBytes(a netip.Addr, kind string) []byte {
	switch kind {
	case kindV4:
		b := a.As4()
		return b[:]
	case kindV6:
		b := a.As16()
		return b[:]
	}
	b := a.As4()
	return b[2:]
}

func keyAddr(key []byte) (netip.Addr, bool) {
	switch len(key) {
	case 2:
		return netip.AddrFrom4([4]byte{0, 0, key[0], key[1]}), true
	case 4:
		return netip.AddrFrom4([4]byte(key)), true
	case 16:
		return netip.AddrFrom16([16]byte(key)), true
	}
	return netip.Addr{}, false
}

func maxAddr(n int) netip.Addr {
	switch n {
	case 2:
		return netip.AddrFrom4([4]byte{0, 0, 255, 255})
	case 4:
		return netip.AddrFrom4([4]byte{255, 255, 255, 255})
	}
	return netip.AddrFrom16([16]byte{255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255})
}

// elements encodes merged ranges as interval start and exclusive end keys. A
// range reaching the top of the key space has no end element.
func setElements(set *netipx.IPSet, kind string) []nfnl.Elem {
	var out []nfnl.Elem
	top := maxAddr(int(keyLen(kind)))
	for _, r := range set.Ranges() {
		out = append(out, nfnl.Elem{Key: keyBytes(r.From(), kind)})
		if r.To() != top {
			out = append(out, nfnl.Elem{Key: keyBytes(r.To().Next(), kind), End: true})
		}
	}
	return out
}

// observedRanges rebuilds the covered set from a kernel element dump.
func observedRanges(elems []nfnl.ElemInfo) (*netipx.IPSet, error) {
	slices.SortFunc(elems, func(a, b nfnl.ElemInfo) int {
		if c := slices.Compare(a.Key, b.Key); c != 0 {
			return c
		}
		if a.End != b.End { // an end at the same key closes before a start opens
			if a.End {
				return -1
			}
			return 1
		}
		return 0
	})
	var builder netipx.IPSetBuilder
	var start netip.Addr
	open := false
	width := 0
	for _, e := range elems {
		a, ok := keyAddr(e.Key)
		if !ok {
			return nil, errors.New("invalid nft interval key")
		}
		width = len(e.Key)
		switch {
		case !e.End && !open:
			start, open = a, true
		case e.End && open:
			builder.AddRange(netipx.IPRangeFrom(start, a.Prev()))
			open = false
		default:
			return nil, errors.New("unpaired nft interval element")
		}
	}
	if open {
		builder.AddRange(netipx.IPRangeFrom(start, maxAddr(width)))
	}
	return builder.IPSet()
}

// set declares an interval set once per distinct content and returns its
// reference. A single value stays an inline literal.
func (p *program) set(kind string, values []string) (string, bool, error) {
	if len(values) == 1 {
		return values[0], false, nil
	}
	key := kind + " " + strings.Join(values, ",")
	if name, ok := p.named[key]; ok {
		return name, true, nil
	}
	p.elements += len(values)
	if p.elements > maxElements {
		return "", false, errors.New("capture exceeds nft element budget")
	}
	merged, err := intervals(values, kind)
	if err != nil {
		return "", false, err
	}
	p.sets++
	name := fmt.Sprintf("s%d", p.sets)
	p.expected[name] = setSpec{kind, values}
	ktype := map[string]uint32{kindV4: nfnl.TypeIPAddr, kindV6: nfnl.TypeIP6Addr, kindPort: nfnl.TypeInetService}[kind]
	if err := p.add(nfnl.AddSet(p.table, nfnl.SetDef{Name: name, KeyType: ktype, KeyLen: keyLen(kind), Interval: true})); err != nil {
		return "", false, err
	}
	elems := setElements(merged, kind)
	for rest := elems; len(rest) > 0; {
		n := min(512, len(rest))
		if !rest[n-1].End && n < len(rest) {
			n++ // never split a start from its end
		}
		if err := p.add(nfnl.AddElems(p.table, name, rest[:n])); err != nil {
			return "", false, err
		}
		rest = rest[n:]
	}
	name = "@" + name
	p.named[key] = name
	return name, true, nil
}

func native(v uint32) []byte { return binary.NativeEndian.AppendUint32(nil, v) }

func guard(v4 bool) []nfnl.Expr {
	proto := byte(10)
	if v4 {
		proto = 2
	}
	return []nfnl.Expr{nfnl.MetaLoad(nfnl.MetaNFProto), nfnl.Cmp(nfnl.CmpEq, []byte{proto})}
}

// prefixMatch compiles a literal prefix compare of an n-byte address already
// loaded in the register. A /0 prefix needs no compare.
func prefixMatch(text string, n uint32) []nfnl.Expr {
	prefix := netip.MustParsePrefix(text)
	addr := prefix.Addr().AsSlice()
	switch prefix.Bits() {
	case 0:
		return nil
	case int(n) * 8:
		return []nfnl.Expr{nfnl.Cmp(nfnl.CmpEq, addr)}
	}
	return []nfnl.Expr{nfnl.Bitwise(n, net.CIDRMask(prefix.Bits(), int(n)*8), make([]byte, n)), nfnl.Cmp(nfnl.CmpEq, addr)}
}

// addr returns the match for the prefixes of one address family, or false
// when none belong to it.
func (p *program) addr(prefixes []netip.Prefix, v4 bool, direction string) (frag, bool, error) {
	vals := make([]string, 0, len(prefixes))
	for _, prefix := range prefixes {
		if prefix.Addr().Is4() == v4 {
			vals = append(vals, prefix.Masked().String())
		}
	}
	if len(vals) == 0 {
		return frag{}, false, nil
	}
	kind, family, n := kindV6, "ip6", uint32(16)
	off := map[string]uint32{"saddr": 8, "daddr": 24}[direction]
	if v4 {
		kind, family, n = kindV4, "ip", 4
		off = map[string]uint32{"saddr": 12, "daddr": 16}[direction]
	}
	ref, named, err := p.set(kind, vals)
	if err != nil {
		return frag{}, false, err
	}
	exprs := guard(v4)
	if named {
		exprs = append(exprs, nfnl.Payload(nfnl.BaseNetwork, off, n), nfnl.Lookup(ref[1:]))
	} else if m := prefixMatch(ref, n); m != nil {
		exprs = append(exprs, nfnl.Payload(nfnl.BaseNetwork, off, n))
		exprs = append(exprs, m...)
	}
	return frag{family + " " + direction + " " + ref, exprs}, true, nil
}

func (p *program) rule(frags []frag, verdict frag) error {
	var texts []string
	var exprs []nfnl.Expr
	for _, f := range append(slices.Clone(frags), verdict) {
		texts = append(texts, f.text)
		exprs = append(exprs, f.exprs...)
	}
	label := fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(texts, " "))))
	p.rules = append(p.rules, label)
	p.ruleText = append(p.ruleText, strings.Join(texts, " "))
	p.compiled = append(p.compiled, rule{label, exprs})
	return p.add(nfnl.AddRule(p.table, "classify", label, exprs))
}

// match returns the transport terms of one alternative.
func (p *program) match(m capture.Match) ([]frag, error) {
	switch m.Network {
	case "":
		if len(m.Ports) > 0 {
			return nil, errors.New("capture port requires transport")
		}
		return nil, nil
	case "tcp", "udp":
	default:
		return nil, errors.New("unknown capture network")
	}
	proto := byte(6)
	if m.Network == "udp" {
		proto = 17
	}
	out := []frag{{"meta l4proto " + m.Network, []nfnl.Expr{nfnl.MetaLoad(nfnl.MetaL4Proto), nfnl.Cmp(nfnl.CmpEq, []byte{proto})}}}
	if len(m.Ports) > 0 {
		vals := make([]string, len(m.Ports))
		for i, r := range m.Ports {
			vals[i] = strconv.Itoa(int(r.First))
			if r.First != r.Last {
				vals[i] += "-" + strconv.Itoa(int(r.Last))
			}
		}
		ref, named, err := p.set(kindPort, vals)
		if err != nil {
			return nil, err
		}
		exprs := []nfnl.Expr{nfnl.Payload(nfnl.BaseTransp, 2, 2)}
		switch {
		case named:
			exprs = append(exprs, nfnl.Lookup(ref[1:]))
		case m.Ports[0].First == m.Ports[0].Last:
			exprs = append(exprs, nfnl.Cmp(nfnl.CmpEq, binary.BigEndian.AppendUint16(nil, m.Ports[0].First)))
		default:
			exprs = append(exprs, nfnl.Range(0, binary.BigEndian.AppendUint16(nil, m.Ports[0].First), binary.BigEndian.AppendUint16(nil, m.Ports[0].Last)))
		}
		out = append(out, frag{m.Network + " dport " + ref, exprs})
	}
	return out, nil
}

var (
	ret  = frag{"return", []nfnl.Expr{nfnl.Verdict(nfnl.VerdictRet, "")}}
	cret = frag{"counter return", []nfnl.Expr{nfnl.Counter(), nfnl.Verdict(nfnl.VerdictRet, "")}}
)

func steerFrag(h capture.Host) frag {
	return frag{fmt.Sprintf("counter name captured meta mark set meta mark & %#x | %#x return", ^h.Mask, h.Mark), []nfnl.Expr{
		nfnl.ObjRef(1, "captured"), nfnl.MetaLoad(nfnl.MetaMark),
		nfnl.Bitwise(4, native(^h.Mask), native(h.Mark)), nfnl.MetaStore(nfnl.MetaMark), nfnl.Verdict(nfnl.VerdictRet, ""),
	}}
}

func ifnameKey(name string) []byte {
	k := make([]byte, 16)
	copy(k, name)
	return k
}

func build(plan *capture.Plan, table, token string) (*program, []nfnl.Op, error) {
	p := &program{table: table, token: token, output: plan.Host.Output, hooks: map[string]rule{}, expected: map[string]setSpec{}, named: map[string]string{}, ingress: plan.Host.IngressInterfaces}
	for _, o := range []nfnl.Op{
		nfnl.CreateTable(table, "ss-owner-"+token),
		nfnl.AddChain(table, "owner_"+token, nil),
		nfnl.AddCounter(table, "captured"),
		nfnl.AddChain(table, "classify", nil),
	} {
		if err := p.add(o); err != nil {
			return nil, nil, err
		}
	}
	h := plan.Host
	if h.BypassMark != 0 {
		mask := native(h.BypassMark)
		bypass := frag{fmt.Sprintf("meta mark & %#x != 0", h.BypassMark), []nfnl.Expr{nfnl.MetaLoad(nfnl.MetaMark), nfnl.Bitwise(4, mask, make([]byte, 4)), nfnl.Cmp(nfnl.CmpNeq, make([]byte, 4))}}
		if err := p.rule([]frag{bypass}, ret); err != nil {
			return nil, nil, err
		}
	}
	// Exclusions come first so an excluded source is never steered by any
	// capture rule to the same destinations. Both blocks follow rule order,
	// which is also the order of the generated sing-box route rules.
	for _, r := range plan.Rules {
		for _, v4 := range []bool{true, false} {
			if len(r.ExcludeSource) == 0 {
				continue
			}
			src, ok, err := p.addr(r.ExcludeSource, v4, "saddr")
			if err != nil {
				return nil, nil, err
			}
			if !ok {
				continue
			}
			dst, ok, err := p.addr(r.Destination, v4, "daddr")
			if err != nil {
				return nil, nil, err
			}
			if ok {
				scope, err := p.match(r.Scope)
				if err != nil {
					return nil, nil, err
				}
				if err := p.rule(slices.Concat([]frag{dst}, scope, []frag{src}), cret); err != nil {
					return nil, nil, err
				}
			}
		}
	}
	steer := steerFrag(h)
	for _, r := range plan.Rules {
		for _, v4 := range []bool{true, false} {
			dst, ok, err := p.addr(r.Destination, v4, "daddr")
			if err != nil {
				return nil, nil, err
			}
			if !ok {
				continue
			}
			for _, m := range r.Match {
				terms, err := p.match(m)
				if err != nil {
					return nil, nil, err
				}
				scope := append([]frag{dst}, terms...)
				if m.NFTExtra != nil {
					if err := p.flowRules(scope, v4, m.NFTExtra, steer); err != nil {
						return nil, nil, err
					}
					continue
				}
				if err := p.rule(scope, steer); err != nil {
					return nil, nil, err
				}
			}
		}
	}
	p.flush()
	// Run after destination NAT. Output uses a route chain so marking repeats
	// the route lookup. A lease bounds orphan interception even for persistent TUNs.
	var names []nfnl.Elem
	for _, name := range h.IngressInterfaces {
		if len(name) > 15 {
			return nil, nil, errors.New("capture ingress interface name too long")
		}
		names = append(names, nfnl.Elem{Key: ifnameKey(name)})
	}
	jump := nfnl.Verdict(nfnl.VerdictJump, "classify")
	gate := []nfnl.Expr{nfnl.MetaLoad(nfnl.MetaNFProto), nfnl.Lookup("lease")}
	ingress := rule{"ingress", append([]nfnl.Expr{nfnl.MetaLoad(nfnl.MetaIIFName), nfnl.Lookup("ingress")}, append(slices.Clone(gate), jump)...)}
	p.hooks["ingress"] = ingress
	p.hookText = []string{"iifname @ingress meta nfproto @lease jump classify"}
	hook := []nfnl.Op{
		nfnl.AddSet(table, nfnl.SetDef{Name: "lease", KeyType: nfnl.TypeNFProto, KeyLen: 1, TimeoutMs: 60000}),
		nfnl.AddElems(table, "lease", leaseElems()),
		nfnl.AddSet(table, nfnl.SetDef{Name: "ingress", KeyType: nfnl.TypeIFName, KeyLen: 16}),
		nfnl.AddElems(table, "ingress", names),
		nfnl.AddChain(table, "ingress", &nfnl.Hook{Type: "filter", Num: 0, Prio: hookPrio}),
		nfnl.AddRule(table, "ingress", ingress.label, ingress.exprs),
	}
	if h.Output {
		out := rule{"output", append(slices.Clone(gate), jump)}
		p.hooks["output"] = out
		p.hookText = append(p.hookText, "meta nfproto @lease jump classify")
		hook = append(hook,
			nfnl.AddChain(table, "output", &nfnl.Hook{Type: "route", Num: 3, Prio: hookPrio}),
			nfnl.AddRule(table, "output", out.label, out.exprs))
	}
	return p, hook, nil
}

func leaseElems() []nfnl.Elem { return []nfnl.Elem{{Key: []byte{2}}, {Key: []byte{10}}} }

func batchBytes(ops []nfnl.Op) int {
	n := 0
	for _, o := range ops {
		n += o.Size()
	}
	return n
}
