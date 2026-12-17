// SPDX-License-Identifier: GPL-3.0-or-later

package nfnl

import (
	"encoding/binary"
	"errors"

	"github.com/mdlayher/netlink"
)

// Expr is one rule expression in a canonical form. The same value is built
// for submission and decoded from a kernel dump, so equal rules marshal to
// equal bytes regardless of attribute order or fields the kernel adds.
type Expr struct {
	Name string // meta payload cmp bitwise lookup dynset immediate counter objref range
	Reg  uint32
	Key  uint32 // meta key, payload base, cmp/range op, verdict code, object type
	Set  bool   // meta: store the register instead of loading it
	Off  uint32
	Len  uint32
	A, B []byte // cmp data; bitwise mask and xor; range from and to
	Str  string // set name, verdict chain, object name
}

// Netfilter meta keys, payload bases and verdict codes used by the classifier.
const (
	MetaMark    = 3
	MetaIIFName = 6
	MetaNFProto = 15
	MetaL4Proto = 16
	BaseNetwork = 1
	BaseTransp  = 2
	CmpEq       = 0
	CmpNeq      = 1
	VerdictRet  = -5
	VerdictJump = -3
)

func MetaLoad(key uint32) Expr  { return Expr{Name: "meta", Key: key, Reg: 1} }
func MetaStore(key uint32) Expr { return Expr{Name: "meta", Key: key, Reg: 1, Set: true} }
func Payload(base, off, n uint32) Expr {
	return Expr{Name: "payload", Reg: 1, Key: base, Off: off, Len: n}
}
func Cmp(op uint32, data []byte) Expr { return Expr{Name: "cmp", Reg: 1, Key: op, A: data} }
func Bitwise(n uint32, mask, xor []byte) Expr {
	return Expr{Name: "bitwise", Reg: 1, Len: n, A: mask, B: xor}
}

// Update refreshes an existing element or inserts it with the set default TTL.
func Update(set string) Expr { return Expr{Name: "dynset", Reg: 1, Key: 1, Str: set} }
func Lookup(set string) Expr { return Expr{Name: "lookup", Reg: 1, Str: set} }
func Verdict(code int32, chain string) Expr {
	return Expr{Name: "immediate", Key: uint32(code), Str: chain}
}
func Counter() Expr                       { return Expr{Name: "counter"} }
func ObjRef(typ uint32, name string) Expr { return Expr{Name: "objref", Key: typ, Str: name} }
func Range(op uint32, from, to []byte) Expr {
	return Expr{Name: "range", Reg: 1, Key: op, A: from, B: to}
}

func data(t uint16, v []byte) netlink.Attribute { return nest(t, at(dataValue, v)) }

func (e Expr) marshal() []netlink.Attribute {
	var a []netlink.Attribute
	switch e.Name {
	case "meta":
		a = []netlink.Attribute{at(2, be32(e.Key))}
		if e.Set {
			a = append(a, at(3, be32(e.Reg)))
		} else {
			a = append(a, at(1, be32(e.Reg)))
		}
	case "payload":
		a = []netlink.Attribute{at(1, be32(e.Reg)), at(2, be32(e.Key)), at(3, be32(e.Off)), at(4, be32(e.Len))}
	case "cmp":
		a = []netlink.Attribute{at(1, be32(e.Reg)), at(2, be32(e.Key)), data(3, e.A)}
	case "bitwise":
		a = []netlink.Attribute{at(1, be32(e.Reg)), at(2, be32(e.Reg)), at(3, be32(e.Len)), data(4, e.A), data(5, e.B)}
	case "dynset":
		a = []netlink.Attribute{at(1, str(e.Str)), at(3, be32(e.Key)), at(4, be32(e.Reg))}
	case "lookup":
		a = []netlink.Attribute{at(1, str(e.Str)), at(2, be32(e.Reg))}
	case "immediate":
		v := []netlink.Attribute{at(verdictCode, be32(e.Key))}
		if e.Str != "" {
			v = append(v, at(verdictChain, str(e.Str)))
		}
		a = []netlink.Attribute{at(1, be32(0)), nest(2, nest(dataVerdict, v...))}
	case "counter":
		a = []netlink.Attribute{at(counterBytes, be64(0)), at(counterPackets, be64(0))}
	case "objref":
		a = []netlink.Attribute{at(1, be32(e.Key)), at(2, str(e.Str))}
	case "range":
		a = []netlink.Attribute{at(1, be32(e.Reg)), at(2, be32(e.Key)), data(3, e.A), data(4, e.B)}
	}
	return []netlink.Attribute{at(exprName, str(e.Name)), nest(exprData, a...)}
}

// Marshal returns the canonical encoding used to compare rules.
func (e Expr) Marshal() []byte { return attrs(e.marshal()...) }

func cstr(b []byte) string {
	if n := len(b); n > 0 && b[n-1] == 0 {
		b = b[:n-1]
	}
	return string(b)
}

func decodeValue(b []byte) []byte {
	ad, err := netlink.NewAttributeDecoder(b)
	if err != nil {
		return nil
	}
	for ad.Next() {
		if ad.Type() == dataValue {
			return append([]byte{}, ad.Bytes()...)
		}
	}
	return nil
}

func u32(b []byte) uint32 {
	if len(b) != 4 {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}

func decodeExpr(name string, body []byte) (Expr, error) {
	e := Expr{Name: name}
	ad, err := netlink.NewAttributeDecoder(body)
	if err != nil {
		return e, err
	}
	for ad.Next() {
		v := ad.Bytes()
		n := ad.Type()
		switch name {
		case "meta":
			switch n {
			case 1:
				e.Reg = u32(v)
			case 2:
				e.Key = u32(v)
			case 3:
				e.Reg, e.Set = u32(v), true
			}
		case "payload":
			switch n {
			case 1:
				e.Reg = u32(v)
			case 2:
				e.Key = u32(v)
			case 3:
				e.Off = u32(v)
			case 4:
				e.Len = u32(v)
			}
		case "cmp", "range":
			switch n {
			case 1:
				e.Reg = u32(v)
			case 2:
				e.Key = u32(v)
			case 3:
				e.A = decodeValue(v)
			case 4:
				e.B = decodeValue(v)
			}
		case "bitwise":
			switch n {
			case 1:
				e.Reg = u32(v)
			case 3:
				e.Len = u32(v)
			case 4:
				e.A = decodeValue(v)
			case 5:
				e.B = decodeValue(v)
			}
		case "dynset":
			switch n {
			case 1:
				e.Str = cstr(v)
			case 3:
				e.Key = u32(v)
			case 4:
				e.Reg = u32(v)
			case 6, 9:
				if be(v) != 0 {
					return e, errors.New("unexpected dynset timeout or flags")
				}
			case 8: // alignment padding
			default:
				return e, errors.New("unexpected dynset attribute")
			}
		case "lookup":
			switch n {
			case 1:
				e.Str = cstr(v)
			case 2:
				e.Reg = u32(v)
			}
		case "immediate":
			if n == 2 {
				d, _ := netlink.NewAttributeDecoder(v)
				for d.Next() && d.Type() == dataVerdict {
					vd, _ := netlink.NewAttributeDecoder(d.Bytes())
					for vd.Next() {
						switch vd.Type() {
						case verdictCode:
							e.Key = u32(vd.Bytes())
						case verdictChain:
							e.Str = cstr(vd.Bytes())
						}
					}
				}
			}
		case "counter": // runtime values are intentionally dropped
		case "objref":
			switch n {
			case 1:
				e.Key = u32(v)
			case 2:
				e.Str = cstr(v)
			}
		default:
			return e, errors.New("unknown nft expression")
		}
	}
	return e, ad.Err()
}

// DecodeExprs parses the payload of NFTA_RULE_EXPRESSIONS.
func DecodeExprs(b []byte) ([]Expr, error) {
	ad, err := netlink.NewAttributeDecoder(b)
	if err != nil {
		return nil, err
	}
	var out []Expr
	for ad.Next() {
		inner, err := netlink.NewAttributeDecoder(ad.Bytes())
		if err != nil {
			return nil, err
		}
		var name string
		var body []byte
		for inner.Next() {
			switch inner.Type() {
			case exprName:
				name = cstr(inner.Bytes())
			case exprData:
				body = inner.Bytes()
			}
		}
		e, err := decodeExpr(name, body)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, ad.Err()
}
