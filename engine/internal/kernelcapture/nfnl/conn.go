// SPDX-License-Identifier: GPL-3.0-or-later

package nfnl

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/mdlayher/netlink"
)

const netlinkNetfilter = 12

// Bound each kernel conversation, including a full inventory dump.
const timeout = 8 * time.Second

func dial(ctx context.Context) (*netlink.Conn, error) {
	c, err := netlink.Dial(netlinkNetfilter, nil)
	if err != nil {
		return nil, err
	}
	d := time.Now().Add(timeout)
	if t, ok := ctx.Deadline(); ok && t.Before(d) {
		d = t
	}
	if err := c.SetDeadline(d); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func header(typ uint16, flags netlink.HeaderFlags, body []byte) netlink.Message {
	return netlink.Message{Header: netlink.Header{Type: netlink.HeaderType(subsysNFTables<<8 | typ), Flags: flags}, Data: append([]byte{FamilyInet, 0, 0, 0}, body...)}
}

func marker(typ netlink.HeaderType) netlink.Message {
	// NFNL_MSG_BATCH_*: family 0, resource id NFNL_SUBSYS_NFTABLES (big endian).
	return netlink.Message{Header: netlink.Header{Type: typ, Flags: netlink.Request}, Data: []byte{0, 0, 0, subsysNFTables}}
}

// Apply sends ops as one atomic nf_tables batch. With commit false the batch
// is validated by the kernel and then aborted, like `nft --check`: nothing
// persists but every request is checked against the live ruleset.
func Apply(ctx context.Context, ops []Op, commit bool) error {
	if len(ops) == 0 {
		return nil
	}
	c, err := dial(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetOption(netlink.ExtendedAcknowledge, true) // better diagnostics when supported
	if rb, err := c.ReadBuffer(); err == nil && rb < 64<<10+len(ops)*256 {
		_ = c.SetReadBuffer(64<<10 + len(ops)*256)
	}
	msgs := []netlink.Message{marker(batchBegin)}
	for _, o := range ops {
		msgs = append(msgs, netlink.Message{Header: netlink.Header{Type: netlink.HeaderType(subsysNFTables<<8 | o.Type), Flags: o.flags}, Data: o.data})
	}
	if commit {
		msgs = append(msgs, marker(batchEnd))
	}
	if _, err := c.SendMessages(msgs); err != nil {
		return fmt.Errorf("nf_tables send: %w", err)
	}
	// The kernel acknowledges each request separately once the batch is done.
	var first error
	for i := range ops {
		if _, err := c.Receive(); err != nil {
			var oe *netlink.OpError
			if first == nil {
				first = fmt.Errorf("nf_tables transaction rejected at request %d (type %d %s): %w", i, ops[i].Type, ops[i].Object, err)
			}
			if errors.As(err, &oe) && oe.Timeout() {
				return first
			}
		}
	}
	return first
}

func dump(c *netlink.Conn, typ uint16, body []byte) ([]netlink.Message, error) {
	msgs, err := c.Execute(header(typ, netlink.Request|netlink.Dump, body))
	if err != nil {
		return nil, err
	}
	for _, m := range msgs {
		if m.Header.Flags&netlink.DumpInterrupted != 0 {
			return nil, errInterrupted
		}
	}
	return msgs, nil
}

var errInterrupted = errors.New("nf_tables dump interrupted by a concurrent change")

func decode(m netlink.Message, f func(t uint16, v []byte)) error {
	if len(m.Data) < 4 {
		return errors.New("short nf_tables message")
	}
	ad, err := netlink.NewAttributeDecoder(m.Data[4:])
	if err != nil {
		return err
	}
	for ad.Next() {
		f(ad.Type(), ad.Bytes())
	}
	return ad.Err()
}

func be(b []byte) uint64 {
	switch len(b) {
	case 4:
		return uint64(binary.BigEndian.Uint32(b))
	case 8:
		return binary.BigEndian.Uint64(b)
	}
	return 0
}

// Table is a kernel inet table. Handle identifies one instance.
type Table struct {
	Name, Comment string
	Flags, Use    uint32
	Handle        uint64
}

func parseTables(msgs []netlink.Message) ([]Table, error) {
	var out []Table
	for _, m := range msgs {
		var t Table
		err := decode(m, func(k uint16, v []byte) {
			switch k {
			case tableName:
				t.Name = cstr(v)
			case tableFlags:
				t.Flags = uint32(be(v))
			case tableUse:
				t.Use = uint32(be(v))
			case tableHandle:
				t.Handle = be(v)
			case tableUserdata:
				t.Comment, _ = untlv(v, tableCommentTLV)
			}
		})
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, nil
}

// Tables lists every inet table.
func Tables(ctx context.Context) ([]Table, error) {
	c, err := dial(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	msgs, err := dump(c, msgGetTable, nil)
	if err != nil {
		return nil, err
	}
	return parseTables(msgs)
}

// Chain is an observed chain. Hooked chains carry type, hook and priority.
type Chain struct {
	Name, Type string
	Hooked     bool
	Hook       uint32
	Prio       int32
	Policy     uint32
}

// SetInfo is an observed set header with its elements.
type SetInfo struct {
	Name           string
	KeyType, KeyLn uint32
	Size           uint32
	Flags          uint32
	TimeoutMs      uint64
	Elems          []ElemInfo
}

// ElemInfo is an observed element. Lifetimes are in milliseconds.
type ElemInfo struct {
	Key              []byte
	End              bool
	Timeout, Expires uint64
	HasTimeout       bool
}

// Rule is an observed rule in kernel order.
type Rule struct {
	Chain, Comment string
	Handle         uint64
	Exprs          []Expr
}

// Object is an observed stateful object; only counters are expected.
type Object struct {
	Name           string
	Type           uint32
	Packets, Bytes uint64
}

// Inventory is a consistent copy of one table's contents.
type Inventory struct {
	Table   Table
	Chains  []Chain
	Sets    []SetInfo
	Rules   []Rule
	Objects []Object
}

func generation(c *netlink.Conn) (uint32, error) {
	r, err := c.Execute(header(msgGetGen, netlink.Request, nil))
	if err != nil {
		return 0, err
	}
	var id uint32
	for _, m := range r {
		_ = decode(m, func(k uint16, v []byte) {
			if k == genID {
				id = uint32(be(v))
			}
		})
	}
	return id, nil
}

// Read returns everything in the named table, retrying when a concurrent
// ruleset change makes the multi-part dumps inconsistent.
func Read(ctx context.Context, name string) (*Inventory, error) {
	c, err := dial(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	var last error
	for range 4 {
		before, err := generation(c)
		if err != nil {
			return nil, err
		}
		inv, err := read(c, name)
		if err == nil {
			var after uint32
			if after, err = generation(c); err == nil && after == before {
				return inv, nil
			}
			last = errInterrupted
			continue
		}
		if !errors.Is(err, errInterrupted) {
			return nil, err
		}
		last = err
	}
	return nil, last
}

func read(c *netlink.Conn, name string) (*Inventory, error) {
	msgs, err := dump(c, msgGetTable, nil)
	if err != nil {
		return nil, err
	}
	tables, err := parseTables(msgs)
	if err != nil {
		return nil, err
	}
	inv := &Inventory{}
	found := false
	for _, t := range tables {
		if t.Name == name {
			inv.Table, found = t, true
		}
	}
	if !found {
		return nil, errors.New("capture nft table missing")
	}
	filter := func(attr uint16) []byte { return attrs(at(attr, str(name))) }

	if msgs, err = dump(c, msgGetChain, nil); err != nil {
		return nil, err
	}
	for _, m := range msgs {
		var ch Chain
		var tbl string
		var gotPolicy bool
		err := decode(m, func(k uint16, v []byte) {
			switch k {
			case chainTable:
				tbl = cstr(v)
			case chainName:
				ch.Name = cstr(v)
			case chainType:
				ch.Type = cstr(v)
			case chainPolicy:
				ch.Policy, gotPolicy = uint32(be(v)), true
			case chainHook:
				ch.Hooked = true
				d, _ := netlink.NewAttributeDecoder(v)
				for d.Next() {
					switch d.Type() {
					case hookNum:
						ch.Hook = uint32(be(d.Bytes()))
					case hookPrio:
						ch.Prio = int32(be(d.Bytes()))
					}
				}
			}
		})
		if err != nil {
			return nil, err
		}
		_ = gotPolicy
		if tbl == name {
			inv.Chains = append(inv.Chains, ch)
		}
	}

	if msgs, err = dump(c, msgGetSet, filter(setTable)); err != nil {
		return nil, err
	}
	for _, m := range msgs {
		var s SetInfo
		var tbl string
		err := decode(m, func(k uint16, v []byte) {
			switch k {
			case setTable:
				tbl = cstr(v)
			case setName:
				s.Name = cstr(v)
			case setFlags:
				s.Flags = uint32(be(v))
			case setKeyType:
				s.KeyType = uint32(be(v))
			case setKeyLen:
				s.KeyLn = uint32(be(v))
			case setDesc:
				desc, err := netlink.NewAttributeDecoder(v)
				if err == nil {
					for desc.Next() {
						if desc.Type() == setDescSize {
							s.Size = uint32(be(desc.Bytes()))
						}
					}
				}
			case setTimeout:
				s.TimeoutMs = be(v)
			}
		})
		if err != nil {
			return nil, err
		}
		if tbl == name {
			inv.Sets = append(inv.Sets, s)
		}
	}
	for i := range inv.Sets {
		// Learned flow keys are volatile runtime state, never policy.
		if inv.Sets[i].Flags&SetEval != 0 {
			continue
		}
		body := attrs(at(elemListTable, str(name)), at(elemListSet, str(inv.Sets[i].Name)))
		if msgs, err = dump(c, msgGetSetElem, body); err != nil {
			return nil, err
		}
		for _, m := range msgs {
			err := decode(m, func(k uint16, v []byte) {
				if k != elemListElems {
					return
				}
				list, _ := netlink.NewAttributeDecoder(v)
				for list.Next() {
					var e ElemInfo
					item, _ := netlink.NewAttributeDecoder(list.Bytes())
					for item.Next() {
						switch item.Type() {
						case elemKey:
							e.Key = decodeValue(item.Bytes())
						case elemFlags:
							e.End = be(item.Bytes())&elemIntervalEnd != 0
						case elemTimeout:
							e.Timeout, e.HasTimeout = be(item.Bytes()), true
						case elemExpiration:
							e.Expires = be(item.Bytes())
						}
					}
					inv.Sets[i].Elems = append(inv.Sets[i].Elems, e)
				}
			})
			if err != nil {
				return nil, err
			}
		}
	}

	if msgs, err = dump(c, msgGetRule, filter(ruleTable)); err != nil {
		return nil, err
	}
	for _, m := range msgs {
		var r Rule
		var tbl string
		var derr error
		err := decode(m, func(k uint16, v []byte) {
			switch k {
			case ruleTable:
				tbl = cstr(v)
			case ruleChain:
				r.Chain = cstr(v)
			case ruleHandle:
				r.Handle = be(v)
			case ruleUserdata:
				r.Comment, _ = untlv(v, ruleCommentTLV)
			case ruleExprs:
				r.Exprs, derr = DecodeExprs(v)
			}
		})
		if err = errors.Join(err, derr); err != nil {
			return nil, err
		}
		if tbl == name {
			inv.Rules = append(inv.Rules, r)
		}
	}

	if msgs, err = dump(c, msgGetObj, filter(objTable)); err != nil {
		return nil, err
	}
	for _, m := range msgs {
		var o Object
		var tbl string
		err := decode(m, func(k uint16, v []byte) {
			switch k {
			case objTable:
				tbl = cstr(v)
			case objName:
				o.Name = cstr(v)
			case objType:
				o.Type = uint32(be(v))
			case objData:
				d, _ := netlink.NewAttributeDecoder(v)
				for d.Next() {
					switch d.Type() {
					case counterBytes:
						o.Bytes = be(d.Bytes())
					case counterPackets:
						o.Packets = be(d.Bytes())
					}
				}
			}
		})
		if err != nil {
			return nil, err
		}
		if tbl == name {
			inv.Objects = append(inv.Objects, o)
		}
	}
	return inv, nil
}
