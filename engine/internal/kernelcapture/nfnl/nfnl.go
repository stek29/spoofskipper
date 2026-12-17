// SPDX-License-Identifier: GPL-3.0-or-later

// Package nfnl speaks the small part of NETLINK_NETFILTER (nf_tables) that the
// capture classifier needs: building one atomic transaction and reading back
// exactly what the kernel stored. It never executes an nft binary.
package nfnl

import (
	"encoding/binary"
	"sync/atomic"

	"github.com/mdlayher/netlink"
)

// Every capture object lives in the inet family.
const FamilyInet = 1

// nf_tables message types (NFT_MSG_*), subsystem 10.
const (
	msgNewTable    = 0
	msgGetTable    = 1
	msgDelTable    = 2
	msgNewChain    = 3
	msgGetChain    = 4
	msgNewRule     = 6
	msgGetRule     = 7
	msgDelRule     = 8
	msgNewSet      = 9
	msgGetSet      = 10
	msgNewSetElem  = 12
	msgGetSetElem  = 13
	msgDelSetElem  = 14
	msgGetGen      = 16
	msgNewObj      = 18
	msgGetObj      = 19
	subsysNFTables = 10
	batchBegin     = 0x10
	batchEnd       = 0x11
	nlaNested      = 0x8000
)

// Exported message types for callers that inspect a built transaction.
const (
	NewTable   = msgNewTable
	NewChain   = msgNewChain
	NewRule    = msgNewRule
	DelRule    = msgDelRule
	NewSet     = msgNewSet
	NewSetElem = msgNewSetElem
	DelSetElem = msgDelSetElem
	DelTable   = msgDelTable
	NewObj     = msgNewObj
)

// Netfilter attribute numbers (nf_tables.h).
const (
	tableName, tableFlags, tableUse, tableHandle, tableUserdata = 1, 2, 3, 4, 6
	chainTable, chainName, chainHook, chainPolicy, chainType    = 1, 3, 4, 5, 7
	hookNum, hookPrio                                           = 1, 2
	ruleTable, ruleChain, ruleHandle, ruleExprs, ruleUserdata   = 1, 2, 3, 4, 7
	setTable, setName, setFlags, setKeyType, setKeyLen          = 1, 2, 3, 4, 5
	setDesc, setDescSize                                        = 9, 1
	setID, setTimeout, setUserdata                              = 10, 11, 13
	elemListTable, elemListSet, elemListElems                   = 1, 2, 3
	elemKey, elemFlags, elemTimeout, elemExpiration             = 1, 3, 4, 5
	dataValue, dataVerdict                                      = 1, 2
	verdictCode, verdictChain                                   = 1, 2
	objTable, objName, objType, objData                         = 1, 2, 3, 4
	counterBytes, counterPackets                                = 1, 2
	genID                                                       = 1
	listElem                                                    = 1
	exprName, exprData                                          = 1, 2
)

const (
	elemIntervalEnd = 1
	setInterval     = 4
	setTimeoutFlag  = 0x10
	SetEval         = 0x20
	ruleCommentTLV  = 0 // NFTNL_UDATA_RULE_COMMENT
	tableCommentTLV = 0 // NFTNL_UDATA_TABLE_COMMENT
)

// Datatype magics nft uses for NFTA_SET_KEY_TYPE so `nft list` renders the set.
const (
	TypeNFProto     = 2
	TypeIPAddr      = 7
	TypeIP6Addr     = 8
	TypeInetService = 13
	TypeIFName      = 41
)

const nfProtoIPv4, nfProtoIPv6 = 2, 10

func be32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
func be64(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }
func str(s string) []byte  { return append([]byte(s), 0) }

func attrs(a ...netlink.Attribute) []byte {
	b, err := netlink.MarshalAttributes(a)
	if err != nil {
		panic(err) // attributes are built from fixed types and bounded data
	}
	return b
}
func at(t uint16, data []byte) netlink.Attribute { return netlink.Attribute{Type: t, Data: data} }
func nest(t uint16, a ...netlink.Attribute) netlink.Attribute {
	return netlink.Attribute{Type: t | nlaNested, Data: attrs(a...)}
}

// tlv encodes one libnftnl userdata record: type, length, NUL-terminated string.
func tlv(kind byte, s string) []byte { return append([]byte{kind, byte(len(s) + 1)}, str(s)...) }

// untlv returns the first string record of the given kind.
func untlv(data []byte, kind byte) (string, bool) {
	for len(data) >= 2 {
		n := int(data[1])
		if len(data) < 2+n {
			return "", false
		}
		if data[0] == kind && n > 0 {
			return string(data[2 : 2+n-1]), true
		}
		data = data[2+n:]
	}
	return "", false
}

// Op is one nf_tables request inside a transaction.
type Op struct {
	// Type is the NFT_MSG_* value. Object names the table, chain or set a
	// request touches. Hooked marks a base chain that attaches to a hook.
	Type   uint16
	Object string
	Hooked bool
	flags  netlink.HeaderFlags
	data   []byte
}

// Size is the encoded netlink size, used to bound a transaction.
func (o Op) Size() int { return 16 + len(o.data) }

func op(typ uint16, flags netlink.HeaderFlags, object string, a ...netlink.Attribute) Op {
	data := append([]byte{FamilyInet, 0, 0, 0}, attrs(a...)...)
	return Op{Type: typ, Object: object, flags: netlink.Request | netlink.Acknowledge | flags, data: data}
}

// CreateTable is `create table inet name { comment ...; }`: it fails when the
// name already exists, so a foreign table is never adopted.
func CreateTable(name, comment string) Op {
	a := []netlink.Attribute{at(tableName, str(name)), at(tableFlags, be32(0))}
	if comment != "" {
		a = append(a, at(tableUserdata, tlv(tableCommentTLV, comment)))
	}
	return op(msgNewTable, netlink.Create|netlink.Excl, name, a...)
}

// DeleteTable removes one table instance by kernel handle.
func DeleteTable(handle uint64) Op {
	return op(msgDelTable, 0, "", at(tableHandle, be64(handle)))
}

// Hook describes a base chain attachment.
type Hook struct {
	Type string // filter or route
	Num  uint32 // NF_INET_PRE_ROUTING=0, NF_INET_LOCAL_OUT=3
	Prio int32
}

// AddChain is `add chain`; a nil hook makes a regular chain. Base chains accept
// by default.
func AddChain(table, name string, h *Hook) Op {
	a := []netlink.Attribute{at(chainTable, str(table)), at(chainName, str(name))}
	if h != nil {
		a = append(a,
			nest(chainHook, at(hookNum, be32(h.Num)), at(hookPrio, be32(uint32(h.Prio)))),
			at(chainPolicy, be32(1)),
			at(chainType, str(h.Type)))
	}
	o := op(msgNewChain, netlink.Create, name, a...)
	o.Hooked = h != nil
	return o
}

// FlushChain removes every rule of a chain. It also fails the whole
// transaction when the table or chain does not exist, which makes it an
// ownership guard for chains named after a lease token.
func FlushChain(table, chain string) Op {
	return op(msgDelRule, 0, chain, at(ruleTable, str(table)), at(ruleChain, str(chain)))
}

// AddCounter creates a named counter object.
func AddCounter(table, name string) Op {
	return op(msgNewObj, netlink.Create, name,
		at(objTable, str(table)), at(objName, str(name)), at(objType, be32(1)),
		nest(objData, at(counterBytes, be64(0)), at(counterPackets, be64(0))))
}

// SetDef declares a named set. TimeoutMs is the default element lifetime of a
// timeout set.
type SetDef struct {
	Name        string
	KeyType     uint32
	KeyLen      uint32
	Interval    bool
	TimeoutMs   uint64
	DynamicSize uint32
}

// The kernel requires a transaction-unique set id on creation.
var nextSetID atomic.Uint32

func AddSet(table string, s SetDef) Op {
	var flags uint32
	a := []netlink.Attribute{at(setTable, str(table)), at(setName, str(s.Name)),
		at(setKeyType, be32(s.KeyType)), at(setKeyLen, be32(s.KeyLen)), at(setID, be32(nextSetID.Add(1)))}
	if s.DynamicSize != 0 {
		flags |= SetEval
		a = append(a, nest(setDesc, at(setDescSize, be32(s.DynamicSize))))
	}
	if s.Interval {
		flags |= setInterval
	}
	if s.TimeoutMs != 0 {
		flags |= setTimeoutFlag
		a = append(a, at(setTimeout, be64(s.TimeoutMs)))
	}
	a = append(a, at(setFlags, be32(flags)))
	return op(msgNewSet, netlink.Create, s.Name, a...)
}

// Elem is one set element. Interval sets use a start element and an End
// element holding the exclusive upper bound.
type Elem struct {
	Key []byte
	End bool
}

func AddElems(table, set string, elems []Elem) Op {
	list := make([]netlink.Attribute, len(elems))
	for i, e := range elems {
		item := []netlink.Attribute{nest(elemKey, at(dataValue, e.Key))}
		if e.End {
			item = append(item, at(elemFlags, be32(elemIntervalEnd)))
		}
		list[i] = nest(listElem, item...)
	}
	return op(msgNewSetElem, netlink.Create, set,
		at(elemListTable, str(table)), at(elemListSet, str(set)), nest(elemListElems, list...))
}

// FlushSet removes every element. Like FlushChain it fails when the set is gone.
func FlushSet(table, set string) Op {
	return op(msgDelSetElem, 0, set, at(elemListTable, str(table)), at(elemListSet, str(set)))
}

// AddRule appends a rule with a comment label to a chain.
func AddRule(table, chain, comment string, exprs []Expr) Op {
	list := make([]netlink.Attribute, len(exprs))
	for i, e := range exprs {
		list[i] = nest(listElem, e.marshal()...)
	}
	return op(msgNewRule, netlink.Create|netlink.Append, chain,
		at(ruleTable, str(table)), at(ruleChain, str(chain)),
		nest(ruleExprs, list...), at(ruleUserdata, tlv(ruleCommentTLV, comment)))
}
