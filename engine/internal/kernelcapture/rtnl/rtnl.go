// SPDX-License-Identifier: GPL-3.0-or-later

// Package rtnl reads and changes the few rtnetlink objects capture owns: one
// link lookup, policy rules and default routes. Parsing is deliberately
// strict: an object with any selector the capture code never writes is
// reported as not Plain, so recovery never claims or deletes it.
package rtnl

import (
	"context"
	"encoding/binary"
	"errors"
	"syscall"
	"time"

	"github.com/mdlayher/netlink"
)

const (
	AFInet  = 2
	AFInet6 = 10

	msgGetLink                  = 18
	msgNewRoute, msgDelRoute    = 24, 25
	msgGetRoute                 = 26
	msgNewRule, msgDelRule      = 32, 33
	msgGetRule                  = 34
	ifname, linkinfo            = 3, 18
	infoKind, infoData, tunType = 1, 2, 3
	ifUp, ifLowerUp             = 0x1, 0x10000
	ProtocolCapture             = 242
	ScopeUniverse, ScopeLink    = 0, 253
	routeUnicast                = 1
	rtaOIF, rtaPriority         = 4, 6
	rtaTable, rtaPref, rtaCache = 15, 20, 12
	fraPriority                 = 6
	fraFwmark, fraTable         = 10, 15
	fraFwmask, fraProtocol      = 16, 21
	fraSuppressIfgroup          = 13
	fraSuppressPrefixlen        = 14
	frActToTbl                  = 1
	fibRuleInvert               = 2
	FlagLinkdown                = 16
	TunIFF                      = 1
	timeout                     = 8 * time.Second
)

func dial(ctx context.Context) (*netlink.Conn, error) {
	c, err := netlink.Dial(0, nil)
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

func ne32(v uint32) []byte { return binary.NativeEndian.AppendUint32(nil, v) }
func attr(t uint16, d []byte) netlink.Attribute {
	return netlink.Attribute{Type: t, Data: d}
}
func marshal(a ...netlink.Attribute) []byte {
	b, err := netlink.MarshalAttributes(a)
	if err != nil {
		panic(err)
	}
	return b
}

// Link is the subset of an interface the capture code checks.
type Link struct {
	Index   int
	Flags   uint32
	Kind    string
	TunType int // IFF_TUN is 1; -1 when absent
}

func (l Link) Up() bool { return l.Flags&ifUp != 0 && l.Flags&ifLowerUp != 0 }

var ErrNoDevice = errors.New("no such interface")

// GetLink looks an interface up by name.
func GetLink(ctx context.Context, name string) (Link, error) {
	c, err := dial(ctx)
	if err != nil {
		return Link{}, err
	}
	defer c.Close()
	body := append(make([]byte, 16), marshal(attr(ifname, append([]byte(name), 0)))...)
	r, err := c.Execute(netlink.Message{Header: netlink.Header{Type: msgGetLink, Flags: netlink.Request}, Data: body})
	if errors.Is(err, syscall.ENODEV) {
		return Link{}, ErrNoDevice
	}
	if err != nil {
		return Link{}, err
	}
	if len(r) != 1 || len(r[0].Data) < 16 {
		return Link{}, errors.New("invalid link reply")
	}
	l := Link{Index: int(int32(binary.NativeEndian.Uint32(r[0].Data[4:8]))), Flags: binary.NativeEndian.Uint32(r[0].Data[8:12]), TunType: -1}
	ad, err := netlink.NewAttributeDecoder(r[0].Data[16:])
	if err != nil {
		return Link{}, err
	}
	for ad.Next() {
		if ad.Type() != linkinfo {
			continue
		}
		ni, _ := netlink.NewAttributeDecoder(ad.Bytes())
		for ni.Next() {
			switch ni.Type() {
			case infoKind:
				k := ni.Bytes()
				if n := len(k); n > 0 && k[n-1] == 0 {
					k = k[:n-1]
				}
				l.Kind = string(k)
			case infoData:
				nd, _ := netlink.NewAttributeDecoder(ni.Bytes())
				for nd.Next() {
					if nd.Type() == tunType && len(nd.Bytes()) == 1 {
						l.TunType = int(nd.Bytes()[0])
					}
				}
			}
		}
	}
	return l, nil
}

// Rule is a policy routing rule. Plain means it has no selector other than
// priority, mark/mask, table and protocol, and plainly looks up a table.
type Rule struct {
	Table, Priority, Mark, Mask uint32
	Protocol                    uint8
	Plain                       bool
}

func Rules(ctx context.Context, family byte) ([]Rule, error) {
	c, err := dial(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	body := make([]byte, 12)
	body[0] = family
	msgs, err := c.Execute(netlink.Message{Header: netlink.Header{Type: msgGetRule, Flags: netlink.Request | netlink.Dump}, Data: body})
	if err != nil {
		return nil, err
	}
	var out []Rule
	for _, m := range msgs {
		if len(m.Data) < 12 || m.Header.Type != msgNewRule {
			continue
		}
		h := m.Data
		r := Rule{Table: uint32(h[4]), Plain: h[1] == 0 && h[2] == 0 && h[3] == 0 && h[7] == frActToTbl && binary.NativeEndian.Uint32(h[8:12])&fibRuleInvert == 0}
		ad, err := netlink.NewAttributeDecoder(m.Data[12:])
		if err != nil {
			return nil, err
		}
		for ad.Next() {
			v := ad.Bytes()
			switch ad.Type() {
			case fraPriority:
				r.Priority = binary.NativeEndian.Uint32(v)
			case fraFwmark:
				r.Mark = binary.NativeEndian.Uint32(v)
			case fraFwmask:
				r.Mask = binary.NativeEndian.Uint32(v)
			case fraTable:
				r.Table = binary.NativeEndian.Uint32(v)
			case fraProtocol:
				r.Protocol = v[0]
			case fraSuppressIfgroup, fraSuppressPrefixlen:
				// The kernel reports "no suppression" as -1 on every rule.
				if len(v) != 4 || binary.NativeEndian.Uint32(v) != ^uint32(0) {
					r.Plain = false
				}
			default:
				r.Plain = false
			}
		}
		if err := ad.Err(); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// Route is a route. Plain means only table, oif, priority and pref are set.
type Route struct {
	Family                byte
	Table                 uint32
	Protocol, Scope, Type uint8
	OIf, Priority         uint32
	Pref                  int // -1 when absent
	Flags                 uint32
	Default               bool
	Plain                 bool
}

func Routes(ctx context.Context, family byte) ([]Route, error) {
	c, err := dial(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	body := make([]byte, 12)
	body[0] = family
	msgs, err := c.Execute(netlink.Message{Header: netlink.Header{Type: msgGetRoute, Flags: netlink.Request | netlink.Dump}, Data: body})
	if err != nil {
		return nil, err
	}
	var out []Route
	for _, m := range msgs {
		if len(m.Data) < 12 || m.Header.Type != msgNewRoute {
			continue
		}
		h := m.Data
		r := Route{Family: h[0], Table: uint32(h[4]), Protocol: h[5], Scope: h[6], Type: h[7], Flags: binary.NativeEndian.Uint32(h[8:12]), Pref: -1,
			Default: h[1] == 0, Plain: h[1] == 0 && h[2] == 0 && h[3] == 0}
		ad, err := netlink.NewAttributeDecoder(m.Data[12:])
		if err != nil {
			return nil, err
		}
		for ad.Next() {
			v := ad.Bytes()
			switch ad.Type() {
			case rtaTable:
				r.Table = binary.NativeEndian.Uint32(v)
			case rtaOIF:
				r.OIf = binary.NativeEndian.Uint32(v)
			case rtaPriority:
				r.Priority = binary.NativeEndian.Uint32(v)
			case rtaPref:
				r.Pref = int(v[0])
			case rtaCache:
				if len(v) < 12 || binary.NativeEndian.Uint32(v[8:12]) != 0 {
					r.Plain = false
				}
			default:
				r.Plain = false // includes any destination, gateway, metrics, multipath
			}
		}
		if err := ad.Err(); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

func tableHeader(table uint32) byte {
	if table < 256 {
		return byte(table)
	}
	return 0
}

// ChangeRule adds or deletes `pref P fwmark M/K table T protocol 242`. Deletion
// treats omitted selectors as wildcards, so callers must prove uniqueness first.
func ChangeRule(ctx context.Context, family byte, add bool, table, prio, mark, mask uint32) error {
	c, err := dial(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	h := make([]byte, 12)
	h[0], h[4], h[7] = family, tableHeader(table), frActToTbl
	data := append(h, marshal(
		attr(fraPriority, ne32(prio)), attr(fraFwmark, ne32(mark)), attr(fraFwmask, ne32(mask)),
		attr(fraTable, ne32(table)), attr(fraProtocol, []byte{ProtocolCapture}))...)
	typ, flags := netlink.HeaderType(msgDelRule), netlink.Request|netlink.Acknowledge
	if add {
		typ, flags = msgNewRule, flags|netlink.Create|netlink.Excl
	}
	_, err = c.Execute(netlink.Message{Header: netlink.Header{Type: typ, Flags: flags}, Data: data})
	return err
}

// ChangeRoute adds or deletes `default dev IF table T protocol 242`: IPv4 uses
// metric 0 and link scope, IPv6 metric 1024.
func ChangeRoute(ctx context.Context, family byte, add bool, table uint32, ifindex int) error {
	c, err := dial(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	h := make([]byte, 12)
	h[0], h[4], h[5] = family, tableHeader(table), ProtocolCapture
	a := []netlink.Attribute{attr(rtaTable, ne32(table)), attr(rtaOIF, ne32(uint32(ifindex)))}
	h[6] = ScopeLink
	if family == AFInet6 {
		h[6] = ScopeUniverse
		a = append(a, attr(rtaPriority, ne32(1024)))
	}
	typ, flags := netlink.HeaderType(msgDelRoute), netlink.Request|netlink.Acknowledge
	if add {
		h[7] = routeUnicast
		typ, flags = msgNewRoute, flags|netlink.Create|netlink.Excl
	} else if family == AFInet6 {
		h[6] = 255 // RT_SCOPE_NOWHERE, as iproute2 sends on delete
	}
	_, err = c.Execute(netlink.Message{Header: netlink.Header{Type: typ, Flags: flags}, Data: append(h, marshal(a...)...)})
	return err
}
