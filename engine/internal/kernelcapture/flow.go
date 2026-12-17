// SPDX-License-Identifier: GPL-3.0-or-later

package kernelcapture

import (
	"errors"
	"fmt"
	"slices"

	"github.com/stek29/spoofskipper/engine/internal/capture"
	"github.com/stek29/spoofskipper/engine/internal/kernelcapture/nfnl"
)

// Each set belongs to one UDP destination port, rule and address family.
// The addresses and source port complete the directional five-tuple.
func (p *program) flowRules(scope []frag, v4 bool, extra *capture.NFTExtra, steer frag) error {
	const capacity = 128
	if len(p.flows) >= 64 {
		return errors.New("too many dynamic capture sets")
	}
	if p.flows == nil {
		p.flows = make(map[string]nfnl.SetDef)
	}
	name := fmt.Sprintf("flows%d", len(p.flows))
	kind, off, width := uint32(nfnl.TypeIP6Addr), uint32(8), uint32(16)
	if v4 {
		kind, off, width = nfnl.TypeIPAddr, 12, 4
	}
	// nft concatenated data types use six bits per component and align
	// each key field to a 32-bit register.
	def := nfnl.SetDef{
		Name: name, KeyType: kind<<12 | kind<<6 | nfnl.TypeInetService,
		KeyLen: 2*width + 4, TimeoutMs: uint64(extra.FlowTimeout.Milliseconds()), DynamicSize: capacity,
	}
	if err := p.add(nfnl.AddSet(p.table, def)); err != nil {
		return err
	}
	p.flows[name] = def

	// Use a separate load per field so nft can decode the concatenation.
	// Linux dumps aligned starts as 128-bit registers 1, 2, 3. The other
	// IPv4 fields use 32-bit aliases NFT_REG32_01 and NFT_REG32_02.
	src := nfnl.Payload(nfnl.BaseNetwork, off, width)
	dst := nfnl.Payload(nfnl.BaseNetwork, off+width, width)
	port := nfnl.Payload(nfnl.BaseTransp, 0, 2)
	dst.Reg, port.Reg = 2, 3
	if v4 {
		dst.Reg, port.Reg = 9, 10
	}
	key := []nfnl.Expr{src, dst, port}
	learn := slices.Clone(scope)
	for _, c := range extra.Payload {
		learn = append(learn, frag{fmt.Sprintf("udp payload[%d] == %x", c.Offset, c.Bytes), []nfnl.Expr{
			nfnl.Payload(nfnl.BaseTransp, 8+c.Offset, uint32(len(c.Bytes))), nfnl.Cmp(nfnl.CmpEq, c.Bytes),
		}})
	}
	if err := p.rule(learn, frag{"update @" + name, append(slices.Clone(key), nfnl.Update(name))}); err != nil {
		return err
	}
	// The first datagram and all later packets share this path. A full
	// set cannot turn a failed admission into a port-wide match.
	known := frag{"lookup and refresh @" + name, append(key, nfnl.Lookup(name), nfnl.Update(name))}
	return p.rule(append(scope, known), steer)
}
