// SPDX-License-Identifier: GPL-3.0-or-later

package capture

import (
	"cmp"
	"errors"
	"net/netip"
	"slices"
	"strings"

	"go4.org/netipx"
)

// prefixes parses CIDRs or bare addresses and returns the minimal sorted union.
func prefixes(values []string) ([]netip.Prefix, error) {
	var b netipx.IPSetBuilder
	for _, value := range values {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			addr, err := netip.ParseAddr(value)
			if err != nil {
				return nil, errors.New("invalid IP prefix")
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		if !prefix.IsValid() || prefix.Addr().Is4In6() || strings.Contains(value, "%") {
			return nil, errors.New("mapped or scoped address unsupported")
		}
		b.AddPrefix(prefix)
	}
	set, err := b.IPSet()
	if err != nil {
		return nil, err
	}
	return set.Prefixes(), nil
}

// unionPrefixes merges parsed prefix groups into one minimal sorted union.
func unionPrefixes(groups ...[]netip.Prefix) ([]netip.Prefix, error) {
	var b netipx.IPSetBuilder
	for _, group := range groups {
		for _, p := range group {
			b.AddPrefix(p)
		}
	}
	set, err := b.IPSet()
	if err != nil {
		return nil, err
	}
	return set.Prefixes(), nil
}

// mergeRanges sorts port ranges and merges overlapping or adjacent ones.
func mergeRanges(ranges []PortRange) []PortRange {
	sorted := slices.Clone(ranges)
	slices.SortFunc(sorted, func(a, b PortRange) int { return cmp.Compare(a.First, b.First) })
	var out []PortRange
	for _, r := range sorted {
		if n := len(out); n > 0 && int(r.First) <= int(out[n-1].Last)+1 {
			out[n-1].Last = max(out[n-1].Last, r.Last)
			continue
		}
		out = append(out, r)
	}
	return out
}

func (m Match) equal(o Match) bool {
	return m.Network == o.Network && slices.Equal(m.Ports, o.Ports) && m.NFTExtra.equal(o.NFTExtra)
}

// expand makes the implicit network of a port-only match explicit.
func (m Match) expand() []Match {
	if m.Network == "" && len(m.Ports) > 0 {
		return []Match{{Network: "tcp", Ports: m.Ports}, {Network: "udp", Ports: m.Ports}}
	}
	return []Match{m}
}

// intersect returns the packets selected by both matches, or false when
// none can be. Both must be expanded.
func (m Match) intersect(o Match) (Match, bool) {
	switch {
	case m.Network == "":
		return o, true
	case o.Network == "":
		return m, true
	case m.Network != o.Network:
		return Match{}, false
	case m.Ports == nil:
		return o, true
	case o.Ports == nil:
		return m, true
	}
	out := Match{Network: m.Network, Ports: []PortRange{}, NFTExtra: o.NFTExtra}
	for _, a := range m.Ports {
		for _, b := range o.Ports {
			if lo, hi := max(a.First, b.First), min(a.Last, b.Last); lo <= hi {
				out.Ports = append(out.Ports, PortRange{lo, hi})
			}
		}
	}
	out.Ports = mergeRanges(out.Ports)
	return out, len(out.Ports) > 0
}

// group collects destinations that share one transport.
type group struct {
	dst []netip.Prefix
	m   Match
}

func addGroup(groups []group, dst []netip.Prefix, m Match) []group {
	for i := range groups {
		if groups[i].m.equal(m) {
			groups[i].dst = append(groups[i].dst, dst...)
			return groups
		}
	}
	return append(groups, group{slices.Clone(dst), m})
}
