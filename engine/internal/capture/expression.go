// SPDX-License-Identifier: GPL-3.0-or-later

package capture

import (
	"cmp"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"go4.org/netipx"
)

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

func prefixGroup(a, b []netip.Prefix, merge bool) ([]netip.Prefix, bool) {
	if len(a) == 0 {
		return b, true
	}
	if len(b) == 0 {
		return a, true
	}
	var x, y netipx.IPSetBuilder
	for _, p := range a {
		x.AddPrefix(p)
	}
	for _, p := range b {
		y.AddPrefix(p)
	}
	ys, _ := y.IPSet()
	if merge {
		x.AddSet(ys)
	} else {
		x.Intersect(ys)
	}
	xs, _ := x.IPSet()
	result := xs.Prefixes()
	return result, len(result) > 0
}

func normalizePorts(ranges []PortRange) []PortRange {
	slices.SortFunc(ranges, func(a, b PortRange) int { return cmp.Compare(a.First, b.First) })
	n := 0
	for _, r := range ranges {
		if n == 0 || int(r.First) > int(ranges[n-1].Last)+1 {
			ranges[n] = r
			n++
			continue
		}
		ranges[n-1].Last = max(ranges[n-1].Last, r.Last)
	}
	return ranges[:n]
}
func portRanges(ports []uint16, ranges []string) ([]PortRange, error) {
	result := make([]PortRange, 0, len(ports)+len(ranges))
	for _, p := range ports {
		result = append(result, PortRange{p, p})
	}
	for _, r := range ranges {
		left, right, ok := strings.Cut(r, ":")
		if !ok {
			return nil, errors.New("invalid port_range")
		}
		start, end := uint64(0), uint64(65535)
		var err error
		if left != "" {
			start, err = strconv.ParseUint(left, 10, 16)
		}
		if right != "" && err == nil {
			end, err = strconv.ParseUint(right, 10, 16)
		}
		if err != nil || start > end {
			return nil, errors.New("invalid port_range")
		}
		result = append(result, PortRange{uint16(start), uint16(end)})
	}
	return normalizePorts(result), nil
}
func portGroup(a, b []PortRange, merge bool) ([]PortRange, bool) {
	if len(a) == 0 {
		return b, true
	}
	if len(b) == 0 {
		return a, true
	}
	if merge {
		return normalizePorts(append(slices.Clone(a), b...)), true
	}
	var result []PortRange
	for i, j := 0, 0; i < len(a) && j < len(b); {
		start, end := max(a[i].First, b[j].First), min(a[i].Last, b[j].Last)
		if start <= end {
			result = append(result, PortRange{start, end})
		}
		if a[i].Last < b[j].Last {
			i++
		} else {
			j++
		}
	}
	return result, len(result) > 0
}

func weight(a Alternative) int { return 1 + len(a.Source) + len(a.Destination) + len(a.Ports) }

// A default route referencing a single default set member merges each native
// address/port group by union. Network is an ordinary AND item in both rules.
// All other set references and logical AND combine complete predicates.
func (c *compiler) product(as, bs []Alternative, merge bool) ([]Alternative, error) {
	if len(as)*len(bs) > maxAlternatives {
		return nil, errLimit
	}
	var out []Alternative
	for _, a := range as {
		for _, b := range bs {
			if err := c.charge(weight(a) + weight(b)); err != nil {
				return nil, err
			}
			x := a
			if x.Network != "" && b.Network != "" && x.Network != b.Network {
				continue
			}
			if x.Network == "" {
				x.Network = b.Network
			}
			var ok bool
			if x.Source, ok = prefixGroup(a.Source, b.Source, merge); !ok {
				continue
			}
			if x.Destination, ok = prefixGroup(a.Destination, b.Destination, merge); !ok {
				continue
			}
			if x.Ports, ok = portGroup(a.Ports, b.Ports, merge); !ok {
				continue
			}
			out = append(out, x)
		}
	}
	return out, nil
}
func appendAlts(a, b []Alternative) ([]Alternative, error) {
	if len(a)+len(b) > maxAlternatives {
		return nil, errLimit
	}
	return append(a, b...), nil
}

// Raw IP packets have one address family. Emit family-consistent alternatives
// so consumers can use ordinary IPv4 or IPv6 classifiers for each.
func finish(alts []Alternative, designated bool) ([]Alternative, error) {
	var out []Alternative
	for _, a := range alts {
		if designated && len(a.Destination) == 0 {
			return nil, errors.New("capture alternative requires a destination prefix")
		}
		if len(a.Ports) > 0 && a.Network != "tcp" && a.Network != "udp" {
			return nil, errors.New("port predicates require tcp or udp")
		}
		if len(a.Source)+len(a.Destination) == 0 {
			out = append(out, a)
			continue
		}
		for _, v4 := range []bool{true, false} {
			x := a
			x.Source = family(a.Source, v4)
			x.Destination = family(a.Destination, v4)
			if len(a.Source) > 0 && len(x.Source) == 0 || len(a.Destination) > 0 && len(x.Destination) == 0 {
				continue
			}
			out = append(out, x)
		}
	}
	if designated && len(out) == 0 {
		return nil, errors.New("designated rule matches no packets")
	}
	return out, nil
}
func family(ps []netip.Prefix, v4 bool) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range ps {
		if p.Addr().Is4() == v4 {
			out = append(out, p)
		}
	}
	return out
}
