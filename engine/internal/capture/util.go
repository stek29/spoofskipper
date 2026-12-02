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

// Exactly the raw-IP exclusions in sing/common/network.IsPublicAddr, which the
// template's `ip_is_private` route rule sends to the direct outbound before
// any capture rule.
var privateCIDRs = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "224.0.0.0/4", "169.254.0.0/16", "0.0.0.0", "fc00::/7", "::1", "ff00::/8", "fe80::/10", "::"}

// publicOnly removes the private and special-purpose ranges from a union.
func publicOnly(ps []netip.Prefix) ([]netip.Prefix, error) {
	var b netipx.IPSetBuilder
	for _, p := range ps {
		b.AddPrefix(p)
	}
	private, err := prefixes(privateCIDRs)
	if err != nil {
		return nil, err
	}
	for _, p := range private {
		b.RemovePrefix(p)
	}
	set, err := b.IPSet()
	if err != nil {
		return nil, err
	}
	return set.Prefixes(), nil
}

// portRanges sorts ports and merges adjacent values into inclusive ranges.
func portRanges(ports []uint16) []PortRange {
	sorted := slices.Clone(ports)
	slices.SortFunc(sorted, cmp.Compare[uint16])
	var out []PortRange
	for _, p := range sorted {
		if n := len(out); n > 0 && int(p) <= int(out[n-1].Last)+1 {
			out[n-1].Last = max(out[n-1].Last, p)
			continue
		}
		out = append(out, PortRange{p, p})
	}
	return out
}
