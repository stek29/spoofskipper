// SPDX-License-Identifier: GPL-3.0-or-later

// Package kernelcapture steers configured Linux packet tuples into a serving TUN.
package kernelcapture

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/stek29/spoofskipper/engine/internal/capture"
)

// Each batch is one nft transaction. Large generations populate an unhooked
// table; the final transaction attaches both hooks and removes the old table.
const batchSize = 32 << 10
const maxProgramSize = 12 << 20
const maxElements = 131072

type program struct {
	verified              [32]byte
	output                bool
	hookRules             map[string][32]byte
	expected              map[string]setSpec
	named                 map[string]string
	token                 string
	rules                 []string
	compiled              [][32]byte
	batches               []string
	pending               strings.Builder
	total, elements, sets int
	table                 string
}

func (p *program) line(format string, args ...any) error {
	s := fmt.Sprintf(format, args...) + "\n"
	p.total += len(s)
	if len(s) > batchSize || p.total > maxProgramSize {
		return errors.New("capture exceeds nft transaction budget")
	}
	if p.pending.Len()+len(s) > batchSize {
		p.flush()
	}
	p.pending.WriteString(s)
	return nil
}
func (p *program) flush() {
	if p.pending.Len() > 0 {
		p.batches = append(p.batches, p.pending.String())
		p.pending.Reset()
	}
}

// set declares an interval set once per distinct content. A single value
// stays an inline literal.
func (p *program) set(kind string, values []string) (string, error) {
	if len(values) == 1 {
		return values[0], nil
	}
	key := kind + " " + strings.Join(values, ",")
	if name, ok := p.named[key]; ok {
		return name, nil
	}
	p.elements += len(values)
	if p.elements > maxElements {
		return "", errors.New("capture exceeds nft element budget")
	}
	p.sets++
	name := fmt.Sprintf("s%d", p.sets)
	p.expected[name] = setSpec{kind, values}
	if err := p.line("add set inet %s %s { type %s; flags interval; auto-merge; }", p.table, name, kind); err != nil {
		return "", err
	}
	for rest := values; len(rest) > 0; {
		n := min(256, len(rest))
		if err := p.line("add element inet %s %s { %s }", p.table, name, strings.Join(rest[:n], ", ")); err != nil {
			return "", err
		}
		rest = rest[n:]
	}
	name = "@" + name
	p.named[key] = name
	return name, nil
}

// addr returns the match terms for the prefixes of one address family, or
// false when none belong to it.
func (p *program) addr(prefixes []netip.Prefix, v4 bool, direction string) ([]string, bool, error) {
	vals := make([]string, 0, len(prefixes))
	for _, prefix := range prefixes {
		if prefix.Addr().Is4() == v4 {
			vals = append(vals, prefix.Masked().String())
		}
	}
	if len(vals) == 0 {
		return nil, false, nil
	}
	kind, family := "ipv6_addr", "ip6"
	if v4 {
		kind, family = "ipv4_addr", "ip"
	}
	val, err := p.set(kind, vals)
	return []string{family, direction, val}, true, err
}

func (p *program) rule(terms []string, verdict string) error {
	expr := strings.Join(append(slices.Clone(terms), verdict), " ")
	label := fmt.Sprintf("%x", sha256.Sum256([]byte(expr)))
	p.rules = append(p.rules, label)
	return p.line("add rule inet %s classify %s comment \"%s\"", p.table, expr, label)
}

// match returns the transport terms of one alternative.
func (p *program) match(m capture.Match) ([]string, error) {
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
	terms := []string{"meta", "l4proto", m.Network}
	if len(m.Ports) > 0 {
		vals := make([]string, len(m.Ports))
		for i, r := range m.Ports {
			vals[i] = strconv.Itoa(int(r.First))
			if r.First != r.Last {
				vals[i] += "-" + strconv.Itoa(int(r.Last))
			}
		}
		ports, err := p.set("inet_service", vals)
		if err != nil {
			return nil, err
		}
		terms = append(terms, m.Network, "dport", ports)
	}
	return terms, nil
}

func build(plan *capture.Plan, table, token string) (*program, string, error) {
	p := &program{table: table, token: token, output: plan.Host.Output, hookRules: map[string][32]byte{}, expected: map[string]setSpec{}, named: map[string]string{}}
	if err := p.line("create table inet %s { comment \"ss-owner-%s\"; }", table, token); err != nil {
		return nil, "", err
	}
	if err := p.line("add chain inet %s owner_%s", table, token); err != nil {
		return nil, "", err
	}
	if err := p.line("add counter inet %s captured", table); err != nil {
		return nil, "", err
	}
	if err := p.line("add chain inet %s classify", table); err != nil {
		return nil, "", err
	}
	h := plan.Host
	if h.BypassMark != 0 {
		if err := p.rule(strings.Fields(fmt.Sprintf("meta mark & %#x != 0", h.BypassMark)), "return"); err != nil {
			return nil, "", err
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
				return nil, "", err
			}
			if !ok {
				continue
			}
			dst, ok, err := p.addr(r.Destination, v4, "daddr")
			if err != nil {
				return nil, "", err
			}
			if ok {
				scope, err := p.match(r.Scope)
				if err != nil {
					return nil, "", err
				}
				if err := p.rule(slices.Concat(dst, scope, src), "counter return"); err != nil {
					return nil, "", err
				}
			}
		}
	}
	steer := fmt.Sprintf("counter name captured meta mark set meta mark & %#x | %#x return", ^h.Mask, h.Mark)
	for _, r := range plan.Rules {
		for _, v4 := range []bool{true, false} {
			dst, ok, err := p.addr(r.Destination, v4, "daddr")
			if err != nil {
				return nil, "", err
			}
			if !ok {
				continue
			}
			for _, m := range r.Match {
				terms, err := p.match(m)
				if err != nil {
					return nil, "", err
				}
				if err := p.rule(append(slices.Clone(dst), terms...), steer); err != nil {
					return nil, "", err
				}
			}
		}
	}
	p.flush()
	q := &program{}
	names := make([]string, len(h.IngressInterfaces))
	for i, name := range h.IngressInterfaces {
		names[i] = strconv.Quote(name)
	}
	// Run after destination NAT. Output uses a route chain so marking repeats
	// the route lookup. A lease bounds orphan interception even for persistent TUNs.
	_ = q.line("add set inet %s lease { type nf_proto; flags timeout; timeout 60s; }", table)
	_ = q.line("add element inet %s lease { ipv4, ipv6 }", table)
	_ = q.line("add chain inet %s ingress { type filter hook prerouting priority -99; policy accept; }", table)
	_ = q.line("add rule inet %s ingress iifname { %s } meta nfproto @lease jump classify", table, strings.Join(names, ", "))
	if h.Output {
		_ = q.line("add chain inet %s output { type route hook output priority -99; policy accept; }", table)
		_ = q.line("add rule inet %s output meta nfproto @lease jump classify", table)
	}
	return p, q.pending.String(), nil
}
