// SPDX-License-Identifier: GPL-3.0-or-later

// Package kernelcapture steers configured Linux packet tuples into a serving TUN.
package kernelcapture

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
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
func (p *program) set(kind string, values []string) (string, error) {
	if len(values) == 1 {
		return values[0], nil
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
	for len(values) > 0 {
		n := min(256, len(values))
		if err := p.line("add element inet %s %s { %s }", p.table, name, strings.Join(values[:n], ", ")); err != nil {
			return "", err
		}
		values = values[n:]
	}
	return "@" + name, nil
}

func (p *program) addr(terms []string, prefixes []netip.Prefix, v4 bool, direction string) ([]string, bool, error) {
	if len(prefixes) == 0 {
		return terms, true, nil
	}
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
	return append(terms, family, direction, val), true, err
}

func (p *program) rule(expr string) error {
	label := fmt.Sprintf("%x", sha256.Sum256([]byte(expr)))
	p.rules = append(p.rules, label)
	return p.line("add rule inet %s classify %s comment \"%s\"", p.table, expr, label)
}
func (p *program) alternative(a capture.Alternative, v4 bool, verdict string) error {
	terms, ok, err := p.addr(nil, a.Destination, v4, "daddr")
	if err != nil || !ok {
		return err
	}
	terms, ok, err = p.addr(terms, a.Source, v4, "saddr")
	if err != nil || !ok {
		return err
	}
	if len(a.Source) == 0 && len(a.Destination) == 0 {
		if !v4 && a.Network != "icmp" {
			return nil
		} // A wildcard already covers both IP families.
	}
	if a.Network == "icmp" {
		if v4 {
			terms = append(terms, "meta", "nfproto", "ipv4", "meta", "l4proto", "icmp")
		} else {
			terms = append(terms, "meta", "nfproto", "ipv6", "meta", "l4proto", "ipv6-icmp")
		}
	} else if a.Network != "" {
		if a.Network != "tcp" && a.Network != "udp" {
			return errors.New("unknown capture network")
		}
		terms = append(terms, "meta", "l4proto", a.Network)
	}
	if len(a.Ports) > 0 {
		if a.Network == "" {
			return errors.New("capture port requires transport")
		}
		vals := make([]string, len(a.Ports))
		for i, r := range a.Ports {
			vals[i] = strconv.Itoa(int(r.First))
			if r.First != r.Last {
				vals[i] += "-" + strconv.Itoa(int(r.Last))
			}
		}
		ports, err := p.set("inet_service", vals)
		if err != nil {
			return err
		}
		terms = append(terms, a.Network, "dport", ports)
	}
	return p.rule(strings.TrimSpace(strings.Join(terms, " ") + " " + verdict))
}

func build(plan *capture.Plan, table, token string) (*program, string, error) {
	p := &program{table: table, token: token, output: plan.Host.Output, hookRules: map[string][32]byte{}, expected: map[string]setSpec{}}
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
		if err := p.rule(fmt.Sprintf("meta mark & %#x != 0 return", h.BypassMark)); err != nil {
			return nil, "", err
		}
	}
	for _, r := range plan.Rules {
		verdict := "counter return"
		if r.Capture {
			verdict = fmt.Sprintf("counter name captured meta mark set meta mark & %#x | %#x return", ^h.Mask, h.Mark)
		}
		for _, a := range r.Alternatives {
			for _, v4 := range []bool{true, false} {
				if err := p.alternative(a, v4, verdict); err != nil {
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
