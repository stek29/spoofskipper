// SPDX-License-Identifier: GPL-3.0-or-later

package kernelcapture

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/stek29/spoofskipper/engine/internal/kernelcapture/recovery"
	"go4.org/netipx"
)

type setSpec struct {
	kind   string
	values []string
}

func endpoint(value, kind string) (netip.Addr, error) {
	if kind != "inet_service" {
		return netip.ParseAddr(value)
	}
	n, err := strconv.ParseUint(value, 10, 16)
	return netip.AddrFrom4([4]byte{0, 0, byte(n >> 8), byte(n)}), err
}
func extent(value, kind string) (netipx.IPRange, error) {
	if strings.Contains(value, "/") {
		p, err := netip.ParsePrefix(value)
		if err != nil {
			return netipx.IPRange{}, err
		}
		return netipx.RangeOfPrefix(p), nil
	}
	first, last, ranged := strings.Cut(value, "-")
	if !ranged {
		last = first
	}
	a, err := endpoint(first, kind)
	if err != nil {
		return netipx.IPRange{}, err
	}
	z, err := endpoint(last, kind)
	if err != nil {
		return netipx.IPRange{}, err
	}
	r := netipx.IPRangeFrom(a, z)
	if !r.IsValid() {
		return netipx.IPRange{}, errors.New("invalid nft interval")
	}
	return r, nil
}
func nftValue(raw any) (string, error) {
	switch v := raw.(type) {
	case string:
		return v, nil
	case float64:
		if v >= 0 && v <= 65535 && v == float64(uint16(v)) {
			return strconv.Itoa(int(v)), nil
		}
	case map[string]any:
		if r, ok := v["range"].([]any); ok && len(r) == 2 {
			return fmt.Sprint(r[0]) + "-" + fmt.Sprint(r[1]), nil
		}
		if p, ok := v["prefix"].(map[string]any); ok {
			return fmt.Sprint(p["addr"]) + "/" + fmt.Sprint(p["len"]), nil
		}
	}
	return "", errors.New("unknown nft interval representation")
}
func intervals(values []string, kind string) (*netipx.IPSet, error) {
	var builder netipx.IPSetBuilder
	for _, value := range values {
		r, err := extent(value, kind)
		if err != nil {
			return nil, err
		}
		builder.AddRange(r)
	}
	return builder.IPSet()
}

type nftRule struct {
	Chain, Comment string
	Expr           []json.RawMessage
}

func ruleExpressions(expr []json.RawMessage) ([]byte, error) {
	canonical := slices.Clone(expr)
	for index, raw := range canonical {
		var statement, match, right map[string]json.RawMessage
		var members []json.RawMessage
		if json.Unmarshal(raw, &statement) != nil ||
			json.Unmarshal(statement["match"], &match) != nil ||
			json.Unmarshal(match["right"], &right) != nil ||
			json.Unmarshal(right["set"], &members) != nil || len(members) < 2 {
			continue
		}
		slices.SortFunc(members, func(left, right json.RawMessage) int {
			return bytes.Compare(left, right)
		})
		var err error
		if right["set"], err = json.Marshal(members); err != nil {
			return nil, err
		}
		if match["right"], err = json.Marshal(right); err != nil {
			return nil, err
		}
		if statement["match"], err = json.Marshal(match); err != nil {
			return nil, err
		}
		if canonical[index], err = json.Marshal(statement); err != nil {
			return nil, err
		}
	}
	return json.Marshal(canonical)
}

func (p *program) checkRule(rule *nftRule, index int) ([32]byte, error) {
	if index >= len(p.rules) || rule.Chain != "classify" || rule.Comment != p.rules[index] || len(rule.Expr) == 0 {
		return [32]byte{}, errors.New("staged classifier rule differs from program")
	}
	raw, err := ruleExpressions(rule.Expr)
	return sha256.Sum256(raw), err
}

// Echo gives the compiled expression for each submitted rule in nft's own
// canonical form (e.g. it elides redundant transport guards). Compare it with
// a separate stateless dump before the generation can gain any hooks.
func (b *Backend) stageBatch(ctx context.Context, p *program, script string) error {
	if !strings.Contains(script, "add rule ") {
		return b.owner.Transaction(ctx, script)
	}
	raw, err := b.owner.Command(ctx, script, "nft", "-e", "-s", "-n", "-j", "-f", "-")
	if err != nil {
		return err
	}
	return p.recordEcho(raw, false)
}
func (p *program) recordEcho(raw []byte, live bool) error {
	var echo struct {
		Nftables []struct{ Add struct{ Rule *nftRule } }
	}
	if json.Unmarshal(raw, &echo) != nil {
		return errors.New("missing nft stage acknowledgement")
	}
	for _, obj := range echo.Nftables {
		if r := obj.Add.Rule; r != nil {
			if live && (r.Chain == "ingress" || r.Chain == "output" && p.output) {
				if _, dup := p.hookRules[r.Chain]; dup || len(r.Expr) == 0 {
					return errors.New("invalid capture hook acknowledgement")
				}
				expr, err := ruleExpressions(r.Expr)
				if err != nil {
					return err
				}
				p.hookRules[r.Chain] = sha256.Sum256(expr)
				continue
			}
			digest, err := p.checkRule(r, len(p.compiled))
			if err != nil {
				return err
			}
			p.compiled = append(p.compiled, digest)
		}
	}
	return nil
}

// Verify the entire multi-transaction fill before attaching hooks. nft can
// present the same intervals as prefixes, singletons or merged ranges.
func (b *Backend) stageInventory(ctx context.Context, p *program) ([]byte, error) {
	return b.owner.Command(ctx, "", "nft", "-s", "-n", "-j", "list", "table", "inet", p.table)
}

func (b *Backend) verifyStage(ctx context.Context, p *program) error {
	raw, err := b.stageInventory(ctx, p)
	if err != nil {
		return err
	}
	if err := p.verifyInventory(raw, false); err != nil {
		return err
	}
	p.verified, err = inventoryDigest(raw, false)
	return err
}

// Validate one observed generation against the program and the expressions
// nft acknowledged. Only verified live bytes may establish the audit baseline.
func (p *program) verifyInventory(raw []byte, live bool) error {
	var listing struct {
		Nftables []struct {
			Rule  *nftRule
			Chain *struct {
				Name, Hook, Type, Policy string
				Prio                     int
			}
			Counter *struct{ Name string }
			Table   *recovery.Table
			Set     *struct {
				Name, Type string
				Elem       []any
				Flags      []string
				Timeout    int
			}
		}
	}
	if json.Unmarshal(raw, &listing) != nil {
		return errors.New("invalid staged nft inventory")
	}
	seen := 0
	gate := false
	hooks := map[string]bool{}
	var chains []string
	var rules [][32]byte
	counter, tableSeen := false, false
	for _, obj := range listing.Nftables {
		if t := obj.Table; t != nil {
			tableSeen = t.Name == p.table && t.Comment == "ss-owner-"+p.token && len(t.Flags) == 0
		}
		if c := obj.Counter; c != nil {
			if counter || c.Name != "captured" {
				return errors.New("unexpected staged counter")
			}
			counter = true
		}
		if chain := obj.Chain; chain != nil {
			if live && (chain.Name == "ingress" || chain.Name == "output" && p.output) {
				hook, kind := "prerouting", "filter"
				if chain.Name == "output" {
					hook, kind = "output", "route"
				}
				if chain.Hook != hook || chain.Type != kind || chain.Prio != -99 || chain.Policy != "accept" {
					return errors.New("incorrect live capture hook")
				}
			} else if chain.Hook != "" || chain.Type != "" {
				return errors.New("staged chain already hooked")
			}
			chains = append(chains, chain.Name)
		}
		if r := obj.Rule; r != nil {
			if live && (r.Chain == "ingress" || r.Chain == "output" && p.output) {
				expr, err := ruleExpressions(r.Expr)
				if err != nil || hooks[r.Chain] || sha256.Sum256(expr) != p.hookRules[r.Chain] {
					return errors.New("incorrect live capture hook rule")
				}
				hooks[r.Chain] = true
				continue
			}
			digest, err := p.checkRule(r, len(rules))
			if err != nil {
				return err
			}
			rules = append(rules, digest)
		}
		set := obj.Set
		if set == nil {
			continue
		}
		if live && set.Name == "lease" {
			if gate || set.Type != "nf_proto" || set.Timeout != 60 || !slices.Equal(set.Flags, []string{"timeout"}) || len(set.Elem) != 2 {
				return errors.New("invalid live capture lease")
			}
			var families []uint64
			for _, e := range set.Elem {
				obj, _ := e.(map[string]any)
				v, _ := obj["elem"].(map[string]any)
				if recovery.InventoryNumber(v["expires"]) > 60 || v["timeout"] != nil && recovery.InventoryNumber(v["timeout"]) != 60 {
					return errors.New("incorrect live capture lease duration")
				}
				families = append(families, recovery.InventoryNumber(v["val"]))
			}
			slices.Sort(families)
			if !slices.Equal(families, []uint64{2, 10}) {
				return errors.New("incomplete live capture lease")
			}
			gate = true
			continue
		}
		want, ok := p.expected[set.Name]
		if !ok || want.kind != set.Type || !slices.Equal(set.Flags, []string{"interval"}) || set.Timeout != 0 {
			return errors.New("unexpected staged nft set")
		}
		values := make([]string, 0, len(set.Elem))
		for _, e := range set.Elem {
			s, err := nftValue(e)
			if err != nil {
				return err
			}
			values = append(values, s)
		}
		a, err := intervals(want.values, want.kind)
		if err != nil {
			return err
		}
		b, err := intervals(values, want.kind)
		if err != nil {
			return err
		}
		if !a.Equal(b) {
			return errors.New("incomplete staged nft membership")
		}
		seen++
	}
	slices.Sort(chains)
	expectedChains := []string{"classify", "owner_" + p.token}
	if live {
		expectedChains = append(expectedChains, "ingress")
		if p.output {
			expectedChains = append(expectedChains, "output")
		}
		slices.Sort(expectedChains)
		if !gate || !hooks["ingress"] || p.output && !hooks["output"] {
			return errors.New("live capture hooks incomplete")
		}
	}
	if !tableSeen || !counter || !slices.Equal(chains, expectedChains) || len(rules) != len(p.rules) || !slices.Equal(rules, p.compiled) {
		return errors.New("incomplete staged classifier")
	}
	if seen != len(p.expected) {
		return errors.New("staged nft set missing")
	}

	return nil
}

// nft's JSON output includes runtime counters and remaining element lifetime
// even in stateless mode. Ignore those fields for live inventories.
func inventoryDigest(raw []byte, live bool) ([32]byte, error) {
	var list struct{ Nftables []map[string]json.RawMessage }
	if err := json.Unmarshal(raw, &list); err != nil {
		return [32]byte{}, err
	}
	hash := sha256.New()
	enc := json.NewEncoder(hash)
	for _, entry := range list.Nftables {
		if data, ok := entry["rule"]; ok {
			var rule map[string]json.RawMessage
			if err := json.Unmarshal(data, &rule); err != nil {
				return [32]byte{}, err
			}
			var expr []json.RawMessage
			if err := json.Unmarshal(rule["expr"], &expr); err != nil {
				return [32]byte{}, err
			}
			var err error
			if rule["expr"], err = ruleExpressions(expr); err != nil {
				return [32]byte{}, err
			}
			if entry["rule"], err = json.Marshal(rule); err != nil {
				return [32]byte{}, err
			}
		}
		if data, ok := entry["counter"]; ok && live {
			var counter map[string]json.RawMessage
			if err := json.Unmarshal(data, &counter); err != nil {
				return [32]byte{}, err
			}
			delete(counter, "bytes")
			delete(counter, "packets")
			entry["counter"], _ = json.Marshal(counter)
		}
		if data, ok := entry["set"]; ok && live {
			var header struct{ Name string }
			if err := json.Unmarshal(data, &header); err != nil {
				return [32]byte{}, err
			}
			if header.Name == "lease" {
				var gate map[string]any
				if err := json.Unmarshal(data, &gate); err != nil {
					return [32]byte{}, err
				}
				elements, _ := gate["elem"].([]any)
				for _, e := range elements {
					obj, _ := e.(map[string]any)
					val, _ := obj["elem"].(map[string]any)
					delete(val, "expires")
				}
				entry["set"], _ = json.Marshal(gate)
			}
		}
		if err := enc.Encode(entry); err != nil {
			return [32]byte{}, err
		}
	}
	return [32]byte(hash.Sum(nil)), nil
}
