// SPDX-License-Identifier: GPL-3.0-or-later

package capture

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

const snapshotKey = "kernel_capture_snapshot"

type Source struct {
	Tag, Path, Digest string
}

// Refresh replaces all referenced local snapshots from a new read generation.
// The caller owns path resolution, bounded reads and generation verification.
func Refresh(snapshot object, read func(string) ([]byte, error)) (object, object, *Plan, error) {
	if read == nil {
		return nil, nil, nil, errors.New("refresh requires a source reader")
	}
	config := maps.Clone(snapshot)
	route, _ := snapshot["route"].(object)
	r := maps.Clone(route)
	if declarations, ok := route["rule_set"].([]any); ok {
		clean := make([]any, len(declarations))
		for i, raw := range declarations {
			decl, _ := raw.(object)
			clean[i] = raw
			if _, exists := decl[snapshotKey]; exists {
				copy := maps.Clone(decl)
				delete(copy, snapshotKey)
				clean[i] = copy
			}
		}
		r["rule_set"] = clean
	}
	if r != nil {
		config["route"] = r
	}
	return Compile(config, read)
}

// resolve returns the destination groups of one referenced rule set: its
// ip_cidr rules grouped by their optional transport restriction.
func (c *compiler) resolve(tag string) ([]group, error) {
	if set, ok := c.compiled[tag]; ok {
		return set, nil
	}
	var set []group
	idx, ok := c.sets[tag]
	if !ok {
		return set, errors.New("unknown tag")
	}
	decl, _ := c.declarations[idx].(object)
	check := maps.Clone(decl)
	delete(check, snapshotKey)
	data, err := json.Marshal(check)
	if err != nil || len(data) > MaxSourceBytes {
		return set, errLimit
	}
	if err = checkDepth(data); err != nil {
		return set, err
	}
	var spec option.RuleSet
	if err = json.Unmarshal(data, &spec); err != nil {
		return set, errors.New("invalid native declaration")
	}
	if len(spec.Tag) != 1 {
		return set, errors.New("capture requires a single-tag declaration")
	}
	var rules []any
	switch spec.Type {
	case C.RuleSetTypeInline:
		c.bytes += len(data)
		if c.bytes > maxSourceTotal {
			return set, errLimit
		}
		rules, _ = decl["rules"].([]any)
	case C.RuleSetTypeLocal:
		if spec.Format != C.RuleSetFormatSource {
			return set, errors.New("capture requires a native source JSON rule set")
		}
		path := strings.ReplaceAll(spec.LocalOptions.Path, C.RuleSetTagPlaceholder, tag)
		if path == "" {
			return set, errors.New("missing local source path")
		}
		var raw []byte
		if c.read != nil {
			raw, err = c.read(path)
		} else {
			encoded, ok := decl[snapshotKey].(string)
			if !ok || len(encoded) > base64.StdEncoding.EncodedLen(MaxSourceBytes) {
				return set, errors.New("missing or oversized local source snapshot")
			}
			raw, err = base64.StdEncoding.DecodeString(encoded)
		}
		if err != nil {
			return set, fmt.Errorf("read source snapshot: %w", err)
		}
		c.bytes += len(raw)
		if len(raw) > MaxSourceBytes || c.bytes > maxSourceTotal {
			return set, errLimit
		}
		if err = checkDepth(raw); err != nil {
			return set, err
		}
		var src option.PlainRuleSetCompat
		if err = json.Unmarshal(raw, &src); err != nil {
			return set, errors.New("invalid native source JSON")
		}
		plain, err := src.Upgrade()
		if err != nil {
			return set, errors.New("unsupported native source version")
		}
		// Serialize the pinned decoder's interpretation into the core configuration.
		// The matcher and core consume the same native rules even across recovery.
		if err = decode(plain.Rules, &rules); err != nil {
			return set, err
		}
		inline := object{"type": "inline", "tag": tag, "rules": rules}
		durable := maps.Clone(decl)
		durable[snapshotKey] = base64.StdEncoding.EncodeToString(raw)
		c.declarations[idx] = durable
		c.nativeSets[idx] = inline
		c.sources = append(c.sources, Source{tag, path, fmt.Sprintf("%x", sha256.Sum256(raw))})
	default:
		return set, errors.New("capture supports only inline or local source sets")
	}
	if len(rules) == 0 || len(rules) > maxSetRules {
		return set, errors.New("empty or oversized rule set")
	}
	for i, raw := range rules {
		rule, _ := raw.(object)
		gs, err := setGroups(rule)
		if err != nil {
			return nil, fmt.Errorf("rules[%d]: %w", i, err)
		}
		for _, g := range gs {
			set = addGroup(set, g.dst, g.m)
		}
	}
	c.compiled[tag] = set
	return set, nil
}

// setGroups accepts a default rule of ip_cidr with optional network, port and
// port_range, which the core ANDs. Domains, logical combinations and inversion
// are rejected: the classifier sees only addresses and transports.
func setGroups(rule object) ([]group, error) {
	if rule == nil {
		return nil, errors.New("expected a native rule object")
	}
	for k, v := range rule {
		switch {
		case k == "ip_cidr" || k == "network" || k == "port" || k == "port_range":
		case k == "type" && (v == "default" || v == ""):
		case k == "invert" && v == false:
		default:
			return nil, errors.New("capture rule sets may only contain ip_cidr, network, port and port_range")
		}
	}
	cidrs, ok := stringList(rule["ip_cidr"])
	if !ok {
		return nil, errors.New("rule requires ip_cidr")
	}
	dst, err := prefixes(cidrs)
	if err != nil {
		return nil, err
	}
	ports, err := parsePorts(rule, "rule")
	if err != nil {
		return nil, err
	}
	networks := []string{""}
	if v, present := rule["network"]; present {
		if networks, ok = stringList(v); !ok || slices.ContainsFunc(networks, func(n string) bool { return n != "tcp" && n != "udp" }) {
			return nil, errors.New("rule network must be tcp or udp")
		}
	} else if len(ports) > 0 {
		networks = []string{"tcp", "udp"}
	}
	var out []group
	for _, n := range networks {
		out = append(out, group{dst, Match{Network: n, Ports: ports}})
	}
	return out, nil
}

// Bound nesting before the recursive, type-dispatched native decoder runs.
func checkDepth(raw []byte) error {
	if !json.Valid(raw) {
		return errors.New("invalid source JSON")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	depth := 0
	for dec.More() || depth > 0 {
		token, err := dec.Token()
		if err != nil {
			return err
		}
		if delim, ok := token.(json.Delim); ok {
			switch delim {
			case '{', '[':
				depth++
			case '}', ']':
				depth--
			}
			if depth > 2*maxDepth+4 {
				return errLimit
			}
		}
	}
	return nil
}
