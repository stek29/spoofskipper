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
	"net/netip"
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

// resolve returns the destination prefixes of one referenced rule set. Sets
// are plain destination lists: every rule holds only ip_cidr.
func (c *compiler) resolve(tag string) ([]netip.Prefix, error) {
	if set, ok := c.compiled[tag]; ok {
		return set, nil
	}
	var set []netip.Prefix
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
	var cidrs []string
	for i, raw := range rules {
		rule, _ := raw.(object)
		values, err := setCIDRs(rule)
		if err != nil {
			return set, fmt.Errorf("rules[%d]: %w", i, err)
		}
		cidrs = append(cidrs, values...)
	}
	set, err = prefixes(cidrs)
	if err != nil {
		return nil, err
	}
	if len(set) == 0 {
		return nil, errors.New("rule set has no destination prefix")
	}
	c.compiled[tag] = set
	return set, nil
}

// setCIDRs accepts only a plain destination list. Ports, networks, domains,
// logical combinations and inversion belong to the capture rule's match.
func setCIDRs(rule object) ([]string, error) {
	if rule == nil {
		return nil, errors.New("expected a native rule object")
	}
	for k, v := range rule {
		switch {
		case k == "ip_cidr":
		case k == "type" && (v == "default" || v == ""):
		case k == "invert" && v == false:
		default:
			return nil, errors.New("capture rule sets may only contain ip_cidr rules")
		}
	}
	switch v := rule["ip_cidr"].(type) {
	case string:
		return []string{v}, nil
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return nil, errors.New("invalid ip_cidr")
			}
			out = append(out, s)
		}
		if len(out) > 0 {
			return out, nil
		}
	}
	return nil, errors.New("rule requires ip_cidr")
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
