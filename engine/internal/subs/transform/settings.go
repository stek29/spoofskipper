// SPDX-License-Identifier: GPL-3.0-or-later

package transform

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// deepMerge merges objects recursively; anything else is replaced by override.
// The result shares nothing with its arguments.
func deepMerge(base, override any) any {
	b, baseIsMap := base.(map[string]any)
	o, overrideIsMap := override.(map[string]any)
	if !baseIsMap || !overrideIsMap {
		return deepCopy(override)
	}
	merged := make(map[string]any, len(b)+len(o))
	for key, value := range b {
		merged[key] = deepCopy(value)
	}
	for key, value := range o {
		if previous, ok := merged[key]; ok {
			merged[key] = deepMerge(previous, value)
		} else {
			merged[key] = deepCopy(value)
		}
	}
	return merged
}

func deepCopy(v any) any {
	switch x := v.(type) {
	case map[string]any:
		c := make(map[string]any, len(x))
		for key, value := range x {
			c[key] = deepCopy(value)
		}
		return c
	case []any:
		c := make([]any, len(x))
		for i, value := range x {
			c[i] = deepCopy(value)
		}
		return c
	}
	return v
}

// validateMapping returns an empty object for nil. path must not contain
// private input.
func validateMapping(v any, path string) (map[string]any, error) {
	if v == nil {
		return map[string]any{}, nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s must be a JSON object", path)
	}
	return m, nil
}

// ReadOutboundSettings reads outbound_settings.global and .types from the
// subscription config.
func ReadOutboundSettings(config map[string]any) (global map[string]any, types map[string]map[string]any, err error) {
	settings, err := validateMapping(config["outbound_settings"], "outbound_settings")
	if err != nil {
		return nil, nil, err
	}
	if global, err = validateMapping(settings["global"], "outbound_settings.global"); err != nil {
		return nil, nil, err
	}
	raw, err := validateMapping(settings["types"], "outbound_settings.types")
	if err != nil {
		return nil, nil, err
	}
	types = make(map[string]map[string]any, len(raw))
	for name, value := range raw {
		if types[name], err = validateMapping(value, "each entry of outbound_settings.types"); err != nil {
			return nil, nil, err
		}
	}
	return global, types, nil
}

// ApplyOutboundSettings layers global < per-type < the outbound's own fields.
func ApplyOutboundSettings(out Output, global map[string]any, types map[string]map[string]any) (Output, error) {
	configured := make([]map[string]any, 0, len(out.Outbounds))
	if global == nil {
		global = map[string]any{}
	}
	for _, outbound := range out.Outbounds {
		if outbound == nil {
			return Output{}, errors.New("generated outbound must be a JSON object")
		}
		kind, ok := outbound["type"].(string)
		if !ok || kind == "" {
			return Output{}, errors.New("generated outbound must include a non-empty string type")
		}
		typed := types[kind]
		if typed == nil {
			typed = map[string]any{}
		}
		merged := deepMerge(deepMerge(global, typed), outbound)
		configured = append(configured, merged.(map[string]any))
	}
	groups := out.Groups
	if groups == nil {
		groups = map[string][]string{}
	}
	return Output{Outbounds: configured, Groups: groups}, nil
}

// uTLS presets a Reality server accepts (TLS 1.3 with an X25519 share);
// android and 360 lack it.
var poolFingerprints = []string{"chrome", "firefox", "edge", "safari", "ios", "qq", "random", "randomized"}

// noRealityFingerprints are the presets sing-box knows that a Reality server refuses.
var noRealityFingerprints = []string{"android", "360"}

// The modes of a subscription's fingerprints setting.
const (
	// FingerprintsInherit uses outbound_settings.fingerprints.
	FingerprintsInherit = "inherit"
	// FingerprintsOwn uses the subscription's own pool.
	FingerprintsOwn = "own"
	// FingerprintsPreserve keeps the fingerprint each link supplies and uses
	// outbound_settings.fingerprints for the rest.
	FingerprintsPreserve = "preserve"
)

// FingerprintPolicy is a subscription's fingerprints setting: absent or
// "inherit", a list (its own pool) or "preserve".
type FingerprintPolicy struct {
	// Mode is "" (inherit), FingerprintsOwn or FingerprintsPreserve.
	Mode string
	// Pool is the subscription's own pool with FingerprintsOwn.
	Pool []string
}

// Preserve reports whether links keep the fingerprints they supply.
func (p FingerprintPolicy) Preserve() bool { return p.Mode == FingerprintsPreserve }

// Resolve gives the pool the subscription's outbounds are assigned from.
func (p FingerprintPolicy) Resolve(global []string) []string {
	if p.Mode == FingerprintsOwn {
		return p.Pool
	}
	return global
}

func readFingerprintPolicy(raw any) (FingerprintPolicy, error) {
	switch value := raw.(type) {
	case nil:
		return FingerprintPolicy{}, nil
	case string:
		switch value {
		case FingerprintsInherit:
			return FingerprintPolicy{}, nil
		case FingerprintsPreserve:
			return FingerprintPolicy{Mode: FingerprintsPreserve}, nil
		}
	case []any:
		pool, err := readPool(value, "subscription fingerprints")
		if err != nil {
			return FingerprintPolicy{}, err
		}
		return FingerprintPolicy{Mode: FingerprintsOwn, Pool: pool}, nil
	}
	return FingerprintPolicy{}, fmt.Errorf("subscription fingerprints must be %q, %q or a list of distinct values of %s",
		FingerprintsInherit, FingerprintsPreserve, strings.Join(poolFingerprints, ", "))
}

// ReadFingerprints reads outbound_settings.fingerprints. Unlike the other
// settings, an explicit null is invalid.
func ReadFingerprints(config map[string]any) ([]string, error) {
	settings, err := validateMapping(config["outbound_settings"], "outbound_settings")
	if err != nil {
		return nil, err
	}
	raw, present := settings["fingerprints"]
	if !present {
		return []string{}, nil
	}
	return readPool(raw, "outbound_settings.fingerprints")
}

// readPool reads a list of distinct pool presets. path must not contain
// private input.
func readPool(raw any, path string) ([]string, error) {
	invalid := fmt.Errorf("%s must be distinct values of %s", path, strings.Join(poolFingerprints, ", "))
	list, ok := raw.([]any)
	if !ok {
		return nil, invalid
	}
	pool := []string{}
	for _, item := range list {
		fp, ok := item.(string)
		if !ok || !slices.Contains(poolFingerprints, fp) || slices.Contains(pool, fp) {
			return nil, invalid
		}
		pool = append(pool, fp)
	}
	return pool, nil
}

// SuppliedFingerprintKey marks a parsed outbound whose link supplied a
// fingerprint to preserve. AssignFingerprints removes it.
const SuppliedFingerprintKey = "$supplied_fingerprint"

// AssignFingerprints spreads the pool over uTLS-capable outbounds by a hash of the tag,
// stable across refreshes; it overrides the link's fingerprint, except on an
// outbound marked with SuppliedFingerprintKey whose fingerprint can be kept. It
// removes the marks. The input is not modified.
func AssignFingerprints(out Output, pool []string) Output {
	outbounds := make([]map[string]any, 0, len(out.Outbounds))
	changed := false
	for _, outbound := range out.Outbounds {
		_, supplied := outbound[SuppliedFingerprintKey]
		if supplied {
			outbound = maps.Clone(outbound)
			delete(outbound, SuppliedFingerprintKey)
			changed = true
		}
		tls, ok := outbound["tls"].(map[string]any)
		if len(pool) > 0 && ok && tls["enabled"] == true && supportsFingerprint(outbound, tls) &&
			!(supplied && keepsFingerprint(tls)) {
			tag, _ := outbound["tag"].(string)
			sum := sha256.Sum256([]byte(tag))
			index := binary.BigEndian.Uint32(sum[:4]) % uint32(len(pool))
			tls = maps.Clone(tls)
			tls["utls"] = map[string]any{"enabled": true, "fingerprint": pool[index]}
			outbound = maps.Clone(outbound)
			outbound["tls"] = tls
			changed = true
		}
		outbounds = append(outbounds, outbound)
	}
	if !changed {
		return out
	}
	return Output{Outbounds: outbounds, Groups: out.Groups}
}

// keepsFingerprint reports whether the outbound's own uTLS fingerprint can be
// kept: it is enabled, and a Reality server accepts it.
func keepsFingerprint(tls map[string]any) bool {
	utls, _ := tls["utls"].(map[string]any)
	fingerprint, _ := utls["fingerprint"].(string)
	if utls["enabled"] != true || fingerprint == "" {
		return false
	}
	reality, _ := tls["reality"].(map[string]any)
	return reality["enabled"] != true || !slices.Contains(noRealityFingerprints, fingerprint)
}

func supportsFingerprint(outbound, tls map[string]any) bool {
	switch outbound["type"] {
	case "hysteria", "hysteria2", "tuic", "naive":
		return false
	}
	if engine, _ := tls["engine"].(string); engine != "" && engine != "go" {
		return false
	}
	transport, _ := outbound["transport"].(map[string]any)
	return transport["type"] != "quic"
}
