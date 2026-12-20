// SPDX-License-Identifier: GPL-3.0-or-later

package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf16"
)

type Key struct {
	Tag, Digest string
}

type Candidate struct {
	Key        Key
	Outbound   map[string]any
	Provider   string
	Groups     []string
	ProbeGroup string
	Weight     float64
}

func NewCandidate(outbound map[string]any, provider string, weight float64) (Candidate, error) {
	key, err := SampleKey(outbound)
	if err != nil {
		return Candidate{}, err
	}
	return Candidate{Key: key, Outbound: outbound, Provider: provider, Weight: weight}, nil
}

// ProbeProvider is the single shortlist and rotation bucket for this leaf.
func (c Candidate) ProbeProvider() string {
	if c.ProbeGroup != "" {
		return c.ProbeGroup
	}
	return c.Provider
}

// SampleKey hashes the config definition independently of the live traffic path.
func SampleKey(outbound map[string]any) (Key, error) {
	tag, ok := outbound["tag"].(string)
	if !ok || tag == "" {
		return Key{}, errors.New("missing outbound tag")
	}
	data, err := canonicalJSON(outbound)
	if err != nil {
		return Key{}, errors.New("invalid outbound definition")
	}
	return Key{tag, digest(data)}, nil
}

type PathIdentity struct {
	Key      Key
	Children []PathIdentity
}

func PathDigest(path PathIdentity) string {
	var data strings.Builder
	appendPath(&data, path)
	return digest(data.String())
}

func appendPath(data *strings.Builder, path PathIdentity) {
	// Keep the version 1 tuple layout and its spaced separators.
	tag, _ := canonicalJSON(path.Key.Tag)
	key, _ := canonicalJSON(path.Key.Digest)
	data.WriteString("[[" + tag + ", " + key + "], [")
	for i, child := range path.Children {
		if i != 0 {
			data.WriteString(", ")
		}
		appendPath(data, child)
	}
	data.WriteString("]]")
}

func digest(data string) string {
	hash := sha256.Sum256([]byte(data))
	return hex.EncodeToString(hash[:])
}

func canonicalJSON(value any) (string, error) {
	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return "", err
	}
	// encoding/json sorts map keys. Escape non-ASCII as the version 1 digest does.
	var result strings.Builder
	appendEscape := func(r rune) {
		const digits = "0123456789abcdef"
		result.WriteString(`\u`)
		for shift := 12; shift >= 0; shift -= 4 {
			result.WriteByte(digits[r>>shift&15])
		}
	}
	for _, r := range strings.TrimSuffix(encoded.String(), "\n") {
		switch {
		case r < 0x7f:
			result.WriteByte(byte(r))
		case r < 0x10000:
			appendEscape(r)
		default:
			high, low := utf16.EncodeRune(r)
			appendEscape(high)
			appendEscape(low)
		}
	}
	return result.String(), nil
}
