// SPDX-License-Identifier: GPL-3.0-or-later

// Package links decodes subscription bodies and parses proxy share links into
// sing-box outbounds.
// Links and bodies carry credentials: no error here may contain any input.
package links

import (
	"encoding/base64"
	"maps"
	"slices"
	"strings"

	"github.com/stek29/spoofskipper/engine/internal/subs/sharelink"
)

// SupportedSchemes are the link prefixes ParseLink understands.
var SupportedSchemes = supportedSchemes()

func supportedSchemes() []string {
	prefixes := slices.Sorted(maps.Keys(sharelink.Schemes()))
	for i := range prefixes {
		prefixes[i] += "://"
	}
	return prefixes
}

// DecodeBody returns the base64-decoded body if it decodes to something
// containing a supported scheme, and the body itself otherwise, trimmed.
func DecodeBody(body string) string {
	body = strings.TrimSpace(strings.ToValidUTF8(body, "�"))
	if decoded, ok := decodeBase64(body); ok &&
		slices.ContainsFunc(SupportedSchemes, func(s string) bool { return strings.Contains(decoded, s) }) {
		return strings.TrimSpace(decoded)
	}
	return body
}

// ExtractLinks returns the trimmed lines that start with a supported scheme.
func ExtractLinks(text string) []string {
	links := []string{}
	for line := range strings.Lines(text) {
		if line = strings.TrimSpace(line); supported(line) {
			links = append(links, line)
		}
	}
	return links
}

// CountUnsupported counts the lines that look like links but do not start
// with a supported scheme.
func CountUnsupported(decoded string) int {
	count := 0
	for line := range strings.Lines(decoded) {
		if strings.Contains(line, "://") && !supported(strings.TrimSpace(line)) {
			count++
		}
	}
	return count
}

func supported(line string) bool {
	return slices.ContainsFunc(SupportedSchemes, func(s string) bool { return strings.HasPrefix(line, s) })
}

// decodeBase64 accepts standard or URL-safe base64, padded or not, with
// whitespace anywhere. ok is false for anything else or an empty result.
func decodeBase64(value string) (string, bool) {
	compact := strings.TrimRight(strings.Join(strings.Fields(value), ""), "=")
	for _, encoding := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		if decoded, err := encoding.DecodeString(compact); err == nil && len(decoded) > 0 {
			return strings.ToValidUTF8(string(decoded), "�"), true
		}
	}
	return "", false
}
