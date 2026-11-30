// SPDX-License-Identifier: GPL-3.0-or-later

// Package links decodes subscription bodies and parses proxy share links into
// sing-box outbounds.
//
// It is a port of the link half of the Python manager's parser.py and must
// produce JSON-equal results, because measurement history is keyed on them.
// Where Go's standard library behaves differently from CPython (3.14, the
// version in the production image) the Python behaviour is reproduced and the
// divergence is commented. Links and bodies carry credentials: no error here
// may contain any part of its input.
package links

import (
	"encoding/base64"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// SupportedSchemes are the link prefixes ParseLink understands. Matching is
// case-sensitive, as in Python.
var SupportedSchemes = []string{"vless://", "trojan://", "ss://", "vmess://", "hy2://", "hysteria2://"}

// DecodeBody returns the base64-decoded subscription body if it decodes to
// something containing a supported scheme, and the body itself otherwise,
// trimmed in both cases. Invalid UTF-8 is replaced the way fetch_url does it.
func DecodeBody(body string) string {
	body = decodeUTF8([]byte(body))
	if decoded, ok := tryDecodeBase64(body); ok &&
		slices.ContainsFunc(SupportedSchemes, func(s string) bool { return strings.Contains(decoded, s) }) {
		return strip(decoded)
	}
	return strip(body)
}

// ExtractLinks returns the trimmed lines that start with a supported scheme.
func ExtractLinks(text string) []string {
	links := []string{}
	for _, line := range splitLines(text) {
		if line = strip(line); supported(line) {
			links = append(links, line)
		}
	}
	return links
}

// CountUnsupported counts the lines of a decoded body that look like links but
// do not start with a supported scheme.
func CountUnsupported(decoded string) int {
	count := 0
	for _, line := range splitLines(decoded) {
		if strings.Contains(line, "://") && !supported(strip(line)) {
			count++
		}
	}
	return count
}

func supported(line string) bool {
	return slices.ContainsFunc(SupportedSchemes, func(s string) bool { return strings.HasPrefix(line, s) })
}

// isSpace is Python's str.isspace. Unlike unicode.IsSpace it includes the
// information separators U+001C..U+001F.
func isSpace(r rune) bool {
	return unicode.IsSpace(r) || r >= 0x1c && r <= 0x1f
}

// strip is Python's str.strip(); strings.TrimSpace uses a smaller set.
func strip(s string) string {
	return strings.TrimFunc(s, isSpace)
}

// splitLines is Python's str.splitlines(), which breaks on more than "\n".
// "\r\n" yields an extra empty line here; no caller counts empty lines.
func splitLines(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		switch r {
		case '\n', '\r', '\v', '\f', 0x1c, 0x1d, 0x1e, 0x85, 0x2028, 0x2029:
			return true
		}
		return false
	})
}

func padBase64(value string) string {
	return value + strings.Repeat("=", (4-utf8.RuneCountInString(value)%4)%4)
}

// tryDecodeBase64 is try_decode_base64. ok is false where Python returns None
// and also where it returns "", which every caller treats the same.
func tryDecodeBase64(value string) (string, bool) {
	compact := strings.Join(strings.FieldsFunc(value, isSpace), "")
	if compact == "" {
		return "", false
	}
	candidates := []string{compact}
	if strings.ContainsAny(compact, "-_") {
		candidates = append(candidates, strings.NewReplacer("-", "+", "_", "/").Replace(compact))
	}
	for _, candidate := range candidates {
		if decoded, ok := strictBase64(padBase64(candidate)); ok {
			text := decodeUTF8(decoded)
			return text, text != ""
		}
	}
	return "", false
}

// strictBase64 is base64.b64decode(validate=True) on a padded value: only the
// standard alphabet followed by at most two "=", a multiple of four long.
// base64.StdEncoding alone would also skip "\r" and "\n" (already removed
// here); like CPython it ignores non-zero trailing bits.
func strictBase64(padded string) ([]byte, bool) {
	data := strings.TrimRight(padded, "=")
	if len(padded)%4 != 0 || len(padded)-len(data) > 2 {
		return nil, false
	}
	for i := 0; i < len(data); i++ {
		c := data[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/') {
			return nil, false
		}
	}
	decoded, err := base64.StdEncoding.DecodeString(padded)
	return decoded, err == nil
}

// decodeUTF8 is bytes.decode("utf-8", errors="replace"): one U+FFFD per
// maximal invalid subpart. Go's range loop would emit one per invalid byte and
// strings.ToValidUTF8 one per invalid run.
func decodeUTF8(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	var out strings.Builder
	for i := 0; i < len(b); {
		r, size := utf8.DecodeRune(b[i:])
		if r != utf8.RuneError || size != 1 {
			out.Write(b[i : i+size])
			i += size
			continue
		}
		out.WriteRune(utf8.RuneError)
		i += invalidSubpart(b[i:])
	}
	return out.String()
}

// invalidSubpart returns how many bytes of an ill-formed sequence one U+FFFD
// stands for: the lead byte plus the continuation bytes that could belong to it.
func invalidSubpart(b []byte) int {
	lo, hi, length := byte(0x80), byte(0xbf), 0
	switch lead := b[0]; {
	case lead >= 0xc2 && lead <= 0xdf:
		length = 2
	case lead >= 0xe0 && lead <= 0xef:
		length = 3
		if lead == 0xe0 {
			lo = 0xa0
		} else if lead == 0xed {
			hi = 0x9f
		}
	case lead >= 0xf0 && lead <= 0xf4:
		length = 4
		if lead == 0xf0 {
			lo = 0x90
		} else if lead == 0xf4 {
			hi = 0x8f
		}
	default:
		return 1
	}
	n := 1
	for n < length && n < len(b) && b[n] >= lo && b[n] <= hi {
		n++
		lo, hi = 0x80, 0xbf
	}
	return n
}
