// SPDX-License-Identifier: GPL-3.0-or-later

package links

import (
	"errors"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// This file reimplements the parts of urllib.parse the Python parser relies on.
// net/url is not used: it rejects much that urlparse accepts (spaces, bad
// escapes, odd hosts and userinfo), decodes components eagerly, and drops query
// pairs containing ";" or bad escapes.

type parsedURL struct {
	netloc, query, fragment string
}

var errURL = errors.New("invalid URL")

// ipvFuture is _check_bracketed_host's pattern.
var ipvFuture = regexp.MustCompile(`\A[vV][a-fA-F0-9]+\..+\z`)

// urlParse is urlparse() for the "scheme://..." and "//..." forms used here;
// the path and params are never read.
func urlParse(raw string) (parsedURL, error) {
	// Python strips leading C0 controls and spaces and deletes tab/CR/LF
	// everywhere; net/url rejects control characters instead.
	raw = strings.TrimLeftFunc(raw, func(r rune) bool { return r <= ' ' })
	raw = strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(raw)

	var u parsedURL
	if i := strings.IndexByte(raw, ':'); i > 0 && isScheme(raw[:i]) {
		raw = raw[i+1:]
	}
	if rest, ok := strings.CutPrefix(raw, "//"); ok {
		// The authority ends at the first of "/?#", so an "@" or ":" after any
		// of them is not userinfo or a port.
		end := strings.IndexAny(rest, "/?#")
		if end < 0 {
			end = len(rest)
		}
		u.netloc, raw = rest[:end], rest[end:]
		open, closing := strings.Contains(u.netloc, "["), strings.Contains(u.netloc, "]")
		if open != closing {
			return u, errURL
		}
		if open && !validBrackets(u.netloc) {
			return u, errURL
		}
	}
	raw, u.fragment, _ = strings.Cut(raw, "#")
	_, u.query, _ = strings.Cut(raw, "?")
	if strings.IndexFunc(u.netloc, expandsToDelimiter) >= 0 {
		return u, errURL
	}
	return u, nil
}

func isScheme(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		if i == 0 && !letter {
			return false
		}
		if !letter && !(c >= '0' && c <= '9') && c != '+' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

// expandsToDelimiter is _checknetloc: these are all the non-ASCII characters
// whose NFKC form contains one of "/?#@:" (listed to avoid a normalizer).
func expandsToDelimiter(r rune) bool {
	switch r {
	case 0x2047, 0x2048, 0x2049, 0x2100, 0x2101, 0x2105, 0x2106, 0x2a74,
		0xfe13, 0xfe16, 0xfe55, 0xfe56, 0xfe5f, 0xfe6b, 0xff03, 0xff0f, 0xff1a, 0xff1f, 0xff20:
		return true
	}
	return false
}

func afterUserinfo(netloc string) string {
	return netloc[strings.LastIndexByte(netloc, '@')+1:]
}

// validBrackets is _check_bracketed_netloc. It checks the part after the last
// "@" even when the brackets were only in the userinfo, which then fails.
func validBrackets(netloc string) bool {
	hostAndPort := afterUserinfo(netloc)
	var host string
	if before, bracketed, ok := strings.Cut(hostAndPort, "["); ok {
		if before != "" {
			return false
		}
		var port string
		host, port, _ = strings.Cut(bracketed, "]")
		if port != "" && !strings.HasPrefix(port, ":") {
			return false
		}
	} else {
		host, _, _ = strings.Cut(hostAndPort, ":")
	}
	if strings.HasPrefix(host, "v") || strings.HasPrefix(host, "V") {
		return ipvFuture.MatchString(host)
	}
	address, zone, zoned := strings.Cut(host, "%")
	// netip accepts "%" inside a zone, ipaddress does not.
	if zoned && (zone == "" || strings.Contains(zone, "%")) {
		return false
	}
	parsed, err := netip.ParseAddr(address)
	return err == nil && parsed.Is6()
}

// username is unquote(parsed.username or "").
func (u parsedURL) username() string {
	at := strings.LastIndexByte(u.netloc, '@')
	if at < 0 {
		return ""
	}
	name, _, _ := strings.Cut(u.netloc[:at], ":")
	return unquote(name)
}

func (u parsedURL) hostInfo() (host, port string) {
	hostInfo := afterUserinfo(u.netloc)
	if _, bracketed, ok := strings.Cut(hostInfo, "["); ok {
		host, port, _ = strings.Cut(bracketed, "]")
		_, port, _ = strings.Cut(port, ":")
		return host, port
	}
	// The first colon ends the host, so an unbracketed IPv6 address yields a
	// truncated host and an invalid port.
	host, port, _ = strings.Cut(hostInfo, ":")
	return host, port
}

// hostname is parsed.hostname or "": lowercased except for an IPv6 zone, and
// otherwise neither validated nor percent-decoded.
func (u parsedURL) hostname() string {
	host, _ := u.hostInfo()
	name, zone, zoned := strings.Cut(host, "%")
	if zoned {
		return lower(name) + "%" + zone
	}
	return lower(name)
}

// portOr443 is parsed.port or 443. A missing, empty or zero port becomes 443;
// anything but ASCII digits up to 65535 is an error.
func (u parsedURL) portOr443() (int, error) {
	_, port := u.hostInfo()
	if port == "" {
		return 443, nil
	}
	if strings.Trim(port, "0123456789") != "" {
		return 0, errors.New("invalid port")
	}
	if port = strings.TrimLeft(port, "0"); port == "" {
		return 443, nil
	}
	n, err := strconv.Atoi(port)
	if err != nil || n > 65535 {
		return 0, errors.New("port out of range")
	}
	return n, nil
}

// lower is str.lower(), which applies two full case mappings that
// strings.ToLower does not: U+0130 and the word-final Greek sigma.
func lower(s string) string {
	if !strings.ContainsAny(s, "İΣ") {
		return strings.ToLower(s)
	}
	runes := []rune(s)
	var out strings.Builder
	for i, r := range runes {
		switch {
		case r == 0x130:
			out.WriteString("i̇")
		case r == 0x3a3 && casedNeighbour(runes, i, -1) && !casedNeighbour(runes, i, 1):
			out.WriteRune(0x3c2)
		default:
			out.WriteRune(unicode.ToLower(r))
		}
	}
	return out.String()
}

// casedNeighbour reports whether the first character from i in the direction of
// step that is not case-ignorable is cased.
func casedNeighbour(runes []rune, i, step int) bool {
	for j := i + step; j >= 0 && j < len(runes); j += step {
		r := runes[j]
		if unicode.In(r, unicode.Mn, unicode.Me, unicode.Cf, unicode.Lm, unicode.Sk) ||
			strings.ContainsRune("'.:^`·‘’․‧", r) {
			continue
		}
		return unicode.In(r, unicode.Lu, unicode.Ll, unicode.Lt, unicode.Other_Uppercase, unicode.Other_Lowercase)
	}
	return false
}

// unquote is urllib.parse.unquote. Unlike url.PathUnescape it never fails:
// malformed escapes stay literal and invalid UTF-8 becomes U+FFFD. Each run of
// ASCII is decoded on its own, so escapes never combine with raw non-ASCII.
func unquote(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var out strings.Builder
	var run []byte
	flush := func() {
		out.WriteString(decodeUTF8(run))
		run = run[:0]
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x80 {
			flush()
			out.WriteByte(c)
			continue
		}
		if c == '%' && i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				run = append(run, byte(v))
				i += 2
				continue
			}
		}
		run = append(run, c)
	}
	flush()
	return out.String()
}

// queryValue is clean_query_value: the first value of key as parse_qs with
// keep_blank_values sees it, with ok false when it is absent or blank. A blank
// first value hides later ones. url.ParseQuery would drop pairs with ";" or bad
// escapes, which Python keeps.
func (u parsedURL) queryValue(key string) (string, bool) {
	decode := func(s string) string { return unquote(strings.ReplaceAll(s, "+", " ")) }
	for pair := range strings.SplitSeq(u.query, "&") {
		if pair == "" {
			continue
		}
		name, value, _ := strings.Cut(pair, "=")
		if decode(name) == key {
			value = decode(value)
			return value, value != ""
		}
	}
	return "", false
}
