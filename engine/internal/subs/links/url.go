// SPDX-License-Identifier: GPL-3.0-or-later

package links

import (
	"errors"
	"net/url"
	"strconv"
	"strings"
)

// shareURL is a share link split into the parts the parsers read. net/url is
// not used because it rejects characters that real tags and passwords contain.
type shareURL struct {
	user, host string
	port       int
	query      string
	fragment   string
}

var errURL = errors.New("invalid URL")

// parseShareURL splits "scheme://user:secret@host:port/path?query#fragment".
// The port defaults to 443, also when it is 0.
func parseShareURL(raw string) (shareURL, error) {
	var u shareURL
	_, rest, ok := strings.Cut(raw, "//")
	if !ok {
		return u, errURL
	}
	rest, u.fragment, _ = strings.Cut(rest, "#")
	rest, u.query, _ = strings.Cut(rest, "?")
	authority, _, _ := strings.Cut(rest, "/")
	if at := strings.LastIndexByte(authority, '@'); at >= 0 {
		user, _, _ := strings.Cut(authority[:at], ":")
		u.user, authority = unescape(user), authority[at+1:]
	}
	host, port := authority, ""
	if bracketed, ok := strings.CutPrefix(authority, "["); ok {
		var after string
		if host, after, ok = strings.Cut(bracketed, "]"); !ok {
			return u, errURL
		}
		if after != "" {
			if port, ok = strings.CutPrefix(after, ":"); !ok {
				return u, errURL
			}
		}
	} else {
		host, port, _ = strings.Cut(authority, ":")
	}
	u.host = strings.ToLower(host)
	u.port = 443
	if port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return u, errors.New("invalid port")
		}
		if n != 0 {
			u.port = int(n)
		}
	}
	return u, nil
}

// unescape percent-decodes s, leaving it as is when an escape is malformed.
func unescape(s string) string {
	if decoded, err := url.PathUnescape(s); err == nil {
		return strings.ToValidUTF8(decoded, "�")
	}
	return s
}

// queryValue returns the first value of key, with ok false when it is absent
// or empty.
func (u shareURL) queryValue(key string) (string, bool) {
	decode := func(s string) string { return unescape(strings.ReplaceAll(s, "+", " ")) }
	for pair := range strings.SplitSeq(u.query, "&") {
		name, value, _ := strings.Cut(pair, "=")
		if pair != "" && decode(name) == key {
			value = decode(value)
			return value, value != ""
		}
	}
	return "", false
}
