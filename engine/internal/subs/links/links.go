// SPDX-License-Identifier: GPL-3.0-or-later

package links

import (
	"errors"
	"fmt"
	"strings"
)

// queryLookup is clean_query_value bound to one link's parameters.
type queryLookup func(key string) (string, bool)

// ParseLink parses one share link into a sing-box outbound. Values are string,
// bool, int, []any and map[string]any. A vmess link passes some JSON values
// through untyped, so it can also yield nil and json.Number (floats, and
// integers beyond int). Errors never contain any part of the link.
func ParseLink(link string) (map[string]any, error) {
	var kind string
	var parse func(string) (map[string]any, error)
	switch {
	case strings.HasPrefix(link, "vless://"):
		kind, parse = "vless", parseVless
	case strings.HasPrefix(link, "trojan://"):
		kind, parse = "trojan", parseTrojan
	case strings.HasPrefix(link, "ss://"):
		kind, parse = "ss", parseShadowsocks
	case strings.HasPrefix(link, "vmess://"):
		kind, parse = "vmess", parseVmess
	case strings.HasPrefix(link, "hy2://"), strings.HasPrefix(link, "hysteria2://"):
		kind, parse = "hysteria2", parseHysteria2
	default:
		// Python's message includes the link; this one must not.
		return nil, errors.New("unsupported link")
	}
	outbound, err := parse(link)
	if err != nil {
		// The reasons are all constant strings, safe to include.
		return nil, fmt.Errorf("invalid %s link: %w", kind, err)
	}
	return outbound, nil
}

// parseAuthority fills the fields vless, trojan and hysteria2 share.
func parseAuthority(link, kind, secretKey string) (parsedURL, map[string]any, error) {
	u, err := urlParse(link)
	if err != nil {
		return u, nil, err
	}
	port, err := u.portOr443()
	if err != nil {
		return u, nil, err
	}
	return u, map[string]any{
		"type":        kind,
		"tag":         unquote(u.fragment),
		"server":      u.hostname(),
		"server_port": port,
		secretKey:     u.username(),
	}, nil
}

func applyTLS(outbound map[string]any, query queryLookup, security string) {
	if security != "tls" && security != "reality" {
		return
	}
	tls := map[string]any{"enabled": true}
	if v, ok := query("sni"); ok {
		tls["server_name"] = v
	}
	if v, ok := query("fp"); ok {
		tls["utls"] = map[string]any{"enabled": true, "fingerprint": v}
	}
	if security == "reality" {
		reality := map[string]any{"enabled": true}
		if v, ok := query("pbk"); ok {
			reality["public_key"] = v
		}
		if v, ok := query("sid"); ok {
			reality["short_id"] = v
		}
		tls["reality"] = reality
	}
	outbound["tls"] = tls
}

// applyTransport is build_transport. Unknown types, xhttp among them, are kept.
func applyTransport(outbound map[string]any, query queryLookup) {
	network, ok := query("type")
	if !ok || network == "tcp" {
		return
	}
	transport := map[string]any{"type": network}
	if v, ok := query("path"); ok {
		transport["path"] = v
	}
	host, hasHost := query("host")
	switch network {
	case "ws":
		// ws always has "headers", empty without a host.
		headers := map[string]any{}
		if hasHost {
			headers["Host"] = host
		}
		transport["headers"] = headers
	case "http":
		if hasHost {
			hosts := []any{} // may stay empty, and must encode as []
			for item := range strings.SplitSeq(host, ",") {
				if item = strip(item); item != "" {
					hosts = append(hosts, item)
				}
			}
			transport["host"] = hosts
		}
	case "httpupgrade":
		if hasHost {
			transport["host"] = host
		}
	default:
		if hasHost {
			transport["headers"] = map[string]any{"Host": host}
		}
	}
	if v, ok := query("serviceName"); ok {
		transport["service_name"] = v
	}
	outbound["transport"] = transport
}

func parseVless(link string) (map[string]any, error) {
	u, outbound, err := parseAuthority(link, "vless", "uuid")
	if err != nil {
		return nil, err
	}
	if v, ok := u.queryValue("flow"); ok {
		outbound["flow"] = v
	}
	security, _ := u.queryValue("security")
	applyTLS(outbound, u.queryValue, security)
	applyTransport(outbound, u.queryValue)
	return outbound, nil
}

func parseTrojan(link string) (map[string]any, error) {
	u, outbound, err := parseAuthority(link, "trojan", "password")
	if err != nil {
		return nil, err
	}
	// As in Python, TLS is only enabled when the link says security=.
	security, _ := u.queryValue("security")
	applyTLS(outbound, u.queryValue, security)
	applyTransport(outbound, u.queryValue)
	return outbound, nil
}

// shadowsocksCredentials is decode_ss_userinfo. The plain "method:password"
// form is not percent-decoded.
func shadowsocksCredentials(value string) (method, password string, err error) {
	if decoded, ok := tryDecodeBase64(value); ok {
		if method, password, ok = strings.Cut(decoded, ":"); ok {
			return method, password, nil
		}
	}
	if method, password, ok := strings.Cut(value, ":"); ok {
		return method, password, nil
	}
	return "", "", errors.New("invalid shadowsocks credentials")
}

func parseShadowsocks(link string) (map[string]any, error) {
	rest := strings.TrimPrefix(link, "ss://")
	rest, rawTag, _ := strings.Cut(rest, "#")
	rest, _, _ = strings.Cut(rest, "?") // plugin parameters are ignored

	at := strings.LastIndexByte(rest, '@')
	var userinfo, hostPort string
	if at >= 0 {
		userinfo, hostPort = rest[:at], rest[at+1:]
	} else {
		decoded, ok := tryDecodeBase64(rest)
		at = strings.LastIndexByte(decoded, '@')
		if !ok || at < 0 {
			return nil, errors.New("invalid shadowsocks URI")
		}
		userinfo, hostPort = decoded[:at], decoded[at+1:]
	}
	method, password, err := shadowsocksCredentials(userinfo)
	if err != nil {
		return nil, err
	}
	u, err := urlParse("//" + hostPort)
	if err != nil {
		return nil, err
	}
	port, err := u.portOr443()
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"type":        "shadowsocks",
		"tag":         unquote(rawTag),
		"server":      u.hostname(),
		"server_port": port,
		"method":      method,
		"password":    password,
		"network":     "tcp",
	}, nil
}

func parseHysteria2(link string) (map[string]any, error) {
	_, rest, _ := strings.Cut(link, "://")
	u, outbound, err := parseAuthority("hysteria2://"+rest, "hysteria2", "password")
	if err != nil {
		return nil, err
	}
	tls := map[string]any{"enabled": true}
	outbound["tls"] = tls
	// insecure=1 is only honoured without sni, as in Python.
	if v, ok := u.queryValue("sni"); ok {
		tls["server_name"] = v
	} else if v, _ := u.queryValue("insecure"); v == "1" {
		tls["insecure"] = true
	}
	if v, ok := u.queryValue("obfs"); ok {
		obfs := map[string]any{"type": v}
		if password, ok := u.queryValue("obfs-password"); ok {
			obfs["password"] = password
		}
		outbound["obfs"] = obfs
	}
	return outbound, nil
}
