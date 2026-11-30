// SPDX-License-Identifier: GPL-3.0-or-later

package links

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
)

// parseVmess reads the base64 JSON payload of a vmess:// link. Fields may be
// strings or numbers, as clients write either.
func parseVmess(link string) (map[string]any, error) {
	decoded, ok := decodeBase64(strings.TrimPrefix(link, "vmess://"))
	if !ok {
		return nil, errors.New("invalid vmess payload")
	}
	decoder := json.NewDecoder(bytes.NewReader([]byte(decoded)))
	decoder.UseNumber()
	var data map[string]any
	if err := decoder.Decode(&data); err != nil || data == nil {
		return nil, errors.New("invalid vmess payload")
	}
	var fieldErr error
	text := func(key, fallback string) string {
		switch v := data[key].(type) {
		case nil:
			return fallback
		case string:
			return v
		case json.Number:
			return v.String()
		}
		fieldErr = errors.New("vmess fields must be strings or numbers")
		return ""
	}
	outbound := map[string]any{
		"type":     "vmess",
		"tag":      text("ps", ""),
		"server":   text("add", ""),
		"uuid":     text("id", ""),
		"security": text("scy", "auto"),
	}
	port, aid := text("port", ""), text("aid", "")
	query := map[string]string{}
	for name, key := range map[string]string{"type": "net", "path": "path", "host": "host",
		"serviceName": "serviceName", "sni": "sni", "fp": "fp"} {
		query[name] = text(key, "")
	}
	tls := text("tls", "")
	if fieldErr != nil {
		return nil, fieldErr
	}
	if outbound["server"] == "" || outbound["uuid"] == "" {
		return nil, errors.New("missing field")
	}
	var err error
	if outbound["server_port"], err = vmessInt(port); err != nil {
		return nil, err
	}
	// A string aid is kept even when "0", which many generators write; a
	// numeric 0 means none.
	if _, isString := data["aid"].(string); aid != "" && (isString || aid != "0") {
		if outbound["alter_id"], err = vmessInt(aid); err != nil {
			return nil, err
		}
	}
	lookup := func(key string) (string, bool) { return query[key], query[key] != "" }
	applyTransport(outbound, lookup)
	if tls == "tls" {
		applyTLS(outbound, lookup, "tls")
	}
	return outbound, nil
}

func vmessInt(s string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return 0, errors.New("invalid integer")
	}
	return n, nil
}
