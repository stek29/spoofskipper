// SPDX-License-Identifier: GPL-3.0-or-later

package links

import (
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"strings"
	"unicode"
	"unicode/utf8"
)

// parseVmess ports parse_vmess. Python copies several fields of the JSON
// payload into the outbound without checking their types, so this does too.
func parseVmess(link string) (map[string]any, error) {
	decoded, ok := tryDecodeBase64(strings.TrimPrefix(link, "vmess://"))
	if !ok {
		return nil, errors.New("invalid vmess payload")
	}
	value, err := loadJSON(decoded)
	if err != nil {
		return nil, err
	}
	data, ok := value.(*object)
	if !ok {
		return nil, errors.New("payload is not an object")
	}

	outbound := map[string]any{"type": "vmess"}
	// field copies data[key] to outbound[name]; a nil fallback makes it required.
	field := func(name, key string, fallback any) error {
		v, present := data.values[key]
		if !present {
			if fallback == nil {
				return errors.New("missing field")
			}
			v = fallback
		}
		converted, err := output(v)
		outbound[name] = converted
		return err
	}
	if err := errors.Join(
		field("tag", "ps", ""),
		field("server", "add", nil),
		field("uuid", "id", nil),
		field("security", "scy", "auto"),
	); err != nil {
		return nil, err
	}
	port, present := data.values["port"]
	if !present {
		return nil, errors.New("missing field")
	}
	if outbound["server_port"], err = toInt(port); err != nil {
		return nil, err
	}
	if aid := data.values["aid"]; truthy(aid) {
		if outbound["alter_id"], err = toInt(aid); err != nil {
			return nil, err
		}
	}

	transport, err := reencode(data, map[string]string{"type": "net", "path": "path", "host": "host", "serviceName": "serviceName"})
	if err != nil {
		return nil, err
	}
	applyTransport(outbound, transport)

	if mode := data.values["tls"]; truthy(mode) {
		// Python encodes sni and fp before looking at the mode.
		tls, err := reencode(data, map[string]string{"sni": "sni", "fp": "fp"})
		if err != nil {
			return nil, err
		}
		security := ""
		if mode == "tls" {
			security = "tls"
		}
		applyTLS(outbound, tls, security)
	}
	return outbound, nil
}

// reencode reproduces urlencode(doseq=True) of payload fields followed by
// clean_query_value: strings round-trip unchanged, other scalars become their
// Python str() (null is "None"), and a list or object contributes its first
// element or key. Strings holding lone surrogates cannot be encoded.
func reencode(data *object, params map[string]string) (queryLookup, error) {
	values := map[string]string{}
	for name, key := range params {
		v, present := data.values[key]
		if !present {
			continue
		}
		var items []any
		switch v := v.(type) {
		case []any:
			items = v
		case *object:
			for _, k := range v.keys {
				items = append(items, k)
			}
		default:
			items = []any{v}
		}
		for i, item := range items {
			text, ok := item.(string)
			if !ok {
				text = pyRepr(item)
			}
			if !utf8.ValidString(text) {
				return nil, errors.New("unencodable string")
			}
			if i == 0 {
				values[name] = text
			}
		}
	}
	return func(key string) (string, bool) {
		v := values[key]
		return v, v != ""
	}, nil
}

// output converts a decoded JSON value to an outbound value. Python would keep
// lone surrogates (and then fail to hash or store them) and NaN/Infinity (which
// is not JSON); both are errors here because Go cannot represent them.
func output(v any) (any, error) {
	switch v := v.(type) {
	case string:
		if !utf8.ValidString(v) {
			return nil, errors.New("unencodable string")
		}
		return v, nil
	case *big.Int:
		return intValue(v), nil
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return nil, errors.New("non-finite number")
		}
		// json.Marshal writes 1.0 as 1; keep Python's spelling.
		return json.Number(floatRepr(v)), nil
	case []any:
		list := make([]any, len(v))
		for i, item := range v {
			converted, err := output(item)
			if err != nil {
				return nil, err
			}
			list[i] = converted
		}
		return list, nil
	case *object:
		m := make(map[string]any, len(v.keys))
		for _, key := range v.keys {
			if !utf8.ValidString(key) {
				return nil, errors.New("unencodable string")
			}
			converted, err := output(v.values[key])
			if err != nil {
				return nil, err
			}
			m[key] = converted
		}
		return m, nil
	}
	return v, nil // nil and bool
}

func intValue(n *big.Int) any {
	if n.IsInt64() && int64(int(n.Int64())) == n.Int64() {
		return int(n.Int64())
	}
	return json.Number(n.String())
}

// truthy is Python's bool(); a missing field is nil.
func truthy(v any) bool {
	switch v := v.(type) {
	case nil:
		return false
	case bool:
		return v
	case string:
		return v != ""
	case *big.Int:
		return v.Sign() != 0
	case float64:
		return v != 0
	case []any:
		return len(v) > 0
	case *object:
		return len(v.keys) > 0
	}
	return true
}

// toInt is Python's int(): it takes booleans, truncates floats, and parses
// strings with surrounding whitespace, a sign, "_" between digits and any
// Unicode decimal digits, all of which strconv.Atoi treats differently.
func toInt(v any) (any, error) {
	invalid := errors.New("invalid integer")
	switch v := v.(type) {
	case bool:
		if v {
			return 1, nil
		}
		return 0, nil
	case *big.Int:
		return intValue(v), nil
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return nil, invalid
		}
		n, _ := big.NewFloat(v).Int(nil)
		return intValue(n), nil
	case string:
		// int() leaves U+001C..U+001F in place, though str.strip() removes
		// them; its set is unicode.IsSpace.
		s := strings.TrimSpace(v)
		var digits strings.Builder
		if s != "" && (s[0] == '+' || s[0] == '-') {
			digits.WriteByte(s[0])
			s = s[1:]
		}
		count, previousDigit := 0, false
		for _, r := range s {
			if r == '_' && previousDigit {
				previousDigit = false
				continue
			}
			d, ok := digitValue(r)
			if !ok {
				return nil, invalid
			}
			digits.WriteByte('0' + d)
			count, previousDigit = count+1, true
		}
		if !previousDigit || count > maxIntDigits {
			return nil, invalid
		}
		n, ok := new(big.Int).SetString(digits.String(), 10)
		if !ok {
			return nil, invalid
		}
		return intValue(n), nil
	}
	return nil, invalid
}

// digitValue returns the value of a Unicode decimal digit. Each Nd range starts
// at a zero and holds whole runs of ten.
func digitValue(r rune) (byte, bool) {
	for _, t := range unicode.Nd.R16 {
		if r >= rune(t.Lo) && r <= rune(t.Hi) {
			return byte((r - rune(t.Lo)) % 10), true
		}
	}
	for _, t := range unicode.Nd.R32 {
		if r >= rune(t.Lo) && r <= rune(t.Hi) {
			return byte((r - rune(t.Lo)) % 10), true
		}
	}
	return 0, false
}
