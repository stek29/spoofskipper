// SPDX-License-Identifier: GPL-3.0-or-later

package links

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// This file is json.loads and str() as parse_vmess observes them.
// encoding/json differs: it rejects NaN and Infinity, turns numbers into
// float64, silently replaces lone surrogates and loses object key order.
//
// Values decode to nil, bool, string, *big.Int, float64, []any or *object. A
// lone surrogate is kept as its (invalid) three-byte encoding, so such strings
// fail utf8.ValidString.

// object is a Python dict: keys in first-insertion order, last value wins.
type object struct {
	keys   []string
	values map[string]any
}

const (
	maxIntDigits = 4300 // sys.int_info.default_max_str_digits
	maxDepth     = 1000 // Python fails with RecursionError somewhere deeper
)

var errJSON = errors.New("invalid JSON")

type decoder struct {
	s     string
	i     int
	depth int
}

func loadJSON(s string) (any, error) {
	d := &decoder{s: s}
	d.space()
	v, err := d.value()
	if err != nil {
		return nil, err
	}
	if d.space(); d.i != len(d.s) {
		return nil, errJSON
	}
	return v, nil
}

func (d *decoder) space() {
	for d.i < len(d.s) && strings.IndexByte(" \t\n\r", d.s[d.i]) >= 0 {
		d.i++
	}
}

func (d *decoder) eat(token string) bool {
	if strings.HasPrefix(d.s[d.i:], token) {
		d.i += len(token)
		return true
	}
	return false
}

func (d *decoder) value() (any, error) {
	switch {
	case d.eat(`"`):
		return d.string()
	case d.eat("{"):
		return d.object()
	case d.eat("["):
		return d.array()
	case d.eat("null"):
		return nil, nil
	case d.eat("true"):
		return true, nil
	case d.eat("false"):
		return false, nil
	case d.eat("NaN"):
		return math.NaN(), nil
	case d.eat("Infinity"):
		return math.Inf(1), nil
	case d.eat("-Infinity"):
		return math.Inf(-1), nil
	}
	return d.number()
}

func (d *decoder) digits() int {
	start := d.i
	for d.i < len(d.s) && d.s[d.i] >= '0' && d.s[d.i] <= '9' {
		d.i++
	}
	return d.i - start
}

func (d *decoder) number() (any, error) {
	start := d.i
	d.eat("-")
	integerDigits := 1
	if !d.eat("0") {
		if integerDigits = d.digits(); integerDigits == 0 {
			return nil, errJSON
		}
	}
	// A "." or "e" not followed by digits is left over and rejected later.
	isFloat := false
	if mark := d.i; d.eat(".") {
		if d.digits() == 0 {
			d.i = mark
		} else {
			isFloat = true
		}
	}
	if mark := d.i; d.eat("e") || d.eat("E") {
		if !d.eat("+") {
			d.eat("-")
		}
		if d.digits() == 0 {
			d.i = mark
		} else {
			isFloat = true
		}
	}
	text := d.s[start:d.i]
	if isFloat {
		f, _ := strconv.ParseFloat(text, 64) // out of range gives ±Inf or 0, as in Python
		return f, nil
	}
	if integerDigits > maxIntDigits {
		return nil, errJSON
	}
	n, ok := new(big.Int).SetString(text, 10)
	if !ok {
		return nil, errJSON
	}
	return n, nil
}

func (d *decoder) hex4() (rune, bool) {
	if d.i+4 > len(d.s) {
		return 0, false
	}
	v, err := strconv.ParseUint(d.s[d.i:d.i+4], 16, 16)
	d.i += 4
	return rune(v), err == nil
}

func (d *decoder) string() (string, error) {
	var out []byte
	for d.i < len(d.s) {
		c := d.s[d.i]
		d.i++
		switch {
		case c == '"':
			return string(out), nil
		case c < 0x20:
			return "", errJSON
		case c != '\\':
			out = append(out, c)
			continue
		}
		if d.i >= len(d.s) {
			return "", errJSON
		}
		c = d.s[d.i]
		d.i++
		if i := strings.IndexByte(`"\/bfnrt`, c); i >= 0 {
			out = append(out, "\"\\/\b\f\n\r\t"[i])
			continue
		}
		if c != 'u' {
			return "", errJSON
		}
		r, ok := d.hex4()
		if !ok {
			return "", errJSON
		}
		if r >= 0xd800 && r <= 0xdbff && strings.HasPrefix(d.s[d.i:], `\u`) {
			mark := d.i
			d.i += 2
			low, ok := d.hex4()
			if !ok {
				return "", errJSON
			}
			if low >= 0xdc00 && low <= 0xdfff {
				r = 0x10000 + (r-0xd800)<<10 + (low - 0xdc00)
			} else {
				d.i = mark
			}
		}
		if r >= 0xd800 && r <= 0xdfff {
			out = append(out, 0xe0|byte(r>>12), 0x80|byte(r>>6)&0x3f, 0x80|byte(r)&0x3f)
			continue
		}
		out = utf8.AppendRune(out, r)
	}
	return "", errJSON
}

func (d *decoder) array() (any, error) {
	if d.depth++; d.depth > maxDepth {
		return nil, errJSON
	}
	defer func() { d.depth-- }()
	list := []any{}
	if d.space(); d.eat("]") {
		return list, nil
	}
	for {
		d.space()
		v, err := d.value()
		if err != nil {
			return nil, err
		}
		list = append(list, v)
		if d.space(); d.eat("]") {
			return list, nil
		}
		if !d.eat(",") {
			return nil, errJSON
		}
	}
}

func (d *decoder) object() (any, error) {
	if d.depth++; d.depth > maxDepth {
		return nil, errJSON
	}
	defer func() { d.depth-- }()
	o := &object{values: map[string]any{}}
	if d.space(); d.eat("}") {
		return o, nil
	}
	for {
		if d.space(); !d.eat(`"`) {
			return nil, errJSON
		}
		key, err := d.string()
		if err != nil {
			return nil, err
		}
		if d.space(); !d.eat(":") {
			return nil, errJSON
		}
		d.space()
		v, err := d.value()
		if err != nil {
			return nil, err
		}
		if _, seen := o.values[key]; !seen {
			o.keys = append(o.keys, key)
		}
		o.values[key] = v
		if d.space(); d.eat("}") {
			return o, nil
		}
		if !d.eat(",") {
			return nil, errJSON
		}
	}
}

// pyRepr is repr() of a decoded value, which is also str() for everything but a
// top-level string.
func pyRepr(v any) string {
	switch v := v.(type) {
	case nil:
		return "None"
	case bool:
		if v {
			return "True"
		}
		return "False"
	case *big.Int:
		return v.String()
	case float64:
		return floatRepr(v)
	case string:
		return stringRepr(v)
	case []any:
		parts := make([]string, len(v))
		for i, item := range v {
			parts[i] = pyRepr(item)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case *object:
		parts := make([]string, len(v.keys))
		for i, key := range v.keys {
			parts[i] = stringRepr(key) + ": " + pyRepr(v.values[key])
		}
		return "{" + strings.Join(parts, ", ") + "}"
	}
	return ""
}

// floatRepr is repr(float): shortest round-trip digits, exponent notation below
// 1e-4 and from 1e16, and always a ".0" on integral values.
func floatRepr(f float64) string {
	switch {
	case math.IsNaN(f):
		return "nan"
	case math.IsInf(f, 1):
		return "inf"
	case math.IsInf(f, -1):
		return "-inf"
	}
	if abs := math.Abs(f); abs != 0 && (abs < 1e-4 || abs >= 1e16) {
		return strconv.FormatFloat(f, 'e', -1, 64)
	}
	s := strconv.FormatFloat(f, 'f', -1, 64)
	if !strings.Contains(s, ".") {
		s += ".0"
	}
	return s
}

// stringRepr is repr(str), unlike strconv.Quote.
func stringRepr(s string) string {
	quote := '\''
	if strings.ContainsRune(s, '\'') && !strings.ContainsRune(s, '"') {
		quote = '"'
	}
	var out strings.Builder
	out.WriteRune(quote)
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 && i+2 < len(s) { // lone surrogate
			r, size = rune(s[i]&0x0f)<<12|rune(s[i+1]&0x3f)<<6|rune(s[i+2]&0x3f), 3
		}
		i += size
		switch {
		case r == quote || r == '\\':
			out.WriteRune('\\')
			out.WriteRune(r)
		case r == '\t':
			out.WriteString(`\t`)
		case r == '\n':
			out.WriteString(`\n`)
		case r == '\r':
			out.WriteString(`\r`)
		case unicode.IsPrint(r):
			out.WriteRune(r)
		case r < 0x100:
			fmt.Fprintf(&out, `\x%02x`, r)
		case r < 0x10000:
			fmt.Fprintf(&out, `\u%04x`, r)
		default:
			fmt.Fprintf(&out, `\U%08x`, r)
		}
	}
	out.WriteRune(quote)
	return out.String()
}
