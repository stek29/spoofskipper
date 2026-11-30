// SPDX-License-Identifier: GPL-3.0-or-later

package transform

import (
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
)

// pyStr is Python's str() of a decoded JSON scalar. Objects and arrays are
// rejected: their repr depends on key order, which Go maps do not keep.
func pyStr(v any) (string, error) {
	switch x := v.(type) {
	case string:
		return x, nil
	case nil:
		return "None", nil
	case bool:
		if x {
			return "True", nil
		}
		return "False", nil
	case json.Number:
		s := x.String()
		if !strings.ContainsAny(s, ".eE") {
			if s == "-0" {
				return "0", nil
			}
			return s, nil
		}
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return "", errors.New("unsupported number")
		}
		return pyFloat(f), nil
	case float64:
		// Without UseNumber an integral value is assumed to be written as an int.
		if x == math.Trunc(x) && math.Abs(x) < 1<<53 {
			return strconv.FormatInt(int64(x), 10), nil
		}
		return pyFloat(x), nil
	case int:
		return strconv.Itoa(x), nil
	case int64:
		return strconv.FormatInt(x, 10), nil
	}
	return "", errors.New("must be a string, number, boolean or null")
}

// pyFloat is Python's repr() of a finite float.
func pyFloat(f float64) string {
	scientific := strconv.FormatFloat(f, 'e', -1, 64)
	exp, _ := strconv.Atoi(scientific[strings.LastIndexByte(scientific, 'e')+1:])
	if f != 0 && (exp < -4 || exp >= 16) {
		return scientific
	}
	s := strconv.FormatFloat(f, 'f', -1, 64)
	if !strings.Contains(s, ".") {
		s += ".0"
	}
	return s
}

// truthy is Python's truth value of a decoded JSON value.
func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case json.Number:
		f, err := strconv.ParseFloat(x.String(), 64)
		return err != nil || f != 0
	case float64:
		return x != 0
	case int:
		return x != 0
	case int64:
		return x != 0
	case []any:
		return len(x) != 0
	case map[string]any:
		return len(x) != 0
	}
	return true
}

// isPySpace is Python's str.isspace, which unlike unicode.IsSpace includes
// U+001C..U+001F.
func isPySpace(r rune) bool {
	switch {
	case r >= 0x09 && r <= 0x0d, r >= 0x1c && r <= 0x20, r >= 0x2000 && r <= 0x200a:
		return true
	}
	switch r {
	case 0x85, 0xa0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000:
		return true
	}
	return false
}
