// SPDX-License-Identifier: GPL-3.0-or-later

package transform

import (
	"errors"
	"strings"
	"unicode"
)

// renderTemplate is Python's str.format_map followed by strip, falling back
// when the result is empty.
//
// Only {field}, {{ and }} are supported: conversions, format specs and
// attribute or index access are errors. A field of only digits is an error in
// Python too (format_map has no positional arguments), so numbered captures
// cannot be referenced.
func renderTemplate(template string, context map[string]string, fallback string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(template); i++ {
		c := template[i]
		if c != '{' && c != '}' {
			b.WriteByte(c)
			continue
		}
		if i+1 < len(template) && template[i+1] == c {
			b.WriteByte(c)
			i++
			continue
		}
		if c == '}' {
			return "", errors.New("single '}' in template")
		}
		end := strings.IndexByte(template[i+1:], '}')
		if end < 0 {
			return "", errors.New("single '{' in template")
		}
		field := template[i+1 : i+1+end]
		if strings.ContainsAny(field, "{!:.[") {
			return "", errors.New("unsupported template syntax: conversion, format spec, attribute or index access")
		}
		if strings.IndexFunc(field, func(r rune) bool { return !unicode.IsDigit(r) }) < 0 {
			return "", errors.New("positional template fields are not allowed")
		}
		value, ok := context[field]
		if !ok && field == "fallback" {
			value, ok = fallback, true
		}
		if !ok {
			return "", errors.New("missing template field") // the name is private config
		}
		b.WriteString(value)
		i += end + 1
	}
	if value := strings.TrimFunc(b.String(), isPySpace); value != "" {
		return value, nil
	}
	return fallback, nil
}
