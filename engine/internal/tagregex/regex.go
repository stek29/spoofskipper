// SPDX-License-Identifier: GPL-3.0-or-later

// Package tagregex compiles Unicode-aware patterns for outbound tags.
package tagregex

import (
	"errors"
	"regexp"
	"regexp/syntax"
	"strings"
)

// Unicode versions of \d, \w and \s for use inside a character class: Go's
// regexp matches them against ASCII only, while tags are often Cyrillic.
var unicodeClasses = map[byte]string{'d': `\p{Nd}`, 'w': `\p{L}\p{N}_`, 's': `\s\p{Z}\x{85}`}

// Compile compiles a tag regex with Go's regexp (RE2), widening
// \d, \w and \s to Unicode. \b and \B are rejected: Go applies them to ASCII
// only. Errors never quote the pattern.
func Compile(pattern string) (*regexp.Regexp, error) {
	var b strings.Builder
	inClass := false
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		switch {
		case c == '\\' && i+1 < len(pattern):
			next := pattern[i+1]
			i++
			if next == 'b' || next == 'B' {
				return nil, errors.New(`\b and \B are not supported`)
			}
			if items, ok := unicodeClasses[next]; ok {
				if inClass {
					b.WriteString(items)
				} else {
					b.WriteString("[" + items + "]")
				}
				continue
			}
			if items, ok := unicodeClasses[next-'A'+'a']; ok && next >= 'A' && next <= 'Z' {
				if inClass {
					return nil, errors.New(`\D, \W and \S are not supported inside [...]`)
				}
				b.WriteString("[^" + items + "]")
				continue
			}
			b.WriteByte(c)
			b.WriteByte(next)
		case c == '[' && !inClass:
			inClass = true
			b.WriteByte(c)
			// A "]" right after "[" or "[^" is a literal.
			if i+1 < len(pattern) && pattern[i+1] == '^' {
				b.WriteByte('^')
				i++
			}
			if i+1 < len(pattern) && pattern[i+1] == ']' {
				b.WriteString(`\]`)
				i++
			}
		case c == ']' && inClass:
			inClass = false
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	re, err := regexp.Compile(b.String())
	if err != nil {
		var syntaxErr *syntax.Error
		if errors.As(err, &syntaxErr) {
			return nil, errors.New("invalid regex: " + string(syntaxErr.Code))
		}
		return nil, errors.New("invalid regex")
	}
	return re, nil
}
