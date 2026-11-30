// SPDX-License-Identifier: GPL-3.0-or-later

package transform

import (
	"errors"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
)

// Unicode versions of \d, \w and \s for use inside a character class: Python
// matches them against any script, Go's regexp only against ASCII, and tags
// are often Cyrillic.
var unicodeClasses = map[byte]string{'d': `\p{Nd}`, 'w': `\p{L}\p{N}_`, 's': `\s\p{Z}\x{85}`}

// compileRegex compiles a subscription regex with Go's regexp (RE2), widening
// \d, \w and \s to Unicode. \b and \B are rejected: Go applies them to ASCII
// only. Errors never quote the pattern.
func compileRegex(pattern string) (*regexp.Regexp, error) {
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

// matchNameParts returns the named and numbered groups of the first match, with
// "" for unmatched groups and the whole match as "0".
func matchNameParts(tag string, pattern *regexp.Regexp) map[string]string {
	captures := map[string]string{}
	if pattern == nil {
		return captures
	}
	match := pattern.FindStringSubmatch(tag)
	if match == nil {
		return captures
	}
	for i, name := range pattern.SubexpNames() {
		captures[strconv.Itoa(i)] = match[i]
		if name != "" {
			captures[name] = match[i]
		}
	}
	return captures
}

// renderTemplate substitutes {field} from context ("fallback" is the
// fallback), with {{ and }} as literal braces. A result that is empty after
// trimming gives the fallback. Format specs and conversions are not supported.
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
		value, ok := context[field]
		if !ok && field == "fallback" {
			value, ok = fallback, true
		}
		if !ok {
			return "", errors.New("unknown template field") // the name is private config
		}
		b.WriteString(value)
		i += end + 1
	}
	if value := strings.TrimSpace(b.String()); value != "" {
		return value, nil
	}
	return fallback, nil
}
