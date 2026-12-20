// SPDX-License-Identifier: GPL-3.0-or-later

package transform

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
)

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
