// SPDX-License-Identifier: GPL-3.0-or-later

package tagregex

import "testing"

func TestRegexClasses(t *testing.T) {
	for pattern, matches := range map[string][]string{
		`^\w+$`:    {"Москва", "abc_1", "٣"},
		`^[\w ]+$`: {"Нью Йорк"},
		`^\d+$`:    {"123", "٣"},
		`^\W+$`:    {"🇩🇪"},
		`^[]a]+$`:  {"]a"},
		`^[^]a]+$`: {"bc"},
		`^\[x\]$`:  {"[x]"},
	} {
		re, err := Compile(pattern)
		if err != nil {
			t.Fatalf("%s: %v", pattern, err)
		}
		for _, s := range matches {
			if !re.MatchString(s) {
				t.Errorf("%s does not match %q", pattern, s)
			}
		}
	}
	for _, pattern := range []string{`\bx`, `[\W]`, `(?=x)`, `(`} {
		if _, err := Compile(pattern); err == nil {
			t.Errorf("%s: accepted", pattern)
		}
	}
}
