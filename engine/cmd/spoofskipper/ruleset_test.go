// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunRuleset(t *testing.T) {
	for _, tc := range []struct {
		name       string
		args       []string
		input      string
		wantOutput string
		wantError  string
	}{
		{"convert", []string{"from-cidrs"}, "192.0.2.5/24", `"ip_cidr":["192.0.2.0/24"]`, ""},
		{"help", []string{"from-cidrs", "--help"}, "", rulesetUsage, ""},
		{"invalid input", []string{"from-cidrs"}, "private-input", "", "invalid CIDR on line 1"},
		{"invalid argument", []string{"from-cidrs", "private-argument"}, "", "", "ruleset: expected from-cidrs"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, stderr bytes.Buffer
			err := runRuleset(tc.args, strings.NewReader(tc.input), &out, &stderr)
			if tc.wantError == "" {
				if err != nil || !strings.Contains(out.String(), tc.wantOutput) || stderr.Len() != 0 {
					t.Fatalf("unexpected result: stdout %q, stderr %q, error %v", &out, &stderr, err)
				}
			} else if err == nil || err.Error() != tc.wantError || out.Len() != 0 || strings.Contains(stderr.String(), "private-") {
				t.Fatalf("unexpected result: stdout %q, stderr %q, error %v", &out, &stderr, err)
			}
		})
	}
}
