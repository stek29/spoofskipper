// SPDX-License-Identifier: GPL-3.0-or-later

package ruleset

import (
	"errors"
	"strings"
	"testing"
)

func TestFromCIDRsNormalizesAndSorts(t *testing.T) {
	const want = `{"version":3,"rules":[{"ip_cidr":["192.0.2.0/24","198.51.100.0/24","2001:db8::/32"]}]}` + "\n"
	for _, input := range []string{
		"  # test prefixes\r\n\r\n2001:0DB8:abcd::1/32\r\n198.51.100.9/24\r\n192.0.2.1/24\r\n192.0.2.128/24",
		"192.0.2.0/24\n2001:db8::/32\n198.51.100.0/24\n",
	} {
		got, err := FromCIDRs(strings.NewReader(input))
		if err != nil || string(got) != want {
			t.Fatalf("FromCIDRs = %q, %v; want %q", got, err, want)
		}
	}
}

func TestFromCIDRsRejectsBadLists(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"\n  # empty\n", "CIDR list has no entries"},
		{"192.0.2.0/24\n\nprivate-input", "invalid CIDR on line 3"},
		{"# comment\n192.0.2.1", "invalid CIDR on line 2"},
		{"2001:db8::/129", "invalid CIDR on line 1"},
		{"fe80::1%lo/64", "invalid CIDR on line 1"},
	} {
		got, err := FromCIDRs(strings.NewReader(tc.input))
		if got != nil || err == nil || err.Error() != tc.want {
			t.Fatalf("FromCIDRs = %q, %v; want %q", got, err, tc.want)
		}
	}
}

func TestFromCIDRsBound(t *testing.T) {
	const prefix = "192.0.2.0/24\n#"
	atLimit := prefix + strings.Repeat("x", maxInputBytes-len(prefix))
	if _, err := FromCIDRs(strings.NewReader(atLimit)); err != nil {
		t.Fatalf("input at size limit failed: %v", err)
	}
	if out, err := FromCIDRs(strings.NewReader(atLimit + "x")); out != nil || err == nil || err.Error() != "CIDR list exceeds 16 MiB" {
		t.Fatalf("overlong input returned %q, %v", out, err)
	}
}

type badReader struct{}

func (badReader) Read([]byte) (int, error) { return 0, errors.New("private reader error") }

func TestFromCIDRsRedactsReaderErrors(t *testing.T) {
	if out, err := FromCIDRs(badReader{}); out != nil || err == nil || err.Error() != "cannot read CIDR list" {
		t.Fatalf("read failure returned %q, %v", out, err)
	}
}
