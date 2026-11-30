// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"

	"github.com/stek29/spoofskipper/engine/internal/ruleset"
)

const rulesetUsage = `usage: spoofskipper ruleset from-cidrs

Read a newline-delimited IPv4/IPv6 CIDR list from stdin and write a sing-box
source rule-set to stdout. Blank lines and lines beginning with # are ignored.
`

func cmdRuleset(args []string) error {
	return runRuleset(args, os.Stdin, os.Stdout, os.Stderr)
}

func runRuleset(args []string, in io.Reader, out, stderr io.Writer) error {
	switch {
	case slices.Equal(args, []string{"-h"}), slices.Equal(args, []string{"--help"}),
		slices.Equal(args, []string{"from-cidrs", "-h"}), slices.Equal(args, []string{"from-cidrs", "--help"}):
		_, err := fmt.Fprint(out, rulesetUsage)
		return err
	case slices.Equal(args, []string{"from-cidrs"}):
		data, err := ruleset.FromCIDRs(in)
		if err != nil {
			return err
		}
		n, err := out.Write(data)
		if err != nil || n != len(data) {
			return errors.New("cannot write source rule-set")
		}
		return nil
	default:
		fmt.Fprint(stderr, rulesetUsage)
		return errors.New("ruleset: expected from-cidrs")
	}
}
