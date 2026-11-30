// SPDX-License-Identifier: GPL-3.0-or-later

package ruleset

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
)

const maxInputBytes = 16 << 20

// FromCIDRs converts a newline-delimited CIDR list to a sing-box source rule-set.
func FromCIDRs(in io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(in, maxInputBytes+1))
	if err != nil {
		return nil, errors.New("cannot read CIDR list")
	}
	if len(data) > maxInputBytes {
		return nil, errors.New("CIDR list exceeds 16 MiB")
	}

	seen := make(map[netip.Prefix]struct{})
	var cidrs []string
	lineNumber := 0
	for line := range bytes.Lines(data) {
		lineNumber++
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		prefix, err := netip.ParsePrefix(string(line))
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR on line %d", lineNumber)
		}
		prefix = prefix.Masked()
		if _, ok := seen[prefix]; !ok {
			seen[prefix] = struct{}{}
			cidrs = append(cidrs, prefix.String())
		}
	}
	if len(cidrs) == 0 {
		return nil, errors.New("CIDR list has no entries")
	}
	slices.Sort(cidrs)

	type rule struct {
		CIDRs []string `json:"ip_cidr"`
	}
	source := struct {
		Version int    `json:"version"`
		Rules   []rule `json:"rules"`
	}{Version: 3, Rules: []rule{{CIDRs: cidrs}}}
	var out bytes.Buffer
	if err := json.NewEncoder(&out).Encode(source); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
