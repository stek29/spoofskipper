// SPDX-License-Identifier: GPL-3.0-or-later

package kernelcapture

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
)

type lease struct {
	Token                       string
	Table, Priority, Mark, Mask uint32
	Interface                   string
}

func (l lease) table(slot string) string { return fmt.Sprintf("sscap_%d_%s", l.Table, slot) }
func (l lease) String() string {
	return fmt.Sprintf("%s\t%d\t%d\t%d\t%d\t%s\n", l.Token, l.Table, l.Priority, l.Mark, l.Mask, l.Interface)
}
func (b *Backend) tunnel(ctx context.Context) error {
	data, err := b.command(ctx, "", "ip", "-j", "-d", "link", "show", "dev", b.lease.Interface)
	if err != nil {
		return errors.New("capture TUN unavailable")
	}
	var links []struct {
		Ifindex  int
		Flags    []string
		Linkinfo struct {
			Kind string                `json:"info_kind"`
			Data struct{ Type string } `json:"info_data"`
		}
	}
	if json.Unmarshal(data, &links) != nil || len(links) != 1 || links[0].Linkinfo.Kind != "tun" || links[0].Linkinfo.Data.Type != "tun" || !slices.Contains(links[0].Flags, "UP") || !slices.Contains(links[0].Flags, "LOWER_UP") {
		return errors.New("capture requires an attached UP TUN")
	}
	if b.ifindex != 0 && b.ifindex != links[0].Ifindex {
		return errors.New("serving TUN was replaced")
	}
	b.ifindex = links[0].Ifindex
	return nil
}

func number(v any) uint64 {
	s := fmt.Sprint(v)
	n, err := strconv.ParseUint(s, 0, 32)
	if err != nil {
		return 1 << 32
	}
	return n
}
func (b *Backend) objects(ctx context.Context, family, kind string) ([]map[string]any, error) {
	args := []string{"-j", "-N", "-d", family, kind, "show"}
	if kind == "route" {
		args = append(args, "table", "all")
	}
	raw, err := b.command(ctx, "", "ip", args...)
	if err != nil {
		return nil, err
	}
	var rows []map[string]any
	if err = json.Unmarshal(raw, &rows); err != nil {
		return nil, errors.New("invalid policy routing inventory")
	}
	return rows, nil
}
func (l lease) related(row map[string]any, kind string) bool {
	return number(row["table"]) == uint64(l.Table) || kind == "rule" && number(row["priority"]) == uint64(l.Priority)
}
func (l lease) owned(row map[string]any, kind, family string) bool {
	if number(row["table"]) != uint64(l.Table) || number(row["protocol"]) != 242 {
		return false
	}
	if kind == "rule" {
		mask := number(row["fwmask"])
		if _, ok := row["fwmask"]; !ok {
			mask = 0xffffffff
		}
		for k := range row {
			if !slices.Contains([]string{"table", "protocol", "priority", "fwmark", "fwmask", "src"}, k) {
				return false
			}
		}
		return row["src"] == "all" && number(row["priority"]) == uint64(l.Priority) && number(row["fwmark"]) == uint64(l.Mark) && mask == uint64(l.Mask)
	}
	if row["dev"] != l.Interface || row["dst"] != "default" {
		return false
	}
	for k := range row {
		if !slices.Contains([]string{"table", "protocol", "dev", "dst", "scope", "flags", "metric", "pref", "type"}, k) {
			return false
		}
	}
	if flags, ok := row["flags"].([]any); !ok || slices.ContainsFunc(flags, func(v any) bool { return v != "linkdown" }) {
		return false
	}
	if val, ok := row["type"]; ok && number(val) != 1 {
		return false
	}
	if family == "-6" {
		return number(row["metric"]) == 1024 && row["pref"] == "medium" && (row["scope"] == nil || number(row["scope"]) == 0)
	}
	return number(row["scope"]) == 253 && row["metric"] == nil && row["pref"] == nil
}

type object struct{ family, kind string }

func (b *Backend) inspectRoutes(ctx context.Context, allowOwned bool) (missing []object, err error) {
	for _, family := range []string{"-4", "-6"} {
		for _, kind := range []string{"route", "rule"} {
			rows, err := b.objects(ctx, family, kind)
			if err != nil {
				return nil, err
			}
			found := false
			for _, row := range rows {
				if !b.lease.related(row, kind) {
					continue
				}
				if found || !allowOwned || !b.lease.owned(row, kind, family) {
					return nil, errors.New("capture policy table or priority collision")
				}
				found = true
			}
			if !found {
				missing = append(missing, object{family, kind})
			}
		}
	}
	return missing, nil
}
func (b *Backend) change(ctx context.Context, obj object, action string) error {
	l := b.lease
	args := []string{obj.family, obj.kind, action}
	if obj.kind == "rule" {
		args = append(args, "pref", fmt.Sprint(l.Priority), "fwmark", fmt.Sprintf("%#x/%#x", l.Mark, l.Mask))
	} else {
		args = append(args, "default", "dev", l.Interface)
		if obj.family == "-6" {
			args = append(args, "metric", "1024")
		} else {
			args = append(args, "metric", "0", "scope", "link")
		}
	}
	args = append(args, "table", fmt.Sprint(l.Table), "protocol", "242")
	_, err := b.command(ctx, "", "ip", args...)
	return err
}

// Linux rule deletion accepts partial selectors. An omitted attribute (e.g.
// iif) is a wildcard. Never issue DEL when it could consume a foreign row.
func (b *Backend) cleanObject(ctx context.Context, obj object) error {
	rows, err := b.objects(ctx, obj.family, obj.kind)
	if err != nil {
		return err
	}
	owned, ambiguous := 0, false
	for _, row := range rows {
		if b.lease.owned(row, obj.kind, obj.family) {
			owned++
			continue
		}
		if obj.kind == "rule" {
			ambiguous = ambiguous || number(row["priority"]) == uint64(b.lease.Priority)
		} else if number(row["table"]) == uint64(b.lease.Table) && row["dst"] == "default" && row["dev"] == b.lease.Interface {
			// A zero IPv4 metric is also a wildcard for delete on some kernels.
			ambiguous = ambiguous || obj.family == "-4" || number(row["metric"]) == 1024
		}
	}
	if owned == 0 {
		return nil
	}
	if owned != 1 || ambiguous {
		return errors.New("ambiguous capture policy cleanup")
	}
	if err = b.change(ctx, obj, "del"); err != nil {
		return err
	}
	rows, err = b.objects(ctx, obj.family, obj.kind)
	if err != nil {
		return err
	}
	for _, row := range rows {
		if b.lease.owned(row, obj.kind, obj.family) {
			return errors.New("capture policy entry survived deletion")
		}
	}
	return nil
}

func (b *Backend) readyPath(ctx context.Context) error {
	if err := b.tunnel(ctx); err != nil {
		return b.disarm(ctx, err)
	}
	missing, err := b.inspectRoutes(ctx, true)
	if err == nil && len(missing) > 0 {
		err = errors.New("capture policy path is incomplete")
	}
	if err != nil {
		return b.disarm(ctx, err)
	}
	return nil
}
