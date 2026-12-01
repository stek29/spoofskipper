// SPDX-License-Identifier: GPL-3.0-or-later

// Package recovery owns Linux capture leases and their nft and policy-routing
// objects. It can recover them without loading the capture policy compiler.
package recovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/stek29/spoofskipper/engine/internal/state"
)

type Owner struct {
	guard   *os.File
	path    string
	lease   Lease
	Command commandFunc
}

func LeasePath(socket string) string {
	return filepath.Join(filepath.Dir(socket), "capture.lease")
}

func New(socket string) *Owner {
	return &Owner{path: LeasePath(socket), Command: run}
}

func (b *Owner) Lease() Lease { return b.lease }

type Table struct {
	Name, Comment string
	Flags         []string
	Handle        uint64
}

func (b *Owner) tables(ctx context.Context) (map[string]Table, error) {
	raw, err := b.Command(ctx, "", "nft", "-j", "list", "tables", "inet")
	if err != nil {
		return nil, err
	}
	var listing struct{ Nftables []struct{ Table *Table } }
	if json.Unmarshal(raw, &listing) != nil || listing.Nftables == nil {
		return nil, errors.New("invalid nft table inventory")
	}
	result := map[string]Table{}
	for _, obj := range listing.Nftables {
		if t := obj.Table; t != nil {
			result[t.Name] = *t
		}
	}
	return result, nil
}
func (b *Owner) OwnedTables(ctx context.Context, owned bool) (map[string]Table, error) {
	all, err := b.tables(ctx)
	if err != nil {
		return nil, err
	}
	slots := map[string]Table{}
	for _, slot := range []string{"a", "b"} {
		if t, ok := all[b.lease.TableName(slot)]; ok {
			if !owned || t.Handle == 0 || t.Comment != "ss-owner-"+b.lease.Token {
				return nil, errors.New("capture nft table name collision")
			}
			slots[slot] = t
		}
	}
	return slots, nil
}
func RemoveTable(t Table) string { return fmt.Sprintf("delete table inet handle %d\n", t.Handle) }
func (b *Owner) Transaction(ctx context.Context, script string) error {
	_, err := b.Command(ctx, script, "nft", "-f", "-")
	return err
}

var errLeaseBusy = errors.New("capture lease has a live owner")

// Cleanup is the package hook entry point. A live manager owns cleanup.
func Cleanup(ctx context.Context, socket string) error {
	b := New(socket)
	err := b.Recover(ctx)
	if errors.Is(err, errLeaseBusy) {
		return nil
	}
	return err
}

var validToken = regexp.MustCompile("^[0-9a-f]{32}$")
var validIface = regexp.MustCompile("^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$")

// Release relinquishes the same advisory lock used by the package crash
// hook. Never unlink the lockfile while another process could open it.
func (b *Owner) Release() {
	if b.guard != nil {
		_ = b.guard.Close()
		b.guard = nil
	}
}

func (b *Owner) Recover(ctx context.Context) error {
	if _, err := os.Lstat(b.path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if err := b.lock(); err != nil {
		return err
	}
	defer b.Release()
	file, err := os.Open(b.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 257))
	if err != nil {
		return err
	}
	var l Lease
	if len(data) > 256 {
		return errors.New("invalid capture lease")
	}
	_, err = fmt.Sscan(string(data), &l.Token, &l.Table, &l.Priority, &l.Mark, &l.Mask, &l.Interface)
	if err != nil || l.String() != string(data) || !validToken.MatchString(l.Token) || !validIface.MatchString(l.Interface) || l.Table == 0 || l.Table >= 252 && l.Table <= 255 || l.Priority == 0 || l.Priority >= 32766 || l.Mark == 0 || l.Mark&^l.Mask != 0 {
		return errors.New("invalid capture lease")
	}
	b.lease = l
	return b.Close(ctx)
}

// Acquire generates a new token under the same lock used for recovery.
func (b *Owner) Acquire(ctx context.Context, l Lease, newToken func() (string, error)) (err error) {
	if err = b.lock(); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			b.Release()
		}
	}()
	if runtime.GOOS != "linux" {
		return errors.New("kernel capture requires Linux")
	}
	l.Token, err = newToken()
	if err != nil {
		return err
	}
	b.lease = l
	if _, err := b.OwnedTables(ctx, false); err != nil {
		b.lease = Lease{}
		return err
	}
	if _, err := b.MissingRoutes(ctx, false); err != nil {
		b.lease = Lease{}
		return err
	}
	if _, err := os.Lstat(b.path); !errors.Is(err, os.ErrNotExist) {
		b.lease = Lease{}
		return errors.New("previous capture lease requires cleanup")
	}
	if err := state.Write(b.path, []byte(b.lease.String())); err != nil {
		b.lease = Lease{}
		return err
	}
	return nil
}

func (b *Owner) Close(ctx context.Context) error {
	if b.lease.Token == "" {
		return nil
	}
	all, err := b.tables(ctx)
	if err != nil {
		return err
	}
	var drops strings.Builder
	for _, slot := range []string{"a", "b"} {
		t, ok := all[b.lease.TableName(slot)]
		if ok && t.Comment == "ss-owner-"+b.lease.Token && t.Handle != 0 {
			drops.WriteString(RemoveTable(t))
		}
	}
	if drops.Len() > 0 {
		if err := b.Transaction(ctx, drops.String()); err != nil {
			return err
		}
	}
	all, err = b.tables(ctx)
	if err != nil {
		return err
	}
	for _, slot := range []string{"a", "b"} {
		if t, ok := all[b.lease.TableName(slot)]; ok && t.Comment == "ss-owner-"+b.lease.Token {
			return errors.New("capture nft table survived deletion")
		}
	}
	var cleanupErr error
	for _, family := range []string{"-4", "-6"} {
		for _, kind := range []string{"rule", "route"} {
			cleanupErr = errors.Join(cleanupErr, b.cleanObject(ctx, RouteObject{family, kind}))
		}
	}
	if cleanupErr != nil {
		return cleanupErr
	}
	if err := state.Remove(b.path); err != nil {
		return err
	}
	b.lease = Lease{}
	b.Release()
	return nil
}
