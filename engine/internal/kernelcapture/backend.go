// SPDX-License-Identifier: GPL-3.0-or-later

package kernelcapture

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/stek29/spoofskipper/engine/internal/capture"
	"github.com/stek29/spoofskipper/engine/internal/state"
)

type Backend struct {
	guard        *os.File
	Packets      uint64
	path         string
	command      commandFunc
	lease        lease
	ifindex      int
	slot, active string
	fingerprint  [32]byte
}

func New(socket string) *Backend {
	return &Backend{path: filepath.Join(filepath.Dir(socket), "capture.lease"), command: run}
}
func (b *Backend) Active() string { return b.active }

type table struct {
	Name, Comment string
	Flags         []string
	Handle        uint64
}

func (b *Backend) tables(ctx context.Context) (map[string]table, error) {
	raw, err := b.command(ctx, "", "nft", "-j", "list", "tables", "inet")
	if err != nil {
		return nil, err
	}
	var listing struct{ Nftables []struct{ Table *table } }
	if json.Unmarshal(raw, &listing) != nil || listing.Nftables == nil {
		return nil, errors.New("invalid nft table inventory")
	}
	result := map[string]table{}
	for _, obj := range listing.Nftables {
		if t := obj.Table; t != nil {
			result[t.Name] = *t
		}
	}
	return result, nil
}
func (b *Backend) ownedTables(ctx context.Context, owned bool) (map[string]table, error) {
	all, err := b.tables(ctx)
	if err != nil {
		return nil, err
	}
	slots := map[string]table{}
	for _, slot := range []string{"a", "b"} {
		if t, ok := all[b.lease.table(slot)]; ok {
			if !owned || t.Handle == 0 || t.Comment != "ss-owner-"+b.lease.Token {
				return nil, errors.New("capture nft table name collision")
			}
			slots[slot] = t
		}
	}
	return slots, nil
}
func removeTable(t table) string { return fmt.Sprintf("delete table inet handle %d\n", t.Handle) }
func (b *Backend) transaction(ctx context.Context, script string) error {
	_, err := b.command(ctx, script, "nft", "-f", "-")
	return err
}
func (b *Backend) digest(ctx context.Context, name string) ([32]byte, error) {
	raw, err := b.command(ctx, "", "nft", "-s", "-n", "-j", "list", "table", "inet", name)
	if err != nil {
		return [32]byte{}, err
	}
	return inventoryDigest(raw)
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
func (b *Backend) Release() {
	if b.guard != nil {
		_ = b.guard.Close()
		b.guard = nil
	}
}

func (b *Backend) Recover(ctx context.Context) error {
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
	var l lease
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

// BeforeCore rejects reuse of a pre-existing TUN. After core startup the
// backend binds the first attached link index and refuses a replacement.
func (b *Backend) BeforeCore(ctx context.Context, p *capture.Plan) error {
	raw, err := b.command(ctx, "", "ip", "-j", "link", "show")
	if err != nil {
		return err
	}
	var links []struct{ Ifname string }
	if json.Unmarshal(raw, &links) != nil {
		return errors.New("invalid interface inventory")
	}
	for _, link := range links {
		if link.Ifname == p.Interface {
			return errors.New("capture TUN interface already exists")
		}
	}
	return nil
}

// Remove steering immediately on observed path loss. If nft itself is
// unavailable the independent per-family lease expires in the kernel.
func (b *Backend) disarm(ctx context.Context, cause error) error {
	if b.slot == "" {
		return cause
	}
	name := b.lease.table(b.slot)
	b.active = ""
	return errors.Join(cause, b.transaction(ctx, fmt.Sprintf("flush chain inet %s owner_%s\nflush set inet %s lease\n", name, b.lease.Token, name)))
}

func (b *Backend) acquire(ctx context.Context, p *capture.Plan) (err error) {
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
	var token [16]byte
	if _, err := rand.Read(token[:]); err != nil {
		return err
	}
	h := p.Host
	b.lease = lease{hex.EncodeToString(token[:]), h.Table, h.Priority, h.Mark, h.Mask, p.Interface}
	if _, err := b.ownedTables(ctx, false); err != nil {
		b.lease = lease{}
		return err
	}
	if _, err := b.inspectRoutes(ctx, false); err != nil {
		b.lease = lease{}
		return err
	}
	if _, err := os.Lstat(b.path); !errors.Is(err, os.ErrNotExist) {
		b.lease = lease{}
		return errors.New("previous capture lease requires cleanup")
	}
	if err := state.Write(b.path, []byte(b.lease.String())); err != nil {
		b.lease = lease{}
		return err
	}
	return nil
}

func (b *Backend) Stage(ctx context.Context, p *capture.Plan) (func() error, error) {
	if b.lease.Token == "" {
		if err := b.acquire(ctx, p); err != nil {
			return nil, err
		}
	}
	l := b.lease
	if p.Interface != l.Interface || p.Host.Table != l.Table || p.Host.Priority != l.Priority || p.Host.Mark != l.Mark || p.Host.Mask != l.Mask {
		return nil, errors.New("capture routing ownership changed")
	}
	if err := b.tunnel(ctx); err != nil {
		return nil, b.disarm(ctx, err)
	}
	missing, err := b.inspectRoutes(ctx, true)
	if err != nil {
		return nil, b.disarm(ctx, err)
	}
	slots, err := b.ownedTables(ctx, true)
	if err != nil {
		return nil, err
	}
	for _, obj := range missing {
		if err := b.change(ctx, obj, "add"); err != nil {
			return nil, err
		}
	}
	active, live := slots[b.slot]
	if !live {
		b.active = ""
	}
	if live {
		digest, err := b.digest(ctx, active.Name)
		if err != nil {
			return nil, err
		}
		if digest != b.fingerprint {
			b.active = ""
		}
		if digest == b.fingerprint {
			raw, err := b.command(ctx, "", "nft", "-j", "list", "counter", "inet", active.Name, "captured")
			if err != nil {
				return nil, err
			}
			var stats struct {
				Nftables []struct{ Counter *struct{ Packets uint64 } }
			}
			if json.Unmarshal(raw, &stats) != nil {
				return nil, errors.New("invalid capture counter")
			}
			for _, obj := range stats.Nftables {
				if obj.Counter != nil {
					b.Packets = obj.Counter.Packets
				}
			}

			// Keep serving the last good classifier during a failed source update.
			renew := fmt.Sprintf("flush chain inet %s owner_%s\nflush set inet %s lease\nadd element inet %s lease { ipv4, ipv6 }\n", active.Name, l.Token, active.Name, active.Name)
			if err := b.transaction(ctx, renew); err != nil {
				return nil, err
			}
			if p.Digest == b.active {
				return func() error { return b.readyPath(ctx) }, nil
			}
		}
	}
	slot := "a"
	if b.slot == "a" {
		slot = "b"
	}
	name := l.table(slot)
	prog, switchHooks, err := build(p, name, l.Token)
	if err != nil {
		return nil, err
	}
	if leftover, ok := slots[slot]; ok {
		// nft can cache a removed table's interval elements when the same
		// name is recreated within one transaction. This slot is unreachable.
		if err = b.transaction(ctx, removeTable(leftover)); err != nil {
			return nil, err
		}
	}
	if live {
		switchHooks += removeTable(active)
	}
	if len(prog.batches) == 1 && len(prog.batches[0])+len(switchHooks) <= batchSize {
		switchHooks = prog.batches[0] + switchHooks
	} else {
		for i, s := range prog.batches {
			if i > 0 {
				s = fmt.Sprintf("flush chain inet %s owner_%s\n", name, l.Token) + s
			}
			if err = b.stageBatch(ctx, prog, s); err != nil {
				return nil, err
			}
		}
		if err := b.verifyStage(ctx, prog); err != nil {
			return nil, err
		}
		switchHooks = fmt.Sprintf("flush chain inet %s owner_%s\n", name, l.Token) + switchHooks
	}
	if _, err = b.command(ctx, switchHooks, "nft", "-c", "-f", "-"); err != nil {
		return nil, err
	}
	return func() error {
		if err := b.readyPath(ctx); err != nil {
			return err
		}
		if prog.verified != ([32]byte{}) {
			// The manager can journal and publish native matchers after Stage.
			// Reject staging objects that changed in that interval.
			inventory, err := b.stageInventory(ctx, prog)
			if err != nil {
				return err
			}
			if sha256.Sum256(inventory) != prog.verified {
				return errors.New("staged classifier changed before publication")
			}
		}
		echo, err := b.command(ctx, switchHooks, "nft", "-f", "-", "-e", "-s", "-n", "-j")
		if err != nil {
			return err
		}
		b.slot, b.active = slot, ""
		b.Packets = 0
		if err := b.readyPath(ctx); err != nil {
			return err
		}
		if err = prog.recordEcho(echo, true); err != nil {
			return b.disarm(ctx, err)
		}
		observed, err := b.stageInventory(ctx, prog)
		if err != nil {
			return b.disarm(ctx, err)
		}
		if err = prog.verifyInventory(observed, true); err != nil {
			return b.disarm(ctx, err)
		}
		fingerprint, err := inventoryDigest(observed)
		if err != nil {
			return b.disarm(ctx, err)
		}
		b.active, b.fingerprint = p.Digest, fingerprint
		return nil
	}, nil
}

func (b *Backend) Sync(ctx context.Context, p *capture.Plan) error {
	publish, err := b.Stage(ctx, p)
	if err != nil {
		return err
	}
	return publish()
}

func (b *Backend) Close(ctx context.Context) error {
	if b.lease.Token == "" {
		return nil
	}
	all, err := b.tables(ctx)
	if err != nil {
		return err
	}
	var drops strings.Builder
	for _, slot := range []string{"a", "b"} {
		t, ok := all[b.lease.table(slot)]
		if ok && t.Comment == "ss-owner-"+b.lease.Token && t.Handle != 0 {
			drops.WriteString(removeTable(t))
		}
	}
	if drops.Len() > 0 {
		if err := b.transaction(ctx, drops.String()); err != nil {
			return err
		}
	}
	all, err = b.tables(ctx)
	if err != nil {
		return err
	}
	for _, slot := range []string{"a", "b"} {
		if t, ok := all[b.lease.table(slot)]; ok && t.Comment == "ss-owner-"+b.lease.Token {
			return errors.New("capture nft table survived deletion")
		}
	}
	var cleanupErr error
	for _, family := range []string{"-4", "-6"} {
		for _, kind := range []string{"rule", "route"} {
			cleanupErr = errors.Join(cleanupErr, b.cleanObject(ctx, object{family, kind}))
		}
	}
	if cleanupErr != nil {
		return cleanupErr
	}
	if err := state.Remove(b.path); err != nil {
		return err
	}
	b.lease = lease{}
	b.ifindex = 0
	b.slot = ""
	b.active = ""
	b.Release()
	return nil
}
