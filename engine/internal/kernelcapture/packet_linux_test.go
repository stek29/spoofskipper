// SPDX-License-Identifier: GPL-3.0-or-later

package kernelcapture

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/capture"
	"github.com/stek29/spoofskipper/engine/internal/kernelcapture/nfnl"
	"github.com/stek29/spoofskipper/engine/internal/kernelcapture/recovery"
	"github.com/stek29/spoofskipper/engine/internal/kernelcapture/rtnl"
	"golang.org/x/sys/unix"
)

// These opt-in tests require the empty network namespace supplied by the
// disposable lab. Never run on the serving host.
func TestPacketPath(t *testing.T) {
	if os.Getenv("SS_CAPTURE_DISPOSABLE_LAB") != "1" {
		t.Skip("requires disposable Linux packet lab")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatal("requires disposable container")
	}
	ctx := context.Background()
	cmd := func(name string, args ...string) string {
		t.Helper()
		out, err := exec.Command(name, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %s (%v)", name, args, out, err)
		}
		return string(out)
	}
	ip := func(args string) { t.Helper(); cmd("ip", strings.Fields(args)...) }
	if strings.TrimSpace(cmd("ip", "-o", "route", "show")) != "" || strings.Count(cmd("ip", "-br", "link", "show", "up"), "\n") != 1 {
		t.Fatal("requires --network none")
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	req, err := unix.NewIfreq("testtun")
	if err != nil {
		t.Fatal(err)
	}
	req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, req); err != nil {
		t.Fatal(err)
	}
	ip("link set testtun mtu 9000 up")
	ip("link add wan type dummy")
	ip("link set wan up")
	ip("addr add 198.18.1.1/24 dev wan")
	ip("-6 addr add 2001:db8:1::1/64 dev wan nodad")
	ip("route add default dev wan")
	ip("-6 route add default dev wan")
	if strings.TrimSpace(cmd("sysctl", "-n", "net.ipv6.conf.all.forwarding")) != "1" {
		t.Fatal("requires container forwarding sysctls")
	}
	for i, name := range []string{"lan", "guest"} {
		ns := name + "ns"
		ip("netns add " + ns)
		ip("link add " + name + " type veth peer name client netns " + ns)
		ip("link set " + name + " up")
		ip("-n " + ns + " link set client up")
		ip(fmt.Sprintf("addr add 10.77.%d.1/24 dev %s", i, name))
		ip(fmt.Sprintf("-n %s addr add 10.77.%d.2/24 dev client", ns, i))
		ip(fmt.Sprintf("-n %s route add default via 10.77.%d.1", ns, i))
		ip(fmt.Sprintf("-6 addr add fd77:%d::1/64 dev %s nodad", i, name))
		ip(fmt.Sprintf("-n %s -6 addr add fd77:%d::2/64 dev client nodad", ns, i))
		ip(fmt.Sprintf("-n %s -6 route add default via fd77:%d::1", ns, i))
	}
	ip("-n lanns addr add 10.77.0.3/24 dev client")
	ip("-n lanns link set client mtu 1280")
	// Mark ingress before classification and require those bits to survive on TUN egress.
	nft := func(s string) {
		t.Helper()
		c := exec.Command("nft", "-f", "-")
		c.Stdin = strings.NewReader(s)
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	nft("add table inet fixture\nadd chain inet fixture pre { type filter hook prerouting priority -120; }\nadd rule inet fixture pre iifname lan meta mark set 0x20000003\nadd chain inet fixture post { type filter hook postrouting priority 0; }\nadd rule inet fixture post oifname testtun meta mark != 0x20000103 drop\n")
	nft("add chain inet fixture natpre { type nat hook prerouting priority dstnat; }\nadd rule inet fixture natpre ip daddr 198.18.2.2 udp dport 11000 dnat ip to 192.0.2.5:10002\nadd chain inet fixture rawpre { type filter hook prerouting priority raw; }\nadd rule inet fixture rawpre udp dport 10004 notrack\nadd counter inet fixture untracked\nadd rule inet fixture pre ct state untracked counter name untracked\n")
	alt := func(dst, net string, lo, hi uint16) capture.Rule {
		return capture.Rule{Destination: []netip.Prefix{netip.MustParsePrefix(dst)}, Match: []capture.Match{{Network: net, Ports: []capture.PortRange{{First: lo, Last: hi}}}}}
	}
	first := alt("192.0.2.0/25", "udp", 10000, 10005)
	first.Destination = append(first.Destination, netip.MustParsePrefix("192.0.2.128/26"))
	first.ExcludeSource = []netip.Prefix{netip.MustParsePrefix("10.77.0.3/32")}
	p := &capture.Plan{Interface: "testtun", Digest: "first", Host: capture.Host{IngressInterfaces: []string{"lan"}, Output: true, Mark: 256, Mask: 0xf00, BypassMark: 0x10000, Table: 7013, Priority: 1300}, Rules: []capture.Rule{first, alt("198.51.100.0/24", "tcp", 12345, 12345), alt("2001:db8:77::/64", "udp", 15000, 15000)}}
	voice := alt("203.0.113.0/24", "udp", 3478, 3478)
	voice.Destination = append(voice.Destination, netip.MustParsePrefix("2001:db8:88::/64"))
	voice.Match[0].NFTExtra = &capture.NFTExtra{FlowTimeout: 2 * time.Second, Payload: []capture.PayloadCheck{
		{Offset: 0, Bytes: []byte{0, 1}}, {Offset: 4, Bytes: []byte{0x21, 0x12, 0xa4, 0x42}}, {Offset: 20, Bytes: []byte{0, 6, 0, 53}}, {Offset: 72, Bytes: []byte{':'}},
	}}
	p.Rules = append(p.Rules, voice)
	socket := filepath.Join(t.TempDir(), "sock")
	b := New(socket)
	if err := b.Sync(ctx, p); err != nil {
		t.Fatal(err)
	}
	defer b.Close(ctx)
	const send = `import socket,sys
dst,port,net,src,mark=sys.argv[1:]
af=socket.AF_INET6 if ':' in dst else socket.AF_INET
s=socket.socket(af,socket.SOCK_DGRAM if net!='tcp' else socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET,36,int(mark))
if src!='-': s.bind((src,0))
s.settimeout(.03)
if net=='ext': s.setsockopt(socket.IPPROTO_IPV6,59,bytes(8))
if net=='frag': s.setsockopt(socket.IPPROTO_IP,10,0)
if net in ('ice','other','media','short'):
 s.bind(('::' if af==socket.AF_INET6 else '0.0.0.0',42001 if net=='other' else 42000))
 handshake=bytes.fromhex('0001003c2112a442')+bytes(12)+bytes.fromhex('00060035')+b'a'*48+b':abcd'+bytes(3)
 payload={'ice':handshake, 'short':handshake[:72]}.get(net,b'media')
 s.sendto(payload,(dst,int(port)))
elif net!='tcp': s.sendto(b'F'*4000 if net=='frag' else b'packet-lab',(dst,int(port)))
else: s.connect_ex((dst,int(port)))`
	packet := func(ns, dst, port, net, src string, mark uint32, want bool, translated ...string) {
		t.Helper()
		args := []string{"python3", "-c", send, dst, port, net, src, fmt.Sprint(mark)}
		if ns != "" {
			args = append([]string{"ip", "netns", "exec", ns}, args...)
		}
		cmd(args[0], args[1:]...)
		if len(translated) > 0 {
			dst = translated[0]
		}
		deadline := time.Now().Add(180 * time.Millisecond)
		seen := false
		var assembled [4008]bool
		for time.Now().Before(deadline) {
			fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
			if _, err := unix.Poll(fds, 20); err != nil {
				if errors.Is(err, unix.EINTR) {
					continue
				}
				t.Fatal(err)
			}
			if fds[0].Revents == 0 {
				continue
			}
			var data [8192]byte
			n, err := unix.Read(fd, data[:])
			if err != nil {
				t.Fatal(err)
			}
			var addr netip.Addr
			if n >= 20 && data[0]>>4 == 4 {
				addr = netip.AddrFrom4([4]byte(data[16:20]))
			} else if n >= 40 && data[0]>>4 == 6 {
				addr = netip.AddrFrom16([16]byte(data[24:40]))
			}
			if addr.String() == dst {
				if net == "frag" {
					// Forwarding can refragment a defragmented datagram at its incoming
					// fragment size. Require all bytes, including every noninitial fragment.
					offset := int(binary.BigEndian.Uint16(data[6:8])&0x1fff) * 8
					size := n - int(data[0]&15)*4
					if offset+size > len(assembled) {
						t.Fatal("unexpected fragment span")
					}
					for i := range size {
						assembled[offset+i] = true
					}
					if slices.Contains(assembled[:], false) {
						continue
					}
				}
				seen = true
				break
			}
		}
		if seen != want {
			t.Fatalf("%s %s %s/%s mark=%x got=%v want=%v", ns, src, dst, port, mark, seen, want)
		}
	}
	packet("lanns", "192.0.2.5", "10002", "udp", "-", 0, true)
	packet("lanns", "192.0.2.5", "10002", "udp", "10.77.0.3", 0, false)
	packet("guestns", "192.0.2.5", "10002", "udp", "-", 0, false)
	packet("lanns", "192.0.2.5", "12345", "tcp", "-", 0, false)
	packet("lanns", "198.51.100.8", "12345", "tcp", "-", 0, true)
	packet("lanns", "198.51.100.8", "12345", "udp", "-", 0, false)
	packet("lanns", "2001:db8:77::1", "15000", "udp", "-", 0, true)
	packet("", "192.0.2.5", "10002", "udp", "-", 0x20000003, true)
	packet("", "192.0.2.5", "10002", "udp", "-", 0x20010003, false)
	packet("lanns", "198.18.2.2", "11000", "udp", "-", 0, true, "192.0.2.5")
	packet("lanns", "192.0.2.15", "10004", "udp", "-", 0, true)
	if got := cmd("nft", "list", "counter", "inet", "fixture", "untracked"); strings.Contains(got, "packets 0") {
		t.Fatal("NOTRACK fixture did not see untracked packet")
	}
	packet("lanns", "192.0.2.15", "10005", "frag", "-", 0, true)
	packet("lanns", "2001:db8:77::2", "15000", "ext", "-", 0, true)
	for _, dst := range []string{"203.0.113.5", "2001:db8:88::1"} {
		packet("lanns", dst, "3478", "short", "-", 0, false)
		packet("lanns", dst, "3478", "media", "-", 0, false)
		packet("lanns", dst, "3478", "ice", "-", 0, true)
		packet("lanns", dst, "3478", "other", "-", 0, false)
		packet("lanns", dst, "3478", "media", "-", 0, true)
	}
	cmd("nft", "list", "table", "inet", b.owner.Lease().TableName(b.slot))
	originalSlot := b.slot
	if err := b.Sync(ctx, p); err != nil || b.slot != originalSlot || b.Packets == 0 {
		t.Fatalf("unnecessary replacement or missing counters: %v", err)
	}
	packet("lanns", "2001:db8:88::1", "3478", "media", "-", 0, true)
	time.Sleep(2200 * time.Millisecond)
	packet("lanns", "2001:db8:88::1", "3478", "media", "-", 0, false)
	if err := recovery.Cleanup(ctx, socket); err != nil {
		t.Fatal(err)
	}
	packet("lanns", "192.0.2.5", "10002", "udp", "-", 0, true)
	old := b.owner.Kernel
	hk := &hookKernel{Kernel: old}
	b.owner.Kernel = hk
	changed := *p
	changed.Digest = "second"
	changed.Rules = []capture.Rule{alt("203.0.113.0/24", "udp", 17000, 17000)}
	hk.apply = func(c context.Context, ops []nfnl.Op, commit bool) error {
		if commit && has(ops, nfnl.NewTable, "") {
			return errors.New("injected generation failure")
		}
		return old.Apply(c, ops, commit)
	}
	if err := b.Sync(ctx, &changed); err == nil {
		t.Fatal("expected install error")
	}
	packet("lanns", "192.0.2.5", "10002", "udp", "-", 0, true)
	hk.apply, hk.swallowDeletes = nil, false
	if err := b.Sync(ctx, &changed); err != nil {
		t.Fatal(err)
	}
	packet("lanns", "192.0.2.5", "10002", "udp", "-", 0, false)
	packet("lanns", "203.0.113.5", "17000", "udp", "-", 0, true)
	cmd("nft", "flush", "chain", "inet", b.owner.Lease().TableName(b.slot), "classify")
	if err := b.Sync(ctx, &changed); err != nil {
		t.Fatal(err)
	}
	packet("lanns", "203.0.113.5", "17000", "udp", "-", 0, true)
	cmd("nft", "delete", "table", "inet", b.owner.Lease().TableName(b.slot))
	ip("-6 rule del pref 1300")
	if err := b.Sync(ctx, &changed); err != nil {
		t.Fatal(err)
	}
	packet("lanns", "203.0.113.5", "17000", "udp", "-", 0, true)
	// A dropped rule-only batch must never become the audit baseline.
	manyRules := changed
	manyRules.Digest = "many-rules"
	manyRules.Rules = nil
	for i := range 1100 {
		prefix := fmt.Sprintf("192.0.%d.%d/32", i/256, i%256)
		manyRules.Rules = append(manyRules.Rules, alt(prefix, "udp", 10000, 10005))
	}
	dropped := false
	hk.apply = func(ctx context.Context, ops []nfnl.Op, commit bool) error {
		if !dropped && commit && count(ops, nfnl.NewRule) > 0 {
			dropped = true
			return nil // acknowledged but never applied
		}
		return old.Apply(ctx, ops, commit)
	}
	if err := b.Sync(ctx, &manyRules); err == nil || !dropped {
		t.Fatalf("incomplete ordered rule batch accepted: err=%v dropped=%v", err, dropped)
	}
	hk.apply, hk.swallowDeletes = nil, false
	if b.Active() != changed.Digest {
		t.Fatal("lost prior active classifier")
	}
	publish, err := b.Stage(ctx, &manyRules)
	if err != nil {
		t.Fatal(err)
	}
	staged := "a"
	if b.slot == "a" {
		staged = "b"
	}
	cmd("nft", "flush", "chain", "inet", b.owner.Lease().TableName(staged), "classify")
	if err := publish(); err == nil {
		t.Fatal("changed staged classifier was attached")
	}
	publish, err = b.Stage(ctx, &manyRules)
	if err != nil {
		t.Fatal(err)
	}
	ip("-4 rule del pref 1300")
	if err := publish(); err == nil || b.Active() == manyRules.Digest {
		t.Fatal("published generation without IPv4 policy rule")
	}
	if err := b.Sync(ctx, &changed); err != nil {
		t.Fatal(err)
	}
	// A policy loss immediately after a successful nft commit is an
	// installed but unready classifier, and its lease must be disarmed.
	publish, err = b.Stage(ctx, &manyRules)
	if err != nil {
		t.Fatal(err)
	}
	hk.apply = func(ctx context.Context, ops []nfnl.Op, commit bool) error {
		err := old.Apply(ctx, ops, commit)
		if err == nil && commit && hooked(ops) {
			ip("-6 rule del pref 1300")
		}
		return err
	}
	if err := publish(); err == nil || b.Active() != "" {
		t.Fatal("post-switch policy loss reported convergence")
	}
	hk.apply, hk.swallowDeletes = nil, false
	if err := b.Sync(ctx, &changed); err != nil {
		t.Fatal(err)
	}
	// A classifier lost immediately after the final transaction must never
	// become the permanent audit baseline. Exercise the same window for a
	// single-transaction generation's output hook.
	for _, tc := range []struct {
		plan   *capture.Plan
		damage string
	}{{&manyRules, "classify"}, {&changed, "output"}} {
		publish, err := b.Stage(ctx, tc.plan)
		if err != nil {
			t.Fatal(err)
		}
		slot := "a"
		if b.slot == "a" {
			slot = "b"
		}
		damaged := false
		hk.apply = func(ctx context.Context, ops []nfnl.Op, commit bool) error {
			err := old.Apply(ctx, ops, commit)
			if err == nil && commit && hooked(ops) {
				cmd("nft", "flush", "chain", "inet", b.owner.Lease().TableName(slot), tc.damage)
				damaged = true
			}
			return err
		}
		err = publish()
		hk.apply, hk.swallowDeletes = nil, false
		if !damaged || err == nil || b.Active() != "" {
			t.Fatalf("post-switch damage to %s accepted: %v", tc.damage, err)
		}
		if err := b.Sync(ctx, tc.plan); err != nil {
			t.Fatal(err)
		}
		slot = b.slot
		if err := b.Sync(ctx, tc.plan); err != nil || b.slot != slot || b.Active() != tc.plan.Digest {
			t.Fatal("repaired generation failed audit", err)
		}
		if tc.damage == "classify" && strings.Count(cmd("nft", "list", "chain", "inet", b.owner.Lease().TableName(slot), "classify"), "comment ") != 1101 { // 1,100 matches plus bypass
			t.Fatal("incomplete classifier after repair")
		}
	}
	// More than one bounded transaction: a failed mid-fill leaves the new
	// generation unreachable; packets still match only the prior complete set.
	large := changed
	many := alt("192.0.2.128/32", "udp", 10000, 10005)
	for i := range 5000 {
		addr := netip.AddrFrom4([4]byte{198, 19, byte(i >> 7), byte(i << 1)})
		many.Destination = append(many.Destination, netip.PrefixFrom(addr, 32))
	}
	large.Rules = []capture.Rule{many}
	large.Digest = "large"
	fills := 0
	hk.apply = func(ctx context.Context, ops []nfnl.Op, commit bool) error {
		if commit && has(ops, nfnl.NewSetElem, "s1") {
			fills++
			if fills == 2 {
				return errors.New("injected partial fill")
			}
		}
		return old.Apply(ctx, ops, commit)
	}
	if err := b.Sync(ctx, &large); err == nil || fills != 2 {
		t.Fatalf("failed to exercise staged fill: %v", err)
	}
	packet("lanns", "203.0.113.5", "17000", "udp", "-", 0, true)
	packet("lanns", "192.0.2.128", "10002", "udp", "-", 0, false)
	fills = 0
	hk.apply = func(ctx context.Context, ops []nfnl.Op, commit bool) error {
		if commit && has(ops, nfnl.NewSetElem, "s1") {
			fills++
			if fills == 2 {
				return nil // acknowledged but never applied
			}
		}
		return old.Apply(ctx, ops, commit)
	}
	if err := b.Sync(ctx, &large); err == nil {
		t.Fatal("incomplete staged set was accepted")
	}
	packet("lanns", "203.0.113.5", "17000", "udp", "-", 0, true)
	hk.apply, hk.swallowDeletes = nil, false
	if err := b.Sync(ctx, &large); err != nil {
		t.Fatal(err)
	}
	cmd("nft", "get", "element", "inet", b.owner.Lease().TableName(b.slot), "s1", "{", "198.19.0.2", "}")
	packet("lanns", "198.19.0.2", "10002", "udp", "-", 0, true)
	packet("lanns", "203.0.113.5", "17000", "udp", "-", 0, false)
	// A global ruleset flush removes every hook. Reconcile only the two
	// claimed slots and verify actual output routing after the repair.
	cmd("nft", "flush", "ruleset")
	if err := b.Sync(ctx, &large); err != nil {
		t.Fatal(err)
	}
	packet("", "198.19.0.2", "10002", "udp", "-", 0, true)
	ip("link set testtun down")
	if err := b.Sync(ctx, &large); err == nil {
		t.Fatal("accepted dead TUN")
	}
	if got := cmd("nft", "list", "set", "inet", b.owner.Lease().TableName(b.slot), "lease"); strings.Contains(got, "elements =") {
		t.Fatal("dead tunnel still classifies")
	}
	ip("link set testtun up")
	if err := b.Sync(ctx, &large); err != nil {
		t.Fatal(err)
	}
	packet("", "198.19.0.2", "10002", "udp", "-", 0, true)
	ip("route add 198.51.100.42/32 dev wan table 7013 proto static")
	if err := b.Sync(ctx, &changed); err == nil {
		t.Fatal("accepted foreign route")
	}
	// DELRULE omits iif and can match the foreign row first. Keep both
	// until the administrator clears the ambiguity; metric-50 is separable.
	ip("-4 rule add pref 1300 fwmark 0x100/0xf00 iif lo table 7013 protocol 242")
	ip("-6 route add default dev testtun table 7013 protocol 242 metric 50")
	if err := b.Close(ctx); err == nil {
		t.Fatal("ambiguous cleanup claimed success")
	}
	if _, err := os.Stat(recovery.LeasePath(socket)); err != nil {
		t.Fatal("lost lease for retry")
	}
	if got := cmd("ip", "-4", "rule", "show", "pref", "1300"); strings.Count(got, "1300:") != 2 || !strings.Contains(got, "iif lo") {
		t.Fatal(got)
	}
	if got := cmd("ip", "-6", "route", "show", "table", "7013"); !strings.Contains(got, "metric 50") || strings.Contains(got, "metric 1024") {
		t.Fatal(got)
	}
	ip("-4 rule del pref 1300 fwmark 0x100/0xf00 iif lo table 7013 protocol 242")
	hk.apply = nil
	hk.swallowDeletes = true
	if err := b.Close(ctx); err == nil {
		t.Fatal("unverified cleanup removed lease")
	}
	hk.apply, hk.swallowDeletes = nil, false
	if err := b.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if got := cmd("ip", "route", "show", "table", "7013"); !strings.Contains(got, "198.51.100.42") || strings.Contains(got, "default") {
		t.Fatal(got)
	}
}

// hookKernel wraps the real netlink kernel so tests can fail or lose a
// transaction at a precise point.
type hookKernel struct {
	recovery.Kernel
	apply          func(context.Context, []nfnl.Op, bool) error
	swallowDeletes bool
}

func (k *hookKernel) Apply(ctx context.Context, ops []nfnl.Op, commit bool) error {
	if k.apply != nil {
		return k.apply(ctx, ops, commit)
	}
	return k.Kernel.Apply(ctx, ops, commit)
}

func (k *hookKernel) ChangeRule(ctx context.Context, f byte, add bool, l recovery.Lease) error {
	if !add && k.swallowDeletes {
		return nil
	}
	return k.Kernel.ChangeRule(ctx, f, add, l)
}

func (k *hookKernel) ChangeRoute(ctx context.Context, f byte, add bool, l recovery.Lease, ifindex int) error {
	if !add && k.swallowDeletes {
		return nil
	}
	return k.Kernel.ChangeRoute(ctx, f, add, l, ifindex)
}

var _ = rtnl.AFInet

func has(ops []nfnl.Op, typ uint16, object string) bool {
	return slices.ContainsFunc(ops, func(o nfnl.Op) bool { return o.Type == typ && (object == "" || o.Object == object) })
}

func count(ops []nfnl.Op, typ uint16) int {
	n := 0
	for _, o := range ops {
		if o.Type == typ {
			n++
		}
	}
	return n
}

func hooked(ops []nfnl.Op) bool {
	return slices.ContainsFunc(ops, func(o nfnl.Op) bool { return o.Type == nfnl.NewChain && o.Hooked })
}
