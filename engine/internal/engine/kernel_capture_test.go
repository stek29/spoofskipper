// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
	"github.com/stek29/spoofskipper/engine/internal/capture"
	"github.com/stek29/spoofskipper/engine/internal/render"
)

func TestKernelPlanMatchesPinnedOrderedRouter(t *testing.T) {
	config, err := render.Decode([]byte(`{
 "capture":{"kernel":{"ingress_interfaces":["lan-test"],"mark":4,"mask":4,"table":180,"priority":1200},"rules":[
 {"rule_set":"single","outbound":"proxy","match":[{"network":"tcp","port":[443]}]},
 {"rule_set":"matrix","outbound":"proxy","exclude_source":["10.1.0.0/16","fd01::/32"],"match":[{"network":"tcp","port":[443,80]},{"network":"udp","port":[7900,8000]}]},
 {"rule_set":["multi","single"],"outbound":"proxy"}]},
 "inbounds":[{"type":"tun","tag":"tun","interface_name":"sstun","stack":"system","dns_mode":"disabled"}],
 "outbounds":[{"type":"direct","tag":"direct"},{"type":"direct","tag":"proxy"}],
 "route":{"rule_set":[
 {"type":"inline","tag":"single","rules":[{"ip_cidr":"192.0.2.0/25"}]},
 {"type":"local","tag":"matrix","path":"matrix.json","format":"source"},
 {"type":"inline","tag":"multi","rules":[{"ip_cidr":"198.51.100.0/24"},{"ip_cidr":"198.51.100.0/25"}]}],
 "rules":[
 {"inbound":"dns-server","action":"sniff"},
 {"ip_is_private":true,"outbound":"direct"},
 {"outbound":"direct","domain":"unprojected.invalid"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := render.ApplyCapture(config); err != nil {
		t.Fatal(err)
	}
	local := []byte(`{"version":4,"rules":[{"ip_cidr":["192.0.2.0/24","10.0.0.0/8"]},{"ip_cidr":"2001:db8::/32"},{"ip_cidr":"203.0.113.0/24","network":"tcp","port_range":["440:450"],"port":[7900]}]}`)
	snap, _, plan, err := capture.Compile(config, func(path string) ([]byte, error) {
		if path != "matrix.json" {
			t.Fatal(path)
		}
		return local, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := RuntimeContext(context.Background(), true)
	prepared, err := PrepareConfig(ctx, snap)
	if err != nil {
		t.Fatal(err)
	}
	replayTree, err := render.Decode(prepared.Export())
	if err != nil {
		t.Fatal(err)
	}
	replay, err := PrepareConfig(ctx, replayTree)
	if err != nil || replay.CapturePlan().Digest != plan.Digest || !replay.MatchesExport(prepared.Export()) {
		t.Fatalf("snapshot replay: %v", err)
	}
	opts := prepared.Options()
	opts.Inbounds = nil // Exercise the real compiled route matcher without creating a host interface.
	instance, err := Start(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	rules := service.FromContext[adapter.Router](instance.Context()).Rules()
	// Rule 0 is the explicit sniff, 1 the matrix exclusion and 2-4 the capture
	// rules, all ahead of the terminal private and unrelated rules 5 and 6.
	if len(rules) != 7 {
		t.Fatalf("got %d core rules", len(rules))
	}
	captured := 0
	for _, src := range []string{"10.1.2.3", "10.0.0.5", "fd01::1", "2001:db8:1::1", "192.0.2.1"} {
		for _, dst := range []string{"10.2.0.1", "192.0.2.32", "192.0.2.192", "198.51.100.12", "198.51.100.200", "203.0.113.1", "10.0.0.1", "2001:db8::55", "2001:db9::1", "fe80::1"} {
			srcIP, dstIP := netip.MustParseAddr(src), netip.MustParseAddr(dst)
			if srcIP.Is4() != dstIP.Is4() {
				continue
			}
			for _, network := range []string{"tcp", "udp", "icmp"} {
				for _, port := range []uint16{79, 80, 442, 443, 444, 7899, 7900, 8000, 8001} {
					want := false
					for idx, rule := range rules {
						meta := adapter.InboundContext{Inbound: "tun", Source: M.Socksaddr{Addr: srcIP}, Destination: M.Socksaddr{Addr: dstIP, Port: port}, Network: network}
						if rule.Match(&meta) {
							want = idx >= 2 && idx <= 4
							break
						}
					}
					if got := planAdmits(plan, srcIP, dstIP, network, port); got != want {
						t.Fatalf("%s > %s %s/%d plan=%t core=%t", src, dst, network, port, got, want)
					}
					if want {
						captured++
					}
				}
			}
		}
	}
	if captured == 0 {
		t.Fatal("matrix captured nothing")
	}
	for _, tc := range []struct {
		src, dst string
		port     uint16
		want     bool
	}{{"10.0.0.5", "192.0.2.32", 80, true}, {"10.1.0.5", "192.0.2.32", 80, false}, {"10.1.0.5", "192.0.2.32", 443, false}, {"10.1.0.5", "198.51.100.200", 80, true}, {"10.0.0.5", "203.0.113.9", 80, false}, {"10.0.0.5", "203.0.113.9", 443, true}, {"10.1.0.5", "203.0.113.9", 443, false}, {"10.1.0.5", "203.0.113.9", 80, false}, {"10.0.0.5", "198.51.100.12", 7899, true}} {
		if got := planAdmits(plan, netip.MustParseAddr(tc.src), netip.MustParseAddr(tc.dst), "tcp", tc.port); got != tc.want {
			t.Errorf("%s > %s:%d got %t", tc.src, tc.dst, tc.port, got)
		}
	}
}

// planAdmits evaluates the plan in classifier order: every source exclusion
// first, then every capture rule.
func planAdmits(p *capture.Plan, src, dst netip.Addr, network string, port uint16) bool {
	contains := func(ps []netip.Prefix, addr netip.Addr) bool {
		return slices.ContainsFunc(ps, func(p netip.Prefix) bool { return p.Contains(addr) })
	}
	transport := func(m capture.Match) bool {
		return (m.Network == "" || m.Network == network) && (len(m.Ports) == 0 || slices.ContainsFunc(m.Ports, func(r capture.PortRange) bool { return port >= r.First && port <= r.Last }))
	}
	for _, r := range p.Rules {
		if contains(r.ExcludeSource, src) && contains(r.Destination, dst) && transport(r.Scope) {
			return false
		}
	}
	for _, r := range p.Rules {
		if !contains(r.Destination, dst) {
			continue
		}
		for _, m := range r.Match {
			if transport(m) {
				return true
			}
		}
	}
	return false
}

// The packet matcher alone cannot decide whether a matched action terminates
// routing. Observe the outbound selected by the real TCP route dispatch.
type captureOutboundObserver struct {
	adapter.ConnectionTracker
	tag string
}

func (o *captureOutboundObserver) RoutedConnection(_ context.Context, conn net.Conn, _ adapter.InboundContext, _ adapter.Rule, outbound adapter.Outbound) net.Conn {
	o.tag = outbound.Tag()
	return conn
}

func TestKernelPlanSourceExclusion(t *testing.T) {
	// No kernel block: the route rules alone, since the classifier never
	// steers loopback destinations.
	cfg, err := render.Decode([]byte(`{
 "capture":{"rules":[{"rule_set":"loopback","outbound":"captured","exclude_source":"192.0.2.0/25","exclude_outbound":"exempt"}]},
 "inbounds":[{"type":"tun","tag":"tun","interface_name":"sstun","stack":"system","dns_mode":"disabled"}],
 "outbounds":[{"type":"direct","tag":"exempt"},{"type":"direct","tag":"captured"}],
 "route":{"rule_set":[{"type":"inline","tag":"loopback","rules":[{"ip_cidr":"127.0.0.0/8"}]}],"rules":[]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := render.ApplyCapture(cfg); err != nil {
		t.Fatal(err)
	}
	ctx := RuntimeContext(t.Context(), false)
	prepared, err := PrepareConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	opts := prepared.Options()
	opts.Inbounds = nil
	core, err := Start(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer core.Close()
	router := service.FromContext[adapter.Router](core.Context())
	observer := new(captureOutboundObserver)
	router.AppendTracker(observer)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	dst := listener.Addr().(*net.TCPAddr).AddrPort()
	for _, tc := range []struct{ source, tag string }{{"192.0.2.1", "exempt"}, {"192.0.2.192", "captured"}} {
		src := netip.MustParseAddr(tc.source)
		reader, writer := net.Pipe()
		done := make(chan struct{})
		observer.tag = ""
		router.RouteConnectionEx(ctx, reader, adapter.InboundContext{Inbound: "tun", InboundType: "tun", Source: M.Socksaddr{Addr: src}, Destination: M.SocksaddrFromNetIP(dst)}, func(error) { close(done) })
		writer.Close()
		if err := listener.(*net.TCPListener).SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		conn, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("router did not close the connection")
		}
		if observer.tag != tc.tag {
			t.Fatalf("%s: router selected %q, want %q", src, observer.tag, tc.tag)
		}
	}
}

func TestNFTExtraOnlyNarrowsKernelAdmission(t *testing.T) {
	cfg, err := render.Decode([]byte(`{
 "capture":{"kernel":{"ingress_interfaces":["lan"],"mark":4,"mask":4,"table":180,"priority":1200},
 "rules":[{"rule_set":"voice","outbound":"proxy","match":[{"network":"udp","port":3478,
 "nft_extra":{"payload":[{"offset":4,"hex":"2112a442"}],"flow_timeout":"90s"}}]}]},
 "inbounds":[{"type":"tun","tag":"tun","interface_name":"sstun","stack":"system","dns_mode":"disabled"}],
 "outbounds":[{"type":"direct","tag":"direct"},{"type":"direct","tag":"proxy"}],
 "route":{"rule_set":[{"type":"inline","tag":"voice","rules":[{"ip_cidr":"192.0.2.0/24","network":"udp","port_range":["3400:3500"]}]}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := render.ApplyCapture(cfg); err != nil {
		t.Fatal(err)
	}
	ctx := RuntimeContext(t.Context(), true)
	prepared, err := PrepareConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	plan := prepared.CapturePlan()
	if len(plan.Rules) != 1 || len(plan.Rules[0].Match) != 1 || plan.Rules[0].Match[0].NFTExtra == nil {
		t.Fatal("port intersection lost payload predicate")
	}
	opts := prepared.Options()
	opts.Inbounds = nil
	core, err := Start(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer core.Close()
	rules := service.FromContext[adapter.Router](core.Context()).Rules()
	if len(rules) != 1 {
		t.Fatalf("expected one TUN rule, got %d", len(rules))
	}
	for _, tc := range []struct {
		network, dst string
		port         uint16
		want         bool
	}{
		{"udp", "192.0.2.1", 3478, true},
		{"tcp", "192.0.2.1", 3478, false},
		{"udp", "192.0.2.1", 3479, false},
		{"udp", "198.51.100.1", 3478, false},
	} {
		meta := adapter.InboundContext{Inbound: "tun", Network: tc.network, Destination: M.Socksaddr{Addr: netip.MustParseAddr(tc.dst), Port: tc.port}}
		if rules[0].Match(&meta) != tc.want {
			t.Errorf("unexpected TUN match for %+v", tc)
		}
	}
}
