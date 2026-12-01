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
 "kernel_capture":{"inbound":"tun","ingress_interfaces":["lan-test"],"mark":4,"mask":4,"table":180,"priority":1200},
 "inbounds":[{"type":"tun","tag":"tun","interface_name":"sstun","stack":"system","dns_mode":"disabled"}],
 "outbounds":[{"type":"direct","tag":"direct"}],
 "route":{"rule_set":[
 {"type":"inline","tag":"single","rules":[{"ip_cidr":"192.0.2.0/25","port":80}]},
 {"type":"local","tag":"matrix","path":"matrix.json","format":"source"},
 {"type":"inline","tag":"multi","rules":[{"ip_cidr":"198.51.100.0/24","port":80},{"ip_cidr":"198.51.100.0/25","port":443}]}],
 "rules":[
 {"inbound":"dns-server","action":"sniff"},
 {"source_ip_cidr":["10.1.0.0/16","fd01::/32"],"outbound":"direct"},
 {"ip_is_private":true,"outbound":"direct"},
 {"kernel_capture":true,"outbound":"direct","inbound":"tun","network":"tcp","port":443,"rule_set":"single"},
 {"kernel_capture":true,"outbound":"direct","type":"logical","mode":"and","rules":[{"network":["tcp","udp"],"port_range":"100:9000"},{"rule_set":"matrix"}]},
 {"kernel_capture":true,"outbound":"direct","network":"tcp","port":443,"rule_set":"multi"},
 {"outbound":"direct","domain":"unprojected.invalid"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	local := []byte(`{"version":4,"rules":[{"ip_cidr":["192.0.2.0/24","10.0.0.0/8"],"network":"udp","port_range":"7900:8000"},{"type":"logical","mode":"and","rules":[{"ip_cidr":"2001:db8::/32"},{"type":"logical","mode":"or","rules":[{"network":"tcp","port":443},{"network":"udp","port_range":"90:100"}]}]}]}`)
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
	for _, src := range []string{"10.1.2.3", "10.0.0.5", "fd01::1", "2001:db8:1::1"} {
		for _, dst := range []string{"10.2.0.1", "192.0.2.32", "192.0.2.192", "198.51.100.12", "198.51.100.200", "203.0.113.1", "2001:db8::55", "2001:db9::1", "fe80::1"} {
			srcIP, dstIP := netip.MustParseAddr(src), netip.MustParseAddr(dst)
			if srcIP.Is4() != dstIP.Is4() {
				continue
			}
			for _, network := range []string{"tcp", "udp", "icmp"} {
				for _, port := range []uint16{79, 80, 90, 99, 100, 101, 442, 443, 444, 7899, 7900, 8000, 8001} {
					want := false
					for idx, rule := range rules {
						meta := adapter.InboundContext{Inbound: "tun", Source: M.Socksaddr{Addr: srcIP}, Destination: M.Socksaddr{Addr: dstIP, Port: port}, Network: network}
						if rule.Match(&meta) {
							want = idx >= 3 && idx <= 5
							break
						}
					}
					if got := planAdmits(plan, srcIP, dstIP, network, port); got != want {
						t.Fatalf("%s > %s %s/%d plan=%t core=%t", src, dst, network, port, got, want)
					}
				}
			}
		}
	}
	for _, tc := range []struct {
		dst  string
		port uint16
		want bool
	}{{"192.0.2.32", 80, true}, {"192.0.2.32", 443, true}, {"198.51.100.200", 80, false}, {"198.51.100.200", 443, false}, {"198.51.100.12", 443, true}} {
		if got := planAdmits(plan, netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr(tc.dst), "tcp", tc.port); got != tc.want {
			t.Errorf("%s:%d got %t", tc.dst, tc.port, got)
		}
	}
}
func planAdmits(p *capture.Plan, src, dst netip.Addr, network string, port uint16) bool {
	contains := func(ps []netip.Prefix, addr netip.Addr) bool {
		return len(ps) == 0 || slices.ContainsFunc(ps, func(p netip.Prefix) bool { return p.Contains(addr) })
	}
	for _, r := range p.Rules {
		for _, a := range r.Alternatives {
			if contains(a.Source, src) && contains(a.Destination, dst) && (a.Network == "" || a.Network == network) && (len(a.Ports) == 0 || slices.ContainsFunc(a.Ports, func(r capture.PortRange) bool { return port >= r.First && port <= r.Last })) {
				return r.Capture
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

func TestKernelPlanBypassFallthrough(t *testing.T) {
	cfg, err := render.Decode([]byte(`{
 "kernel_capture":{"inbound":"tun","ingress_interfaces":["lan-test"],"mark":4,"mask":4,"table":180,"priority":1200},
 "inbounds":[{"type":"tun","tag":"tun","interface_name":"sstun","stack":"system","dns_mode":"disabled"}],
 "outbounds":[{"type":"direct","tag":"exempt"},{"type":"direct","tag":"captured"}],
 "route":{"rules":[
 {"action":"bypass","source_ip_cidr":"192.0.2.0/25","outbound":"exempt"},
 {"action":"bypass","ip_cidr":"127.0.0.0/8"},
 {"outbound":"captured","kernel_capture":true,"ip_cidr":"127.0.0.0/8"}]}}`))
	if err != nil {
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
		admitted := planAdmits(prepared.CapturePlan(), src, dst.Addr(), "tcp", dst.Port())
		if admitted != (observer.tag == "captured") {
			t.Fatalf("%s: planner admitted=%v, router selected %q", src, admitted, observer.tag)
		}
	}
}
