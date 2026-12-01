// SPDX-License-Identifier: GPL-3.0-or-later

//go:build linux

package engine

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stek29/spoofskipper/engine/internal/render"
	"github.com/stek29/spoofskipper/engine/internal/settings"
	"golang.org/x/sys/unix"
)

// Run in a disposable Linux network namespace with two links to cpeer.
// A main-table blackhole contrasts with the marked routes in tables 198 and
// 199, which reach the same peer through different links.
func TestSystemBootstrapMarkedRPDB(t *testing.T) {
	if os.Getenv("SS_TEST_EGRESS_RPDB") != "isolated" {
		t.Skip("requires the isolated RPDB fixture")
	}
	const mark = 0x40000000
	const destination = "192.0.2.53"
	const primary = "198.51.100.1"
	const backup = "198.51.100.5"
	testBinary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	server := exec.CommandContext(ctx, "ip", "netns", "exec", "cpeer", testBinary, "-test.run", "^TestSystemBootstrapPeer$")
	server.Env = append(os.Environ(), "SS_TEST_EGRESS_RPDB_PEER=isolated")
	server.Stderr = os.Stderr
	stdout, err := server.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		_ = server.Wait()
	}()
	responses := bufio.NewScanner(stdout)
	if !responses.Scan() {
		t.Fatalf("peer did not report its ports: %v", responses.Err())
	}
	ports := strings.Fields(responses.Text())
	if len(ports) != 2 {
		t.Fatalf("unexpected peer output: %s", responses.Text())
	}
	target := net.JoinHostPort(destination, ports[0])
	policy := settings.EgressPolicy{Mode: "system", BypassMark: mark, DNSServer: netip.MustParseAddrPort(target)}
	dialer, err := SystemBootstrapDialer(policy)
	if err != nil {
		t.Fatal(err)
	}
	if conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", target); err == nil {
		conn.Close()
		t.Fatal("unmarked socket unexpectedly bypassed the main-table blackhole")
	}
	check := func(conn net.Conn, err error, wantSource string) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		source, _, _ := net.SplitHostPort(conn.LocalAddr().String())
		if source != wantSource {
			t.Fatalf("source %s, expected %s from the active RPDB route", source, wantSource)
		}
		raw, err := conn.(interface {
			SyscallConn() (syscall.RawConn, error)
		}).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var observedMark int
		var device string
		var markErr, deviceErr error
		if err := raw.Control(func(fd uintptr) {
			observedMark, markErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK)
			device, deviceErr = unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
		}); err != nil {
			t.Fatal(err)
		}
		if markErr != nil || deviceErr != nil || observedMark != mark || device != "" {
			t.Fatalf("socket was not marked and unbound: mark=%#x device=%q errors=%v,%v", observedMark, device, markErr, deviceErr)
		}
	}
	checkPath := func(wantSource string) {
		t.Helper()
		conn, err := dialer.DialContext(ctx, "tcp4", target)
		check(conn, err, wantSource)
		for _, network := range []string{"udp", "tcp"} {
			conn, err := dialer.Resolver.Dial(ctx, network, "127.0.0.1:53")
			check(conn, err, wantSource)
		}
	}
	checkPath(primary)
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.CommandContext(ctx, "ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	ip("route", "del", destination, "table", "198")
	checkPath(backup)
	ip("route", "add", destination, "via", "198.51.100.2", "dev", "ca", "src", primary, "table", "198")
	checkPath(primary)
	checkNativeEgress(t, destination, ports[0], ports[1], mark, primary)
	if !responses.Scan() || responses.Text() != primary {
		t.Fatalf("expected WireGuard handshake from %s, got %q (%v)", primary, responses.Text(), responses.Err())
	}
}

func checkNativeEgress(t *testing.T, destination, tcpPort, wgPort string, mark uint32, wantSource string) {
	t.Helper()
	const tunnelTarget = "10.44.0.2:53"
	key := func(seed byte) *ecdh.PrivateKey {
		t.Helper()
		var data [32]byte
		data[1] = seed
		key, err := ecdh.X25519().NewPrivateKey(data[:])
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	secret := base64.StdEncoding.EncodeToString(key(1).Bytes())
	public := base64.StdEncoding.EncodeToString(key(2).PublicKey().Bytes())
	raw := fmt.Sprintf(`{
		"log":{"disabled":true},
		"route":{"default_mark":%d,"default_domain_resolver":"peer-dns"},
		"dns":{"servers":[{"type":"udp","tag":"peer-dns","server":%q,"server_port":%s}]},
		"outbounds":[{"type":"direct","tag":"direct"}],
		"endpoints":[{"type":"wireguard","tag":"wg",
			"address":"10.44.0.1/24","private_key":%q,"peers":[{
				"address":%q,"port":%s,"public_key":%q,"allowed_ips":"10.44.0.0/24","persistent_keepalive_interval":1
			}]}]
	}`, mark, destination, wgPort, secret, destination, wgPort, public)
	ctx := RuntimeContext(t.Context(), true)
	config, err := render.Decode([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := PrepareConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	instance, err := StartPrepared(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	dialCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	t.Cleanup(cancel)
	conn, err := instance.DialContext(dialCtx, "direct", "tcp", net.JoinHostPort("native-egress.invalid", tcpPort))
	if err != nil {
		t.Fatal(err)
	}
	got, _, _ := net.SplitHostPort(conn.LocalAddr().String())
	conn.Close()
	if got != wantSource {
		t.Fatalf("native direct TCP source %s, expected %s", got, wantSource)
	}
	conn, err = instance.DialContext(dialCtx, "wg", "udp", tunnelTarget)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := conn.Write([]byte("fixture")); err != nil {
		t.Fatal(err)
	}
}

func TestSystemBootstrapPeer(t *testing.T) {
	if os.Getenv("SS_TEST_EGRESS_RPDB_PEER") != "isolated" {
		t.Skip("started by the isolated RPDB test")
	}
	tcp, err := net.Listen("tcp4", "192.0.2.53:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	go func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(192, 0, 2, 53)})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	fmt.Printf("%d %d\n", tcp.Addr().(*net.TCPAddr).Port, udp.LocalAddr().(*net.UDPAddr).Port)
	_ = udp.SetReadDeadline(time.Now().Add(12 * time.Second))
	buffer := make([]byte, 1024)
	sawDNS := false
	var handshakeSource netip.Addr
	reported := false
	for {
		if !reported && sawDNS && handshakeSource.IsValid() {
			fmt.Println(handshakeSource)
			reported = true
		}
		n, source, err := udp.ReadFromUDPAddrPort(buffer)
		if err != nil {
			if reported {
				return
			}
			t.Fatal(err)
		}
		if n == 148 && buffer[0] == 1 {
			handshakeSource = source.Addr()
			continue
		}
		var query dns.Msg
		if err := query.Unpack(buffer[:n]); err != nil || len(query.Question) != 1 || query.Question[0].Name != "native-egress.invalid." {
			t.Fatalf("unexpected native DNS query: %v", err)
		}
		if source.Addr().String() != "198.51.100.1" {
			t.Fatalf("native DNS used unexpected WAN source %s", source.Addr())
		}
		sawDNS = true
		response := new(dns.Msg).SetReply(&query)
		if query.Question[0].Qtype == dns.TypeA {
			response.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1}, A: net.IPv4(192, 0, 2, 53)}}
		}
		payload, err := response.Pack()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := udp.WriteToUDPAddrPort(payload, source); err != nil {
			t.Fatal(err)
		}
	}
}
