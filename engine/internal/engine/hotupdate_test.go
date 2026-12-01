// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-vmess/vless"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/stek29/spoofskipper/engine/internal/render"
)

const testHotUUID = "00000000-0000-0000-0000-000000000001"

func testHotConfig(port int) []byte {
	return fmt.Appendf(nil, `{"outbounds":[{"type":"selector","tag":"main","outbounds":["proxy"]},
{"type":"vless","tag":"proxy","server":"127.0.0.1","server_port":%d,"uuid":%q}]}`, port, testHotUUID)
}

func testHotDelta() HotDelta {
	return HotDelta{Put: []string{"proxy"}, Order: []string{"main", "proxy"}, Members: map[string][]string{"main": {"proxy"}}}
}

// Serve the synthetic VLESS header and echo a marker identifying the leaf.
func testHotServer(t *testing.T, marker byte) int {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := vless.ReadRequest(conn); err != nil {
			return
		}
		var payload [1]byte
		if _, err := io.ReadFull(conn, payload[:]); err != nil {
			return
		}
		if _, err := conn.Write([]byte{0, 0, marker}); err != nil {
			return
		}
		for {
			if _, err := io.ReadFull(conn, payload[:]); err != nil {
				return
			}
			if _, err := conn.Write([]byte{marker}); err != nil {
				return
			}
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port
}

func testHotRoutedConn(t *testing.T, instance *Instance) net.Conn {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	conn, err := net.DialTimeout("tcp4", listener.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	upstream, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	instance.box.Router().RouteConnectionEx(instance.Context(), upstream, adapter.InboundContext{
		Inbound: "fixture", Source: M.ParseSocksaddr(conn.LocalAddr().String()), Destination: M.ParseSocksaddr("127.0.0.1:8000"),
	}, func(error) { _ = upstream.Close() })
	return conn
}

func testHotExchange(t *testing.T, conn net.Conn, marker byte) {
	t.Helper()
	if _, err := conn.Write([]byte{'x'}); err != nil {
		t.Fatal(err)
	}
	var got [1]byte
	if _, err := io.ReadFull(conn, got[:]); err != nil || got[0] != marker {
		t.Fatalf("wrong routed leaf: got %q, want %q (%v)", got[0], marker, err)
	}
}

func TestHotUpdateKeepsRoutedTCPConnections(t *testing.T) {
	tracker := new(TrafficTracker)
	ctx := WithTrafficTracker(RuntimeContext(t.Context(), false), tracker)
	before := preparedFixture(t, ctx, testHotConfig(testHotServer(t, 'a')))
	after := preparedFixture(t, ctx, testHotConfig(testHotServer(t, 'b')))
	instance, err := StartPrepared(ctx, before)
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	initial, _ := instance.box.Outbound().Outbound("proxy")
	oldConn := testHotRoutedConn(t, instance)
	testHotExchange(t, oldConn, 'a')

	delta := testHotDelta()
	aborted, err := instance.PrepareHotUpdate(ctx, after, delta)
	if err != nil {
		t.Fatal(err)
	}
	staged := instance.pending.staged[0]
	stagedRoute := adapter.InboundContext{Inbound: "fixture", OutboundChain: []adapter.Outbound{staged}}
	if _, bound := instance.traffic.path(stagedRoute); !bound {
		t.Fatal("replacement identity was not bound before publish")
	}
	if _, err := instance.PrepareHotUpdate(ctx, after, delta); err == nil {
		t.Fatal("overlapping updates accepted")
	}
	if err := aborted.Abort(); err != nil {
		t.Fatal(err)
	}
	if _, bound := instance.traffic.path(stagedRoute); bound {
		t.Fatal("aborted replacement is still bound")
	}
	if current, _ := instance.box.Outbound().Outbound("proxy"); current != initial {
		t.Fatal("abort changed the current outbound")
	}
	testHotExchange(t, oldConn, 'a')

	prepared, err := instance.PrepareHotUpdate(ctx, after, delta)
	if err != nil {
		t.Fatal(err)
	}
	retired, err := prepared.Publish()
	if err != nil {
		t.Fatal(err)
	}
	defer retired.Close()
	if instance.Selections()["main"] != "proxy" {
		t.Fatal("same-tag replacement changed the selector choice")
	}
	newConn := testHotRoutedConn(t, instance)
	testHotExchange(t, newConn, 'b')
	testHotExchange(t, oldConn, 'a')

	oldKey := before.Definition("proxy").Key
	newKey := after.Definition("proxy").Key
	deadline := time.Now().Add(time.Second)
	for {
		counts := map[string]uint64{}
		for _, sample := range tracker.Snapshot() {
			counts[sample.Key.Digest] = sample.DownloadBytes
		}
		if len(counts) == 2 && counts[oldKey.Digest] == 3 && counts[newKey.Digest] == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("old and new routed sockets did not retain separate traffic identities")
		}
		time.Sleep(time.Millisecond)
	}
	if err := retired.Close(); err != nil {
		t.Fatal(err)
	}
	if _, bound := instance.traffic.path(adapter.InboundContext{Inbound: "fixture", OutboundChain: []adapter.Outbound{initial}}); bound {
		t.Fatal("retired outbound is still bound")
	}
}

func TestCanceledHotUpdateKeepsCurrentCore(t *testing.T) {
	ctx := RuntimeContext(t.Context(), false)
	instance, err := StartPrepared(ctx, preparedFixture(t, ctx, testHotConfig(3101)))
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	request, cancel := context.WithCancel(ctx)
	defer cancel()
	prepared, err := instance.PrepareHotUpdate(request, preparedFixture(t, ctx, testHotConfig(3102)), testHotDelta())
	if err != nil {
		t.Fatal(err)
	}
	before, _ := instance.box.Outbound().Outbound("proxy")
	cancel()
	if _, err := prepared.Publish(); !errors.Is(err, context.Canceled) {
		t.Fatalf("publish should observe cancellation: %v", err)
	}
	if after, _ := instance.box.Outbound().Outbound("proxy"); after != before || instance.pending != nil {
		t.Fatal("canceled publication did not preserve the current core and clear its transaction")
	}
	prepared, err = instance.PrepareHotUpdate(ctx, preparedFixture(t, ctx, testHotConfig(3102)), testHotDelta())
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
	if instance.pending != nil || prepared.Abort() != nil {
		t.Fatal("shutdown did not clean up the staged transaction")
	}
}

func preparedFixture(t *testing.T, ctx context.Context, raw []byte) *PreparedConfig {
	t.Helper()
	rendered, err := render.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := PrepareConfig(ctx, rendered)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}
