// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
)

// Every protocol the subscriptions and private config use must build with
// the module's tags (make test); a missing tag fails here, not in production.
const protocols = `{
  "log": {"disabled": true},
  "endpoints": [{"type": "wireguard", "tag": "warp", "address": ["172.16.0.2/32"],
    "private_key": "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=",
    "peers": [{"address": "192.0.2.10", "port": 2408, "public_key": "AgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fICE=", "allowed_ips": ["0.0.0.0/0"]}]}],
  "outbounds": [
    {"type": "selector", "tag": "main", "outbounds": ["reality", "grpc", "trojan", "ss", "vmess", "hy2", "warp"]},
    {"type": "vless", "tag": "reality", "server": "192.0.2.1", "server_port": 443, "uuid": "00000000-0000-4000-8000-000000000001", "flow": "xtls-rprx-vision",
     "tls": {"enabled": true, "server_name": "a.test", "utls": {"enabled": true, "fingerprint": "chrome"}, "reality": {"enabled": true, "public_key": "AwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISI", "short_id": "01"}}},
    {"type": "vless", "tag": "grpc", "server": "192.0.2.2", "server_port": 443, "uuid": "00000000-0000-4000-8000-000000000002",
     "tls": {"enabled": true, "server_name": "a.test", "utls": {"enabled": true, "fingerprint": "randomized"}, "reality": {"enabled": true, "public_key": "AwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISI", "short_id": "02"}},
     "transport": {"type": "grpc", "service_name": "s"}},
    {"type": "trojan", "tag": "trojan", "server": "192.0.2.3", "server_port": 443, "password": "p", "tls": {"enabled": true, "server_name": "a.test"}, "transport": {"type": "ws", "path": "/"}},
    {"type": "shadowsocks", "tag": "ss", "server": "192.0.2.4", "server_port": 8388, "method": "2022-blake3-aes-128-gcm", "password": "AQIDBAUGBwgJCgsMDQ4PEA=="},
    {"type": "vmess", "tag": "vmess", "server": "192.0.2.5", "server_port": 443, "uuid": "00000000-0000-4000-8000-000000000003", "security": "auto"},
    {"type": "hysteria2", "tag": "hy2", "server": "192.0.2.6", "server_port": 443, "password": "p", "tls": {"enabled": true, "server_name": "a.test"}},
    {"type": "direct", "tag": "direct"}
  ],
  "experimental": {"clash_api": {"external_controller": "127.0.0.1:0"}}
}`

func TestProtocolsBuild(t *testing.T) {
	ctx := BaseContext(context.Background())
	options, err := Parse(ctx, []byte(protocols))
	if err != nil {
		t.Fatal(err)
	}
	if err := Check(ctx, options); err != nil {
		t.Fatal(err)
	}
}

// Check builds a box it never starts. Closing it must still release the
// WireGuard endpoint's gVisor stack, or every configuration check leaks one
// TCP processor goroutine per CPU and everything the stack references.
func TestCheckReleasesEndpointStacks(t *testing.T) {
	ctx := BaseContext(context.Background())
	options, err := Parse(ctx, []byte(protocols))
	if err != nil {
		t.Fatal(err)
	}
	before := gvisorProcessors()
	for range 3 {
		if err := Check(ctx, options); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for gvisorProcessors() > before && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if after := gvisorProcessors(); after > before {
		t.Fatalf("gVisor TCP processors: %d before checks, %d after", before, after)
	}
}

func gvisorProcessors() int {
	buf := make([]byte, 1<<22)
	return strings.Count(string(buf[:runtime.Stack(buf, true)]), "tcp.(*processor).start")
}

func TestStartAndClose(t *testing.T) {
	ctx := BaseContext(context.Background())
	options, err := Parse(ctx, []byte(`{"log": {"disabled": true}, "outbounds": [{"type": "direct", "tag": "direct"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	instance, err := Start(ctx, options)
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
	if err := instance.Close(); err != nil {
		t.Fatal("second close must return the first result")
	}
}

func TestParseRejectsUnknownType(t *testing.T) {
	_, err := Parse(BaseContext(context.Background()), []byte(`{"outbounds": [{"type": "nope", "tag": "x"}]}`))
	if err == nil || !strings.Contains(err.Error(), "nope") {
		t.Fatalf("got %v", err)
	}
}

func TestVersion(t *testing.T) {
	// Test binaries carry module build info too.
	if v := Version(); v == "" {
		t.Fatal("empty version")
	}
}

func TestStartCancelledClosesInstance(t *testing.T) {
	parent, cancel := context.WithCancel(BaseContext(context.Background()))
	options, err := Parse(parent, []byte(`{"log": {"disabled": true}, "outbounds": [{"type": "direct", "tag": "direct"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	if _, err := Start(parent, options); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}

func TestLimitLogLevel(t *testing.T) {
	for level, want := range map[string]string{"trace": "info", "debug": "info", "": "", "info": "info", "warn": "warn"} {
		options, err := Parse(BaseContext(context.Background()), []byte(`{"log": {"level": "`+level+`"}}`))
		if err != nil {
			t.Fatal(err)
		}
		changed := LimitLogLevel(&options)
		if options.Log.Level != want || changed != (level != want) {
			t.Errorf("%q: got %q %v", level, options.Log.Level, changed)
		}
	}
	var empty option.Options
	if LimitLogLevel(&empty) {
		t.Error("no log section: nothing to change")
	}
}
