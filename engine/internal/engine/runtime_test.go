// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"
)

func TestRuntimeSelectAndDial(t *testing.T) {
	ctx := RuntimeContext(context.Background(), false)
	opts, err := Parse(ctx, []byte(`{"outbounds":[{"type":"selector","tag":"main","outbounds":["a","b"]},{"type":"direct","tag":"a"},{"type":"direct","tag":"b"},{"type":"direct","tag":"__spoofskipper_uplink"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	i, err := Start(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer i.Close()
	history := service.PtrFromContext[urltest.HistoryStorage](i.Context())
	history.StoreURLTestHistory("fixture", &adapter.URLTestHistory{Delay: 5})
	if i.Selections()["main"] != "a" {
		t.Fatal("wrong initial selection")
	}
	if err := i.Select("main", "b"); err != nil {
		t.Fatal(err)
	}
	if i.Select("main", UplinkTag) == nil || i.Select("a", "b") == nil || i.Selections()["main"] != "b" {
		t.Fatal("invalid selection accepted or changed state")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	for _, dial := range []func(context.Context, string, string) (net.Conn, error){
		func(ctx context.Context, n, a string) (net.Conn, error) { return i.DialContext(ctx, "a", n, a) }, i.DialUplink,
		// An empty tag is the default outbound: main, the first one.
		func(ctx context.Context, n, a string) (net.Conn, error) { return i.DialContext(ctx, "", n, a) },
	} {
		conn, err := dial(ctx, "tcp", listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		accepted, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		accepted.Close()
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := i.DialUplink(canceled, "tcp", listener.Addr().String()); !errors.Is(err, context.Canceled) {
		t.Fatalf("unexpected cancellation result: %v", err)
	}
	if _, err := i.DialContext(ctx, "missing", "tcp", listener.Addr().String()); err == nil {
		t.Fatal("missing outbound accepted")
	}
	if err := i.Close(); err != nil {
		t.Fatal(err)
	}
	if len(i.Selections()) != 0 || i.Select("main", "a") == nil {
		t.Fatal("closed selector accessible")
	}
	if _, err := i.DialUplink(ctx, "tcp", listener.Addr().String()); err == nil {
		t.Fatal("closed uplink accessible")
	}
	next, err := Start(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer next.Close()
	if got := service.PtrFromContext[urltest.HistoryStorage](next.Context()).LoadURLTestHistory("fixture"); got == nil || got.Delay != 5 {
		t.Fatal("URL test history lost during recreation")
	}
}

func TestPrivateRuntimeErrorsAndLogs(t *testing.T) {
	ctx := RuntimeContext(context.Background(), false)
	_, err := Parse(ctx, []byte(`{"outbounds":[{"type":"private-fixture-marker"}]}`))
	if err == nil || strings.Contains(err.Error(), "private-fixture-marker") {
		t.Fatal("parse did not redact its error")
	}
	opts, err := Parse(ctx, []byte(`{"outbounds":[{"type":"selector","tag":"private-fixture-marker"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := Check(ctx, opts); err == nil || strings.Contains(err.Error(), "private-fixture-marker") {
		t.Fatal("check did not redact its error")
	}
	if _, err := Start(ctx, opts); err == nil || strings.Contains(err.Error(), "private-fixture-marker") {
		t.Fatal("start did not redact its error")
	}
	path := filepath.Join(t.TempDir(), "core.log")
	opts, err = Parse(ctx, []byte(`{"outbounds":[{"type":"direct","tag":"private-fixture-marker"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	opts.Log = &option.LogOptions{Level: "trace", Output: path}
	i, err := Start(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	if err = i.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("core opened configured log output without diagnostics")
	}
	if opts.Log.Disabled || opts.Log.Output != path {
		t.Fatal("modified caller log options")
	}
}

func TestURLTestSelectionUsesCoreChoice(t *testing.T) {
	// Keep the synthetic probe in flight while reading the group's actual choice.
	started := make(chan struct{}, 1)
	done := make(chan struct{})
	probe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-done:
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer probe.Close()
	defer close(done)
	ctx := RuntimeContext(context.Background(), false)
	opts, err := Parse(ctx, []byte(`{"outbounds":[{"type":"urltest","tag":"auto","outbounds":["a"],"url":"`+probe.URL+`"},{"type":"direct","tag":"a"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	i, err := Start(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer i.Close()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("synthetic URL test did not start")
	}
	if picked := i.Selections()["auto"]; picked != "a" {
		t.Fatalf("URLTest chose %q", picked)
	}
	if i.Select("auto", "a") == nil {
		t.Fatal("URLTest accepted a manual selection")
	}
}
