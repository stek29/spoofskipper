// SPDX-License-Identifier: GPL-3.0-or-later

package measure

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func probeServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, Config) {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	ca := filepath.Join(t.TempDir(), "probe-ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return server, Config{
		URLs: []string{server.URL + "/?bytes={bytes}", server.URL + "/static"}, CABundle: ca,
		ProbeTimeout: 2 * time.Second, ProbeStallTimeout: time.Second, ThroughputSeconds: time.Second,
		SkipBytes: 32 * 1024, EvidenceBytes: ThresholdBytes, MaxBytes: 8 * ThresholdBytes, RateCapMbps: 0.1,
		DirectTag: "direct",
	}
}

// Several stream outbounds do not implement socket deadlines.
type streamConn struct{ net.Conn }

func (streamConn) SetDeadline(time.Time) error      { return os.ErrInvalid }
func (streamConn) SetReadDeadline(time.Time) error  { return os.ErrInvalid }
func (streamConn) SetWriteDeadline(time.Time) error { return os.ErrInvalid }

func testDial(ctx context.Context, _, network, address string) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return streamConn{conn}, nil
}

func testClient(t *testing.T, config Config, dial DialFunc) *Client {
	t.Helper()
	client, err := New(config, dial)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

func TestProbeBudgetsAndUplink(t *testing.T) {
	requests := make(chan [4]string, 5)
	server, config := probeServer(t, func(w http.ResponseWriter, r *http.Request) {
		requests <- [4]string{r.URL.Path, r.URL.Query().Get("bytes"), r.Header.Get("Range"), r.Header.Get("Accept-Encoding")}
		if r.URL.Path == "/uplink" {
			w.Header().Set("Location", "https://unexpected.invalid/")
			w.WriteHeader(http.StatusFound)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		var size int
		if r.URL.Path == "/static" {
			_, _ = fmt.Sscanf(r.Header.Get("Range"), "bytes=0-%d", &size)
			size++
			w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/104857600", size-1))
		} else {
			size, _ = strconv.Atoi(r.URL.Query().Get("bytes"))
		}
		w.Header().Set("Content-Length", strconv.Itoa(size))
		if r.URL.Path == "/static" {
			w.WriteHeader(http.StatusPartialContent)
		}
		_, _ = w.Write(make([]byte, size))
	})
	config.UplinkURLs = []string{"https://127.0.0.1:1/", server.URL + "/uplink"}
	tags := make(chan string, 5)
	client := testClient(t, config, func(ctx context.Context, tag, network, address string) (net.Conn, error) {
		tags <- tag
		if address == "127.0.0.1:1" {
			return nil, errors.New("synthetic dial failure")
		}
		return testDial(ctx, tag, network, address)
	})
	ctx := t.Context()
	gate := client.Run(ctx, "gate-tag", Gate, 0)
	throttle := client.Run(ctx, "throttle-tag", Throttle, 1)
	throughput := client.Run(ctx, "rate-tag", Throughput, 0)
	if !gate.OK || gate.Bytes != 1 || gate.LatencyMS == nil || gate.CompletedAt.IsZero() {
		t.Fatalf("gate: %+v", gate)
	}
	if !throttle.PassedThreshold() || throttle.Bytes != ThresholdBytes || throttle.BurstSeconds == nil || throttle.Endpoint != 1 {
		t.Fatalf("throttle: %+v", throttle)
	}
	if !throughput.OK || !throughput.EarlyStop || throughput.Skipped != config.SkipBytes || throughput.Mbps == nil ||
		throughput.Bytes < config.SkipBytes+config.EvidenceBytes || throughput.Bytes >= config.SkipBytes+config.MaxBytes {
		t.Fatalf("throughput: %+v", throughput)
	}
	if !client.UplinkUp(ctx) {
		t.Fatal("uplink should pass on a redirect response without reading its body")
	}
	if len(tags) != 5 || len(requests) != 4 {
		t.Fatalf("dials=%d HTTP requests=%d", len(tags), len(requests))
	}
	for _, want := range []string{"gate-tag", "throttle-tag", "rate-tag", "direct", "direct"} {
		if got := <-tags; got != want {
			t.Fatalf("got tag %q, want %q", got, want)
		}
	}
	for _, want := range [][4]string{
		{"/", "1", "", "identity"},
		{"/static", "", fmt.Sprintf("bytes=0-%d", ThresholdBytes-1), "identity"},
		{"/", strconv.FormatInt(config.SkipBytes+config.MaxBytes, 10), "", "identity"},
		{"/uplink", "", "", "identity"},
	} {
		if got := <-requests; got != want {
			t.Fatalf("got request %q, want %q", got, want)
		}
	}
}

func TestProbeResponseRejections(t *testing.T) {
	server, config := probeServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			w.Header().Set("Location", "https://unexpected.invalid/")
			w.WriteHeader(http.StatusFound)
		case "/encoding":
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = io.WriteString(w, "a")
		case "/length":
			_, _ = io.WriteString(w, "ab")
		case "/truncated":
			w.Header().Set("Content-Length", strconv.FormatInt(ThresholdBytes, 10))
			_, _ = io.WriteString(w, "a")
		case "/oversized":
			w.(http.Flusher).Flush()
			_, _ = io.WriteString(w, "ab")
		case "/bad-range":
			w.Header().Set("Content-Range", "bytes 0-0/0")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = io.WriteString(w, "a")
		}
	})
	tests := []struct {
		path string
		kind Kind
		want string
	}{
		{"/redirect?bytes={bytes}", Gate, "unexpected status"},
		{"/encoding?bytes={bytes}", Gate, "encoded body"},
		{"/length?bytes={bytes}", Gate, "unexpected body length"},
		{"/truncated?bytes={bytes}", Throttle, "truncated response"},
		{"/oversized?bytes={bytes}", Gate, "oversized body"},
		{"/bad-range", Gate, "unexpected range"},
	}
	config.URLs = nil
	for _, test := range tests {
		config.URLs = append(config.URLs, server.URL+test.path)
	}
	var dials atomic.Int32
	dial := func(ctx context.Context, tag, network, address string) (net.Conn, error) {
		dials.Add(1)
		return testDial(ctx, tag, network, address)
	}
	client := testClient(t, config, dial)
	for i, test := range tests {
		result := client.Run(t.Context(), "candidate", test.kind, i)
		if result.OK || result.Error != test.want {
			t.Errorf("case %d: %+v, want %q", i, result, test.want)
		}
	}
	if dials.Load() != int32(len(tests)) {
		t.Fatal("probe followed a redirect")
	}
	config.CABundle = ""
	client = testClient(t, config, testDial)
	if got := client.Run(t.Context(), "candidate", Gate, 0); got.OK || got.Error != "TLS certificate rejected" {
		t.Fatalf("untrusted CA: %+v", got)
	}
}

func TestProbeDeadlineAndStall(t *testing.T) {
	_, config := probeServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			time.Sleep(150 * time.Millisecond)
		}
		w.Header().Set("Content-Length", r.URL.Query().Get("bytes"))
		_, _ = io.WriteString(w, strings.Repeat("a", readSize))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	config.ProbeTimeout = 400 * time.Millisecond
	config.ProbeStallTimeout = 2 * time.Second
	config.ThroughputSeconds = time.Second
	client := testClient(t, config, testDial)
	result := client.Run(t.Context(), "candidate", Throughput, 0)
	if !result.OK || !result.EarlyStop || result.Bytes != readSize || result.Mbps != nil || result.Seconds >= 0.8 {
		t.Fatalf("setup and body must share the total deadline: %+v", result)
	}
	config.URLs[0] = strings.Replace(config.URLs[0], "/?", "/fast?", 1)
	config.ProbeTimeout = time.Second
	config.ProbeStallTimeout = 100 * time.Millisecond
	client = testClient(t, config, testDial)
	result = client.Run(t.Context(), "candidate", Throttle, 0)
	if result.OK || result.Error != "timeout" || result.Bytes != readSize || result.Seconds >= 0.6 {
		t.Fatalf("body stall should stop the probe: %+v", result)
	}
}

func TestCloseCancelsHandshakeAndPreventsNewDials(t *testing.T) {
	_, config := probeServer(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected request") })
	serverConns := make(chan net.Conn, 2)
	client := testClient(t, config, func(context.Context, string, string, string) (net.Conn, error) {
		local, remote := net.Pipe()
		serverConns <- remote
		return local, nil
	})
	result := make(chan Result, 1)
	go func() { result <- client.Run(t.Context(), "candidate", Gate, 0) }()
	select {
	case remote := <-serverConns:
		defer remote.Close()
	case <-time.After(time.Second):
		t.Fatal("dial did not start")
	}
	client.Close()
	select {
	case got := <-result:
		if got.OK || got.Error != "canceled" {
			t.Fatalf("canceled handshake: %+v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("handshake stayed blocked")
	}
	if got := client.Run(t.Context(), "candidate", Gate, 0); got.OK || got.Error != "canceled" || len(serverConns) != 0 {
		t.Fatalf("closed client should not dial: %+v", got)
	}
}
