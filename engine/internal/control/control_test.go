// SPDX-License-Identifier: GPL-3.0-or-later

package control

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func socketPath(t *testing.T) string {
	t.Helper()
	// Keep the path short enough for sockaddr_un on macOS and Linux.
	dir, err := os.MkdirTemp("/tmp", "ssk-ctl-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "control.sock")
}

func TestUnixServer(t *testing.T) {
	path := socketPath(t)
	snapshot := func() any { return map[string]any{"running": true} }
	commands := make(chan string, 2)
	handleCommand := func(command string) error {
		if command == "refresh" {
			return errors.New("synthetic private detail")
		}
		commands <- command
		return nil
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	listener.SetUnlinkOnClose(false)
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := New(path, snapshot, handleCommand)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	info, err := os.Lstat(path)
	if err != nil || info.Mode().Perm() != 0o600 || info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("expected a private Unix socket, got %v, %v", info, err)
	}
	if duplicate, err := New(path, snapshot, handleCommand); err == nil {
		_ = duplicate.Close()
		t.Fatal("existing listener replaced")
	}
	data, err := Send(t.Context(), path, "status")
	var status struct{ Running bool }
	if decodeErr := json.Unmarshal(data, &status); err != nil || decodeErr != nil || !status.Running {
		t.Fatalf("status response = %q, error = %v, decode error = %v", data, err, decodeErr)
	}
	if data, err := Send(t.Context(), path, "reload"); err != nil || string(data) != "{\"queued\":true}\n" {
		t.Fatalf("reload response = %q, error = %v", data, err)
	}
	select {
	case command := <-commands:
		if command != "reload" {
			t.Fatalf("queued %q", command)
		}
	default:
		t.Fatal("reload was not queued")
	}
	if _, err := Send(t.Context(), path, "refresh"); err == nil || strings.Contains(err.Error(), "private") {
		t.Fatalf("unexpected refresh error = %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("control path was not removed: %v", err)
	}
	if _, err := Send(t.Context(), path, "status"); err == nil {
		t.Fatal("closed server still responds")
	}
}

func TestUnixServerPreservesOtherPaths(t *testing.T) {
	path := socketPath(t)
	if err := os.WriteFile(path, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := path + "-link"
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{path, link} {
		if s, err := New(target, func() any { return nil }, func(string) error { return nil }); err == nil {
			_ = s.Close()
			t.Fatal("accepted a regular file or symlink")
		}
		if data, err := os.ReadFile(target); err != nil || string(data) != "fixture" {
			t.Fatalf("preexisting path was changed: %q, %v", data, err)
		}
	}
}

func TestDashboardIsReadOnlyAndEscapesStatus(t *testing.T) {
	const tag = `<script>alert("synthetic")</script>`
	path := socketPath(t)
	s, err := New(path, func() any {
		return map[string]any{"core_version": "test", "running": true,
			"measurements": map[string]any{"selectors": []any{map[string]any{"tag": tag, "managed": false}}}}
	}, func(string) error { t.Error("dashboard called control command"); return nil })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if err := s.Listen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	address := s.dashboard.Addr
	transport := &http.Transport{DisableKeepAlives: true}
	for _, test := range []struct {
		method, path string
		status       int
	}{
		{http.MethodGet, "/", http.StatusOK},
		{http.MethodGet, "/status", http.StatusOK},
		{http.MethodGet, "/style.css", http.StatusOK},
		{http.MethodPost, "/reload", http.StatusNotFound},
		{http.MethodPost, "/refresh", http.StatusNotFound},
		{http.MethodPost, "/status", http.StatusMethodNotAllowed},
	} {
		req, err := http.NewRequestWithContext(t.Context(), test.method, "http://"+address+test.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := transport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if err != nil || response.StatusCode != test.status {
			t.Fatalf("%s %s: %d, %v", test.method, test.path, response.StatusCode, err)
		}
		if response.Header.Get("Content-Security-Policy") != dashboardCSP || strings.Contains(dashboardCSP, "unsafe-inline") {
			t.Fatal("missing strict CSP")
		}
		if test.path == "/" && (strings.Contains(string(body), "<script>") || !strings.Contains(string(body), "&lt;script&gt;")) {
			t.Fatal("status tag was not HTML-escaped")
		}
		if test.method == http.MethodGet && test.path == "/status" && !json.Valid(body) {
			t.Fatal("dashboard status did not return JSON")
		}
	}
	if err := s.Listen(""); err != nil {
		t.Fatal(err)
	}
	if _, err := Send(t.Context(), path, "status"); err != nil {
		t.Fatalf("disabling dashboard affected control socket: %v", err)
	}
}

func TestRebenchRoundTrip(t *testing.T) {
	path := socketPath(t)
	s, err := New(path, func() any { return nil }, func(string) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if _, err := Rebench(t.Context(), path, "", ""); err == nil {
		t.Fatal("rebench without a handler must be unavailable")
	}
	var scope [2]string
	s.HandleRebench(func(_ context.Context, provider, selector string) (int, error) {
		scope = [2]string{provider, selector}
		switch provider {
		case "bad":
			return 0, Rejection("unknown provider")
		case "down":
			return 0, errors.New("synthetic private detail")
		}
		return 3, nil
	})
	data, err := Rebench(t.Context(), path, "p one", "sel&x")
	if err != nil || string(data) != "{\"invalidated\":3}\n" || scope != [2]string{"p one", "sel&x"} {
		t.Fatalf("round trip: %q %v %v", data, err, scope)
	}
	if _, err := Rebench(t.Context(), path, "", ""); err != nil || scope != [2]string{} {
		t.Fatalf("unscoped: %v %v", err, scope)
	}
	if _, err := Rebench(t.Context(), path, "bad", ""); err == nil || !strings.Contains(err.Error(), "unknown provider") {
		t.Fatalf("expected a clear scope error, got %v", err)
	}
	if _, err := Rebench(t.Context(), path, "down", ""); err == nil || strings.Contains(err.Error(), "private") {
		t.Fatalf("internal errors must stay private, got %v", err)
	}
}
