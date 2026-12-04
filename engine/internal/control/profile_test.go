// SPDX-License-Identifier: GPL-3.0-or-later

package control

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"testing"
)

func TestProfilesOverUnixSocket(t *testing.T) {
	path := socketPath(t)
	s, err := New(path, func() any { return map[string]any{} }, func(string) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	for _, name := range Profiles {
		data, err := Profile(t.Context(), path, name)
		if err != nil {
			t.Fatalf("%s profile: %v", name, err)
		}
		// pprof protobufs are gzipped; a valid stream proves a real profile.
		reader, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			t.Fatalf("%s profile is not gzipped: %v", name, err)
		}
		if raw, err := io.ReadAll(reader); err != nil || len(raw) == 0 {
			t.Fatalf("%s profile body = %d bytes, error = %v", name, len(raw), err)
		}
	}
	if _, err := Profile(t.Context(), path, "cpu"); err == nil {
		t.Fatal("unlisted profile accepted")
	}

	data, err := ReadMemStats(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	var stats MemStats
	if err := json.Unmarshal(data, &stats); err != nil || stats.HeapAlloc == 0 || stats.Sys == 0 || stats.Goroutines == 0 {
		t.Fatalf("memstats = %s, error = %v", data, err)
	}
}

func TestProfilesNotOnDashboard(t *testing.T) {
	s, err := New(socketPath(t), func() any { return map[string]any{} }, func(string) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if err := s.Listen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	address := s.dashboard.Addr
	s.mu.Unlock()
	for _, path := range []string{"/debug/pprof/heap", "/debug/pprof/goroutine", "/memstats"} {
		response, err := http.Get("http://" + address + path)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusNotFound {
			t.Fatalf("dashboard %s status = %d", path, response.StatusCode)
		}
	}
}
