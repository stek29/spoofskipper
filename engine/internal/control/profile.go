// SPDX-License-Identifier: GPL-3.0-or-later

package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"runtime"
	"runtime/pprof"
	"slices"
	"strings"
	"time"
)

const (
	profileTimeout  = 60 * time.Second
	maxProfileBytes = 64 << 20
	profilePrefix   = "/debug/pprof/"
)

// Profiles lists the runtime profiles served over the Unix socket. They
// record code locations and sizes, not memory contents.
var Profiles = []string{"heap", "allocs", "goroutine"}

// MemStats summarizes the Go runtime's memory accounting, in bytes.
type MemStats struct {
	HeapAlloc    uint64 `json:"heap_alloc"`
	HeapInuse    uint64 `json:"heap_inuse"`
	HeapIdle     uint64 `json:"heap_idle"`
	HeapReleased uint64 `json:"heap_released"`
	HeapObjects  uint64 `json:"heap_objects"`
	TotalAlloc   uint64 `json:"total_alloc"`
	StackInuse   uint64 `json:"stack_inuse"`
	Sys          uint64 `json:"sys"`
	NextGC       uint64 `json:"next_gc"`
	NumGC        uint32 `json:"num_gc"`
	Goroutines   int    `json:"goroutines"`
}

func readMemStats() MemStats {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return MemStats{
		HeapAlloc: m.HeapAlloc, HeapInuse: m.HeapInuse, HeapIdle: m.HeapIdle,
		HeapReleased: m.HeapReleased, HeapObjects: m.HeapObjects, TotalAlloc: m.TotalAlloc, StackInuse: m.StackInuse,
		Sys: m.Sys, NextGC: m.NextGC, NumGC: m.NumGC, Goroutines: runtime.NumGoroutine(),
	}
}

func (s *Server) serveMemStats(w http.ResponseWriter, r *http.Request) {
	if !allowRequest(w, r, http.MethodGet) {
		return
	}
	data, err := json.Marshal(readMemStats())
	if err != nil {
		http.Error(w, "memory statistics unavailable", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, append(data, '\n'))
}

// serveProfile writes a gzipped pprof protobuf. The heap profile runs a
// collection first so in-use figures exclude garbage.
func (s *Server) serveProfile(w http.ResponseWriter, r *http.Request) {
	if !allowRequest(w, r, http.MethodGet) {
		return
	}
	name := strings.TrimPrefix(r.URL.Path, profilePrefix)
	profile := pprof.Lookup(name)
	if !slices.Contains(Profiles, name) || profile == nil {
		http.NotFound(w, r)
		return
	}
	if name == "heap" {
		runtime.GC()
	}
	var out bytes.Buffer
	if err := profile.WriteTo(&out, 0); err != nil || out.Len() > maxProfileBytes {
		http.Error(w, "profile unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out.Bytes())
}

// Profile fetches a named runtime profile over the Unix socket.
func Profile(ctx context.Context, socketPath, name string) ([]byte, error) {
	if !slices.Contains(Profiles, name) {
		return nil, errors.New("unknown profile")
	}
	return get(ctx, socketPath, profilePrefix+name, maxProfileBytes)
}

// ReadMemStats fetches the manager's runtime memory statistics.
func ReadMemStats(ctx context.Context, socketPath string) (json.RawMessage, error) {
	data, err := get(ctx, socketPath, "/memstats", maxStatusBytes)
	if err != nil {
		return nil, err
	}
	if !json.Valid(data) {
		return nil, errors.New("invalid control response")
	}
	return data, nil
}

func get(ctx context.Context, socketPath, path string, limit int64) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, profileTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://localhost"+path, nil)
	if err != nil {
		return nil, errors.New("cannot build control request")
	}
	dialer := net.Dialer{}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socketPath)
		},
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: maxHeaderBytes,
	}
	response, err := transport.RoundTrip(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("cannot contact control socket")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, errors.New("control request rejected")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("invalid control response")
	}
	return data, nil
}
