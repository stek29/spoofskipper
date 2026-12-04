// SPDX-License-Identifier: GPL-3.0-or-later

// Package control serves the local manager commands and read-only dashboard.
package control

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	requestTimeout = 5 * time.Second
	maxHeaderBytes = 16 << 10
	maxStatusBytes = 4 << 20
)

type Server struct {
	path        string
	socket      os.FileInfo
	listener    *net.UnixListener
	local       *http.Server
	snapshot    func() any
	command     func(string) error
	install     SourceInstaller
	installSlot chan struct{}
	rebench     atomic.Pointer[Rebencher]

	mu            sync.Mutex
	dashboardAddr string
	dashboard     *http.Server
	closed        bool
}

// New starts the Unix server. snapshot must return immutable data safe to expose.
func New(socketPath string, snapshot func() any, command func(string) error, installers ...SourceInstaller) (*Server, error) {
	if socketPath == "" || snapshot == nil || command == nil {
		return nil, errors.New("control socket and callbacks are required")
	}
	path, err := filepath.Abs(socketPath)
	if err != nil {
		return nil, errors.New("invalid control socket path")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, errors.New("cannot create control socket directory")
	}
	if err := removeStale(path); err != nil {
		return nil, err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, errors.New("cannot listen on control socket")
	}
	socket, err := os.Lstat(path)
	if err != nil || socket.Mode()&os.ModeSocket == 0 {
		listener.SetUnlinkOnClose(false)
		listener.Close()
		return nil, errors.New("cannot identify control socket")
	}
	listener.SetUnlinkOnClose(false)
	if err := os.Chmod(path, 0o600); err != nil {
		listener.Close()
		_ = removeOwned(path, socket)
		return nil, errors.New("cannot restrict control socket permissions")
	}
	s := &Server{path: path, socket: socket, listener: listener, snapshot: snapshot, command: command}
	if len(installers) > 0 {
		s.install = installers[0]
		s.installSlot = make(chan struct{}, 1)
	}
	s.local = newHTTPServer(listener.Addr().String(), s.serveLocal)
	s.local.WriteTimeout = 90 * time.Second
	go s.local.Serve(listener)
	return s, nil
}

func removeStale(path string) error {
	socket, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || socket.Mode()&os.ModeSocket == 0 {
		return errors.New("control socket path is not a Unix socket")
	}
	conn, err := net.DialTimeout("unix", path, time.Second)
	if err == nil {
		conn.Close()
		return errors.New("control socket is already in use")
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return errors.New("cannot verify that control socket is stale")
	}
	return removeOwned(path, socket)
}

func removeOwned(path string, socket os.FileInfo) error {
	current, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !os.SameFile(socket, current) {
		return errors.New("control socket path changed")
	}
	if err := os.Remove(path); err != nil {
		return errors.New("cannot remove control socket")
	}
	return nil
}

// Listen rebinds the dashboard. An empty address disables it.
func (s *Server) Listen(address string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("control server is closed")
	}
	if address == s.dashboardAddr {
		return nil
	}
	var server *http.Server
	if address != "" {
		listener, err := net.Listen("tcp", address)
		if err != nil {
			return errors.New("cannot listen on dashboard address")
		}
		server = newHTTPServer(listener.Addr().String(), s.serveDashboard)
		go server.Serve(listener)
	}
	old := s.dashboard
	s.dashboard, s.dashboardAddr = server, address
	if old != nil {
		return old.Close()
	}
	return nil
}

func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	err := s.local.Close()
	_ = s.listener.Close()
	if s.dashboard != nil {
		err = errors.Join(err, s.dashboard.Close())
	}
	return errors.Join(err, removeOwned(s.path, s.socket))
}

func newHTTPServer(address string, handler http.HandlerFunc) *http.Server {
	server := &http.Server{
		Addr: address, Handler: handler, MaxHeaderBytes: maxHeaderBytes,
		ReadHeaderTimeout: requestTimeout, ReadTimeout: requestTimeout, WriteTimeout: requestTimeout,
	}
	server.SetKeepAlivesEnabled(false)
	return server
}

func (s *Server) serveLocal(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if strings.HasPrefix(r.URL.Path, profilePrefix) {
		s.serveProfile(w, r)
		return
	}
	switch r.URL.Path {
	case "/memstats":
		s.serveMemStats(w, r)
	case "/status":
		if allowRequest(w, r, http.MethodGet) {
			s.serveStatus(w)
		}
	case "/rebench":
		s.serveRebench(w, r)
	case "/capture/install":
		s.installSource(w, r)
	case "/reload", "/refresh", "/resync":
		if !allowRequest(w, r, http.MethodPost) {
			return
		}
		if s.command(r.URL.Path[1:]) != nil {
			http.Error(w, "command unavailable", http.StatusServiceUnavailable)
			return
		}
		writeJSON(w, http.StatusAccepted, []byte("{\"queued\":true}\n"))
	default:
		http.NotFound(w, r)
	}
}

func allowRequest(w http.ResponseWriter, r *http.Request, method string) bool {
	if r.Method != method {
		w.Header().Set("Allow", method)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	if r.ContentLength != 0 {
		http.Error(w, "request body not allowed", http.StatusBadRequest)
		return false
	}
	return true
}

func (s *Server) statusJSON() ([]byte, bool) {
	data, err := json.Marshal(s.snapshot())
	return data, err == nil && len(data) < maxStatusBytes
}

func (s *Server) serveStatus(w http.ResponseWriter) {
	data, ok := s.statusJSON()
	if !ok {
		http.Error(w, "status unavailable", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, append(data, '\n'))
}

func writeJSON(w http.ResponseWriter, status int, data []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}
