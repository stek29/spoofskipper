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
	"net/url"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/capture"
)

var ErrSourceRecovery = errors.New("source installation requires recovery; verify the serving generation")

// SourceInstaller runs only on the private Unix socket. The tag is looked up
// against the serving plan; the client never supplies a filesystem path.
type SourceInstaller func(context.Context, string, []byte) (any, error)

func (s *Server) installSource(w http.ResponseWriter, r *http.Request) {
	if s.install == nil {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tag := r.URL.Query().Get("tag")
	if len(tag) == 0 || len(tag) > 256 {
		http.Error(w, "invalid source tag", 400)
		return
	}
	select {
	case s.installSlot <- struct{}{}:
		defer func() { <-s.installSlot }()
	default:
		http.Error(w, "source installation busy", 429)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, capture.MaxSourceBytes))
	if err != nil {
		http.Error(w, "invalid source size", 413)
		return
	}
	status, err := s.install(r.Context(), tag, raw)
	if errors.Is(err, ErrSourceRecovery) {
		http.Error(w, ErrSourceRecovery.Error(), http.StatusServiceUnavailable)
		return
	}
	if err != nil {
		http.Error(w, "source installation failed", 422)
		return
	}
	data, err := json.Marshal(status)
	if err != nil {
		http.Error(w, "cannot encode result", 500)
		return
	}
	writeJSON(w, http.StatusOK, data)
}
func InstallSource(ctx context.Context, socket, tag string, source io.Reader) (json.RawMessage, error) {
	if len(tag) == 0 || len(tag) > 256 {
		return nil, errors.New("install-source requires a configured tag")
	}
	data, err := io.ReadAll(io.LimitReader(source, capture.MaxSourceBytes+1))
	if err != nil || len(data) == 0 || len(data) > capture.MaxSourceBytes {
		return nil, errors.New("invalid source size")
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost/capture/install?tag="+url.QueryEscape(tag), bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	dialer := new(net.Dialer)
	tx := &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: maxHeaderBytes, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, "unix", socket)
	}}
	resp, err := tx.RoundTrip(req)
	if err != nil {
		return nil, errors.New("cannot contact manager")
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusServiceUnavailable {
		return nil, ErrSourceRecovery
	}
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("manager rejected source installation")
	}
	data, err = io.ReadAll(io.LimitReader(resp.Body, 8193))
	if err != nil || len(data) > 8192 || !json.Valid(data) {
		return nil, errors.New("invalid manager response")
	}
	return data, nil
}
