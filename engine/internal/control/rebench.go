// SPDX-License-Identifier: GPL-3.0-or-later

package control

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// Rebencher invalidates measurements for an optional provider and selector
// scope and reports how many candidates were reset. A Rejection is returned
// to the client verbatim; other errors are reported as unavailable.
type Rebencher func(ctx context.Context, provider, selector string) (int, error)

// Rejection is a client-visible refusal such as an unknown scope name.
type Rejection string

func (r Rejection) Error() string { return string(r) }

// HandleRebench installs the rebench handler; without one the endpoint is 404.
func (s *Server) HandleRebench(fn Rebencher) { s.rebench.Store(&fn) }

const maxScopeName = 256

func (s *Server) serveRebench(w http.ResponseWriter, r *http.Request) {
	handler := s.rebench.Load()
	if handler == nil {
		http.NotFound(w, r)
		return
	}
	if !allowRequest(w, r, http.MethodPost) {
		return
	}
	query := r.URL.Query()
	provider, selector := query.Get("provider"), query.Get("selector")
	if len(provider) > maxScopeName || len(selector) > maxScopeName || len(query) > 2 {
		http.Error(w, "invalid rebench scope", http.StatusBadRequest)
		return
	}
	count, err := (*handler)(r.Context(), provider, selector)
	var rejection Rejection
	switch {
	case errors.As(err, &rejection):
		http.Error(w, string(rejection), http.StatusBadRequest)
	case err != nil:
		http.Error(w, "command unavailable", http.StatusServiceUnavailable)
	default:
		writeJSON(w, http.StatusOK, []byte("{\"invalidated\":"+strconv.Itoa(count)+"}\n"))
	}
}

// Rebench asks the manager to invalidate measurements; empty names mean all.
func Rebench(ctx context.Context, socketPath, provider, selector string) (json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	query := url.Values{}
	if provider != "" {
		query.Set("provider", provider)
	}
	if selector != "" {
		query.Set("selector", selector)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost/rebench?"+query.Encode(), nil)
	if err != nil {
		return nil, errors.New("cannot build control request")
	}
	dialer := net.Dialer{}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socketPath)
		},
		DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: maxHeaderBytes,
	}
	response, err := transport.RoundTrip(req)
	if err != nil {
		return nil, errors.New("cannot contact control socket")
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 4097))
	if err != nil || len(data) > 4096 {
		return nil, errors.New("invalid control response")
	}
	switch response.StatusCode {
	case http.StatusOK:
		if !json.Valid(data) {
			return nil, errors.New("invalid control response")
		}
		return data, nil
	case http.StatusBadRequest:
		// The server only echoes its own fixed scope messages here.
		return nil, errors.New("rebench rejected: " + strings.TrimSpace(string(data)))
	}
	return nil, errors.New("control request rejected")
}
