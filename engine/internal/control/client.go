// SPDX-License-Identifier: GPL-3.0-or-later

package control

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
)

// Send requests status or queues a manager command over the Unix socket.
func Send(ctx context.Context, socketPath, command string) (json.RawMessage, error) {
	method, status := http.MethodPost, http.StatusAccepted
	switch command {
	case "status":
		method, status = http.MethodGet, http.StatusOK
	case "reload", "refresh", "resync":
	default:
		return nil, errors.New("unknown control command")
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost/"+command, nil)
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
	if response.StatusCode != status {
		return nil, errors.New("control request rejected")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxStatusBytes+1))
	if err != nil || len(data) > maxStatusBytes || !json.Valid(data) {
		return nil, errors.New("invalid control response")
	}
	return data, nil
}
