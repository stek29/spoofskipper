// SPDX-License-Identifier: GPL-3.0-or-later

package subs

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Limits from parser.fetch_url.
const (
	MaxBodyBytes  = 16 * 1024 * 1024
	FetchDeadline = 60 * time.Second
	ReadTimeout   = 30 * time.Second
	UserAgent     = "spoofskipper/sing-box"
)

// Errors are generic on purpose: net/http errors quote the URL, and
// subscription URLs carry credentials.
var (
	ErrFetchFailed   = errors.New("subscription fetch failed")
	ErrHTTPStatus    = errors.New("subscription fetch returned an error status")
	ErrHWIDRejected  = errors.New("subscription HWID rejected")
	ErrBodyTooLarge  = errors.New("subscription body too large")
	ErrFetchDeadline = errors.New("subscription fetch deadline")
)

// fetchError is a sentinel plus a log-only cause. Error() stays the generic
// sentinel text; detail is built from the underlying error with the URL
// stripped, so it may be logged but is never shown in status.
type fetchError struct {
	kind   error
	detail string
}

func (e *fetchError) Error() string { return e.kind.Error() }
func (e *fetchError) Unwrap() error { return e.kind }

// ErrorDetail returns the log-safe cause attached to a fetch failure, or ""
// when the error carries none.
func ErrorDetail(err error) string {
	var fe *fetchError
	if errors.As(err, &fe) {
		return fe.detail
	}
	return ""
}

// transportDetail classifies a transport error and keeps its message. A
// *url.Error is unwrapped (its Error() quotes the full URL), and any
// remaining copy of the URL is masked.
func transportDetail(err error, rawURL string) string {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		err = urlErr.Err
	}
	class := "transport"
	var dns *net.DNSError
	var verify *tls.CertificateVerificationError
	var netErr net.Error
	switch {
	case errors.Is(err, ErrFetchFailed):
		class = "redirect"
	case errors.As(err, &dns):
		class = "dns"
	case errors.As(err, &verify):
		class = "tls"
	case errors.As(err, &netErr) && netErr.Timeout():
		class = "timeout"
	case errors.As(err, new(*net.OpError)):
		class = "connect"
	}
	return class + ": " + strings.ReplaceAll(err.Error(), rawURL, "<url>")
}

// Fetcher downloads subscription bodies. Client decides the egress: the
// manager passes the system bootstrap dialer before a core runs and the
// core's subscription outbound afterwards.
type Fetcher struct {
	Client *http.Client
}

var hwidHeaders = []string{"x-hwid-not-supported", "x-hwid-max-devices-reached", "x-hwid-limit"}

var digits = regexp.MustCompile(`^[0-9]+$`)

// Fetch applies provider headers on top of the defaults, an HWID rejection
// check, a size cap and an overall deadline. The body is decoded as UTF-8
// with replacement and stripped of surrounding whitespace.
func (f Fetcher) Fetch(ctx context.Context, rawURL string, headers map[string]string) (string, Metadata, error) {
	ctx, cancel := context.WithTimeout(ctx, FetchDeadline)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", Metadata{}, &fetchError{ErrFetchFailed, "invalid request url"}
	}
	request.Header.Set("User-Agent", UserAgent)
	request.Header.Set("Accept", "*/*")
	for key, value := range headers { // already validated and lower-cased
		if key == "host" {
			request.Host = value
		} else {
			request.Header.Set(key, value)
		}
	}
	client := f.Client
	if client == nil {
		client = &http.Client{Transport: &http.Transport{ResponseHeaderTimeout: ReadTimeout, DisableKeepAlives: true}}
	}
	safeClient := *client
	scheme, host := request.URL.Scheme, request.URL.Host
	hostOverride, checkRedirect := headers["host"], client.CheckRedirect
	sameOrigin := func(next *http.Request) bool {
		return next.URL != nil && next.URL.Scheme == scheme && next.URL.Host == host
	}
	safeClient.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		if len(via) >= 10 || !sameOrigin(next) {
			return ErrFetchFailed
		}
		if hostOverride != "" {
			next.Host = hostOverride
		}
		if checkRedirect != nil {
			if err := checkRedirect(next, via); err != nil {
				return err
			}
			if !sameOrigin(next) {
				return ErrFetchFailed
			}
		}
		return nil
	}
	response, err := safeClient.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return "", Metadata{}, ErrFetchDeadline
		}
		return "", Metadata{}, &fetchError{ErrFetchFailed, transportDetail(err, rawURL)}
	}
	defer response.Body.Close()
	// urllib raises HTTPError for 4xx/5xx after following redirects.
	if response.StatusCode >= 400 {
		return "", Metadata{}, &fetchError{ErrHTTPStatus, "http " + strconv.Itoa(response.StatusCode)}
	}
	for _, name := range hwidHeaders {
		if value := strings.ToLower(response.Header.Get(name)); value == "true" || value == "1" {
			return "", Metadata{}, ErrHWIDRejected
		}
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, MaxBodyBytes+1))
	if err != nil {
		if ctx.Err() != nil {
			return "", Metadata{}, ErrFetchDeadline
		}
		return "", Metadata{}, &fetchError{ErrFetchFailed, "read body: " + transportDetail(err, rawURL)}
	}
	if len(body) > MaxBodyBytes {
		return "", Metadata{}, ErrBodyTooLarge
	}
	metadata := parseMetadata(response.Header, rawURL, headers)
	return DecodeFetched(body), metadata, nil
}

// DecodeFetched turns a response body into trimmed text, replacing invalid
// UTF-8.
func DecodeFetched(body []byte) string {
	return strings.TrimSpace(strings.ToValidUTF8(string(body), string(utf8.RuneError)))
}

const maxFloat = 1.7976931348623157e308
