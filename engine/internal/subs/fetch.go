// SPDX-License-Identifier: GPL-3.0-or-later

package subs

import (
	"context"
	"errors"
	"io"
	"net/http"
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

// Metadata is what a fetch learns besides the body.
type Metadata struct {
	// ProfileRefreshSeconds is the provider's profile-update-interval (given
	// in hours), or 0 when absent or invalid.
	ProfileRefreshSeconds float64
}

// Fetcher downloads subscription bodies. Client decides the egress: the
// manager passes one that dials through the core's direct outbound.
type Fetcher struct {
	Client *http.Client
}

var hwidHeaders = []string{"x-hwid-not-supported", "x-hwid-max-devices-reached", "x-hwid-limit"}

var digits = regexp.MustCompile(`^[0-9]+$`)

// Fetch mirrors parser.fetch_url: provider headers on top of the defaults, an
// HWID rejection check, a size cap and an overall deadline. The body is
// decoded as UTF-8 with replacement and stripped like Python's str.strip.
func (f Fetcher) Fetch(ctx context.Context, url string, headers map[string]string) (string, Metadata, error) {
	ctx, cancel := context.WithTimeout(ctx, FetchDeadline)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", Metadata{}, ErrFetchFailed
	}
	request.Header.Set("User-Agent", UserAgent)
	request.Header.Set("Accept", "*/*")
	for key, value := range headers { // already validated and lower-cased
		request.Header.Set(key, value)
	}
	client := f.Client
	if client == nil {
		client = &http.Client{Transport: &http.Transport{ResponseHeaderTimeout: ReadTimeout, Proxy: nil}}
	}
	response, err := client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return "", Metadata{}, ErrFetchDeadline
		}
		return "", Metadata{}, ErrFetchFailed
	}
	defer response.Body.Close()
	// urllib raises HTTPError for 4xx/5xx after following redirects.
	if response.StatusCode >= 400 {
		return "", Metadata{}, ErrHTTPStatus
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
		return "", Metadata{}, ErrFetchFailed
	}
	if len(body) > MaxBodyBytes {
		return "", Metadata{}, ErrBodyTooLarge
	}
	var metadata Metadata
	if hours := strings.TrimSpace(response.Header.Get("profile-update-interval")); digits.MatchString(hours) {
		if value, err := strconv.ParseFloat(hours, 64); err == nil && value > 0 && value*3600 <= maxFloat {
			metadata.ProfileRefreshSeconds = value * 3600
		}
	}
	return DecodeFetched(body), metadata, nil
}

// DecodeFetched turns a response body into text like fetch_url's
// decode("utf-8", errors="replace").strip(). Invalid byte runs become one
// U+FFFD here; Python may emit one per maximal subpart, which only matters
// for bodies that are not UTF-8.
func DecodeFetched(body []byte) string {
	return PyStrip(strings.ToValidUTF8(string(body), string(utf8.RuneError)))
}

const maxFloat = 1.7976931348623157e308

// PyStrip trims what Python's str.strip() treats as whitespace, which
// includes the ASCII separators U+001C–U+001F that unicode.IsSpace does not.
func PyStrip(s string) string {
	return strings.TrimFunc(s, isPySpace)
}

func isPySpace(r rune) bool {
	switch {
	case r >= 0x09 && r <= 0x0d, r >= 0x1c && r <= 0x20, r == 0x85, r == 0xa0, r == 0x1680,
		r >= 0x2000 && r <= 0x200a, r == 0x2028, r == 0x2029, r == 0x202f, r == 0x205f, r == 0x3000:
		return true
	}
	return false
}
