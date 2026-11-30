// SPDX-License-Identifier: GPL-3.0-or-later

package measure

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const readSize = 16 * 1024

var errBodyDeadline = errors.New("throughput body deadline")

type Config struct {
	URLs              []string
	CABundle          string
	ProbeTimeout      time.Duration
	ProbeStallTimeout time.Duration
	ThroughputSeconds time.Duration
	SkipBytes         int64
	EvidenceBytes     int64
	MaxBytes          int64 // Scored bytes, excluding SkipBytes.
	RateCapMbps       float64
	UplinkURLs        []string
	DirectTag         string
}

type Client struct {
	config Config
	dial   DialFunc
	tls    *tls.Config
	ctx    context.Context
	cancel context.CancelFunc
}

func New(config Config, dial DialFunc) (*Client, error) {
	if dial == nil || config.ProbeTimeout <= 0 || config.ProbeStallTimeout <= 0 || config.ThroughputSeconds <= 0 ||
		config.SkipBytes < 0 || config.MaxBytes <= 0 || config.SkipBytes > math.MaxInt64-config.MaxBytes ||
		config.EvidenceBytes <= 0 || config.EvidenceBytes > config.MaxBytes ||
		config.RateCapMbps <= 0 || math.IsNaN(config.RateCapMbps) || math.IsInf(config.RateCapMbps, 0) {
		return nil, errors.New("invalid probe bounds or dialer")
	}
	if len(config.URLs) == 0 {
		return nil, errors.New("at least one probe endpoint is required")
	}
	for _, endpoint := range config.URLs {
		if !validEndpoint(strings.ReplaceAll(endpoint, "{bytes}", "1")) {
			return nil, errors.New("invalid probe endpoint")
		}
	}
	for _, endpoint := range config.UplinkURLs {
		if !validEndpoint(endpoint) {
			return nil, errors.New("invalid uplink endpoint")
		}
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if config.CABundle != "" {
		pem, err := os.ReadFile(config.CABundle)
		if err != nil {
			return nil, errors.New("cannot read probe CA bundle")
		}
		tlsConfig.RootCAs = x509.NewCertPool()
		if !tlsConfig.RootCAs.AppendCertsFromPEM(pem) {
			return nil, errors.New("invalid probe CA bundle")
		}
	}
	config.URLs = slices.Clone(config.URLs)
	config.UplinkURLs = slices.Clone(config.UplinkURLs)
	ctx, cancel := context.WithCancel(context.Background())
	return &Client{config: config, dial: dial, tls: tlsConfig, ctx: ctx, cancel: cancel}, nil
}

func validEndpoint(endpoint string) bool {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.Contains(endpoint, "#") {
		return false
	}
	if u.Port() != "" {
		port, err := strconv.ParseUint(u.Port(), 10, 16)
		return err == nil && port > 0
	}
	return true
}

// Close cancels active probes and prevents new ones from dialing.
func (c *Client) Close() { c.cancel() }

func (c *Client) requestContext(parent context.Context) (context.Context, context.CancelCauseFunc, func()) {
	ctx, cancel := context.WithCancelCause(parent)
	if c.ctx.Err() != nil {
		cancel(context.Canceled)
	}
	stop := context.AfterFunc(c.ctx, func() { cancel(context.Canceled) })
	return ctx, cancel, func() {
		stop()
		cancel(context.Canceled)
	}
}

func (c *Client) Run(parent context.Context, tag string, kind Kind, endpoint int) (result Result) {
	started := time.Now()
	endpoint %= len(c.config.URLs)
	if endpoint < 0 {
		endpoint += len(c.config.URLs)
	}
	result.Probe, result.Endpoint = kind, endpoint
	defer func() {
		result.CompletedAt = time.Now()
		result.Seconds = result.CompletedAt.Sub(started).Seconds()
	}()

	expected, skip := int64(1), int64(0)
	switch kind {
	case Gate:
	case Throttle:
		expected = ThresholdBytes
	case Throughput:
		skip = c.config.SkipBytes
		expected = skip + c.config.MaxBytes
	default:
		result.Error = "invalid probe kind"
		return
	}
	ctx, cancel, cleanup := c.requestContext(parent)
	defer cleanup()
	totalDeadline := started.Add(c.config.ProbeTimeout)
	setupTimer := time.AfterFunc(time.Until(totalDeadline), func() { cancel(context.DeadlineExceeded) })
	defer setupTimer.Stop()
	target := c.config.URLs[endpoint]
	ranged := !strings.Contains(target, "{bytes}")
	target = strings.ReplaceAll(target, "{bytes}", strconv.FormatInt(expected, 10))
	var first atomic.Pointer[time.Time]
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotFirstResponseByte: func() {
		now := time.Now()
		first.CompareAndSwap(nil, &now)
	}})
	response, conn, err := c.roundTrip(ctx, cancel, tag, target, expected, ranged)
	if at := first.Load(); at != nil {
		latency := float64(at.Sub(started)) / float64(time.Millisecond)
		result.LatencyMS = &latency
	}
	if err != nil {
		result.Error = errorClass(ctx, err)
		return
	}
	defer response.Body.Close()
	result.Status = response.StatusCode
	if result.Error = validateResponse(response, expected, ranged); result.Error != "" {
		return
	}

	if kind == Throughput {
		setupTimer.Stop()
		budget := min(time.Until(totalDeadline), c.config.ThroughputSeconds)
		bodyTimer := time.AfterFunc(budget, func() { cancel(errBodyDeadline) })
		defer bodyTimer.Stop()
	}
	conn.bodyRead.Store(true)

	var buffer [readSize]byte
	var scoredAt time.Time
	if kind == Throughput && skip == 0 {
		scoredAt = time.Now()
	}
	for result.Bytes < expected {
		n, err := response.Body.Read(buffer[:min(int64(len(buffer)), expected-result.Bytes)])
		now := time.Now()
		result.Bytes += int64(n)
		result.Skipped = min(skip, result.Bytes)
		if at := first.Load(); at != nil && result.Bytes >= readSize && result.BurstSeconds == nil {
			burst := now.Sub(*at).Seconds()
			result.BurstSeconds = &burst
		}
		if kind == Throughput && result.Bytes >= skip && scoredAt.IsZero() {
			scoredAt = now
		}
		if err != nil && !(err == io.EOF && result.Bytes == expected) {
			if result.Bytes > 0 && errors.Is(context.Cause(ctx), errBodyDeadline) {
				result.EarlyStop = true
				break
			}
			result.Error = errorClass(ctx, err)
			return
		}
		if kind == Throughput {
			scored := result.Bytes - skip
			elapsed := now.Sub(scoredAt).Seconds()
			if scored >= c.config.MaxBytes ||
				(scored >= c.config.EvidenceBytes && elapsed > 0 && rate(scored, elapsed) > c.config.RateCapMbps) {
				result.EarlyStop = true
				break
			}
		}
	}
	if !result.EarlyStop {
		n, err := io.ReadFull(response.Body, buffer[:1])
		if n != 0 {
			result.Bytes++
			result.Error = "oversized body"
			return
		}
		if err != io.EOF {
			result.Error = errorClass(ctx, err)
			return
		}
	}
	if ctx.Err() != nil && !(result.EarlyStop && errors.Is(context.Cause(ctx), errBodyDeadline)) {
		result.Error = errorClass(ctx, ctx.Err())
		return
	}
	result.OK = true
	if kind == Throughput && result.Bytes-skip >= ThresholdBytes {
		mbps := rate(result.Bytes-skip, max(time.Since(scoredAt).Seconds(), 0.000001))
		result.Mbps = &mbps
	}
	return
}

func rate(bytes int64, seconds float64) float64 { return float64(bytes) * 8 / seconds / 1e6 }

func validateResponse(response *http.Response, expected int64, ranged bool) string {
	for _, encoding := range response.Header.Values("Content-Encoding") {
		if !strings.EqualFold(encoding, "identity") {
			return "encoded body"
		}
	}
	if ranged {
		if response.StatusCode != http.StatusPartialContent {
			return "unexpected status"
		}
		prefix := "bytes 0-" + strconv.FormatInt(expected-1, 10) + "/"
		ranges := response.Header.Values("Content-Range")
		if len(ranges) != 1 || !strings.HasPrefix(ranges[0], prefix) {
			return "unexpected range"
		}
		if size := strings.TrimPrefix(ranges[0], prefix); size != "*" {
			if total, err := strconv.ParseUint(size, 10, 64); err != nil || total < uint64(expected) {
				return "unexpected range"
			}
		}
	} else if response.StatusCode != http.StatusOK {
		return "unexpected status"
	}
	if response.ContentLength >= 0 && response.ContentLength != expected {
		return "unexpected body length"
	}
	return ""
}

func (c *Client) UplinkUp(parent context.Context) bool {
	ctx, _, cleanup := c.requestContext(parent)
	defer cleanup()
	for _, target := range c.config.UplinkURLs {
		if ctx.Err() != nil {
			break
		}
		attempt, cancel := context.WithCancelCause(ctx)
		timer := time.AfterFunc(c.config.ProbeTimeout, func() { cancel(context.DeadlineExceeded) })
		response, _, err := c.roundTrip(attempt, cancel, c.config.DirectTag, target, 0, false)
		timer.Stop()
		if err == nil {
			response.Body.Close()
			cancel(context.Canceled)
			return true
		}
		cancel(context.Canceled)
	}
	return false
}

func (c *Client) roundTrip(ctx context.Context, cancel context.CancelCauseFunc, tag, target string, expected int64, ranged bool) (*http.Response, *readConn, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Accept-Encoding", "identity")
	req.Close = true
	if ranged {
		req.Header.Set("Range", "bytes=0-"+strconv.FormatInt(expected-1, 10))
	}
	var conn atomic.Pointer[readConn]
	transport := &http.Transport{
		TLSClientConfig:        c.tls,
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: 64 * 1024,
		DialContext: func(_ context.Context, network, address string) (net.Conn, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			raw, err := c.dial(ctx, tag, network, address)
			if err != nil {
				return nil, err
			}
			// Stream outbounds may reject socket deadlines or keep their dial context.
			wrapped := &readConn{Conn: raw, stall: c.config.ProbeStallTimeout, cancel: cancel, closeRaw: sync.OnceValue(raw.Close)}
			wrapped.stopClosing = context.AfterFunc(ctx, func() { wrapped.closeRaw() })
			conn.Store(wrapped)
			return wrapped, nil
		},
	}
	response, err := transport.RoundTrip(req)
	return response, conn.Load(), err
}

type readConn struct {
	net.Conn
	stall       time.Duration
	cancel      context.CancelCauseFunc
	closeRaw    func() error
	stopClosing func() bool
	bodyRead    atomic.Bool
}

func (c *readConn) Read(p []byte) (int, error) {
	if c.bodyRead.Load() {
		timer := time.AfterFunc(c.stall, func() { c.cancel(context.DeadlineExceeded) })
		defer timer.Stop()
	}
	return c.Conn.Read(p)
}

func (c *readConn) Close() error {
	c.stopClosing()
	return c.closeRaw()
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout())
}

func errorClass(ctx context.Context, err error) string {
	var certErr *tls.CertificateVerificationError
	cause := context.Cause(ctx)
	switch {
	case isTimeout(cause), errors.Is(cause, errBodyDeadline), isTimeout(err):
		return "timeout"
	case errors.Is(cause, context.Canceled), errors.Is(err, context.Canceled):
		return "canceled"
	case errors.As(err, &certErr):
		return "TLS certificate rejected"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "truncated response"
	default:
		return "request failed"
	}
}
