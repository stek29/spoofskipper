// SPDX-License-Identifier: GPL-3.0-or-later

package measure

import (
	"context"
	"net"
	"time"
)

type Kind string

const (
	Gate           Kind  = "gate"
	Throttle       Kind  = "throttle"
	Throughput     Kind  = "throughput"
	ThresholdBytes int64 = 256 * 1024
)

// Result contains measurement evidence, never request URLs or credentials.
type Result struct {
	Probe        Kind      `json:"probe"`
	OK           bool      `json:"ok"`
	Bytes        int64     `json:"bytes"`
	Skipped      int64     `json:"skipped"`
	Seconds      float64   `json:"seconds"`
	LatencyMS    *float64  `json:"latency_ms,omitempty"`
	BurstSeconds *float64  `json:"burst_seconds,omitempty"`
	Mbps         *float64  `json:"mbps,omitempty"`
	EarlyStop    bool      `json:"early_stop"`
	Status       int       `json:"status,omitempty"`
	Error        string    `json:"error,omitempty"`
	Endpoint     int       `json:"endpoint"`
	CompletedAt  time.Time `json:"-"`
}

func (r Result) PassedThreshold() bool {
	return r.OK && r.Probe != Gate && r.Bytes >= ThresholdBytes
}

// DialFunc connects through a named outbound in the current core instance.
type DialFunc func(ctx context.Context, tag, network, address string) (net.Conn, error)
