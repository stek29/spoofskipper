// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"cmp"
	"context"
	"net"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
	"github.com/stek29/spoofskipper/engine/internal/policy"
)

const (
	trafficBucketWidth = 10 * time.Second
	trafficBucketCount = 6
	trafficPathLimit   = 512
)

// TrafficSample contains observed inbound traffic for one immutable outbound
// definition and resolved path. At most one bucket width of the start of the
// nominal Window can be omitted. Packet counts include nonempty UDP datagrams
// and tracked TUN flow packets, but exclude TCP stream reads and writes.
type TrafficSample struct {
	Key             policy.Key    `json:"key"`
	PathDigest      string        `json:"path_digest"`
	LastTrafficAt   time.Time     `json:"last_traffic_at"`
	LastDownloadAt  time.Time     `json:"last_download_at,omitzero"`
	Window          time.Duration `json:"window"`
	UploadBytes     uint64        `json:"upload_bytes"`
	DownloadBytes   uint64        `json:"download_bytes"`
	UploadPackets   uint64        `json:"upload_packets"`
	DownloadPackets uint64        `json:"download_packets"`
}

var trafficGeneration atomic.Uint64

type trafficPath struct {
	generation uint64
	key        policy.Key
	digest     string
}

type trafficBucket struct {
	step    int64
	bytes   [2]uint64
	packets [2]uint64
}

type trafficWindow struct {
	lastStep       int64
	lastAt         time.Time
	lastDownloadAt time.Time
	buckets        [trafficBucketCount]trafficBucket
}

// TrafficTracker retains recent observations across core recreations. Its
// zero value is ready to use. Windows expire without producing idle samples.
type TrafficTracker struct {
	mu         sync.Mutex
	clock      func() time.Time
	start      time.Time
	prunedStep int64
	paths      map[*trafficPath]*trafficWindow
}

// Snapshot returns independent copies of the paths with recent traffic.
func (t *TrafficTracker) Snapshot() []TrafficSample {
	t.mu.Lock()
	if len(t.paths) == 0 {
		t.mu.Unlock()
		return nil
	}
	step := t.step(t.now())
	t.expire(step)
	samples := make([]TrafficSample, 0, len(t.paths))
	// Status aggregates generations. Scheduling reads only the published binding.
	indices := make(map[trafficPath]int, len(t.paths))
	for path, window := range t.paths {
		identity := trafficPath{key: path.key, digest: path.digest}
		index, exists := indices[identity]
		if !exists {
			index = len(samples)
			indices[identity] = index
			samples = append(samples, TrafficSample{Key: path.key, PathDigest: path.digest, Window: trafficBucketWidth * trafficBucketCount})
		}
		sample := &samples[index]
		if window.lastAt.After(sample.LastTrafficAt) {
			sample.LastTrafficAt = window.lastAt
		}
		if window.lastDownloadAt.After(sample.LastDownloadAt) {
			sample.LastDownloadAt = window.lastDownloadAt
		}
		for _, bucket := range window.buckets {
			if bucket.step > step-trafficBucketCount && bucket.step <= step {
				sample.UploadBytes += bucket.bytes[0]
				sample.DownloadBytes += bucket.bytes[1]
				sample.UploadPackets += bucket.packets[0]
				sample.DownloadPackets += bucket.packets[1]
			}
		}
	}
	t.mu.Unlock()
	slices.SortFunc(samples, func(a, b TrafficSample) int {
		return cmp.Or(cmp.Compare(a.Key.Tag, b.Key.Tag), cmp.Compare(a.Key.Digest, b.Key.Digest), cmp.Compare(a.PathDigest, b.PathDigest))
	})
	return samples
}

func (t *TrafficTracker) record(path *trafficPath, direction int, n int64, packet bool) {
	if n <= 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	if t.paths == nil {
		t.start = now
		t.paths = make(map[*trafficPath]*trafficWindow)
	}
	step := t.step(now)
	window := t.paths[path]
	if window == nil {
		if len(t.paths) == trafficPathLimit {
			t.expire(step)
			if len(t.paths) == trafficPathLimit {
				return
			}
		}
		window = new(trafficWindow)
		t.paths[path] = window
	}
	bucket := &window.buckets[step%trafficBucketCount]
	if bucket.step != step {
		*bucket = trafficBucket{step: step}
	}
	bucket.bytes[direction] += uint64(n)
	if packet {
		bucket.packets[direction]++
	}
	window.lastStep = step
	window.lastAt = now
	if direction == trafficDownload {
		window.lastDownloadAt = now
	}
}

// DownloadGeneration identifies the published leaf object across scheduler refreshes.
// Zero means that passive evidence cannot be attributed to this path.
func (i *Instance) DownloadGeneration(key policy.Key, digest string) uint64 {
	i.access.RLock()
	defer i.access.RUnlock()
	if path := i.publishedTrafficPath(key, digest); path != nil {
		return path.generation
	}
	return 0
}

// HasRecentDownload requires the same published binding that supplied the score epoch.
func (i *Instance) HasRecentDownload(key policy.Key, digest string, generation uint64, since time.Time, minimum uint64) bool {
	i.access.RLock()
	defer i.access.RUnlock()
	path := i.publishedTrafficPath(key, digest)
	return path != nil && path.generation == generation && i.traffic.tracker.hasRecentDownload(path, since, minimum)
}

// The caller holds the instance read lock.
func (i *Instance) publishedTrafficPath(key policy.Key, digest string) *trafficPath {
	if i.ctx.Err() != nil {
		return nil
	}
	leaf, ok := i.box.Outbound().Outbound(key.Tag)
	if !ok || !trafficObject(leaf) {
		return nil
	}
	i.traffic.mu.RLock()
	path := i.traffic.paths[leaf]
	i.traffic.mu.RUnlock()
	if path == nil || path.key != key || path.digest != digest {
		return nil
	}
	return path
}

func (t *TrafficTracker) hasRecentDownload(path *trafficPath, since time.Time, minimum uint64) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	window := t.paths[path]
	if window == nil || minimum == 0 || window.lastDownloadAt.IsZero() {
		return false
	}
	now := t.now()
	age := now.Sub(window.lastDownloadAt)
	if age < 0 || age > trafficBucketWidth {
		return false
	}
	step := t.step(now)
	var bytes uint64
	for _, bucket := range window.buckets {
		if bucket.step <= step-trafficBucketCount || bucket.step > step || bucket.bytes[trafficDownload] == 0 {
			continue
		}
		// Exclude the whole bucket if any of its bytes could predate activation.
		start := t.start.Add(time.Duration(bucket.step-1) * trafficBucketWidth)
		if !start.Before(since) {
			bytes += bucket.bytes[trafficDownload]
		}
	}
	return bytes >= minimum
}

func (t *TrafficTracker) now() time.Time {
	if t.clock != nil {
		return t.clock()
	}
	return time.Now()
}

func (t *TrafficTracker) step(now time.Time) int64 {
	return int64(max(now.Sub(t.start), 0)/trafficBucketWidth) + 1
}

func (t *TrafficTracker) expire(step int64) {
	if step == t.prunedStep {
		return
	}
	t.prunedStep = step
	for path, window := range t.paths {
		if window.lastStep <= step-trafficBucketCount {
			delete(t.paths, path)
		}
	}
}

// trafficHooks belongs to one box. The bindings are indexed by object instead
// of tag so a new leaf with the same tag cannot inherit a draining leaf's data.
type trafficHooks struct {
	tracker *TrafficTracker
	mu      sync.RWMutex
	paths   map[adapter.Outbound]*trafficPath
}

var _ adapter.ConnectionTracker = (*trafficHooks)(nil)

// install attaches the tracker after construction and before the box starts.
// The caller binds replacement leaves before publishing them and unbinds old
// leaves after they drain. Existing wrappers carry their original identity.
func (t *TrafficTracker) install(instance *box.Box, candidates []policy.Candidate) *trafficHooks {
	hooks := &trafficHooks{tracker: t, paths: make(map[adapter.Outbound]*trafficPath)}
	for _, candidate := range candidates {
		if outbound, loaded := instance.Outbound().Outbound(candidate.Key.Tag); loaded {
			hooks.bind(outbound, candidate)
		}
	}
	instance.Router().AppendTracker(hooks)
	return hooks
}

func (h *trafficHooks) bind(leaf adapter.Outbound, candidate policy.Candidate) {
	key := candidate.Key
	if !trafficObject(leaf) || key.Tag == "" || key.Digest == "" || key.Tag != leaf.Tag() || key.Tag == UplinkTag {
		return
	}
	if _, group := leaf.(adapter.OutboundGroup); group {
		return
	}
	switch leaf.Type() {
	case C.TypeDirect, C.TypeBlock, C.TypeDNS:
		return
	}
	// The router's chain ends at the leaf; it cannot tell which internal
	// detour actually carried these bytes. Only bind unambiguous leaf paths.
	if detour, present := candidate.Outbound["detour"]; (present && detour != "" && detour != nil) || len(leaf.Dependencies()) != 0 {
		return
	}
	path := &trafficPath{key: key, digest: policy.PathDigest(policy.PathIdentity{Key: key})}
	h.mu.Lock()
	if _, bound := h.paths[leaf]; !bound {
		path.generation = trafficGeneration.Add(1)
		h.paths[leaf] = path
	}
	h.mu.Unlock()
}

func (h *trafficHooks) unbind(leaf adapter.Outbound) {
	if !trafficObject(leaf) {
		return
	}
	h.mu.Lock()
	delete(h.paths, leaf)
	h.mu.Unlock()
}

func trafficObject(outbound adapter.Outbound) bool {
	value := reflect.ValueOf(outbound)
	return value.Kind() == reflect.Pointer && !value.IsNil()
}

func (h *trafficHooks) path(metadata adapter.InboundContext) (*trafficPath, bool) {
	chain := metadata.OutboundChain
	if metadata.Inbound == "" || len(chain) == 0 {
		return nil, false
	}
	leaf := chain[len(chain)-1]
	if !trafficObject(leaf) {
		return nil, false
	}
	h.mu.RLock()
	path, found := h.paths[leaf]
	h.mu.RUnlock()
	return path, found
}

const (
	trafficUpload = iota
	trafficDownload
)

func (h *trafficHooks) RoutedConnection(_ context.Context, conn net.Conn, metadata adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) net.Conn {
	path, found := h.path(metadata)
	if !found {
		return conn
	}
	return bufio.NewCounterConn(conn, []N.CountFunc{h.counter(path, trafficUpload, false)}, []N.CountFunc{h.counter(path, trafficDownload, false)})
}

func (h *trafficHooks) RoutedPacketConnection(_ context.Context, conn N.PacketConn, metadata adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) N.PacketConn {
	path, found := h.path(metadata)
	if !found {
		return conn
	}
	return bufio.NewCounterPacketConn(conn, []N.CountFunc{h.counter(path, trafficUpload, true)}, []N.CountFunc{h.counter(path, trafficDownload, true)})
}

func (h *trafficHooks) counter(path *trafficPath, direction int, packet bool) N.CountFunc {
	tracker := h.tracker
	return func(n int64) { tracker.record(path, direction, n, packet) }
}

func (h *trafficHooks) RoutedFlow(_ context.Context, metadata adapter.InboundContext, _ adapter.Rule, _ adapter.Outbound) tun.FlowTracker {
	path, found := h.path(metadata)
	if !found {
		return nil
	}
	return &trafficFlow{tracker: h.tracker, path: path}
}

type trafficFlow struct {
	tracker *TrafficTracker
	path    *trafficPath
}

func (*trafficFlow) AttachFlow(tun.FlowHandle)     {}
func (*trafficFlow) FlowEstablished()              {}
func (*trafficFlow) CloseFlow(tun.FlowCloseReason) {}

func (t *trafficFlow) CountForward(n int) {
	t.tracker.record(t.path, trafficUpload, int64(n), true)
}

func (t *trafficFlow) CountReverse(n int) {
	t.tracker.record(t.path, trafficDownload, int64(n), true)
}
