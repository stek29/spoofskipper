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
	// Closed TCP connections and TUN flows that carried upload but no download
	// count as failures. Nothing here changes health by itself.
	PassiveAttempts uint64 `json:"passive_attempts,omitempty"`
	PassiveFailures uint64 `json:"passive_failures,omitempty"`
}

// TrafficSeen is the lifetime history of one configured outbound. It outlives
// the windows, the path cap and core recreation, but not the process.
type TrafficSeen struct {
	Key            policy.Key `json:"key"`
	LastTrafficAt  time.Time  `json:"last_traffic_at,omitzero"`
	LastDownloadAt time.Time  `json:"last_download_at,omitzero"`
	UploadBytes    uint64     `json:"upload_bytes"`
	DownloadBytes  uint64     `json:"download_bytes"`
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
	conns   [2]uint64 // attempts, failures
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
	seen       map[policy.Key]*TrafficSeen
}

// retain drops history of keys that left the configuration.
func (t *TrafficTracker) retain(keys map[policy.Key]struct{}) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for key := range t.seen {
		if _, ok := keys[key]; !ok {
			delete(t.seen, key)
		}
	}
}

func (t *TrafficTracker) track(key policy.Key) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.seen == nil {
		t.seen = make(map[policy.Key]*TrafficSeen)
	}
	if t.seen[key] == nil {
		t.seen[key] = &TrafficSeen{Key: key}
	}
}

func (t *TrafficTracker) forget(key policy.Key) {
	t.mu.Lock()
	delete(t.seen, key)
	t.mu.Unlock()
}

// Seen returns the history of outbounds that have carried traffic.
func (t *TrafficTracker) Seen() []TrafficSeen {
	t.mu.Lock()
	out := make([]TrafficSeen, 0, len(t.seen))
	for _, seen := range t.seen {
		if !seen.LastTrafficAt.IsZero() {
			out = append(out, *seen)
		}
	}
	t.mu.Unlock()
	slices.SortFunc(out, func(a, b TrafficSeen) int {
		return cmp.Or(cmp.Compare(a.Key.Tag, b.Key.Tag), cmp.Compare(a.Key.Digest, b.Key.Digest))
	})
	return out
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
				sample.PassiveAttempts += bucket.conns[0]
				sample.PassiveFailures += bucket.conns[1]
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
	}
	if seen := t.seen[path.key]; seen != nil {
		seen.LastTrafficAt = now
		if direction == trafficDownload {
			seen.LastDownloadAt = now
			seen.DownloadBytes += uint64(n)
		} else {
			seen.UploadBytes += uint64(n)
		}
	}
	step := t.step(now)
	window, bucket := t.bucket(path, now, step)
	if window == nil {
		return
	}
	bucket.bytes[direction] += uint64(n)
	if packet {
		bucket.packets[direction]++
	}
	window.lastAt = now
	if direction == trafficDownload {
		window.lastDownloadAt = now
	}
}

// bucket returns the current bucket of the path's window, or nil when the path
// limit is reached. The caller holds t.mu and has initialized t.paths.
func (t *TrafficTracker) bucket(path *trafficPath, now time.Time, step int64) (*trafficWindow, *trafficBucket) {
	if t.paths == nil {
		t.start = now
		t.paths = make(map[*trafficPath]*trafficWindow)
	}
	window := t.paths[path]
	if window == nil {
		if len(t.paths) == trafficPathLimit {
			t.expire(step)
			if len(t.paths) == trafficPathLimit {
				return nil, nil
			}
		}
		window = new(trafficWindow)
		t.paths[path] = window
	}
	bucket := &window.buckets[step%trafficBucketCount]
	if bucket.step != step {
		*bucket = trafficBucket{step: step}
	}
	window.lastStep = step
	return window, bucket
}

// recordClose counts a finished connection. Connections that moved nothing in
// either direction are idle probes of the client, not evidence.
func (t *TrafficTracker) recordClose(path *trafficPath, up, down uint64) {
	if up == 0 && down == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	if t.paths == nil {
		t.start = now
	}
	_, bucket := t.bucket(path, now, t.step(now))
	if bucket == nil {
		return
	}
	bucket.conns[0]++
	if down == 0 {
		bucket.conns[1]++
	}
}

// PassiveFailures reports the window's closed connections and how many carried
// upload without any download, plus the window's download bytes. It requires
// the published binding that supplied the generation.
func (i *Instance) PassiveFailures(key policy.Key, digest string, generation uint64) (attempts, failures, download uint64) {
	i.access.RLock()
	defer i.access.RUnlock()
	path := i.publishedTrafficPath(key, digest)
	if path == nil || path.generation != generation {
		return 0, 0, 0
	}
	t := i.traffic.tracker
	t.mu.Lock()
	defer t.mu.Unlock()
	window := t.paths[path]
	if window == nil {
		return 0, 0, 0
	}
	step := t.step(t.now())
	for _, bucket := range window.buckets {
		if bucket.step > step-trafficBucketCount && bucket.step <= step {
			attempts += bucket.conns[0]
			failures += bucket.conns[1]
			download += bucket.bytes[trafficDownload]
		}
	}
	return attempts, failures, download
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
	keys := make(map[policy.Key]struct{}, len(candidates))
	for _, candidate := range candidates {
		keys[candidate.Key] = struct{}{}
	}
	t.retain(keys)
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
	h.tracker.track(key)
}

func (h *trafficHooks) unbind(leaf adapter.Outbound) {
	if !trafficObject(leaf) {
		return
	}
	h.mu.Lock()
	removed := h.paths[leaf]
	delete(h.paths, leaf)
	shared := false
	if removed != nil {
		for _, path := range h.paths {
			shared = shared || path.key == removed.key
		}
	}
	h.mu.Unlock()
	if removed != nil && !shared {
		h.tracker.forget(removed.key)
	}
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
	closing := &closeCounter{tracker: h.tracker, path: path}
	up, down := h.counter(path, trafficUpload, false), h.counter(path, trafficDownload, false)
	counted := bufio.NewCounterConn(conn,
		[]N.CountFunc{func(n int64) { closing.up.Add(uint64(n)); up(n) }},
		[]N.CountFunc{func(n int64) { closing.down.Add(uint64(n)); down(n) }})
	closing.CounterConn = counted
	return closing
}

// closeCounter reports how a TCP connection ended once. It cannot see dial
// failures directly: the router closes such a connection without a download.
type closeCounter struct {
	*bufio.CounterConn
	tracker  *TrafficTracker
	path     *trafficPath
	up, down atomic.Uint64
	once     sync.Once
}

func (c *closeCounter) Close() error {
	c.once.Do(func() { c.tracker.recordClose(c.path, c.up.Load(), c.down.Load()) })
	return c.CounterConn.Close()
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
	tracker  *TrafficTracker
	path     *trafficPath
	up, down atomic.Uint64
	once     sync.Once
}

func (*trafficFlow) AttachFlow(tun.FlowHandle) {}
func (*trafficFlow) FlowEstablished()          {}
func (t *trafficFlow) CloseFlow(tun.FlowCloseReason) {
	t.once.Do(func() { t.tracker.recordClose(t.path, t.up.Load(), t.down.Load()) })
}

func (t *trafficFlow) CountForward(n int) {
	t.up.Add(uint64(max(n, 0)))
	t.tracker.record(t.path, trafficUpload, int64(n), true)
}

func (t *trafficFlow) CountReverse(n int) {
	t.down.Add(uint64(max(n, 0)))
	t.tracker.record(t.path, trafficDownload, int64(n), true)
}
