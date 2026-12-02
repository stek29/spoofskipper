// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/stek29/spoofskipper/engine/internal/policy"
)

type testTrafficLeaf struct {
	adapter.Outbound
	tag  string
	kind string
}

func (l *testTrafficLeaf) Tag() string          { return l.tag }
func (l *testTrafficLeaf) Type() string         { return l.kind }
func (*testTrafficLeaf) Dependencies() []string { return nil }

type testTrafficStream struct {
	net.Conn
	read  *bytes.Reader
	write bytes.Buffer
}

func (c *testTrafficStream) Read(p []byte) (int, error)  { return c.read.Read(p) }
func (c *testTrafficStream) Write(p []byte) (int, error) { return c.write.Write(p) }
func (c *testTrafficStream) Close() error                { return nil }

type testTrafficPacket struct {
	N.PacketConn
	read  []byte
	write []byte
}

func (c *testTrafficPacket) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	_, err := buffer.Write(c.read)
	return M.Socksaddr{}, err
}

func (c *testTrafficPacket) WritePacket(buffer *buf.Buffer, _ M.Socksaddr) error {
	c.write = append(c.write, buffer.Bytes()...)
	buffer.Release()
	return nil
}

func TestTrafficTrackersCountDirection(t *testing.T) {
	var tracker TrafficTracker
	hooks := &trafficHooks{tracker: &tracker, paths: make(map[adapter.Outbound]*trafficPath)}
	leaf := &testTrafficLeaf{tag: "leaf", kind: "vless"}
	key := policy.Key{Tag: "leaf", Digest: "definition"}
	hooks.bind(leaf, policy.Candidate{Key: key})
	// The router passes the selected group and the full chain. The bound key
	// comes from the actual final leaf object, even when it is below a group.
	group := &testTrafficLeaf{tag: "group", kind: "selector"}
	metadata := adapter.InboundContext{Inbound: "tun", OutboundChain: []adapter.Outbound{group, leaf}}
	stream := &testTrafficStream{read: bytes.NewReader([]byte("upload"))}
	trackedStream := hooks.RoutedConnection(t.Context(), stream, metadata, nil, group)
	packet := &testTrafficPacket{read: []byte("send")}
	trackedPacket := hooks.RoutedPacketConnection(t.Context(), packet, metadata, nil, group)
	flow := hooks.RoutedFlow(t.Context(), metadata, nil, leaf)
	if flow == nil {
		t.Fatal("resolved routed flow was skipped")
	}
	flow.AttachFlow(nil)
	flow.FlowEstablished()
	if len(tracker.Snapshot()) != 0 {
		t.Fatal("idle streams, packets and flows must not create evidence")
	}
	data := make([]byte, 6)
	if n, err := trackedStream.Read(data); err != nil || n != 6 || string(data) != "upload" {
		t.Fatalf("stream read: %d bytes, %v", n, err)
	}
	if _, err := trackedStream.Write([]byte("download")); err != nil || stream.write.String() != "download" {
		t.Fatal("stream write did not propagate")
	}
	buffer := buf.New()
	if _, err := trackedPacket.ReadPacket(buffer); err != nil || string(buffer.Bytes()) != "send" {
		buffer.Release()
		t.Fatal("packet read did not propagate")
	}
	buffer.Release()
	if err := trackedPacket.WritePacket(buf.As([]byte("reply")), M.Socksaddr{}); err != nil || string(packet.write) != "reply" {
		t.Fatal("packet write did not propagate")
	}
	flow.CountForward(10)
	flow.CountReverse(20)
	flow.CloseFlow(0)
	samples := tracker.Snapshot()
	if len(samples) != 1 {
		t.Fatalf("want one path, got %d", len(samples))
	}
	sample := samples[0]
	if sample.Key != key || sample.PathDigest != policy.PathDigest(policy.PathIdentity{Key: key}) {
		t.Fatal("sample did not match the final leaf definition/path")
	}
	if sample.UploadBytes != 20 || sample.DownloadBytes != 33 || sample.UploadPackets != 2 || sample.DownloadPackets != 2 {
		t.Fatalf("wrong direction or count: %+v", sample)
	}
}

func TestTrafficFreezesIdentityAcrossSameTagReplacement(t *testing.T) {
	var tracker TrafficTracker
	hooks := &trafficHooks{tracker: &tracker, paths: make(map[adapter.Outbound]*trafficPath)}
	original := &testTrafficLeaf{tag: "leaf", kind: "vless"}
	replacement := &testTrafficLeaf{tag: "leaf", kind: "vless"}
	first := policy.Key{Tag: "leaf", Digest: "a"}
	second := policy.Key{Tag: "leaf", Digest: "b"}
	flowFor := func(leaf adapter.Outbound) adapter.InboundContext {
		return adapter.InboundContext{Inbound: "tun", OutboundChain: []adapter.Outbound{leaf}}
	}
	hooks.bind(original, policy.Candidate{Key: first})
	hooks.bind(original, policy.Candidate{Key: second})
	oldFlow := hooks.RoutedFlow(t.Context(), flowFor(original), nil, original)
	if oldFlow == nil {
		t.Fatal("original flow did not bind")
	}
	if flow := hooks.RoutedFlow(t.Context(), flowFor(replacement), nil, replacement); flow != nil {
		t.Fatal("a same-tag but unbound object inherited the old key")
	}
	hooks.bind(replacement, policy.Candidate{Key: second})
	hooks.unbind(original)
	if flow := hooks.RoutedFlow(t.Context(), flowFor(original), nil, original); flow != nil {
		t.Fatal("retired object is still bound")
	}
	newFlow := hooks.RoutedFlow(t.Context(), flowFor(replacement), nil, replacement)
	if newFlow == nil {
		t.Fatal("replacement flow did not bind")
	}
	oldFlow.CountReverse(11)
	newFlow.CountReverse(22)
	samples := tracker.Snapshot()
	if len(samples) != 2 || samples[0].Key != first || samples[0].DownloadBytes != 11 || samples[1].Key != second || samples[1].DownloadBytes != 22 {
		t.Fatalf("same-tag generations mixed traffic: %+v", samples)
	}
	if samples[0].PathDigest == samples[1].PathDigest {
		t.Fatal("different definitions shared a path identity")
	}
}

func TestTrafficSkipsUnresolvedRoutes(t *testing.T) {
	var tracker TrafficTracker
	hooks := &trafficHooks{tracker: &tracker, paths: make(map[adapter.Outbound]*trafficPath)}
	proxy := &testTrafficLeaf{tag: "leaf", kind: "vless"}
	direct := &testTrafficLeaf{tag: UplinkTag, kind: "direct"}
	detoured := &testTrafficLeaf{tag: "via", kind: "trojan"}
	hooks.bind(proxy, policy.Candidate{Key: policy.Key{Tag: proxy.tag, Digest: "proxy"}})
	hooks.bind(direct, policy.Candidate{Key: policy.Key{Tag: direct.tag, Digest: "direct"}})
	hooks.bind(detoured, policy.Candidate{Key: policy.Key{Tag: detoured.tag, Digest: "via"}, Outbound: map[string]any{"detour": "group"}})
	for _, metadata := range []adapter.InboundContext{
		{Inbound: "tun"},
		{OutboundChain: []adapter.Outbound{proxy}},
		{Inbound: "tun", OutboundChain: []adapter.Outbound{direct}},
		{Inbound: "tun", OutboundChain: []adapter.Outbound{detoured}},
	} {
		if flow := hooks.RoutedFlow(t.Context(), metadata, nil, proxy); flow != nil {
			t.Fatal("unresolved, internal, direct, and detoured paths should be skipped")
		}
	}
}

func TestTrafficWindowBoundsAndConcurrentSnapshots(t *testing.T) {
	now := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	tracker := &TrafficTracker{clock: func() time.Time { return now }}
	for i := 0; i <= trafficPathLimit; i++ {
		key := policy.Key{Tag: fmt.Sprint(i), Digest: "definition"}
		tracker.record(&trafficPath{key: key}, trafficUpload, 1, false)
	}
	if got := len(tracker.Snapshot()); got != trafficPathLimit {
		t.Fatalf("traffic path limit: got %d", got)
	}
	now = now.Add(trafficBucketCount * trafficBucketWidth)
	if got := len(tracker.Snapshot()); got != 0 {
		t.Fatalf("expired paths still produce traffic evidence: %d", got)
	}
	path := &trafficPath{key: policy.Key{Tag: "new", Digest: "new"}}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 100 {
				tracker.record(path, trafficDownload, 123, false)
				_ = tracker.Snapshot()
			}
		})
	}
	wg.Wait()
	samples := tracker.Snapshot()
	if len(samples) != 1 || samples[0].DownloadBytes != 4*100*123 {
		t.Fatalf("concurrent counters lost traffic: %+v", samples)
	}
	now = now.Add((trafficBucketCount - 1) * trafficBucketWidth)
	tracker.record(path, trafficDownload, 55, false)
	now = now.Add(trafficBucketWidth)
	samples = tracker.Snapshot()
	if len(samples) != 1 || samples[0].DownloadBytes != 55 {
		t.Fatalf("individual buckets did not age out: %+v", samples)
	}
}

func TestInstallTrafficTrackerBeforeStart(t *testing.T) {
	ctx := RuntimeContext(context.Background(), false)
	options, err := Parse(ctx, []byte(`{"outbounds":[{"type":"http","tag":"fixture","server":"127.0.0.1","server_port":1}]}`))
	if err != nil {
		t.Fatal(err)
	}
	instance, err := newBox(ctx, options, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	var tracker TrafficTracker
	key := policy.Key{Tag: "fixture", Digest: "definition"}
	hooks := tracker.install(instance, []policy.Candidate{{Key: key}})
	leaf, ok := instance.Outbound().Outbound(key.Tag)
	if !ok {
		t.Fatal("fixture outbound missing after box construction")
	}
	if _, bound := hooks.path(adapter.InboundContext{Inbound: "fixture", OutboundChain: []adapter.Outbound{leaf}}); !bound {
		t.Fatal("tracker could not bind a constructed leaf before box start")
	}
}

func TestDownloadEvidenceWindowAndActivation(t *testing.T) {
	now := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	start := now
	tracker := &TrafficTracker{clock: func() time.Time { return now }}
	path := &trafficPath{key: policy.Key{Tag: "one", Digest: "one"}, digest: "path"}
	tracker.record(path, trafficDownload, 200, false)
	now = now.Add(time.Second)
	since := now
	tracker.record(path, trafficDownload, 1, false)
	if tracker.hasRecentDownload(path, since, 1) {
		t.Fatal("bucket spanning activation contributed bytes")
	}
	now = start.Add(trafficBucketWidth)
	tracker.record(path, trafficDownload, 100, false)
	if !tracker.hasRecentDownload(path, since, 100) || tracker.hasRecentDownload(path, since, 101) {
		t.Fatal("wrong post-activation download threshold")
	}
	downloadAt := now
	now = now.Add(trafficBucketWidth)
	tracker.record(path, trafficUpload, 200, false)
	if !tracker.hasRecentDownload(path, since, 100) {
		t.Fatal("exact freshness boundary should qualify")
	}
	now = now.Add(time.Nanosecond)
	if tracker.hasRecentDownload(path, since, 100) || !tracker.Snapshot()[0].LastDownloadAt.Equal(downloadAt) {
		t.Fatal("upload refreshed download evidence")
	}
	now = start.Add(7 * trafficBucketWidth)
	tracker.record(path, trafficDownload, 1, false)
	if tracker.hasRecentDownload(path, since, 100) {
		t.Fatal("fresh trickle renewed expired bulk bytes")
	}
}

func TestDownloadEvidenceUsesCurrentBindingAcrossRestart(t *testing.T) {
	tracker := new(TrafficTracker)
	ctx := WithTrafficTracker(RuntimeContext(t.Context(), false), tracker)
	raw := []byte(`{"outbounds":[{"type":"http","tag":"fixture","server":"127.0.0.1","server_port":1}]}`)
	core := func() *Instance {
		opts, err := Parse(ctx, raw)
		if err != nil {
			t.Fatal(err)
		}
		box, err := newBox(ctx, opts, false)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = box.Close() })
		key := policy.Key{Tag: "fixture", Digest: "definition"}
		hooks := tracker.install(box, []policy.Candidate{{Key: key}})
		return &Instance{ctx: ctx, box: box, traffic: hooks}
	}
	flow := func(i *Instance) *trafficFlow {
		leaf, _ := i.box.Outbound().Outbound("fixture")
		return i.traffic.RoutedFlow(t.Context(), adapter.InboundContext{Inbound: "tun", OutboundChain: []adapter.Outbound{leaf}}, nil, leaf).(*trafficFlow)
	}
	since := time.Now()
	old := core()
	oldFlow := flow(old)
	path := oldFlow.path
	oldFlow.CountReverse(100)
	oldGeneration := old.DownloadGeneration(path.key, path.digest)
	if oldGeneration == 0 || !old.HasRecentDownload(path.key, path.digest, oldGeneration, since, 100) {
		t.Fatal("published leaf's download missing")
	}
	current := core()
	newFlow := flow(current)
	oldFlow.CountReverse(99)
	newFlow.CountReverse(1)
	generation := current.DownloadGeneration(path.key, path.digest)
	if generation == 0 || generation == oldGeneration || current.HasRecentDownload(path.key, path.digest, generation, since, 100) {
		t.Fatal("new binding inherited downloads for identical tag, definition and path")
	}
	newFlow.CountReverse(99)
	if !current.HasRecentDownload(path.key, path.digest, generation, since, 100) || current.HasRecentDownload(path.key, path.digest, oldGeneration, since, 1) ||
		current.HasRecentDownload(path.key, "other path", generation, since, 1) ||
		current.HasRecentDownload(policy.Key{Tag: "fixture", Digest: "other"}, path.digest, generation, since, 1) {
		t.Fatal("published definition/path lookup disagrees with routed traffic")
	}
	if samples := tracker.Snapshot(); len(samples) != 1 || samples[0].DownloadBytes != 299 {
		t.Fatal("status did not aggregate the same immutable identity across instances")
	}
}

func newTestHooks(tracker *TrafficTracker) *trafficHooks {
	return &trafficHooks{tracker: tracker, paths: make(map[adapter.Outbound]*trafficPath)}
}

func trafficContext(leaf adapter.Outbound) adapter.InboundContext {
	return adapter.InboundContext{Inbound: "tun", OutboundChain: []adapter.Outbound{leaf}}
}

func TestTrafficSeenOutlivesWindowsAndReload(t *testing.T) {
	now := time.Unix(1000, 0)
	tracker := &TrafficTracker{clock: func() time.Time { return now }}
	key := policy.Key{Tag: "leaf", Digest: "a"}
	other := policy.Key{Tag: "gone", Digest: "b"}
	leaf := &testTrafficLeaf{tag: "leaf", kind: "vless"}
	gone := &testTrafficLeaf{tag: "gone", kind: "vless"}
	hooks := newTestHooks(tracker)
	hooks.bind(leaf, policy.Candidate{Key: key})
	hooks.bind(gone, policy.Candidate{Key: other})
	if len(tracker.Seen()) != 0 {
		t.Fatal("an unused outbound was reported as seen")
	}
	flow := hooks.RoutedFlow(t.Context(), trafficContext(leaf), nil, leaf)
	flow.CountForward(5)
	now = now.Add(time.Second)
	flow.CountReverse(7)
	now = now.Add(time.Hour)
	if len(tracker.Snapshot()) != 0 {
		t.Fatal("the window should have expired")
	}
	seen := tracker.Seen()
	if len(seen) != 1 || seen[0].Key != key || seen[0].UploadBytes != 5 || seen[0].DownloadBytes != 7 ||
		!seen[0].LastDownloadAt.Equal(time.Unix(1001, 0)) || !seen[0].LastTrafficAt.Equal(time.Unix(1001, 0)) {
		t.Fatalf("history lost after the window expired: %+v", seen)
	}
	// A new core shares the tracker and keeps history of the same definition,
	// but a definition that left the configuration is pruned.
	tracker.retain(map[policy.Key]struct{}{key: {}})
	hooks = newTestHooks(tracker)
	hooks.bind(leaf, policy.Candidate{Key: key})
	if seen := tracker.Seen(); len(seen) != 1 || seen[0].DownloadBytes != 7 {
		t.Fatalf("history lost across core recreation: %+v", seen)
	}
	tracker.retain(nil)
	if len(tracker.Seen()) != 0 {
		t.Fatal("removed definition kept its history")
	}
	// Traffic of a draining object cannot resurrect pruned history.
	oldFlow := hooks.RoutedFlow(t.Context(), trafficContext(leaf), nil, leaf)
	oldFlow.CountReverse(1)
	if len(tracker.Seen()) != 0 {
		t.Fatal("pruned history was recreated by late traffic")
	}
}

func TestTrafficSeenForgottenOnUnbindUnlessShared(t *testing.T) {
	tracker := &TrafficTracker{}
	key := policy.Key{Tag: "leaf", Digest: "a"}
	first, second := &testTrafficLeaf{tag: "leaf", kind: "vless"}, &testTrafficLeaf{tag: "leaf", kind: "vless"}
	hooks := newTestHooks(tracker)
	hooks.bind(first, policy.Candidate{Key: key})
	hooks.bind(second, policy.Candidate{Key: key})
	hooks.RoutedFlow(t.Context(), trafficContext(first), nil, first).CountReverse(3)
	hooks.unbind(first)
	if len(tracker.Seen()) != 1 {
		t.Fatal("history dropped while the definition is still bound")
	}
	hooks.unbind(second)
	if len(tracker.Seen()) != 0 {
		t.Fatal("history kept after the definition was removed")
	}
}

func TestTrafficSeenSurvivesPathCap(t *testing.T) {
	tracker := &TrafficTracker{}
	hooks := newTestHooks(tracker)
	for i := range trafficPathLimit + 5 {
		leaf := &testTrafficLeaf{tag: fmt.Sprint("leaf", i), kind: "vless"}
		hooks.bind(leaf, policy.Candidate{Key: policy.Key{Tag: leaf.tag, Digest: "d"}})
		hooks.RoutedFlow(t.Context(), trafficContext(leaf), nil, leaf).CountReverse(1)
	}
	if len(tracker.Snapshot()) != trafficPathLimit || len(tracker.Seen()) != trafficPathLimit+5 {
		t.Fatal("history must not share the path cap")
	}
}

func TestPassiveCloseCountsFailuresOnly(t *testing.T) {
	now := time.Unix(1000, 0)
	tracker := &TrafficTracker{clock: func() time.Time { return now }}
	key := policy.Key{Tag: "leaf", Digest: "a"}
	leaf := &testTrafficLeaf{tag: "leaf", kind: "vless"}
	hooks := newTestHooks(tracker)
	hooks.bind(leaf, policy.Candidate{Key: key})
	closeFlow := func(up, down int) {
		flow := hooks.RoutedFlow(t.Context(), trafficContext(leaf), nil, leaf)
		flow.CountForward(up)
		flow.CountReverse(down)
		flow.CloseFlow(0)
		flow.CloseFlow(0) // closing twice must not count twice
	}
	closeFlow(0, 0)   // idle: not evidence
	closeFlow(100, 0) // uploaded, nothing came back
	closeFlow(100, 50)
	stream := &testTrafficStream{read: bytes.NewReader([]byte("x"))}
	tracked := hooks.RoutedConnection(t.Context(), stream, trafficContext(leaf), nil, leaf)
	_, _ = tracked.Read(make([]byte, 1)) // client upload only
	_ = tracked.Close()
	_ = tracked.Close()
	sample := tracker.Snapshot()[0]
	if sample.PassiveAttempts != 3 || sample.PassiveFailures != 2 {
		t.Fatalf("attempts/failures = %d/%d, want 3/2", sample.PassiveAttempts, sample.PassiveFailures)
	}
	now = now.Add(2 * trafficBucketWidth * trafficBucketCount)
	if len(tracker.Snapshot()) != 0 {
		t.Fatal("failure counters outlived the window")
	}
}
