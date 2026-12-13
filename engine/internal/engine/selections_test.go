// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"fmt"
	"maps"
	"testing"

	"github.com/sagernet/sing-box/adapter"
)

func TestSelectionsEqualMatchesSelections(t *testing.T) {
	ctx := RuntimeContext(t.Context(), false)
	cfg := preparedFixture(t, ctx, fmt.Appendf(nil, `{"outbounds":[{"type":"selector","tag":"main","outbounds":["a","b"]},
{"type":"vless","tag":"a","server":"127.0.0.1","server_port":1,"uuid":%q},
{"type":"vless","tag":"b","server":"127.0.0.1","server_port":2,"uuid":%q}]}`, testHotUUID, testHotUUID))
	instance, err := StartPrepared(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	current := instance.Selections()
	if current["main"] != "a" || !instance.SelectionsEqual(current) {
		t.Fatalf("unexpected selections %v", current)
	}
	extra := maps.Clone(current)
	extra["other"] = "a"
	for _, other := range []map[string]string{{}, nil, {"main": "b"}, extra} {
		if instance.SelectionsEqual(other) {
			t.Fatalf("%v compared equal to %v", other, current)
		}
	}
	if allocs := testing.AllocsPerRun(100, func() { instance.SelectionsEqual(current) }); allocs != 0 {
		t.Fatalf("SelectionsEqual allocated %v times", allocs)
	}
	if err := instance.Select("main", "b"); err != nil {
		t.Fatal(err)
	}
	if instance.SelectionsEqual(current) || instance.Selections()["main"] != "b" {
		t.Fatal("a selection change was not observed")
	}
}

func TestHotUpdateRefreshesSelectionGroups(t *testing.T) {
	ctx := RuntimeContext(t.Context(), false)
	instance, err := StartPrepared(ctx, preparedFixture(t, ctx, testHotConfig(testHotServer(t, 'a'))))
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	before := instance.Selections()
	if instance.groups.Load() == nil {
		t.Fatal("groups were not cached")
	}
	prepared, err := instance.PrepareHotUpdate(ctx, preparedFixture(t, ctx, testHotConfig(testHotServer(t, 'b'))), testHotDelta())
	if err != nil {
		t.Fatal(err)
	}
	retired, err := prepared.Publish()
	if err != nil {
		t.Fatal(err)
	}
	defer retired.Close()
	if instance.groups.Load() != nil {
		t.Fatal("publish kept the group cache")
	}
	if !instance.SelectionsEqual(before) || !maps.Equal(instance.Selections(), before) {
		t.Fatal("selections changed across a same-tag replacement")
	}
}

func BenchmarkSelections(b *testing.B) {
	ctx := RuntimeContext(b.Context(), false)
	config := `{"outbounds":[{"type":"selector","tag":"main","outbounds":[`
	leaves := ""
	for i := range 149 {
		if i > 0 {
			config += ","
		}
		config += fmt.Sprintf("%q", fmt.Sprintf("leaf%03d", i))
		leaves += fmt.Sprintf(`,{"type":"vless","tag":"leaf%03d","server":"127.0.0.1","server_port":%d,"uuid":%q}`, i, 1000+i, testHotUUID)
	}
	config += "]}" + leaves + "]}"
	instance, err := StartPrepared(ctx, preparedFixture(b, ctx, []byte(config)))
	if err != nil {
		b.Fatal(err)
	}
	defer instance.Close()
	current := instance.Selections()
	b.Run("uncached", func(b *testing.B) {
		// The listing Selections did before groups were cached.
		b.ReportAllocs()
		for range b.N {
			instance.access.RLock()
			choices := make(map[string]string)
			for _, ob := range instance.box.Outbound().Outbounds() {
				if g, ok := ob.(adapter.OutboundGroup); ok {
					if selected := g.Selected("tcp"); selected != nil {
						choices[g.Tag()] = selected.Tag()
					}
				}
			}
			instance.access.RUnlock()
		}
	})
	b.Run("Selections", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			instance.Selections()
		}
	})
	b.Run("SelectionsEqual", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			instance.SelectionsEqual(current)
		}
	})
}
