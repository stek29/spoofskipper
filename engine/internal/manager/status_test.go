// SPDX-License-Identifier: GPL-3.0-or-later

package manager

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/engine"
	"github.com/stek29/spoofskipper/engine/internal/scheduler"
)

// The loop runs every 100 ms tick; rebuilding the full status each time
// churned megabytes a second. It republishes only on a summary change or
// when the fallback is due, and readers get fresh snapshots on request.
func TestStatusUpdateIsThrottled(t *testing.T) {
	s := &Service{statusRequests: make(chan chan Status)}
	probes := scheduler.New(filepath.Join(t.TempDir(), "measurements.json"), func(string, map[string]any) {})
	t.Cleanup(probes.Close)
	st := &runState{s: s, lifecycle: &Lifecycle{}, probes: probes, tracker: &engine.TrafficTracker{}, providerStatus: &providerTracker{}, lastEvent: "manager_started", lastUpdate: time.Now()}

	st.update()
	first := st.published
	if first.IsZero() {
		t.Fatal("initial status not published")
	}
	for range 50 {
		st.update()
	}
	if st.published != first {
		t.Fatal("status rebuilt without a change")
	}
	st.lastEvent = "refresh_completed"
	st.update()
	if st.published == first || s.status.Load().(Status).LastEvent != "refresh_completed" {
		t.Fatal("summary change not published")
	}
	st.published = time.Now().Add(-statusRefresh)
	before := st.published
	st.update()
	if st.published == before {
		t.Fatal("due fallback not republished")
	}
}

func TestStatusFallsBackWhenLoopIsNotRunning(t *testing.T) {
	s := &Service{statusRequests: make(chan chan Status)}
	s.status.Store(Status{LastEvent: "stored"})
	start := time.Now()
	if status := s.Status().(Status); status.LastEvent != "stored" {
		t.Fatalf("status = %+v", status)
	}
	if time.Since(start) > time.Second {
		t.Fatal("stopped loop delayed the status read")
	}
}
