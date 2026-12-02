// SPDX-License-Identifier: GPL-3.0-or-later

package manager

import (
	"testing"
	"time"
)

func TestFailureScheduleBootstrapBackoff(t *testing.T) {
	base := time.Unix(1000, 0)
	const initial, limit = 2 * time.Second, 10 * time.Second
	var backoff time.Duration
	var waits []time.Duration
	for range 6 {
		var next time.Time
		next, backoff = failureSchedule(base, base, false, backoff, initial, limit)
		waits = append(waits, next.Sub(base))
	}
	want := []time.Duration{2, 4, 8, 10, 10, 10}
	for i, w := range want {
		if waits[i] != w*time.Second {
			t.Fatalf("waits = %v, want %v seconds", waits, want)
		}
	}
	if backoff != limit {
		t.Fatalf("backoff = %v, want it to stay at the cap", backoff)
	}
}

func TestFailureScheduleClampsBackoffToLimit(t *testing.T) {
	base := time.Unix(1000, 0)
	next, backoff := failureSchedule(base, base, false, 0, time.Minute, 5*time.Second)
	if next != base.Add(5*time.Second) || backoff != 5*time.Second {
		t.Fatalf("next=%v backoff=%v, want the initial backoff capped at the limit", next.Sub(base), backoff)
	}
}

func TestFailureScheduleRunningCoreKeepsProviderScheduleWithFloor(t *testing.T) {
	base := time.Unix(1000, 0)
	for _, tc := range []struct {
		name string
		next time.Time
		want time.Duration
	}{
		{"floor", base.Add(time.Second), 5 * time.Second},
		{"past", base.Add(-time.Hour), 5 * time.Second},
		{"later", base.Add(time.Minute), time.Minute},
	} {
		next, backoff := failureSchedule(tc.next, base, true, 3*time.Second, time.Second, time.Minute)
		if next.Sub(base) != tc.want || backoff != 3*time.Second {
			t.Errorf("%s: next=%v backoff=%v, want %v and unchanged backoff", tc.name, next.Sub(base), backoff, tc.want)
		}
	}
}
