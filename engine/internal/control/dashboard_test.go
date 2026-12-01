// SPDX-License-Identifier: GPL-3.0-or-later

package control

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

const dashboardFixture = `{
  "running": true, "refreshing": false, "render_stuck": false,
  "core_version": "1.14.6", "last_event": "refresh_completed",
  "last_update": "2026-12-01T12:05:00+03:00",
  "measurements": {
    "enabled": true, "uplink_down": false, "inflight": 0, "throughput_deferrals": 3,
    "selectors": [{"tag": "primary", "selected": "Example A", "managed": true, "reason": "keep_current"}],
    "candidates": [
      {"tag": "Example A", "provider": "Provider one", "health": "healthy", "score": 12.345,
       "latency_ms": 42.12, "throughput_at": "2026-12-01T09:00:00Z",
       "last": {"gate": "2026-12-01T09:04:00Z", "throttle": "2026-12-01T09:03:00Z", "throughput": "2026-12-01T09:00:00Z"},
       "outcomes": {"gate": "passed", "throttle": "passed", "throughput": "passed"},
       "passive_reason": "recent_download", "throughput_deferrals": 1,
       "throughput_deferred_until": "2026-12-01T10:00:00Z"},
      {"tag": "Example B", "provider": "Provider two", "health": "unknown", "last": {}, "outcomes": {}},
      {"tag": "Example C", "provider": "Provider two", "health": "failed", "score": 0, "latency_ms": 0,
       "last": {"gate": "2026-12-01T09:04:00Z"}, "outcomes": {"gate": "timeout"}}
    ]
  },
  "passive_traffic": [{"key": {"Tag": "Example A", "Digest": "definition-123"},
    "path_digest": "path-456", "window": 60000000000,
    "upload_bytes": 9007199254740993, "download_bytes": 20971520,
    "upload_packets": 0, "download_packets": 12,
    "last_traffic_at": "2026-12-01T09:04:58Z", "last_download_at": "2026-12-01T09:04:57Z"}]
}`

func renderDashboardFixture(t *testing.T, data string) string {
	t.Helper()
	server := &Server{snapshot: func() any { return json.RawMessage(data) }}
	response := httptest.NewRecorder()
	server.serveDashboard(response, httptest.NewRequest("GET", "/", nil))
	if response.Code != 200 {
		t.Fatalf("dashboard returned %d: %s", response.Code, response.Body.String())
	}
	return response.Body.String()
}

func TestDashboardTables(t *testing.T) {
	page := renderDashboardFixture(t, dashboardFixture)
	for _, want := range []string{
		`<table class="kv"`, `scope="col">Selected outbound`, `scope="col">Score`,
		`scope="col">Last download`, `class="current"`, `>selected</strong>`,
		`Candidates (3)`, `Provider one`, `Provider two`, `keep_current`,
		`12.35`, `42.1`, `>0.00</td>`, `>0.0</td>`, `>9007199254740993<`,
		`2026-12-01 09:05:00 UTC`, `2026-12-01 10:00:00 UTC`,
		`recent_download`, `Deferrals: 1`, `gate: timeout`, `gate: -`,
		`definition-123`, `path-456`, `1m0s`, `20971520`, `12 packets`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("missing rendered status %q", want)
		}
	}
	if strings.Contains(page, "<script") || strings.Contains(page, "<no value>") {
		t.Fatal("dashboard contains scripts or missing template values")
	}
}

func TestDashboardEmptyStatus(t *testing.T) {
	for _, data := range []string{
		`{}`, `null`, `{"running":false}`, `{"measurements":null}`,
		`{"measurements":{"candidates":[],"selectors":[]}}`,
		`{"last_update":"0001-01-01T00:00:00Z"}`,
	} {
		t.Run(data, func(t *testing.T) {
			page := renderDashboardFixture(t, data)
			if strings.Contains(page, "<no value>") || strings.Contains(page, "0001-01-01") {
				t.Fatal("missing data leaked template placeholders")
			}
			if data == `{}` || data == `null` {
				if !strings.Contains(page, "Waiting for status.") {
					t.Fatal("missing initial status message")
				}
			} else if !strings.Contains(page, "No candidates reported.") {
				t.Fatal("missing empty candidates message")
			}
		})
	}
}

func TestDashboardEscapesTableDetails(t *testing.T) {
	const hostile = `<img src=x onerror=alert(1)>`
	data := strings.NewReplacer("keep_current", hostile, "recent_download", hostile,
		"definition-123", hostile, "passed", hostile).Replace(dashboardFixture)
	page := renderDashboardFixture(t, data)
	if strings.Contains(page, hostile) || strings.Count(page, "&lt;img") != 6 {
		t.Fatal("table status fields were not escaped")
	}
}
