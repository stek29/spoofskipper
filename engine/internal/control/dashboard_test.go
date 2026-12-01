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
		`<table class="kv"`, `scope="col">Resolved outbound`, `scope="col">Base score (48h)`,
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
	if strings.Contains(page, hostile) || strings.Count(page, "&lt;img") < 6 {
		t.Fatal("table status fields were not escaped")
	}
}

func TestDashboardProviderStatus(t *testing.T) {
	page := renderDashboardFixture(t, `{
      "running":true,
      "providers":[{
        "prefix":"provider-one", "state":"error", "cached":true, "stale":true,
        "error":"fetch_failed", "last_attempt":"2026-12-01T10:00:00Z",
        "last_success":"2026-12-01T09:00:00Z", "snapshot_fetched_at":"2026-12-01T08:00:00Z",
        "last_activation":"2026-12-01T08:01:00Z", "next_attempt":"2026-12-01T11:00:00Z",
        "outbound_count":12, "metadata":{
          "profile_title":"<img src=x onerror=alert(1)>", "announcement":"<script>message</script>",
          "profile_refresh_seconds":3600, "upload_bytes":0, "download_bytes":2097152,
          "used_bytes":2097152, "total_bytes":1048576, "remaining_bytes":0,
          "quota_exceeded":true, "expire_unix":1796112000
        }
      },{
        "prefix":"", "state":"missing", "outbound_count":null, "metadata":null
      }]
    }`)
	for _, want := range []string{
		`Providers (2)`, `provider-one`, `Unprefixed provider`, `cached`, `stale`, `fetch_failed`,
		`2026-12-01 10:00:00 UTC`, `2026-12-01 09:00:00 UTC`, `2026-12-01 08:00:00 UTC`,
		`Activated: 2026-12-01 08:01:00 UTC`, `2026-12-01 11:00:00 UTC`,
		`2.00 MiB`, `1.00 MiB`, `0 B`, `Quota exceeded`, `Advertised interval: 3600 s`,
		`&lt;img src=x onerror=alert(1)&gt;`, `&lt;script&gt;message&lt;/script&gt;`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("missing provider detail %q", want)
		}
	}
	if strings.Contains(page, "<script>") || strings.Contains(page, "<img ") || strings.Contains(page, "<no value>") {
		t.Fatal("unsafe or missing provider value")
	}
}

func TestDashboardMetadataFormatting(t *testing.T) {
	for _, test := range []struct {
		input any
		want  string
	}{
		{nil, "-"}, {json.Number("0"), "0 B"}, {json.Number("1024"), "1.00 KiB"},
		{json.Number("18446744073709551615"), "16.00 EiB"},
		{json.Number("-1"), "-"}, {json.Number("18446744073709551616"), "-"},
	} {
		if got := dashboardBytes(test.input); got != test.want {
			t.Errorf("bytes(%v) = %q; want %q", test.input, got, test.want)
		}
	}
	for _, value := range []any{nil, json.Number("0"), json.Number("-1"), json.Number("253402300800")} {
		if got := dashboardExpiry(value); got != "-" {
			t.Errorf("invalid expiry %v displayed as %q", value, got)
		}
	}
	if got := dashboardExpiry(json.Number("1")); got != "1970-01-01 00:00:01 UTC" {
		t.Fatalf("valid past expiry was lost: %q", got)
	}
}

func TestDashboardSelectorDetails(t *testing.T) {
	page := renderDashboardFixture(t, `{
 "running":true,
 "providers":[{"prefix":"fixture","configured_refresh_seconds":120,"effective_refresh_seconds":120,"metadata":{"profile_refresh_seconds":0}}],
 "measurements":{"enabled":true,"captured_at":"2026-12-01T10:00:00Z","settings":{"margin":1.15,"providers":{"fixture":{"shortlist_size":2,"rotation_seconds":500}}},
 "selectors":[{"tag":"primary","managed":true,"choice":"native","selected":"name via literal","members":["name via literal","unmeasured"],"unmeasured":["unmeasured"],"reason":"hold","decision_at":"2026-12-01T09:59:00Z","priorities":[["fixture"]],
 "diagnostics":{"hold_remaining_seconds":200,"incumbent_score":0,"required_score":0,"selection_observed_at":"2026-12-01T09:58:20Z","challenge_tag":"challenger"},
 "candidates":[{"tag":"name via literal","provider":"fixture","health":"healthy","healthy_at":"2026-12-01T09:59:59Z","path_available":true,"failures":0,"active_selectors":["primary","other"],"running":"gate","last":{},"outcomes":{},"routine_due":{"gate":"2026-12-01T10:01:00Z"},"requested":[{"selector":"primary","probe":"throughput","due":false,"retry_at":"2026-12-01T10:02:00Z"}],
 "via":[{"from":"name via literal","to":"<img src=x>","kind":"detour","resolved":"upstream"}],
 "policy":{"current":true,"tier":1,"base_weight":1,"weight_override":true,"eligibility":"eligible","score_details":{"scored":true,"value":0,"weight":2,"window_seconds":7200,"median_mbps":0,"median_latency_ms":40,"cap_mbps":150,"rate_factor":0,"latency_factor":1.9,"samples":[{"at":"2026-12-01T09:00:00Z","mbps":0,"latency_ms":40,"in_window":true,"counted":true},{"at":"2026-12-01T07:00:00Z","mbps":20,"latency_ms":50,"in_window":false,"counted":false}]}}}]}],"candidates":[]}}
 `)
	for _, want := range []string{"Immediate choice", "Resolved outbound", "Actual members", "Unmeasured members", "unmeasured", "Tier 1:", "name via literal", "via name via literal: detour &lt;img src=x&gt; (resolved upstream)", "Base weight 1.00; effective 2.00 (selector override)", "Window: 7200 s", "<strong>0.00</strong>", "outside window", "counts", "Active in other", "Running: gate", "Retry: in 2m0s", "gate routine due: in 1m0s", "200 s remaining", "Since 2026-12-01 09:59:00 UTC (1m0s ago)", "Effective polling: 120 s", "Configured override: 120 s", "fixture: shortlist 2; rotation 500 s", "Passive traffic"} {
		if !strings.Contains(page, want) {
			t.Errorf("missing selector detail %q", want)
		}
	}
	if strings.Contains(page, "<img") || strings.Contains(page, "Advertised interval: 0") || strings.Contains(page, "<no value>") {
		t.Fatal("unsafe or unknown value rendered")
	}
}

func TestDashboardAge(t *testing.T) {
	for _, test := range []struct{ value, reference, want string }{
		{"2026-12-01T10:00:00Z", "2026-12-01T10:01:00Z", "1m0s ago"},
		{"2026-12-01T10:02:00Z", "2026-12-01T10:01:00Z", "in 1m0s"},
		{"0001-01-01T00:00:00Z", "2026-12-01T10:01:00Z", "-"},
		{"invalid", "2026-12-01T10:01:00Z", "-"},
	} {
		if got := dashboardAge(test.value, test.reference); got != test.want {
			t.Errorf("age=%s want %s", got, test.want)
		}
	}
}

func TestDashboardDecisionStageScores(t *testing.T) {
	page := renderDashboardFixture(t, `{"running":true,"measurements":{"selectors":[{"tag":"primary","managed":true,"reason":"fresh_challenger_margin","candidates":[{"tag":"challenger","path_available":true,"policy":{"margin_pass":true,"fresh_margin_pass":false,"score_details":{"scored":true,"value":10},"fresh_score_details":{"scored":true,"value":1,"window_seconds":30,"median_mbps":1,"median_latency_ms":50,"rate_factor":0.25,"latency_factor":1.74,"weight":1}}},{"tag":"recovery","path_available":true,"policy":{"score_details":{"scored":false},"recovery_score_details":{"scored":true,"value":9,"median_mbps":40,"median_latency_ms":50,"rate_factor":2.3,"latency_factor":1.7,"weight":1}}}]}]}}`)
	for _, want := range []string{"Ranking margin qualifies: true", "Fresh verification score (30 s): 1.00", "Fresh margin qualifies: false", "Failover / bootstrap ranking (all retained history): 9.00", "Failover / bootstrap ignores margin"} {
		if !strings.Contains(page, want) {
			t.Errorf("missing decision-stage score %q", want)
		}
	}
}
