// SPDX-License-Identifier: GPL-3.0-or-later

package control

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

const dashboardFixture = `{
  "running": true, "refreshing": false, "render_stuck": false,
  "core_version": "1.14.6", "last_event": "refresh_completed",
  "last_update": "2026-12-01T12:05:00+03:00",
  "measurements": {
    "enabled": true, "uplink_down": false, "inflight": 0, "throughput_deferrals": 3,
    "selectors": [{"tag": "primary", "choice": "Example A", "selected": "Example A", "managed": true, "reason": "keep_current",
    "candidates": [
      {"tag": "Example A", "provider": "Provider one", "health": "healthy", "score": 12.345,
	   "path_available":true, "policy":{"current":true,"tier":1,"eligibility":"eligible","score_details":{"scored":true,"value":12.345,"median_latency_ms":42.12}},
       "latency_ms": 42.12, "throughput_at": "2026-12-01T09:00:00Z",
       "last": {"gate": "2026-12-01T09:04:00Z", "throttle": "2026-12-01T09:03:00Z", "throughput": "2026-12-01T09:00:00Z"},
       "outcomes": {"gate": "passed", "throttle": "passed", "throughput": "passed"},
       "passive_reason": "recent_download", "throughput_deferrals": 1,
       "throughput_deferred_until": "2026-12-01T10:00:00Z"},
      {"tag": "Example B", "provider": "Provider two", "health": "unknown", "last": {}, "outcomes": {}, "policy":{"score_details":{"scored":false}}},
      {"tag": "Example C", "provider": "Provider two", "health": "failed", "score": 0, "latency_ms": 0,
	   "policy":{"score_details":{"scored":true,"value":0,"median_latency_ms":0}},
       "last": {"gate": "2026-12-01T09:04:00Z"}, "outcomes": {"gate": "timeout"}}
    ]}]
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
		`<table class="kv"`, `Immediate choice`, `scope="col">Effective score`,
		`scope="col">Last download`, `class="current"`, `>current</strong>`,
		`Provider one`, `Provider two`, `keep current`,
		`12.35`, `42.1`, `<strong>0.00</strong>`, `<strong>unscored</strong>`, `>9007199254740993<`,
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
	if directory := os.Getenv("DASHBOARD_PREVIEW_DIR"); directory != "" {
		if err := os.WriteFile(filepath.Join(directory, "regular.html"), []byte(page), 0600); err != nil {
			t.Fatal(err)
		}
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
			} else if !strings.Contains(page, "No selectors reported.") {
				t.Fatal("missing empty selectors message")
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

func TestDashboardProviderQuota(t *testing.T) {
	for _, tc := range []struct {
		name, metadata, summary, limit, remaining string
		exceeded                                  bool
	}{
		{"unlimited with usage", `"used_bytes":12,"total_bytes":0,"remaining_bytes":null,"quota_exceeded":false`,
			"12 B / Unlimited", "Unlimited", "Unlimited", false},
		{"unlimited with zero usage", `"used_bytes":0,"total_bytes":0,"remaining_bytes":null,"quota_exceeded":false`,
			"0 B / Unlimited", "Unlimited", "Unlimited", false},
		{"unknown total", `"used_bytes":12,"total_bytes":null,"remaining_bytes":null,"quota_exceeded":null`,
			"12 B / -", `<span title="- bytes">-</span>`, `<span title="- bytes">-</span>`, false},
		{"finite exceeded", `"used_bytes":12,"total_bytes":10,"remaining_bytes":0,"quota_exceeded":true`,
			"12 B / 10 B", `<span title="10 bytes">10 B</span>`, `<span title="0 bytes">0 B</span>`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			page := renderDashboardFixture(t, `{"providers":[{"metadata":{`+tc.metadata+`}}]}`)
			for _, want := range []string{"<td>" + tc.summary, "limit: " + tc.limit, "Remaining: " + tc.remaining} {
				if !strings.Contains(page, want) {
					t.Errorf("missing quota display %q", want)
				}
			}
			if strings.Contains(page, "Quota exceeded") != tc.exceeded {
				t.Errorf("expected quota exceeded badge presence to be %t", tc.exceeded)
			}
		})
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

func dashboardVisibleText(t *testing.T, page string) string {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(page))
	if err != nil {
		t.Fatal(err)
	}
	var text strings.Builder
	var visit func(*html.Node)
	visit = func(node *html.Node) {
		if node.Type == html.TextNode {
			text.WriteString(node.Data)
			text.WriteByte(' ')
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			if node.Data == "details" && child.Data != "summary" {
				continue
			}
			visit(child)
		}
	}
	visit(doc)
	return strings.Join(strings.Fields(text.String()), " ")
}

func TestDashboardDisclosureAndNativeSelectors(t *testing.T) {
	page := renderDashboardFixture(t, `{"running":true,"measurements":{"settings":{"margin":1.15},"selectors":[
	  {"tag":"primary","managed":true,"choice":"leaf","selected":"leaf","reason":"keep_current","priorities":[["provider"]],"candidates":[
	    {"tag":"leaf","provider":"provider","provider_groups":["regional","country"],"probe_group":"regional","health":"healthy","path_available":true,"routine_due":{"gate":"2026-12-01T10:00:00Z"},"via":[{"from":"leaf","kind":"detour","to":"upstream","resolved":"upstream"}],"policy":{"current":true,"score_details":{"scored":true,"value":0,"weight":2}}}]},
	  {"tag":"native-nested","choice":"native-child","selected":"leaf"},
	  {"tag":"native-direct","choice":"direct","selected":"direct"},
	  {"tag":"native-unknown","choice":"unresolved"}
	]},"passive_traffic":[{"key":{"Tag":"passive-only"},"download_bytes":42}]}`)
	visible := dashboardVisibleText(t, page)
	for _, want := range []string{"primary", "keep current", "Tier 1: provider", "Group: country", "Probe group: regional", "healthy", "current", "0.00", "via leaf: detour upstream", "native-nested", "native-child", "Resolved outbound: leaf", "native-direct", "native-unknown", "Resolved outbound: -"} {
		if !strings.Contains(visible, want) {
			t.Errorf("missing default overview %q", want)
		}
	}
	for _, hidden := range []string{"Base weight", "Rate factor", "gate routine due", "Successful scored samples", "Actual members", "passive-only", "Score = weight"} {
		if !strings.Contains(page, hidden) || strings.Contains(visible, hidden) {
			t.Errorf("diagnostic %q must be present only inside a disclosure", hidden)
		}
	}
	for _, removed := range []string{`id="candidates"`, `aria-label="Selectors table"`, `Base score (48h)`, `(resolved upstream)`, `Resolved outbound: direct`, `<details open`} {
		if strings.Contains(page, removed) {
			t.Errorf("redundant or expanded content %q", removed)
		}
	}
	if strings.Count(page, "Shared settings and rules") != 1 || strings.Count(page, "Immediate choice:") != 4 {
		t.Fatal("settings or selector overview duplicated")
	}
}

func TestDashboardMembersCurrentFirst(t *testing.T) {
	var candidates []any
	if err := json.Unmarshal([]byte(`[{"tag":"standby-a"},{"tag":"standby-b"},{"tag":"selected","policy":{"current":true}},{"tag":"standby-c"}]`), &candidates); err != nil {
		t.Fatal(err)
	}
	original := append([]any(nil), candidates...)
	got := dashboardMembers(candidates)
	for i, want := range []string{"selected", "standby-a", "standby-b", "standby-c"} {
		if got[i].(map[string]any)["tag"] != want {
			t.Fatalf("member %d: got %v, want %s", i, got[i], want)
		}
	}
	if !reflect.DeepEqual(candidates, original) {
		t.Fatal("presentation ordering changed snapshot data")
	}
	if dashboardMembers(nil) != nil {
		t.Fatal("missing candidate list should remain empty")
	}
}

func TestDashboardLargePreview(t *testing.T) {
	var fixture map[string]any
	decoder := json.NewDecoder(strings.NewReader(dashboardFixture))
	decoder.UseNumber()
	if err := decoder.Decode(&fixture); err != nil {
		t.Fatal(err)
	}
	measurements := fixture["measurements"].(map[string]any)
	measurements["captured_at"] = "2026-12-01T09:05:00Z"
	templates := measurements["selectors"].([]any)[0].(map[string]any)["candidates"].([]any)
	selectors := make([]any, 0, 6)
	for group := range 5 {
		candidates := make([]any, 0, 30)
		for index := range 30 {
			original := templates[index%len(templates)].(map[string]any)
			candidate := make(map[string]any, len(original))
			for key, value := range original {
				candidate[key] = value
			}
			candidate["tag"] = fmt.Sprintf("Candidate %02d / region %d", index, group+1)
			candidate["via"] = []any{map[string]any{"from": "route", "kind": "selector", "to": "leaf", "resolved": "leaf"}}
			candidate["policy"] = map[string]any{"current": index == 29, "tier": 1, "eligibility": "eligible", "score_details": map[string]any{"scored": index%3 != 1, "value": json.Number(fmt.Sprint(group)), "weight": 1, "window_seconds": 7200}}
			candidates = append(candidates, candidate)
		}
		selectors = append(selectors, map[string]any{"tag": fmt.Sprintf("Selector %d", group+1), "managed": true, "choice": candidates[29].(map[string]any)["tag"], "selected": candidates[29].(map[string]any)["tag"], "reason": "keep_current", "priorities": [][]string{{"Provider one"}, {"Provider two"}}, "candidates": candidates})
	}
	selectors = append(selectors, map[string]any{"tag": "native selector", "choice": "leaf", "selected": "leaf"})
	measurements["selectors"] = selectors
	measurements["settings"] = map[string]any{"margin": 1.15}
	fixture["providers"] = []any{map[string]any{"prefix": "Provider one", "state": "active", "last_success": "2026-12-01T09:00:00Z", "outbound_count": 30, "metadata": map[string]any{"used_bytes": 2097152, "total_bytes": 10485760, "expire_unix": 1796112000}}}
	data, err := json.Marshal(fixture)
	if err != nil {
		t.Fatal(err)
	}
	page := renderDashboardFixture(t, string(data))
	if strings.Count(page, `<details class="candidate-details">`) != 150 || strings.Count(page, `class="current"`) != 5 {
		t.Fatal("large selector fixture lost rows or current markers")
	}
	visible := dashboardVisibleText(t, page)
	if strings.Contains(visible, "Score calculation") || strings.Contains(visible, "Probe history") {
		t.Fatal("large fixture exposes diagnostic content by default")
	}
	// An explicit path writes only this synthetic fixture for local visual review.
	if directory := os.Getenv("DASHBOARD_PREVIEW_DIR"); directory != "" {
		for name, content := range map[string]string{"index.html": page, "style.css": dashboardCSS} {
			if err := os.WriteFile(filepath.Join(directory, name), []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestDashboardLastSeenAndPassiveFailures(t *testing.T) {
	page := renderDashboardFixture(t, `{"running":true,"measurements":{"captured_at":"2026-12-01T10:00:00Z","settings":{"margin":1.15},"selectors":[]},
	"passive_traffic":[{"key":{"Tag":"leaf"},"download_bytes":0,"passive_attempts":9,"passive_failures":6}],
	"traffic_seen":[{"key":{"Tag":"leaf"},"last_traffic_at":"2026-12-01T09:46:00Z","last_download_at":"2026-12-01T09:40:00Z","upload_bytes":1024,"download_bytes":1288490189}]}`)
	for _, want := range []string{"14m0s ago", "20m0s ago", "1.20 GiB / 1.00 KiB", "9 / 6"} {
		if !strings.Contains(dashboardVisibleText(t, page)+page, want) {
			t.Errorf("missing %q", want)
		}
	}
}
