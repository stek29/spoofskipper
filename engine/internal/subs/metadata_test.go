// SPDX-License-Identifier: GPL-3.0-or-later

package subs

import (
	"encoding/base64"
	"encoding/json"
	"math"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func TestMetadataFieldsAndBounds(t *testing.T) {
	for _, tc := range []struct {
		name, header                                     string
		upload, download, total, used, remaining, expiry *uint64
		exceeded                                         *bool
	}{
		{name: "missing"},
		{name: "unlimited with zero usage", header: "upload=0; download=0; total=0; expire=0", upload: u64(0), download: u64(0), total: u64(0), used: u64(0), expiry: u64(0), exceeded: boolean(false)},
		{name: "unlimited with usage", header: "upload=5; download=7; total=0", upload: u64(5), download: u64(7), total: u64(0), used: u64(12), exceeded: boolean(false)},
		{name: "unlimited with unknown usage", header: "total=0", total: u64(0), exceeded: boolean(false)},
		{name: "unknown total with usage", header: "upload=5; download=7", upload: u64(5), download: u64(7), used: u64(12)},
		{name: "partial", header: "download=5; expire=1900000000", download: u64(5), expiry: u64(1900000000)},
		{name: "exceeded", header: "upload=5; download=7; total=10", upload: u64(5), download: u64(7), total: u64(10), used: u64(12), remaining: u64(0), exceeded: boolean(true)},
		{name: "sum overflow", header: "upload=18446744073709551615; download=1; total=10", upload: u64(math.MaxUint64), download: u64(1), total: u64(10)},
		{name: "invalid independent", header: "upload=-1;download=1.5;total=18446744073709551616;expire=253402300800"},
		{name: "duplicate", header: "upload=5;upload=5;download=2;total=8", download: u64(2), total: u64(8)},
		{name: "malformed duplicate", header: "upload=5;upload;download=2", download: u64(2)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{}
			if tc.header != "" {
				h.Set("subscription-userinfo", tc.header)
			}
			got := parseMetadata(h, "", nil)
			want := Metadata{UploadBytes: tc.upload, DownloadBytes: tc.download, TotalBytes: tc.total, UsedBytes: tc.used, RemainingBytes: tc.remaining, ExpireUnix: tc.expiry, QuotaExceeded: tc.exceeded}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("got %#v, want %#v", got, want)
			}
		})
	}
}

func TestSnapshotStatusRecalculatesCachedUnlimitedQuota(t *testing.T) {
	var snapshot Snapshot
	if err := json.Unmarshal([]byte(`{"metadata":{
		"upload_bytes":5,"download_bytes":7,"total_bytes":0,
		"used_bytes":12,"remaining_bytes":0,"quota_exceeded":true
	}}`), &snapshot); err != nil {
		t.Fatal(err)
	}

	got := SnapshotStatus(Spec{}, &snapshot)
	want := &Metadata{
		UploadBytes: u64(5), DownloadBytes: u64(7), TotalBytes: u64(0),
		UsedBytes: u64(12), QuotaExceeded: boolean(false),
	}
	if !got.Cached || !reflect.DeepEqual(got.Metadata, want) {
		t.Fatalf("cached quota = %#v; want %#v", got.Metadata, want)
	}
}

func TestMetadataTextAndSecretEcho(t *testing.T) {
	for _, tc := range []struct{ name, value, want string }{
		{"plain", "Plan <script>test</script>", "Plan <script>test</script>"},
		{"base64", "base64:" + base64.StdEncoding.EncodeToString([]byte("Plan one")), "Plan one"},
		{"unpadded", "base64:" + base64.RawStdEncoding.EncodeToString([]byte("Plan one")), "Plan one"},
		{"not recursively decoded", "base64:" + base64.StdEncoding.EncodeToString([]byte("base64:UGxhbg==")), "base64:UGxhbg=="},
		{"invalid", "base64:not base64!", ""},
		{"utf8", "base64:/w==", ""},
		{"control", "base64:YQBi", ""},
		{"oversize", strings.Repeat("a", 257), ""},
		{"header secret", "base64:" + base64.StdEncoding.EncodeToString([]byte("message private-hwid")), ""},
		{"query secret", "private-token", ""},
		{"path secret", "private-path", ""},
		{"url", "https://provider.invalid/account/token", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{}
			h.Set("profile-title", tc.value)
			got := parseMetadata(h, "https://provider.invalid/private-path?token=private-token", map[string]string{"x-hwid": "private-hwid"})
			if got.ProfileTitle != tc.want {
				t.Fatalf("title=%q, want %q", got.ProfileTitle, tc.want)
			}
		})
	}
	h := http.Header{}
	h.Add("profile-title", "one")
	h.Add("profile-title", "two")
	h.Set("announce", strings.Repeat("a", 201))
	h.Add("subscription-userinfo", "upload=1")
	h.Add("subscription-userinfo", "upload=2")
	got := parseMetadata(h, "", nil)
	if got.ProfileTitle != "" || got.Announcement != "" || got.UploadBytes != nil {
		t.Fatal("ambiguous/oversized fields accepted")
	}
	h = http.Header{}
	h.Set("announce", "base64:"+base64.StdEncoding.EncodeToString([]byte("<b>notice</b>")))
	h.Set("profile-update-interval", "2")
	got = parseMetadata(h, "", nil)
	if got.Announcement != "<b>notice</b>" || got.ProfileRefreshSeconds != 7200 {
		t.Fatal(got)
	}
	raw, _ := json.Marshal(got)
	if strings.Contains(string(raw), "<b>") {
		t.Fatal("unsafe JSON HTML escaping")
	}
}

func TestProviderMetadataSnapshotAndFailedRefresh(t *testing.T) {
	f := newFixture(t, "a")
	f.served.set("a", body(trojan, "Subscription-Userinfo", "upload=1;download=2;total=10", "profile-title", "plan"))
	p := f.providers()
	pending, err := p.Refresh(t.Context(), nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = p.Commit(pending); err != nil {
		t.Fatal(err)
	}
	original := p.Snapshots["a"]
	reloaded := f.providers()
	if !reflect.DeepEqual(reloaded.Snapshots["a"].Metadata, original.Metadata) {
		t.Fatal("metadata not persisted")
	}
	f.served.set("a", nil)
	failed, err := reloaded.Refresh(t.Context(), nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if failed["a"] != reloaded.Snapshots["a"] || !reflect.DeepEqual(failed["a"].Metadata, original.Metadata) {
		t.Fatal("last good metadata discarded")
	}
	f.served.set("a", body(trojan, "Subscription-Userinfo", "upload=NaN", "profile-title", "base64:!"))
	valid, err := reloaded.Refresh(t.Context(), nil, true, nil)
	if err != nil || valid["a"] == failed["a"] || valid["a"].Metadata.UploadBytes != nil {
		t.Fatal("optional metadata rejected valid subscription")
	}
}

func TestProviderRejectsInvalidFinalTransform(t *testing.T) {
	f := newFixture(t, "a")
	f.served.set("a", body(trojan))
	f.specs["outbound_settings"] = map[string]any{"global": map[string]any{"connect_timeout": "invalid-duration"}}
	p := f.providers()
	pending, err := p.Refresh(t.Context(), nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 0 {
		t.Fatal("invalid transformed output became snapshot")
	}
}

func u64(n uint64) *uint64 { return &n }
func boolean(b bool) *bool { return &b }

func TestMetadataConventionalRequestFieldsAndCredentialEchoes(t *testing.T) {
	for _, tc := range []struct {
		name, requestURL, title, announcement string
		headers                               map[string]string
		wantTitle, wantAnnouncement           string
	}{
		{name: "conventional route and format", requestURL: "https://provider.invalid/api/v1/sub?format=1", title: "My subscription", announcement: "Maintenance on December 1", wantTitle: "My subscription", wantAnnouncement: "Maintenance on December 1"},
		{name: "case-insensitive route", requestURL: "https://provider.invalid/API/V2/SUBSCRIPTION?format=1", title: "My SUBSCRIPTION", announcement: "Maintenance V2", wantTitle: "My SUBSCRIPTION", wantAnnouncement: "Maintenance V2"},
		{name: "routine user agent", requestURL: "https://provider.invalid/sub", headers: map[string]string{"User-Agent": "Happ"}, title: "Happ subscription", wantTitle: "Happ subscription"},
		{name: "routine accept headers", requestURL: "https://provider.invalid/sub", headers: map[string]string{"Accept": "text/plain", "Accept-Encoding": "gzip", "Accept-Language": "en"}, title: "Open subscription", announcement: "text/plain via gzip", wantTitle: "Open subscription", wantAnnouncement: "text/plain via gzip"},
		{name: "private path", requestURL: "https://provider.invalid/private-path", title: "private-path", announcement: "private-path"},
		{name: "unknown short path", requestURL: "https://provider.invalid/sub/x", title: "x", announcement: "x"},
		{name: "short query token", requestURL: "https://provider.invalid/sub?format=json&token=1", title: "Plan 1", announcement: "Maintenance on December 1"},
		{name: "unknown query", requestURL: "https://provider.invalid/sub?unknown=x", title: "x", announcement: "x"},
		{name: "short hwid", requestURL: "https://provider.invalid/sub?format=1", headers: map[string]string{"x-hwid": "1"}, title: "Plan 1", announcement: "Maintenance on December 1"},
		{name: "short authorization", requestURL: "https://provider.invalid/sub", headers: map[string]string{"Authorization": "Bearer x"}, title: "x", announcement: "x"},
		{name: "custom identity header", requestURL: "https://provider.invalid/sub", headers: map[string]string{"X-Client": "Happ"}, title: "Happ subscription", announcement: "Happ news"},
		{name: "userinfo remains sensitive", requestURL: "https://sub:1@provider.invalid/api/v1/sub?format=1", title: "My subscription", announcement: "Maintenance on December 1"},
		{name: "full URL remains sensitive", requestURL: "https://provider.invalid/sub?format=1", title: "https://provider.invalid/sub?format=1", announcement: "https://provider.invalid/sub?format=1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Exercise decoding before filtering, then the saved-metadata projection.
			headers := http.Header{}
			headers.Set("profile-title", "base64:"+base64.StdEncoding.EncodeToString([]byte(tc.title)))
			headers.Set("announce", "base64:"+base64.StdEncoding.EncodeToString([]byte(tc.announcement)))
			metadata := parseMetadata(headers, tc.requestURL, tc.headers)
			for _, got := range []Metadata{metadata, metadata.Safe(tc.requestURL, tc.headers)} {
				if got.ProfileTitle != tc.wantTitle || got.Announcement != tc.wantAnnouncement {
					t.Fatalf("title=%q announcement=%q; want title=%q announcement=%q", got.ProfileTitle, got.Announcement, tc.wantTitle, tc.wantAnnouncement)
				}
			}
		})
	}
}
