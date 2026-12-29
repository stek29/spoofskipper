// SPDX-License-Identifier: GPL-3.0-or-later

package subs

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/subs/transform"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (roundTrip roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return roundTrip(request)
}

func fetchResponse(status int, content string) *http.Response {
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(content))}
}

func TestFetchRedirectsStayOnOrigin(t *testing.T) {
	const start = "https://provider.example.test/token?key=fixture"
	for _, target := range []string{"/ok", "https://provider.example.test/ok", "/loop", "https://cdn.provider.example.test/other", "http://provider.example.test/other", "https://provider.example.test:8443/other", "/stop", "/reject", "/rewrite"} {
		t.Run(target, func(t *testing.T) {
			jar, err := cookiejar.New(nil)
			if err != nil {
				t.Fatal(err)
			}
			origin, _ := url.Parse(start)
			const virtualHost = "virtual.example.test"
			virtualOrigin := &url.URL{Scheme: "https", Host: virtualHost}
			jar.SetCookies(origin, []*http.Cookie{{Name: "session", Value: "fixture"}})
			jar.SetCookies(virtualOrigin, []*http.Cookie{{Name: "session", Value: "fixture"}})
			calls, checks := 0, 0
			checkRedirect := func(next *http.Request, _ []*http.Request) error {
				checks++
				switch next.URL.Path {
				case "/stop":
					return http.ErrUseLastResponse
				case "/reject":
					return errors.New("fixture-private-header")
				case "/rewrite":
					next.URL.Host = "other.example.test"
				}
				return nil
			}
			client := &http.Client{Jar: jar, Timeout: time.Minute, CheckRedirect: checkRedirect,
				Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
					calls++
					if request.URL.Scheme != origin.Scheme || request.URL.Host != origin.Host {
						t.Fatal("transport received a cross-origin redirect")
					}
					if request.Host != virtualHost || request.Header.Get("Host") != "" ||
						request.Header.Get("X-Hwid") != "fixture-device" || request.Header.Get("X-Api-Key") != "fixture-key" ||
						request.Header.Get("Cookie") != "session=fixture" {
						t.Fatal("custom request headers or client cookie jar were not honored")
					}
					if request.URL.Path == "/ok" {
						if request.Referer() != start {
							t.Fatal("expected standard same-origin referrer")
						}
						return fetchResponse(http.StatusOK, "subscription"), nil
					}
					response := fetchResponse(http.StatusFound, "redirect body")
					response.Header.Set("Location", target)
					return response, nil
				})}
			text, _, err := (Fetcher{Client: client}).Fetch(context.Background(), start, map[string]string{
				"host": virtualHost, "x-hwid": "fixture-device", "x-api-key": "fixture-key",
			})
			wantText, wantErr, wantCalls, wantChecks := "", ErrFetchFailed, 1, 0
			switch target {
			case "/ok", "https://provider.example.test/ok":
				wantText, wantErr, wantCalls, wantChecks = "subscription", nil, 2, 1
			case "/loop":
				wantCalls, wantChecks = 10, 9
			case "/stop":
				wantText, wantErr, wantChecks = "redirect body", nil, 1
			case "/reject", "/rewrite":
				wantChecks = 1
			}
			if text != wantText || !errors.Is(err, wantErr) || calls != wantCalls || checks != wantChecks {
				t.Fatalf("body match %t, error match %t, requests %d, redirect checks %d", text == wantText, err == wantErr, calls, checks)
			}
			checks = 0
			if err := client.CheckRedirect(&http.Request{URL: &url.URL{Path: "/stop"}}, nil); err != http.ErrUseLastResponse || checks != 1 {
				t.Fatal("caller redirect policy was modified")
			}
		})
	}
}

func TestCommitRejectsConflictsBeforeAnyWrite(t *testing.T) {
	state := t.TempDir()
	makeSnapshot := func(prefix, tag, server string) *Snapshot {
		return &Snapshot{Provider: prefix, Output: Output{Outbounds: []map[string]any{{"tag": tag, "server": server}}}}
	}
	const collision = "fixture-private-tag"
	old := map[string]*Snapshot{
		"a": makeSnapshot("a", "original", "first.example.test"),
		"b": makeSnapshot("b", collision, "second.example.test"),
	}
	before := map[string]string{}
	for prefix, snapshot := range old {
		if err := WriteSnapshot(state, snapshot); err != nil {
			t.Fatal(err)
		}
		before[prefix] = snapshotFile(t, state, prefix)
	}
	providers := &Providers{StateDir: state, Snapshots: old, Config: Config{Subscriptions: []Spec{{Prefix: "a"}, {Prefix: "b"}}}}
	pending := map[string]*Snapshot{"a": makeSnapshot("a", collision, "first.example.test"), "b": old["b"]}
	if err := providers.Commit(pending); err == nil || err.Error() != "cannot merge pending subscription snapshots" {
		t.Fatal("commit failed to safely reject a conflict with an unchanged provider")
	}
	for prefix, snapshot := range old {
		if providers.Snapshots[prefix] != snapshot || snapshotFile(t, state, prefix) != before[prefix] {
			t.Fatalf("last-good snapshot changed for %s", prefix)
		}
	}
}

func snapshotFile(t *testing.T, state, prefix string) string {
	t.Helper()
	data, err := os.ReadFile(SnapshotPath(state, prefix))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestBootstrapRequiresFreshSnapshots(t *testing.T) {
	for _, mode := range []string{"cached-failure", "canceled-after-success", "all-fresh"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			state := t.TempDir()
			old := &Snapshot{Provider: "b", Output: Output{Outbounds: []map[string]any{{"tag": "cached"}}}}
			if err := WriteSnapshot(state, old); err != nil {
				t.Fatal(err)
			}
			before := snapshotFile(t, state, "b")
			providers := &Providers{StateDir: state, Snapshots: map[string]*Snapshot{"b": old}, now: time.Now,
				Config: Config{Subscriptions: []Spec{
					{Prefix: "a", Raw: map[string]any{"url": "https://example.test/a"}},
					{Prefix: "b", Raw: map[string]any{"url": "https://example.test/b"}},
				}},
				Fetcher: Fetcher{Client: &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
					if request.URL.Path == "/b" && mode == "cached-failure" {
						return fetchResponse(http.StatusBadGateway, "fixture"), nil
					}
					return fetchResponse(http.StatusOK, trojan), nil
				})}},
				Log: func(event string, fields map[string]any) {
					if mode == "canceled-after-success" && event == "provider_refreshed" && fields["provider"] == "b" {
						cancel()
					}
				},
			}
			err := Bootstrap(ctx, providers)
			if mode == "all-fresh" {
				if err != nil || len(providers.Snapshots) != 2 || snapshotFile(t, state, "b") == before {
					t.Fatalf("fresh bootstrap did not replace the cache: %v", err)
				}
				return
			}
			if err == nil || mode == "canceled-after-success" && !errors.Is(err, context.Canceled) {
				t.Fatalf("expected bootstrap to refuse commit: %v", err)
			}
			if _, err := os.Stat(SnapshotPath(state, "a")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("partial bootstrap wrote a snapshot")
			}
			if providers.Snapshots["b"] != old || snapshotFile(t, state, "b") != before {
				t.Fatal("failed bootstrap replaced cached snapshot")
			}
		})
	}
}

func TestRenderCountsWebPagesAndWarningsByProvider(t *testing.T) {
	const body = "ftp://example.test/fixture\nhttps://example.test/help?token=fixture\n" +
		"http://example.test:8080/help\nhttp://user:fixture@example.test:8080#proxy\n" +
		"trojan://fixture@example.test:443?private-parameter=fixture#warning"
	spec := Spec{Prefix: "fixture", Raw: map[string]any{"url": "https://example.test/subscription"}}
	providers := &Providers{
		Fetcher: Fetcher{Client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return fetchResponse(http.StatusOK, body), nil
		})}},
	}
	events := map[string]map[string]any{}
	providers.Log = func(event string, fields map[string]any) { events[event] = fields }
	output, _, _, err := providers.render(context.Background(), spec, nil, nil)
	if err != nil || len(output.Outbounds) != 2 || output.Outbounds[0]["type"] != "http" {
		t.Fatalf("expected only the two valid proxy links: %v", err)
	}
	want := map[string]map[string]any{
		"subscription_unsupported_entries": {"count": 3, "provider": "fixture"},
		"subscription_link_warnings":       {"count": 1, "provider": "fixture"},
	}
	if !reflect.DeepEqual(events, want) {
		t.Fatal("expected only per-provider counts for skipped entries and warnings")
	}
	options, err := transform.ParseOptions(spec.Raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseBody("https://example.test/help", options, nil); err != ErrNoLinks {
		t.Fatalf("help-only subscription: %v", err)
	}
	if _, err := ParseBody(body+"\nhttp://user:fixture@example.test:not-a-port", options, nil); err == nil || strings.Contains(err.Error(), "fixture") {
		t.Fatal("invalid HTTP proxy was skipped or its credentials leaked")
	}
}
