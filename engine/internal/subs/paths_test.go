// SPDX-License-Identifier: GPL-3.0-or-later

package subs

import (
	"errors"
	"net/http"
	"strings"
	"testing"
)

const pathLink = "vless://00000000-0000-4000-8000-000000000001@127.0.0.1:12345#fixture"

func pathClient(calls map[string]int, name string, respond func() (*http.Response, error)) Path {
	return Path{Name: name, Client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls[name]++
		return respond()
	})}}
}

func countEvents(events []string, needle string) int {
	n := 0
	for _, event := range events {
		if strings.Contains(event, needle) {
			n++
		}
	}
	return n
}

func TestRefreshWalksPathsInOrderEveryTime(t *testing.T) {
	f := newFixture(t, "a", "b")
	p := f.providers()
	calls := map[string]int{}
	p.Fetcher = Fetcher{Paths: []Path{
		pathClient(calls, "hung", func() (*http.Response, error) { return nil, errors.New("handshake timeout") }),
		pathClient(calls, "blocked", func() (*http.Response, error) { return fetchResponse(http.StatusForbidden, ""), nil }),
		pathClient(calls, "page", func() (*http.Response, error) { return fetchResponse(http.StatusOK, "<html>blocked</html>"), nil }),
		pathClient(calls, "direct", func() (*http.Response, error) { return fetchResponse(http.StatusOK, pathLink), nil }),
	}}
	for round := 1; round <= 2; round++ {
		pending := f.refresh(p, nil, true)
		if pending["a"] == nil || pending["b"] == nil {
			t.Fatal("provider not refreshed through the last path")
		}
		// Every provider starts from the first path on every refresh.
		for _, name := range []string{"hung", "blocked", "page", "direct"} {
			if calls[name] != 2*round {
				t.Fatalf("round %d: %s called %d times", round, name, calls[name])
			}
		}
	}
	if countEvents(f.events, "provider_path_failed") != 3*4 || countEvents(f.events, `"event":"provider_refreshed"`) != 4 ||
		countEvents(f.events, "provider_refresh_failed") != 0 {
		t.Fatalf("events: %v", f.events)
	}
	for _, event := range f.events {
		if strings.Contains(event, "provider_refreshed") && !strings.Contains(event, `"via":"direct"`) {
			t.Fatalf("refresh does not name its path: %s", event)
		}
	}
}

func TestHWIDRejectionStopsPathWalk(t *testing.T) {
	f := newFixture(t, "a")
	p := f.providers()
	calls := map[string]int{}
	p.Fetcher = Fetcher{Paths: []Path{
		pathClient(calls, "first", func() (*http.Response, error) {
			response := fetchResponse(http.StatusOK, pathLink)
			response.Header.Set("x-hwid-limit", "true")
			return response, nil
		}),
		pathClient(calls, "second", func() (*http.Response, error) { return fetchResponse(http.StatusOK, pathLink), nil }),
	}}
	if pending := f.refresh(p, nil, true); pending["a"] != nil || calls["second"] != 0 {
		t.Fatal("HWID rejection fell through to the next path")
	}
	if countEvents(f.events, "provider_refresh_failed") != 1 {
		t.Fatalf("events: %v", f.events)
	}
}
