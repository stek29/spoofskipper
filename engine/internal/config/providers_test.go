// SPDX-License-Identifier: GPL-3.0-or-later

package config

import (
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/stek29/spoofskipper/engine/internal/subs"
)

type fixtureTransport func(*http.Request) (*http.Response, error)

func (f fixtureTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestProviderFetchUsesIsolatedMetadata(t *testing.T) {
	dir := t.TempDir()
	state := t.TempDir()
	writeFixture(t, dir, DefaultEntrypoint, `{
	  schema_version: 1,
	  providers: {
	    subscriptions: [
	      {
	        url: 'https://provider.test/start/url-sentinel',
	        prefix: 'first',
	        tag_template: '{prefix}_{name}',
	        headers: {Host: 'override.test', 'X-HWID': 'hwid-sentinel', Authorization: 'auth-sentinel'},
	      },
	      {url: 'https://provider.test/other', prefix: 'second', tag_template: '{prefix}_{name}'},
	      {
	        url: 'https://provider.test/rejected',
	        prefix: 'third',
	        headers: {'X-HWID': 'reject-sentinel'},
	      },
	      {
	        url: 'https://provider.test/redirect',
	        prefix: 'fourth',
	        headers: {Authorization: 'redirect-sentinel'},
	      },
	    ],
	  },
	  sing_box(s):: {outbounds: s.outbounds},
	}`)
	g := loadFixture(t, dir, "")
	old := &subs.Snapshot{
		Provider: "third", FetchedAt: 1,
		Output: subs.Output{Outbounds: []map[string]any{{"tag": "last-good", "type": "socks"}}},
	}
	if err := subs.WriteSnapshot(state, old); err != nil {
		t.Fatal(err)
	}
	var paths []string
	fetcher := subs.Fetcher{Client: &http.Client{Transport: fixtureTransport(func(req *http.Request) (*http.Response, error) {
		paths = append(paths, req.URL.Path)
		if req.URL.Host != "provider.test" {
			t.Error("cross-origin request reached the transport")
		}
		res := &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("socks5://example.test:1080#node")),
			Request:    req,
		}
		switch req.URL.Path {
		case "/start/url-sentinel", "/same-origin":
			if req.Host != "override.test" || req.Header.Get("X-HWID") != "hwid-sentinel" ||
				req.Header.Get("Authorization") != "auth-sentinel" {
				t.Error("provider headers lost across the same-origin request")
			}
			if req.URL.Path != "/same-origin" {
				res.StatusCode = http.StatusFound
				res.Header.Set("Location", "https://provider.test/same-origin")
			}
		case "/other":
			if req.Host != "provider.test" || req.Header.Get("X-HWID") != "" || req.Header.Get("Authorization") != "" {
				t.Error("provider headers leaked to another provider")
			}
		case "/rejected":
			if req.Header.Get("X-HWID") != "reject-sentinel" {
				t.Error("provider HWID missing")
			}
			res.Header.Set("X-HWID-Limit", "true")
		case "/redirect":
			res.StatusCode = http.StatusFound
			res.Header.Set("Location", "https://other.test/would-leak")
		}
		return res, nil
	})}}
	var failures []string
	p, err := subs.NewProvidersFromConfig(g.Providers, state, g.Settings.RefreshSeconds, fetcher, func(event string, fields map[string]any) {
		if event == "provider_refresh_failed" {
			failures = append(failures, fields["error"].(string))
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	pending, err := p.Refresh(t.Context(), nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 5 || len(pending) != 3 || pending["first"] == nil || pending["second"] == nil ||
		pending["third"] != p.Snapshots["third"] || pending["fourth"] != nil {
		t.Fatal("provider results did not preserve ordered refresh and last good")
	}
	if len(failures) != 2 || failures[0] != subs.ErrHWIDRejected.Error() || failures[1] != subs.ErrFetchFailed.Error() {
		t.Fatalf("unexpected failure classes: %v", failures)
	}
	if err := p.Commit(pending); err != nil {
		t.Fatal(err)
	}
	outputs := make(map[string]subs.Output, len(pending))
	for prefix, snapshot := range pending {
		outputs[prefix] = snapshot.Output
		data, err := os.ReadFile(subs.SnapshotPath(state, prefix))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "-sentinel") {
			t.Fatal("fetch-only value leaked into a snapshot")
		}
	}
	merged, err := subs.Merge(g.Providers.Subscriptions, outputs)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Build(t.Context(), merged, false); err != nil {
		t.Fatal(err)
	}
}

func TestBootstrapVerifiesBeforeSavingFreshSnapshots(t *testing.T) {
	dir := t.TempDir()
	state := t.TempDir()
	writeFixture(t, dir, DefaultEntrypoint, `{
	  schema_version: 1,
	  providers: {subscriptions: [{url: 'https://provider.test/', prefix: 'fixture'}]},
	  sing_box(s):: {},
	}`)
	g := loadFixture(t, dir, "")
	fetcher := subs.Fetcher{Client: &http.Client{Transport: fixtureTransport(func(req *http.Request) (*http.Response, error) {
		writeFixture(t, dir, DefaultEntrypoint, "{}")
		return &http.Response{
			StatusCode: http.StatusOK, Header: make(http.Header), Request: req,
			Body: io.NopCloser(strings.NewReader("socks5://example.test:1080#node")),
		}, nil
	})}}
	p, err := subs.NewProvidersFromConfig(g.Providers, state, g.Settings.RefreshSeconds, fetcher, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := subs.BootstrapWithVerification(t.Context(), p, g.Verify); !errors.Is(err, ErrInputsChanged) {
		t.Fatalf("bootstrap accepted superseded metadata: %v", err)
	}
	if snap, err := subs.ReadSnapshot(state, "fixture"); err != nil || snap != nil {
		t.Fatalf("discarded bootstrap touched snapshots: %v", err)
	}
}
