// SPDX-License-Identifier: GPL-3.0-or-later

package subs

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const secretSuffix = "/s3cret-path?token=SECRETTOKEN"

// refreshFailure runs one provider refresh against the given handler and
// returns the provider_refresh_failed event text.
func refreshFailure(t *testing.T, handler http.HandlerFunc, rawURL func(*fixture) string) string {
	t.Helper()
	f := newFixture(t, "a")
	f.served.set("s3cret-path", handler)
	f.spec(0)["url"] = rawURL(f)
	p := f.providers()
	if pending := f.refresh(p, nil, false); pending["a"] != nil {
		t.Fatal("refresh unexpectedly succeeded")
	}
	for _, event := range f.events {
		if strings.Contains(event, "provider_refresh_failed") {
			for _, private := range []string{"s3cret-path", "SECRETTOKEN", "token="} {
				if strings.Contains(event, private) {
					t.Fatalf("log leaks %q: %s", private, event)
				}
			}
			return event
		}
	}
	t.Fatalf("no provider_refresh_failed event: %v", f.events)
	return ""
}

func TestRefreshFailureLogsCause(t *testing.T) {
	inline := func(f *fixture) string { return f.server.URL + secretSuffix }
	cases := []struct {
		name    string
		handler http.HandlerFunc
		url     func(*fixture) string
		want    string
	}{
		{"status", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "boom", 500) }, inline, `"detail":"http 500"`},
		{"oversize", func(w http.ResponseWriter, _ *http.Request) {
			w.Write([]byte(strings.Repeat("x", MaxBodyBytes+1)))
		}, inline, ErrBodyTooLarge.Error()},
		{"parse", body("no links here"), inline, ErrNoLinks.Error()},
		{"unreachable", nil, func(*fixture) string {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			addr := l.Addr().String()
			l.Close()
			return "http://" + addr + secretSuffix
		}, `connect: `},
		{"dns", nil, func(*fixture) string { return "http://nonexistent.invalid" + secretSuffix }, `dns: `},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if event := refreshFailure(t, c.handler, c.url); !strings.Contains(event, c.want) {
				t.Fatalf("want %q in %s", c.want, event)
			}
		})
	}
}

func TestFetchTimeoutAndTLSClassify(t *testing.T) {
	// A server that never answers headers trips the client's timeout.
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer slow.Close()
	defer close(release)
	client := &http.Client{Transport: &http.Transport{ResponseHeaderTimeout: 50e6}}
	_, _, err := (Fetcher{Client: client}).Fetch(context.Background(), slow.URL+secretSuffix, nil)
	if !errors.Is(err, ErrFetchFailed) || !strings.HasPrefix(ErrorDetail(err), "timeout: ") {
		t.Fatalf("timeout: %v / %q", err, ErrorDetail(err))
	}

	// Untrusted certificate: default client does not know the test CA.
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer tlsServer.Close()
	_, _, err = (Fetcher{Client: &http.Client{}}).Fetch(context.Background(), tlsServer.URL+secretSuffix, nil)
	detail := ErrorDetail(err)
	if !errors.Is(err, ErrFetchFailed) || !strings.HasPrefix(detail, "tls: ") || strings.Contains(detail, "SECRETTOKEN") {
		t.Fatalf("tls: %v / %q", err, detail)
	}
}

func TestFetchDetailNeverQuotesURL(t *testing.T) {
	_, _, err := (Fetcher{}).Fetch(context.Background(), "http://127.0.0.1:1"+secretSuffix, nil)
	if detail := ErrorDetail(err); detail == "" || strings.Contains(detail, "SECRETTOKEN") || strings.Contains(detail, "s3cret") {
		t.Fatalf("detail %q", detail)
	}
	if _, _, err = (Fetcher{}).Fetch(context.Background(), "http://bad host/%zz"+secretSuffix, nil); ErrorDetail(err) != "invalid request url" {
		t.Fatalf("bad url detail %q", ErrorDetail(err))
	}
}
