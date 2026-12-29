// SPDX-License-Identifier: GPL-3.0-or-later

package manager

import (
	"context"
	"errors"
	"net"
	"testing"
)

type dialRecorder struct {
	fakeCore
	tags []string
}

func (c *dialRecorder) DialContext(_ context.Context, tag, _, _ string) (net.Conn, error) {
	c.tags = append(c.tags, tag)
	return nil, errors.New("recorded")
}

func pathNames(egress refreshEgress) []string {
	var names []string
	for _, path := range refreshPaths(egress) {
		names = append(names, path.Name)
	}
	return names
}

func TestRefreshPaths(t *testing.T) {
	core := &dialRecorder{}
	cases := []struct {
		egress refreshEgress
		want   []string
	}{
		{refreshEgress{dialer: &net.Dialer{}, paths: []string{"proxy_main"}}, []string{"direct"}}, // bootstrap
		{refreshEgress{core: core, dialer: &net.Dialer{}}, []string{"default"}},
		{refreshEgress{core: core, dialer: &net.Dialer{}, paths: []string{"proxy_main", "proxy_openai", "direct"}}, []string{"proxy_main", "proxy_openai", "direct"}},
	}
	for _, c := range cases {
		if got := pathNames(c.egress); len(got) != len(c.want) || func() bool {
			for i := range got {
				if got[i] != c.want[i] {
					return true
				}
			}
			return false
		}() {
			t.Fatalf("paths %q, want %q", got, c.want)
		}
	}
	// Core paths dial their tag through the core; "direct" never does.
	paths := refreshPaths(refreshEgress{core: core, dialer: &net.Dialer{}, paths: []string{"proxy_main", "direct"}})
	for _, path := range paths {
		_, _ = path.Client.Get("http://127.0.0.1:1/")
	}
	if len(core.tags) != 1 || core.tags[0] != "proxy_main" {
		t.Fatalf("core dials %q", core.tags)
	}
	if _, _ = refreshPaths(refreshEgress{core: core, dialer: &net.Dialer{}})[0].Client.Get("http://127.0.0.1:1/"); core.tags[1] != "" {
		t.Fatal("default path did not dial the core's default outbound")
	}
}
