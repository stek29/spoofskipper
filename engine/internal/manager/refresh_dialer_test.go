// SPDX-License-Identifier: GPL-3.0-or-later

package manager

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

type dialRecorder struct {
	fakeCore
	tags []string
}

func (c *dialRecorder) DialContext(_ context.Context, tag, _, _ string) (net.Conn, error) {
	c.tags = append(c.tags, tag)
	return nil, errors.New("recorded")
}

func TestRefreshDialerUsesCoreOnceRunning(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	// Bootstrap: no core, so the system dialer is used (and refuses a
	// closed local port without touching any core).
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	if _, err := refreshDialer(refreshEgress{dialer: &net.Dialer{}, tag: "proxy_main"})(ctx, "tcp", address); err == nil {
		t.Fatal("closed port accepted")
	}
	core := &dialRecorder{}
	for _, tag := range []string{"proxy_main", ""} {
		if _, err := refreshDialer(refreshEgress{core: core, tag: tag, dialer: &net.Dialer{}})(ctx, "tcp", address); err == nil || err.Error() != "recorded" {
			t.Fatalf("core not used: %v", err)
		}
	}
	if len(core.tags) != 2 || core.tags[0] != "proxy_main" || core.tags[1] != "" {
		t.Fatalf("core tags %q", core.tags)
	}
}
