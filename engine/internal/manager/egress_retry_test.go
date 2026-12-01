// SPDX-License-Identifier: GPL-3.0-or-later

// SPDX-License-Identifier: GPL-3.0-or-later

package manager

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestSystemEgressRetainsProviderAfterActivationFailure(t *testing.T) {
	var calls atomic.Int32
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		fmt.Fprint(w, "vless://00000000-0000-4000-8000-000000000001@127.0.0.1:12345#fixture")
	}))
	defer provider.Close()
	busy, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	failed := make(chan struct{}, 1)
	cfg := fmt.Sprintf(`{
      schema_version:1,
      runtime:{egress:{mode:'system',dns_server:'127.0.0.1:53'},bootstrap_backoff_seconds:0.1,bootstrap_backoff_max_seconds:0.1},
      providers:{subscriptions:[{prefix:'fixture',url:%q}]},
      sing_box(subscriptions):: {
        inbounds:[{type:'mixed',tag:'fixture',listen:'127.0.0.1',listen_port:%d}],
        outbounds:[{type:'direct',tag:'direct'}]+subscriptions.outbounds,
      },
    }`, provider.URL, busy.Addr().(*net.TCPAddr).Port)
	s, _ := startServiceFixture(t, cfg, func(event string, _ map[string]any) {
		if event == "activation_failed" {
			select {
			case failed <- struct{}{}:
			default:
			}
		}
	})
	select {
	case <-failed:
	case <-time.After(5 * time.Second):
		t.Fatal("expected initial bind failure")
	}
	if err := busy.Close(); err != nil {
		t.Fatal(err)
	}
	waitService(t, s, func(st Status) bool { return st.Running && !st.Refreshing })
	if got := calls.Load(); got != 1 {
		t.Fatalf("same-policy startup retry fetched provider %d times, want 1", got)
	}
}
