// SPDX-License-Identifier: GPL-3.0-or-later

package manager

import (
	"fmt"
	"testing"
	"time"
)

func TestRejectedEgressStillRevokesDashboard(t *testing.T) {
	old := dashboardAddress(t)
	source := func(runtime string) string {
		return fmt.Sprintf(`{schema_version:1,runtime:%s,sing_box(subscriptions)::{outbounds:[{type:'direct',tag:'direct'}]}}`, runtime)
	}
	s, write := startServiceFixture(t, source(fmt.Sprintf(`{dashboard_listen:%q,egress:{mode:'system',dns_server:'127.0.0.1:54'}}`, old)), nil)
	waitService(t, s, func(st Status) bool { return st.Running && !st.Refreshing })
	assertListening(t, old, true)
	write(source(`{egress:{mode:'system',dns_server:'127.0.0.1:53'}}`))
	if err := s.Request("reload"); err != nil {
		t.Fatal(err)
	}
	waitService(t, s, func(st Status) bool { return st.LastEvent == "egress_restart_required" && !st.Refreshing })
	assertListening(t, old, false)
}

func TestServiceRequiresEgressPolicy(t *testing.T) {
	invalid := make(chan struct{}, 1)
	s, _ := startServiceFixture(t, `{schema_version:1,sing_box(subscriptions)::{outbounds:[{type:'direct',tag:'direct'}]}}`, func(event string, _ map[string]any) {
		if event == "config_metadata_invalid" {
			select {
			case invalid <- struct{}{}:
			default:
			}
		}
	})
	select {
	case <-invalid:
	case <-time.After(5 * time.Second):
		t.Fatal("profile without runtime.egress was accepted")
	}
	if s.Status().(Status).Running {
		t.Fatal("service started without runtime.egress")
	}
}
