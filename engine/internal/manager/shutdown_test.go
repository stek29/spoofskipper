// SPDX-License-Identifier: GPL-3.0-or-later
package manager

import (
	"github.com/stek29/spoofskipper/engine/internal/settings"
	"testing"
)

func TestShutdownTimeoutUsesFixedDefault(t *testing.T) {
	s, err := New(Options{ConfigDir: t.TempDir(), StateDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if s.ShutdownTimeout() != seconds(settings.Defaults().ShutdownTimeout) {
		t.Fatal("wrong startup deadline")
	}
	service, _ := startServiceFixture(t, `{schema_version:1,runtime:{egress:{mode:'system',dns_server:'192.0.2.53:53'}},sing_box(s)::{outbounds:[{type:'direct',tag:'direct'}]}}`, nil)
	waitService(t, service, func(st Status) bool { return st.Running && !st.Refreshing })
	if service.ShutdownTimeout() != seconds(settings.Defaults().ShutdownTimeout) {
		t.Fatal("fixed shutdown deadline changed")
	}
}
