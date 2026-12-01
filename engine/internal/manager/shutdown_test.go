// SPDX-License-Identifier: GPL-3.0-or-later
package manager

import (
	"github.com/stek29/spoofskipper/engine/internal/settings"
	"testing"
	"time"
)

func TestShutdownTimeoutUsesValidatedMetadata(t *testing.T) {
	s, err := New(Options{ConfigDir: t.TempDir(), StateDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if s.ShutdownTimeout() != seconds(settings.Defaults().ShutdownTimeout) {
		t.Fatal("wrong startup deadline")
	}
	service, write := startServiceFixture(t, `{schema_version:1,runtime:{shutdown_timeout:0.25},sing_box(s)::{outbounds:[{type:'direct',tag:'direct'}]}}`, nil)
	waitService(t, service, func(st Status) bool { return st.Running && !st.Refreshing })
	if service.ShutdownTimeout() != 250*time.Millisecond {
		t.Fatal("valid metadata ignored")
	}
	write(`{schema_version:1,runtime:{shutdown_timeout:1e30},sing_box(s)::{outbounds:[{type:'direct',tag:'direct'}]}}`)
	if err := service.Request("reload"); err != nil {
		t.Fatal(err)
	}
	waitService(t, service, func(st Status) bool { return st.LastEvent == "refresh_failed" && !st.Refreshing })
	if service.ShutdownTimeout() != 250*time.Millisecond {
		t.Fatal("invalid metadata changed deadline")
	}
}
