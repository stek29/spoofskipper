// SPDX-License-Identifier: GPL-3.0-or-later

package manager

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestServiceReturnsFatalActivationError(t *testing.T) {
	dir, err := os.MkdirTemp("", "ss-recovery-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	s, err := New(Options{ConfigDir: dir, StateDir: dir, Socket: filepath.Join(dir, "ctl")})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	waitService(t, s, func(status Status) bool { return status.LastEvent == "refresh_failed" })

	// Fail marker cleanup after the first core starts.
	marker := filepath.Join(dir, "activating")
	if err := os.Mkdir(marker, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(marker, "fixture"), []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "spoofskipper.jsonnet"), []byte(directRevision("valid")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Request("reload"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, ErrRecovery) {
			t.Fatalf("want ErrRecovery, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("manager hung after fatal activation error")
	}
}
