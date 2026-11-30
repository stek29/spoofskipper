// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRenderBusy(t *testing.T) {
	evaluation.Lock()
	evaluation.running, evaluation.stuck = true, true
	evaluation.Unlock()
	defer func() { evaluation.Lock(); evaluation.running, evaluation.stuck = false, false; evaluation.Unlock() }()
	_, err := Evaluate(context.Background(), Input{Template: "unused.jsonnet"})
	if !errors.Is(err, ErrRenderBusy) {
		t.Fatalf("got %v", err)
	}
	if running, stuck := RenderState(); !running || !stuck {
		t.Fatal("lost stuck evaluation state")
	}
}

func TestConfigDirectoryExtVar(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sing.jsonnet")
	if err := os.WriteFile(path, []byte(`{directory: std.extVar('config_dir')}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Evaluate(context.Background(), Input{Template: path})
	if err != nil {
		t.Fatal(err)
	}
	if c["directory"] != dir {
		t.Fatal("incorrect config directory")
	}
}
