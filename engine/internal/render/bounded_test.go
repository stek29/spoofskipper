// SPDX-License-Identifier: GPL-3.0-or-later

package render

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestBoundedEvaluationCancellationHoldsGuard(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	start, release := make(chan struct{}), make(chan struct{})
	t.Cleanup(func() {
		close(release)
		until := time.Now().Add(time.Second)
		for running, _ := RenderState(); running && time.Now().Before(until); running, _ = RenderState() {
			time.Sleep(time.Millisecond)
		}
	})
	go func() {
		<-start
		cancel()
	}()
	_, err := EvaluateBounded(ctx, false, func() (string, error) {
		close(start)
		<-release
		return "{}", nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	_, err = EvaluateBounded(t.Context(), false, func() (string, error) { return "", nil })
	if !errors.Is(err, ErrRenderBusy) {
		t.Fatalf("got %v", err)
	}
	if running, stuck := RenderState(); !running || !stuck {
		t.Fatal("lost stuck evaluation state")
	}
}
