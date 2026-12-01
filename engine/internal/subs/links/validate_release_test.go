//go:build with_quic && !with_naive_outbound

// SPDX-License-Identifier: GPL-3.0-or-later

package links

import (
	"errors"
	"testing"
)

func TestReleasedRuntimeProtocolSupport(t *testing.T) {
	if !errors.Is(ValidateOutbound(map[string]any{"type": "naive"}), ErrUnsupportedOutbound) {
		t.Fatal("release build must reject Naive despite its registered option schema")
	}
	for _, kind := range []string{"hysteria", "hysteria2", "tuic"} {
		if err := ValidateOutbound(map[string]any{"type": kind}); err != nil {
			t.Fatalf("release build supports %s: %v", kind, err)
		}
	}
}
