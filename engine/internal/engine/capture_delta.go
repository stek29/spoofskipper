// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"bytes"
	"encoding/json"

	"github.com/stek29/spoofskipper/engine/internal/render"
)

// CaptureSourceDelta recognizes only a replacement of immutable local source
// bytes. Preserve all host, core, rule, declaration and source path identities.
func CaptureSourceDelta(old, next *PreparedConfig) ([]string, bool) {
	if old == nil || next == nil || old.capture == nil || next.capture == nil || len(old.capture.Sources) != len(next.capture.Sources) {
		return nil, false
	}
	var tags []string
	for i, a := range old.capture.Sources {
		b := next.capture.Sources[i]
		if a.Tag != b.Tag || a.Path != b.Path {
			return nil, false
		}
		if a.Digest != b.Digest {
			tags = append(tags, a.Tag)
		}
	}
	if len(tags) == 0 {
		return nil, false
	}
	shape := func(cfg *PreparedConfig) []byte {
		obj, err := render.Decode(cfg.raw)
		if err != nil {
			return nil
		}
		route, _ := obj["route"].(map[string]any)
		decls, _ := route["rule_set"].([]any)
		for _, raw := range decls {
			d, _ := raw.(map[string]any)
			delete(d, "kernel_capture_snapshot")
		}
		data, _ := json.Marshal(obj)
		return data
	}
	a, b := shape(old), shape(next)
	return tags, len(a) != 0 && bytes.Equal(a, b)
}
