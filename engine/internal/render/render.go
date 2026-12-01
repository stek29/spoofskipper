// SPDX-License-Identifier: GPL-3.0-or-later

// Package render bounds Jsonnet evaluation and applies the manager's
// structural rewrites to a sing-box configuration tree.
//
// It reproduces the Python manager's compiler.render, minus the parts that
// only served the out-of-process core: the injected Clash API, the loopback
// probe inbound with its routes, and the revision outbound.
package render

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

// ErrRenderFailed hides Jsonnet diagnostics, which may quote secrets.
var ErrRenderFailed = errors.New("jsonnet render failed (diagnostics suppressed to protect secrets)")

// Timeout bounds one Jsonnet evaluation, like the Python manager's 60 s
// subprocess timeout.
const Timeout = 60 * time.Second

// ErrRenderTimeout reports an evaluation that exceeded Timeout.
var ErrRenderTimeout = errors.New("jsonnet render timed out")

var ErrRenderBusy = errors.New("previous jsonnet render is still running")

var evaluation struct {
	sync.Mutex
	running    bool
	stuck      bool
	generation uint64
}

// RenderState lets the status page report a timed-out VM that is still running.
func RenderState() (running, stuck bool) {
	evaluation.Lock()
	defer evaluation.Unlock()
	return evaluation.running, evaluation.stuck
}

// Config is a rendered sing-box configuration as a generic JSON tree. Numbers
// are kept as json.Number so nothing is rounded before sing-box parses them.
type Config = map[string]any

// EvaluateBounded runs one Jsonnet evaluation under the process-wide guard.
// A VM that outlives cancellation continues to hold the guard until it exits.
func EvaluateBounded(ctx context.Context, diagnostics bool, evaluate func() (string, error)) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	type result struct {
		output string
		err    error
	}
	done := make(chan result, 1)
	evaluation.Lock()
	if evaluation.running {
		evaluation.Unlock()
		return "", ErrRenderBusy
	}
	evaluation.running = true
	evaluation.generation++
	generation := evaluation.generation
	evaluation.Unlock()
	go func() {
		output, err := evaluate()
		evaluation.Lock()
		evaluation.running, evaluation.stuck = false, false
		evaluation.Unlock()
		done <- result{output, err}
	}()
	markStuck := func() {
		evaluation.Lock()
		if evaluation.generation == generation {
			evaluation.stuck = evaluation.running
		}
		evaluation.Unlock()
	}
	timer := time.NewTimer(Timeout)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		markStuck()
		return "", ctx.Err()
	case <-timer.C:
		markStuck()
		return "", ErrRenderTimeout
	case r := <-done:
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if r.err != nil {
			if diagnostics {
				return "", r.err
			}
			return "", ErrRenderFailed
		}
		return r.output, nil
	}
}

// Decode parses a JSON object, keeping numbers exact.
func Decode(data []byte) (Config, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var config Config
	if err := decoder.Decode(&config); err != nil {
		return nil, fmt.Errorf("decode rendered config: %w", err)
	}
	if config == nil {
		return nil, errors.New("rendered config is not an object")
	}
	return config, nil
}
