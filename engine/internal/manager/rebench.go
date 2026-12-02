// SPDX-License-Identifier: GPL-3.0-or-later

package manager

import (
	"context"
	"errors"

	"github.com/stek29/spoofskipper/engine/internal/control"
	"github.com/stek29/spoofskipper/engine/internal/scheduler"
)

type rebenchRequest struct {
	provider, selector string
	done               chan rebenchResult
}

type rebenchResult struct {
	count int
	err   error
}

// Rebench resets measurements through the event loop, which owns the scheduler.
func (s *Service) Rebench(ctx context.Context, provider, selector string) (int, error) {
	req := rebenchRequest{provider, selector, make(chan rebenchResult, 1)}
	select {
	case s.rebenches <- req:
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	select {
	case res := <-req.done:
		var scope scheduler.ScopeError
		if errors.As(res.err, &scope) {
			return 0, control.Rejection(scope)
		}
		return res.count, res.err
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func (st *runState) onRebench(req rebenchRequest) {
	count, err := st.probes.Rebench(req.provider, req.selector)
	req.done <- rebenchResult{count, err}
}
