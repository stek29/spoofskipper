// SPDX-License-Identifier: GPL-3.0-or-later

package kernelcapture

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// Bound both the command duration and output. Never expose a failed nft
// script or an inventory containing site addresses to the control endpoint.
type boundedOutput struct {
	data      bytes.Buffer
	remaining int
}

func (b *boundedOutput) Write(p []byte) (int, error) {
	if len(p) > b.remaining {
		return 0, errors.New("kernel inventory exceeds limit")
	}
	b.remaining -= len(p)
	return b.data.Write(p)
}

type commandFunc func(context.Context, string, string, ...string) ([]byte, error)

func run(ctx context.Context, input, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(input)
	out := &boundedOutput{remaining: 20 << 20}
	cmd.Stdout = out
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s operation failed: %w", name, err)
	}
	return out.data.Bytes(), nil
}
