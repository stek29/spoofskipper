// SPDX-License-Identifier: GPL-3.0-or-later

// spoofskipper-capture-cleanup repairs orphaned kernel capture independently
// of the manager binary.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/kernelcapture"
)

func main() {
	socket := flag.String("socket", "", "manager socket beside the capture lease")
	wait := flag.Duration("wait", 0, "time to wait for the manager to relinquish its lease")
	supervised := flag.Bool("supervise", false, "run a manager command in the foreground and clean up after it exits")
	flag.Parse()
	if *socket == "" || *wait < 0 || *wait > time.Minute ||
		(*supervised && (*wait != 0 || flag.NArg() == 0)) ||
		(!*supervised && flag.NArg() != 0) {
		flag.Usage()
		os.Exit(2)
	}
	var err error
	if *supervised {
		err = supervise(*socket, flag.Args())
	} else {
		err = cleanup(*socket, *wait)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "spoofskipper-capture-cleanup:", err)
		os.Exit(1)
	}
}

func cleanup(socket string, wait time.Duration) error {
	if wait == 0 {
		return cleanupOrphan(socket)
	}

	owner, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	path := filepath.Join(filepath.Dir(socket), "capture.lease")
	poll := time.NewTicker(250 * time.Millisecond)
	defer poll.Stop()
	for {
		// A live owner makes the attempt a no-op. Once the lock can be
		// acquired, cleanup needs its full budget regardless of elapsed wait.
		if err := cleanupOrphan(socket); err != nil {
			return err
		}
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			return nil
		} else if err != nil {
			return err
		}
		select {
		case <-poll.C:
		case <-owner.Done():
			return owner.Err()
		}
	}
}

func cleanupOrphan(socket string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return kernelcapture.Cleanup(ctx, socket)
}
