// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"testing"
	"time"
)

func TestServeShutdownDeadline(t *testing.T) {
	const child = "SPOOFSKIPPER_TEST_SHUTDOWN_CHILD"
	if os.Getenv(child) == "1" {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
		defer stop()
		err := runService(ctx, func(context.Context) error {
			fmt.Println("ready")
			select {}
		}, func() time.Duration { return 100 * time.Millisecond })
		fmt.Println(err)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestServeShutdownDeadline$")
	cmd.Env = append(os.Environ(), child+"=1")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	lines := bufio.NewScanner(stdout)
	if !lines.Scan() || lines.Text() != "ready" {
		t.Fatal("shutdown test process did not become ready")
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if !lines.Scan() || lines.Text() != "manager shutdown timed out" {
		t.Fatal("service did not report its shutdown deadline")
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
}

func TestCtlProfileArguments(t *testing.T) {
	for _, args := range [][]string{{"profile"}, {"profile", "cpu"}, {"profile", "heap", "extra"}, {"memstats", "-o", "x"}} {
		if err := cmdCtl(args); err == nil {
			t.Fatalf("ctl %v accepted", args)
		}
	}
}
