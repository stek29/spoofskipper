// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/control"
	"github.com/stek29/spoofskipper/engine/internal/manager"
)

func cmdServe(args []string) error {
	var options manager.Options
	f := flag.NewFlagSet("serve", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	bindConfigFlags(f, &options.ConfigDir, &options.Config, &options.Diagnostics)
	f.StringVar(&options.StateDir, "state-dir", "/data", "private runtime state directory")
	f.StringVar(&options.MeasurementsPath, "measurements-path", "", "measurement checkpoint file (default <state-dir>/measurements.json)")
	f.StringVar(&options.Socket, "socket", "", "control socket (default <state-dir>/manager.sock)")
	if err := f.Parse(args); err != nil {
		return errors.New("invalid serve flags")
	}
	if f.NArg() != 0 {
		return errors.New("serve accepts flags only")
	}
	var logMu sync.Mutex
	options.Log = func(event string, fields map[string]any) {
		entry := make(map[string]any, len(fields)+1)
		for k, v := range fields {
			entry[k] = v
		}
		entry["event"] = event
		logMu.Lock()
		defer logMu.Unlock()
		_ = json.NewEncoder(os.Stderr).Encode(entry)
	}
	s, err := manager.New(options)
	if err != nil {
		return errors.New("manager initialization failed")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	changes := make(chan os.Signal, 4)
	signal.Notify(changes, syscall.SIGHUP, syscall.SIGUSR1)
	defer signal.Stop(changes)
	go func() {
		for {
			select {
			case <-ctx.Done():
				cancel()
				return
			case number := <-changes:
				command := "reload"
				if number == syscall.SIGUSR1 {
					command = "refresh"
				}
				if s.Request(command) != nil {
					options.Log("control_queue_full", nil)
				}
			}
		}
	}()
	return runService(ctx, s.Run, s.ShutdownTimeout)
}

func runService(ctx context.Context, run func(context.Context) error, shutdownTimeout func() time.Duration) error {
	done := make(chan error, 1)
	go func() { done <- run(ctx) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}

	timer := time.NewTimer(shutdownTimeout())
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-timer.C:
		return errors.New("manager shutdown timed out")
	}
}

func cmdCtl(args []string) error {
	if len(args) == 0 {
		return errors.New("ctl requires reload, refresh, rebench or status")
	}
	command := args[0]
	if command != "reload" && command != "refresh" && command != "status" && command != "rebench" {
		return errors.New("unknown control command")
	}
	f := flag.NewFlagSet("ctl", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	dir := f.String("state-dir", "/data", "manager state directory")
	socket := f.String("socket", "", "control socket")
	var provider, selector string
	if command == "rebench" {
		f.StringVar(&provider, "provider", "", "limit to one provider (default all)")
		f.StringVar(&selector, "selector", "", "limit to one selector's candidates (default all)")
	}
	if err := f.Parse(args[1:]); err != nil || f.NArg() != 0 {
		return errors.New("invalid ctl flags")
	}
	if *socket == "" {
		*socket = filepath.Join(*dir, "manager.sock")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var response json.RawMessage
	var err error
	if command == "rebench" {
		response, err = control.Rebench(ctx, *socket, provider, selector)
	} else {
		response, err = control.Send(ctx, *socket, command)
	}
	if err != nil {
		return err
	}
	fmt.Println(string(response))
	return nil
}
