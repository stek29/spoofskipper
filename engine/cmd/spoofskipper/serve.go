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
	"slices"
	"syscall"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/control"
	"github.com/stek29/spoofskipper/engine/internal/manager"
)

func cmdServe(args []string) error {
	var options manager.Options
	var useSyslog bool
	f := flag.NewFlagSet("serve", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	bindConfigFlags(f, &options.ConfigDir, &options.Config, &options.Diagnostics)
	f.StringVar(&options.StateDir, "state-dir", "/data", "private runtime state directory")
	f.StringVar(&options.MeasurementsPath, "measurements-path", "", "measurement checkpoint file (default <state-dir>/measurements.json)")
	f.StringVar(&options.Socket, "socket", "", "control socket (default <state-dir>/manager.sock)")
	f.BoolVar(&useSyslog, "syslog", false, "send manager events to local syslog with daemon severity")
	if err := f.Parse(args); err != nil {
		return errors.New("invalid serve flags")
	}
	if f.NArg() != 0 {
		return errors.New("serve accepts flags only")
	}
	logger := &eventLogger{diagnostics: options.Diagnostics, stdout: os.Stdout, stderr: os.Stderr}
	if useSyslog {
		if err := logger.openSyslog(); err != nil {
			return errors.New("cannot connect to local syslog")
		}
		defer logger.syslog.Close()
	}
	options.Log = logger.log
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
		return errors.New("ctl requires reload, refresh, rebench, status, memstats or profile")
	}
	command, rest := args[0], args[1:]
	switch command {
	case "reload", "refresh", "status", "rebench", "memstats":
	case "profile":
		if len(rest) == 0 {
			return fmt.Errorf("ctl profile requires one of %v", control.Profiles)
		}
		if !slices.Contains(control.Profiles, rest[0]) {
			return fmt.Errorf("unknown profile %q (want one of %v)", rest[0], control.Profiles)
		}
	default:
		return errors.New("unknown control command")
	}
	profile := ""
	if command == "profile" {
		profile, rest = rest[0], rest[1:]
	}
	f := flag.NewFlagSet("ctl", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	dir := f.String("state-dir", "/data", "manager state directory")
	socket := f.String("socket", "", "control socket")
	var provider, selector, output string
	if command == "rebench" {
		f.StringVar(&provider, "provider", "", "limit to one provider (default all)")
		f.StringVar(&selector, "selector", "", "limit to one selector's candidates (default all)")
	}
	if command == "profile" {
		f.StringVar(&output, "o", "", "write the profile to this file (default stdout unless it is a terminal)")
	}
	if err := f.Parse(rest); err != nil || f.NArg() != 0 {
		return errors.New("invalid ctl flags")
	}
	if *socket == "" {
		*socket = filepath.Join(*dir, "manager.sock")
	}
	if command == "profile" {
		return ctlProfile(*socket, profile, output, os.Stdout)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var response json.RawMessage
	var err error
	switch command {
	case "rebench":
		response, err = control.Rebench(ctx, *socket, provider, selector)
	case "memstats":
		response, err = control.ReadMemStats(ctx, *socket)
	default:
		response, err = control.Send(ctx, *socket, command)
	}
	if err != nil {
		return err
	}
	fmt.Println(string(response))
	return nil
}

// ctlProfile saves a gzipped pprof protobuf for `go tool pprof`.
func ctlProfile(socket, name, output string, stdout *os.File) error {
	if output == "" {
		if info, err := stdout.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 {
			return errors.New("refusing to write a binary profile to a terminal; pass -o FILE or redirect stdout")
		}
	}
	data, err := control.Profile(context.Background(), socket, name)
	if err != nil {
		return err
	}
	if output == "" {
		_, err = stdout.Write(data)
		return err
	}
	return os.WriteFile(output, data, 0o600)
}
