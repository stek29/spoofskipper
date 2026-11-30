// SPDX-License-Identifier: GPL-3.0-or-later

// spoofskipper is the single-binary outbound manager with sing-box embedded.
//
// Phase 0 offers render, check and run; the manager loop comes in phase 2.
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
	"syscall"

	"github.com/stek29/spoofskipper/engine/internal/engine"
	"github.com/stek29/spoofskipper/engine/internal/render"
	"github.com/stek29/spoofskipper/engine/internal/subs"
)

const usage = `usage: spoofskipper <command> [flags]

commands:
  render   print the rendered sing-box configuration (contains secrets)
  check    render and build the configuration without starting it
  run      render and run sing-box until SIGINT/SIGTERM (no manager yet)
  subs     refresh | bootstrap | parse: provider snapshots (see subs -h)
  version  print versions
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch command, args := os.Args[1], os.Args[2:]; command {
	case "render":
		err = cmdRender(args, os.Stdout)
	case "check":
		err = cmdCheck(args)
	case "run":
		err = cmdRun(args)
	case "subs":
		err = cmdSubs(args)
	case "version":
		fmt.Println("spoofskipper (sing-box " + engine.Version() + ")")
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "spoofskipper:", err)
		os.Exit(1)
	}
}

type renderFlags struct {
	configDir   string
	stateDir    string
	diagnostics bool
}

func parseRenderFlags(name string, args []string) (renderFlags, error) {
	var f renderFlags
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.StringVar(&f.configDir, "config-dir", "/config", "private configuration directory (sing.jsonnet, local-*.json)")
	flags.StringVar(&f.stateDir, "state-dir", "/data", "state directory with providers/ snapshots")
	flags.BoolVar(&f.diagnostics, "diagnostics", false, "show Jsonnet errors verbatim (may print secrets)")
	if err := flags.Parse(args); err != nil {
		return f, err
	}
	// Parse stops at the first positional argument; anything after it,
	// including flags, would be ignored silently.
	if flags.NArg() > 0 {
		return f, fmt.Errorf("%s: unexpected argument %q (flags only)", name, flags.Arg(0))
	}
	return f, nil
}

// renderConfig renders like the Python manager does from saved snapshots.
func renderConfig(ctx context.Context, f renderFlags) (render.Config, error) {
	specs, err := subs.ReadSpecs(f.configDir)
	if err != nil {
		return nil, err
	}
	var merged any
	if specs != nil {
		snapshots, err := subs.LoadSnapshots(f.stateDir, specs)
		if err != nil {
			return nil, err
		}
		if merged, err = subs.Merge(specs, snapshots); err != nil {
			return nil, err
		}
	}
	return render.Render(ctx, render.Input{
		Template:         filepath.Join(f.configDir, "sing.jsonnet"),
		Subscriptions:    merged,
		ManagedSelectors: managedSelectors(f.configDir),
		Diagnostics:      f.diagnostics,
	})
}

// managedSelectors reads managed_selectors. Like the Python manager's
// load_settings, invalid ownership settings mean no ownership rather than a
// failed render: native selectors then keep their members and defaults.
//
// Only the fields that decide ownership are validated here; the rest of
// load_settings (probe budgets, URLs, weights) is ported with the manager in
// phase 2, and an error there will then also drop ownership.
func managedSelectors(configDir string) []string {
	data, err := os.ReadFile(filepath.Join(configDir, "local-manager.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	managed, ok := ownership(data)
	if err != nil || !ok {
		fmt.Fprintln(os.Stderr, `{"event":"settings_invalid","managed_selectors":[]}`)
		return nil
	}
	return managed
}

// ownership mirrors the managed_selectors checks of Python's load_settings:
// an object; probes_enabled a bool; managed_selectors a list of distinct
// non-empty strings, which requires probes_enabled.
func ownership(data []byte) ([]string, bool) {
	var settings map[string]json.RawMessage
	if json.Unmarshal(data, &settings) != nil || settings == nil {
		return nil, false
	}
	probes := false
	if raw, ok := settings["probes_enabled"]; ok && json.Unmarshal(raw, &probes) != nil {
		return nil, false
	}
	var entries []any
	if raw, ok := settings["managed_selectors"]; ok {
		if json.Unmarshal(raw, &entries) != nil || entries == nil {
			return nil, false
		}
	}
	managed := make([]string, 0, len(entries))
	seen := map[string]bool{}
	for _, entry := range entries {
		name, ok := entry.(string)
		if !ok || name == "" || seen[name] {
			return nil, false
		}
		seen[name] = true
		managed = append(managed, name)
	}
	if len(managed) > 0 && !probes {
		return nil, false
	}
	return managed, true
}

func cmdRender(args []string, out io.Writer) error {
	f, err := parseRenderFlags("render", args)
	if err != nil {
		return err
	}
	config, err := renderConfig(context.Background(), f)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	return encoder.Encode(config)
}

func parsed(parent context.Context, f renderFlags) (context.Context, []byte, error) {
	config, err := renderConfig(parent, f)
	if err != nil {
		return nil, nil, err
	}
	raw, err := json.Marshal(config)
	if err != nil {
		return nil, nil, err
	}
	ctx, err := coreContext(parent, f.configDir)
	return ctx, raw, err
}

// coreContext resolves the core's relative paths (local rule-sets, cache
// file, Clash UI) against the config directory, like `sing-box -D`, instead
// of the caller's working directory.
func coreContext(parent context.Context, configDir string) (context.Context, error) {
	base, err := filepath.Abs(configDir)
	if err != nil {
		return nil, err
	}
	return engine.BaseContext(engine.WithBasePath(parent, base)), nil
}

func cmdCheck(args []string) error {
	f, err := parseRenderFlags("check", args)
	if err != nil {
		return err
	}
	ctx, raw, err := parsed(context.Background(), f)
	if err != nil {
		return err
	}
	options, err := engine.Parse(ctx, raw)
	if err != nil {
		return checkError("parse", err, f.diagnostics)
	}
	if !f.diagnostics && engine.LimitLogLevel(&options) {
		logLimited()
	}
	if err := engine.Check(ctx, options); err != nil {
		return checkError("check", err, f.diagnostics)
	}
	fmt.Println("ok")
	return nil
}

func cmdRun(args []string) error {
	f, err := parseRenderFlags("run", args)
	if err != nil {
		return err
	}
	// Catch termination before starting, so a signal during startup cancels
	// it and unwinds what already started instead of killing the process.
	stop, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	ctx, raw, err := parsed(stop, f)
	if err != nil {
		if stop.Err() != nil {
			return errors.New("interrupted during render")
		}
		return err
	}
	options, err := engine.Parse(ctx, raw)
	if err != nil {
		return checkError("parse", err, f.diagnostics)
	}
	if !f.diagnostics && engine.LimitLogLevel(&options) {
		logLimited()
	}
	instance, err := engine.Start(ctx, options)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return errors.New("interrupted during start")
		}
		return checkError("start", err, f.diagnostics)
	}
	<-stop.Done()
	// A second signal now takes the default path, so a hung close can still
	// be interrupted.
	cancel()
	return instance.Close()
}

// logLimited reports that the core's debug output, which can quote private
// values, was kept behind -diagnostics like its errors.
func logLimited() {
	fmt.Fprintln(os.Stderr, `{"event":"log_level_limited","level":"info","reason":"debug logs need -diagnostics"}`)
}

// checkError hides sing-box's message unless diagnostics were requested,
// because option errors can quote private values.
func checkError(stage string, err error, diagnostics bool) error {
	if diagnostics {
		return fmt.Errorf("%s: %w", stage, err)
	}
	return errors.New(stage + " failed (diagnostics suppressed to protect secrets; rerun with -diagnostics)")
}
