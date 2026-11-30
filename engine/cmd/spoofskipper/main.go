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
	return f, flags.Parse(args)
}

// renderConfig renders like the Python manager does from saved snapshots.
func renderConfig(f renderFlags) (render.Config, error) {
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
	return render.Render(render.Input{
		Template:         filepath.Join(f.configDir, "sing.jsonnet"),
		Subscriptions:    merged,
		ManagedSelectors: managedSelectors(f.configDir),
		Diagnostics:      f.diagnostics,
	})
}

// managedSelectors reads managed_selectors; like the Python manager, invalid
// settings mean no ownership rather than a failed render.
func managedSelectors(configDir string) []string {
	data, err := os.ReadFile(filepath.Join(configDir, "local-manager.json"))
	if err != nil {
		return nil
	}
	var settings struct {
		ProbesEnabled    bool     `json:"probes_enabled"`
		ManagedSelectors []string `json:"managed_selectors"`
	}
	if json.Unmarshal(data, &settings) != nil || (len(settings.ManagedSelectors) > 0 && !settings.ProbesEnabled) {
		fmt.Fprintln(os.Stderr, `{"event":"settings_invalid","managed_selectors":[]}`)
		return nil
	}
	return settings.ManagedSelectors
}

func cmdRender(args []string, out io.Writer) error {
	f, err := parseRenderFlags("render", args)
	if err != nil {
		return err
	}
	config, err := renderConfig(f)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	return encoder.Encode(config)
}

func parsed(f renderFlags) (context.Context, []byte, error) {
	config, err := renderConfig(f)
	if err != nil {
		return nil, nil, err
	}
	raw, err := json.Marshal(config)
	if err != nil {
		return nil, nil, err
	}
	return engine.BaseContext(context.Background()), raw, nil
}

func cmdCheck(args []string) error {
	f, err := parseRenderFlags("check", args)
	if err != nil {
		return err
	}
	ctx, raw, err := parsed(f)
	if err != nil {
		return err
	}
	options, err := engine.Parse(ctx, raw)
	if err != nil {
		return checkError("parse", err, f.diagnostics)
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
	ctx, raw, err := parsed(f)
	if err != nil {
		return err
	}
	options, err := engine.Parse(ctx, raw)
	if err != nil {
		return checkError("parse", err, f.diagnostics)
	}
	instance, err := engine.Start(ctx, options)
	if err != nil {
		return checkError("start", err, f.diagnostics)
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	<-signals
	return instance.Close()
}

// checkError hides sing-box's message unless diagnostics were requested,
// because option errors can quote private values.
func checkError(stage string, err error, diagnostics bool) error {
	if diagnostics {
		return fmt.Errorf("%s: %w", stage, err)
	}
	return errors.New(stage + " failed (diagnostics suppressed to protect secrets; rerun with -diagnostics)")
}
