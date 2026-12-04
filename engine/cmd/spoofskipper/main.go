// SPDX-License-Identifier: GPL-3.0-or-later

// spoofskipper is the single-binary outbound manager with sing-box embedded.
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

	"github.com/stek29/spoofskipper/engine/internal/config"
	"github.com/stek29/spoofskipper/engine/internal/engine"
	"github.com/stek29/spoofskipper/engine/internal/manager"
	"github.com/stek29/spoofskipper/engine/internal/render"
	"github.com/stek29/spoofskipper/engine/internal/subs"
)

const usage = `usage: spoofskipper <command> [flags]

commands:
  serve    manage sing-box, subscriptions, probes and selector policy
  ctl      reload | refresh | resync | rebench | install-source | status | memstats | profile
           over the local control socket
  render   print the rendered sing-box configuration (contains secrets)
  check    render and build the configuration without starting it
  run      render and run sing-box until SIGINT/SIGTERM (unmanaged)
  subs     refresh | bootstrap | parse: provider snapshots (see subs -h)
  ruleset  from-cidrs: convert a CIDR list on stdin to a source rule-set
  version  print versions
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch command, args := os.Args[1], os.Args[2:]; command {
	case "serve":
		err = cmdServe(args)
	case "ctl":
		if len(args) > 0 && (args[0] == "install-source" || args[0] == "resync") {
			err = cmdCaptureControl(args)
		} else {
			err = cmdCtl(args)
		}
	case "render":
		err = cmdRender(args, os.Stdout)
	case "check":
		err = cmdCheck(args)
	case "run":
		err = cmdRun(args)
	case "subs":
		err = cmdSubs(args)
	case "ruleset":
		err = cmdRuleset(args)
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
	configFile  string
	stateDir    string
	diagnostics bool
}

func bindConfigFlags(flags *flag.FlagSet, dir, file *string, diagnostics *bool) {
	flags.StringVar(dir, "config-dir", "/config", "base directory for configuration and native assets")
	flags.StringVar(file, "config", "", "Jsonnet entrypoint (default spoofskipper.jsonnet in config-dir)")
	flags.BoolVar(diagnostics, "diagnostics", false, "show private diagnostics (may print secrets)")
}

func parseRenderFlags(name string, args []string) (renderFlags, error) {
	var f renderFlags
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	bindConfigFlags(flags, &f.configDir, &f.configFile, &f.diagnostics)
	flags.StringVar(&f.stateDir, "state-dir", "/data", "state directory with providers/ snapshots")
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

func loadProviders(ctx context.Context, f renderFlags, logger subs.Logger) (*config.Generation, *subs.Providers, error) {
	generation, err := config.Load(ctx, f.configDir, f.configFile, f.diagnostics)
	if err != nil {
		return nil, nil, err
	}
	if err := generation.Verify(); err != nil {
		return nil, nil, err
	}
	providers, err := subs.NewProvidersFromConfig(generation.Providers, f.stateDir, generation.Settings.RefreshSeconds, subs.Fetcher{}, logger)
	if err != nil {
		return nil, nil, err
	}
	return generation, providers, nil
}

func renderConfig(ctx context.Context, f renderFlags) (render.Config, error) {
	generation, providers, err := loadProviders(ctx, f, nil)
	if err != nil {
		return nil, err
	}
	native, err := manager.Render(ctx, generation, providers, true, f.diagnostics)
	if err != nil {
		return nil, err
	}
	return native, generation.Verify()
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
	ctx := context.Background()
	generation, providers, err := loadProviders(ctx, f, nil)
	if err != nil {
		return err
	}
	if err := manager.CheckConfig(ctx, generation, providers, f.configDir, f.diagnostics); err != nil {
		return err
	}
	fmt.Println("ok")
	return nil
}

func cmdRun(args []string) error {
	return runCore(args, nil)
}

func runCore(args []string, started func()) error {
	f, err := parseRenderFlags("run", args)
	if err != nil {
		return err
	}
	// Catch termination before starting, so a signal during startup cancels
	// it and unwinds what already started instead of killing the process.
	stop, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	generation, providers, err := loadProviders(stop, f, nil)
	if err != nil {
		if stop.Err() != nil {
			return errors.New("interrupted during render")
		}
		return err
	}
	native, err := manager.Render(stop, generation, providers, false, f.diagnostics)
	if err != nil {
		if stop.Err() != nil {
			return errors.New("interrupted during render")
		}
		return err
	}
	raw, err := json.Marshal(native)
	if err != nil {
		return err
	}
	ctx, err := coreContext(stop, f.configDir)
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
	if err := generation.Verify(); err != nil {
		return err
	}
	instance, err := engine.Start(ctx, options)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return errors.New("interrupted during start")
		}
		return checkError("start", err, f.diagnostics)
	}
	if started != nil {
		started()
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
