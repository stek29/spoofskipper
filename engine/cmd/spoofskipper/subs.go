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
	"syscall"

	"github.com/stek29/spoofskipper/engine/internal/config"
	"github.com/stek29/spoofskipper/engine/internal/subs"
	"github.com/stek29/spoofskipper/engine/internal/subs/links"
	"github.com/stek29/spoofskipper/engine/internal/subs/transform"
)

const subsUsage = `usage: spoofskipper subs <command> [flags]

commands:
  refresh    fetch every provider now and commit the ones that succeed
  bootstrap  fetch every provider; commit only if all succeed
  parse      read one provider's subscription body from stdin and print its
             output (-prefix); contains credentials, for parity checks only
`

func cmdSubs(args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, subsUsage)
		return errors.New("subs: missing command")
	}
	switch command, args := args[0], args[1:]; command {
	case "refresh", "bootstrap":
		return cmdSubsRefresh(command, args)
	case "parse":
		return cmdSubsParse(args, os.Stdin, os.Stdout)
	default:
		fmt.Fprint(os.Stderr, subsUsage)
		return fmt.Errorf("subs: unknown command %q", command)
	}
}

// logJSON prints events like the Python manager's log(): one JSON object per
// line with "event" and the fields.
func logJSON(out io.Writer) subs.Logger {
	return func(event string, fields map[string]any) {
		record := map[string]any{"event": event}
		for key, value := range fields {
			record[key] = value
		}
		encoder := json.NewEncoder(out)
		encoder.SetEscapeHTML(false)
		_ = encoder.Encode(record)
	}
}

func cmdSubsRefresh(command string, args []string) error {
	f, err := parseRenderFlags("subs "+command, args)
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	generation, providers, err := loadProviders(ctx, f, logJSON(os.Stdout))
	if err != nil {
		return err
	}
	if command == "bootstrap" {
		return subs.BootstrapWithVerification(ctx, providers, generation.Verify)
	}
	pending, err := providers.Refresh(ctx, nil, true, nil)
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return errors.New("interrupted; nothing committed")
	}
	if err := generation.Verify(); err != nil {
		return err
	}
	return providers.Commit(pending)
}

// cmdSubsParse runs everything after the fetch for one provider, so a parity
// script can feed the same body to Python and Go.
func cmdSubsParse(args []string, in io.Reader, out io.Writer) error {
	flags := flag.NewFlagSet("subs parse", flag.ContinueOnError)
	var f renderFlags
	bindConfigFlags(flags, &f.configDir, &f.configFile, &f.diagnostics)
	prefix := flags.String("prefix", "", "provider prefix")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("subs parse: unexpected argument %q (flags only)", flags.Arg(0))
	}
	generation, err := config.Load(context.Background(), f.configDir, f.configFile, f.diagnostics)
	if err != nil {
		return err
	}
	providers := generation.Providers
	var spec *subs.Spec
	for i := range providers.Subscriptions {
		if providers.Subscriptions[i].Prefix == *prefix {
			spec = &providers.Subscriptions[i]
		}
	}
	if spec == nil {
		return errors.New("subs parse: no provider with that prefix")
	}
	body, err := io.ReadAll(io.LimitReader(in, subs.MaxBodyBytes+1))
	if err != nil {
		return err
	}
	if len(body) > subs.MaxBodyBytes {
		return subs.ErrBodyTooLarge
	}
	options, err := transform.ParseOptions(spec.Raw)
	if err != nil {
		return err
	}
	global, types, err := transform.ReadOutboundSettings(providers.Raw)
	if err != nil {
		return err
	}
	output, err := subs.ParseBody(subs.DecodeFetched(body), options, logJSON(os.Stderr))
	if err != nil {
		return err
	}
	if output, err = transform.ApplyOutboundSettings(output, global, types); err != nil {
		return err
	}
	output = transform.AssignFingerprints(output, providers.Fingerprints)
	for _, outbound := range output.Outbounds {
		if err := links.ValidateOutbound(outbound); err != nil {
			return err
		}
	}
	if err := generation.Verify(); err != nil {
		return err
	}
	encoder := json.NewEncoder(out)
	encoder.SetEscapeHTML(false)
	return encoder.Encode(output)
}
