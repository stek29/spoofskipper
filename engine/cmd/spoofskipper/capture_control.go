// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/stek29/spoofskipper/engine/internal/control"
)

func cmdCaptureControl(args []string) error {
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	socket := f.String("socket", "", "private control socket")
	dir := f.String("state-dir", "/data", "manager state directory")
	var tag string
	if args[0] == "install-source" {
		f.StringVar(&tag, "tag", "", "configured local source tag (JSON on stdin)")
	}
	if err := f.Parse(args[1:]); err != nil || f.NArg() != 0 {
		return errors.New("invalid capture control arguments")
	}
	if *socket == "" {
		*socket = filepath.Join(*dir, "manager.sock")
	}
	var data json.RawMessage
	var err error
	if args[0] == "install-source" {
		data, err = control.InstallSource(context.Background(), *socket, tag, os.Stdin)
	} else {
		data, err = control.Send(context.Background(), *socket, "resync")
	}
	if err == nil {
		fmt.Println(string(data))
	}
	return err
}
