// SPDX-License-Identifier: GPL-3.0-or-later

package manager

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/capture"
	"github.com/stek29/spoofskipper/engine/internal/control"
	"github.com/stek29/spoofskipper/engine/internal/engine"
	"github.com/stek29/spoofskipper/engine/internal/render"
	"github.com/stek29/spoofskipper/engine/internal/state"
)

type sourceInstall struct {
	ctx  context.Context
	tag  string
	data []byte
	done chan installResult
}
type installResult struct {
	status *CaptureStatus
	err    error
}

func (s *Service) install(ctx context.Context, tag string, data []byte) (any, error) {
	r := sourceInstall{ctx, tag, data, make(chan installResult, 1)}
	select {
	case s.installs <- r:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case res := <-r.done:
		if errors.Is(res.err, ErrRecovery) {
			return nil, control.ErrSourceRecovery
		}
		return res.status, res.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type captureFiles struct {
	base     string
	next     time.Time
	observed map[string]os.FileInfo
	audit    time.Time
}

func (f *captureFiles) path(name string) string {
	if filepath.IsAbs(name) {
		return filepath.Clean(name)
	}
	return filepath.Join(f.base, name)
}

var errSourceTooLarge = errors.New("source exceeds limit")

func readSource(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > capture.MaxSourceBytes && info.Mode().IsRegular() {
		return nil, errSourceTooLarge
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("source must be a bounded regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, capture.MaxSourceBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > capture.MaxSourceBytes {
		return nil, errSourceTooLarge
	}
	return raw, nil
}
func (f *captureFiles) poll(ctx context.Context, l *Lifecycle, force bool) error {
	if !force && time.Now().Before(f.next) {
		return nil
	}
	f.next = time.Now().Add(2 * time.Second)
	if l.active == nil || l.active.CapturePlan() == nil {
		return nil
	}
	sources := l.active.CapturePlan().Sources
	if len(sources) == 0 {
		return nil
	}
	changed := force || !time.Now().Before(f.audit)
	current := map[string]os.FileInfo{}
	for _, src := range sources {
		path := f.path(src.Path)
		info, err := os.Stat(path)
		if err != nil {
			return err
		}
		current[path] = info
		old := f.observed[path]
		changed = changed || old == nil || !os.SameFile(old, info) || old.Size() != info.Size() || old.ModTime() != info.ModTime()
	}
	if !changed {
		return nil
	}
	if err := f.refresh(ctx, l, "", nil); err != nil {
		return err
	}
	l.capture.status.SourceError = ""
	f.observed = current
	f.audit = time.Now().Add(time.Minute)
	return nil
}
func (f *captureFiles) refresh(ctx context.Context, l *Lifecycle, tag string, payload []byte) error {
	if l.Core == nil || l.active == nil || l.active.CapturePlan() == nil {
		return errors.New("no active capture sources")
	}
	sources := l.active.CapturePlan().Sources
	target := ""
	for _, src := range sources {
		if tag != "" && src.Tag == tag {
			target = f.path(src.Path)
		}
	}
	if tag != "" && target == "" {
		return errors.New("unknown local capture tag")
	}
	// All aliases of a source path consume the same bytes. Compare before doing
	// a full recompile, which keeps the periodic audit inexpensive when unchanged.
	files := map[string][]byte{}
	changed := false
	total := 0
	writeSource := false
	for _, src := range sources {
		path := f.path(src.Path)
		data, ok := files[path]
		if !ok {
			var err error
			data, err = readSource(path)
			if target != "" && path == target {
				if err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, errSourceTooLarge) {
					return err
				}
				writeSource = err != nil || !bytes.Equal(data, payload)
				data = payload
			} else if err != nil {
				return err
			}
			total += len(data)
			if total > 8<<20 {
				return errors.New("capture source generation exceeds size limit")
			}
			files[path] = data
		}
		changed = changed || fmt.Sprintf("%x", sha256.Sum256(data)) != src.Digest
	}
	if !changed {
		l.capture.desired(l.active.CapturePlan())
		if writeSource {
			return state.Write(target, payload)
		}
		return nil
	}
	obj, err := render.Decode(l.current)
	if err != nil {
		return err
	}
	snap, _, _, err := capture.Refresh(obj, func(path string) ([]byte, error) {
		data, ok := files[f.path(path)]
		if !ok {
			return nil, errors.New("capture source identity changed")
		}
		return data, nil
	})
	if err != nil {
		return err
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	cfg, err := l.Factory.PrepareSaved(raw)
	if err != nil {
		return err
	}
	if err = l.Factory.Check(ctx, cfg); err != nil {
		return err
	}
	tags, ok := engine.CaptureSourceDelta(l.active, cfg)
	if !ok {
		return errors.New("capture refresh changed static configuration")
	}
	verify := func() error {
		for path, want := range files {
			if writeSource && path == target {
				continue
			}

			actual, err := readSource(path)
			if err != nil || !bytes.Equal(actual, want) {
				return errors.New("capture sources changed during preparation")
			}
		}
		return nil
	}
	var saveSource func() error
	if writeSource {
		// Install only after preflight, journaling and native publication succeed.
		saveSource = func() error { return state.Write(target, payload) }
	}
	if err = l.publishSources(ctx, cfg, tags, verify, saveSource); err != nil {
		return err
	}
	if l.hot != nil {
		l.hot.Config = snap
	}
	return nil
}
