// SPDX-License-Identifier: GPL-3.0-or-later

package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/google/go-jsonnet"
)

var ErrInputsChanged = errors.New("configuration inputs changed during evaluation")

type capturedFile struct {
	resolved string
	contents jsonnet.Contents
}

// sources preserves the logical path as the base for relative imports and
// shares the first bytes read among aliases of the same resolved path.
type sources struct {
	mu       sync.Mutex
	paths    map[string]capturedFile
	resolved map[string]jsonnet.Contents
}

func newSources() *sources {
	return &sources{paths: make(map[string]capturedFile), resolved: make(map[string]jsonnet.Contents)}
}

func (s *sources) Import(from, path string) (jsonnet.Contents, string, error) {
	if !filepath.IsAbs(path) {
		path = filepath.Join(filepath.Dir(from), path)
	}
	path = filepath.Clean(path)
	contents, err := s.capture(path)
	if err != nil {
		return jsonnet.Contents{}, "", fmt.Errorf("open import %q: %w", path, err)
	}
	return contents, path, nil
}

func (s *sources) capture(path string) (jsonnet.Contents, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if file, ok := s.paths[path]; ok {
		return file.contents, nil
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return jsonnet.Contents{}, err
	}
	contents, ok := s.resolved[resolved]
	if !ok {
		data, err := readSource(resolved)
		if err != nil {
			return jsonnet.Contents{}, err
		}
		contents = jsonnet.MakeContentsRaw(data)
		s.resolved[resolved] = contents
	}
	s.paths[path] = capturedFile{resolved: resolved, contents: contents}
	return contents, nil
}

func (s *sources) verify() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	checked := make(map[string]bool, len(s.resolved))
	for path, file := range s.paths {
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil || resolved != file.resolved {
			return ErrInputsChanged
		}
		if checked[resolved] {
			continue
		}
		data, err := readSource(resolved)
		if err != nil || !bytes.Equal(data, file.contents.Data()) {
			return ErrInputsChanged
		}
		checked[resolved] = true
	}
	return nil
}

func readSource(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("configuration input must be a regular file")
	}
	return os.ReadFile(path)
}
