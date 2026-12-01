// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/bbolt"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/cachefile"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
)

type bootstrapCache struct {
	adapter.CacheFile
	mu       sync.RWMutex
	choices  map[string]string
	pending  map[string]string
	readOnly bool
}

func (c *bootstrapCache) LoadSelected(tag string) string {
	c.mu.RLock()
	choice := c.choices[tag]
	c.mu.RUnlock()
	if choice == "" && c.CacheFile != nil {
		return c.CacheFile.LoadSelected(tag)
	}
	return choice
}

func (c *bootstrapCache) StoreSelected(tag, choice string) error {
	if c.readOnly {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.pending, tag)
	return c.CacheFile.StoreSelected(tag, choice)
}

func (c *bootstrapCache) clearChoices() {
	c.mu.Lock()
	c.choices = nil
	c.mu.Unlock()
}

func (c *bootstrapCache) commit() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var err error
	for tag, target := range c.pending {
		if writeErr := c.CacheFile.StoreSelected(tag, target); writeErr != nil {
			err = errors.Join(err, writeErr)
		} else {
			delete(c.pending, tag)
		}
	}
	return err
}

func openBootstrapCache(ctx context.Context, options *option.ExperimentalOptions) (*cachefile.CacheFile, func()) {
	if options == nil || options.CacheFile == nil || !options.CacheFile.Enabled {
		return nil, func() {}
	}
	settings := *options.CacheFile
	path := settings.Path
	if path == "" {
		path = "cache.db"
	}
	db, err := bbolt.Open(filemanager.BasePath(ctx, path), 0o600, &bbolt.Options{
		ReadOnly: true,
		Timeout:  250 * time.Millisecond,
	})
	if err != nil {
		return nil, func() {}
	}
	dir, err := os.MkdirTemp("", "spoofskipper-bootstrap-")
	if err != nil {
		db.Close()
		return nil, func() {}
	}
	settings.Path = filepath.Join(dir, "cache.db")
	err = db.View(func(tx *bbolt.Tx) error { return tx.CopyFile(settings.Path, 0o600) })
	db.Close()
	if err != nil {
		os.RemoveAll(dir)
		return nil, func() {}
	}
	snapshot, err := bbolt.Open(settings.Path, 0o600, nil)
	if err != nil {
		os.RemoveAll(dir)
		return nil, func() {}
	}
	cache := cachefile.New(ctx, logger.NOP(), settings)
	cache.DB = snapshot
	return cache, func() {
		if cache.DB != nil {
			_ = cache.DB.Close()
		}
		_ = os.RemoveAll(dir)
	}
}

func bootstrapRuleSetCached(ctx context.Context, tag string, resource option.RuleSet) bool {
	ctx = service.ExtendContext(ctx)
	service.MustRegister[adapter.HTTPClientManager](ctx, offlineBootstrapHTTP{})
	remote, err := rule.NewRemoteRuleSet(ctx, logger.NOP(), tag, resource)
	if err != nil {
		return false
	}
	defer remote.Close()
	startCtx := adapter.NewHTTPStartContext()
	defer startCtx.Close()
	return remote.StartContext(ctx, startCtx) == nil
}

// Use the pinned core's actual cache handling and matcher decoder. A fetch
// attempted by that code is a cache miss, with no network activity here.
type offlineBootstrapHTTP struct{}

func (offlineBootstrapHTTP) ResetNetwork()                           {}
func (offlineBootstrapHTTP) DefaultTransport() adapter.HTTPTransport { return offlineBootstrapHTTP{} }
func (offlineBootstrapHTTP) ResolveTransport(context.Context, logger.ContextLogger, option.HTTPClientOptions) (adapter.HTTPTransport, error) {
	return offlineBootstrapHTTP{}, nil
}
func (offlineBootstrapHTTP) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("bootstrap resource is not cached")
}
func (offlineBootstrapHTTP) CloseIdleConnections() {}
func (offlineBootstrapHTTP) Reset()                {}

// The boot box can evaluate rule-dependent DNS only when every referenced set
// is available offline. Remote sets become local files for this instance.
func bootstrapDNSResources(ctx context.Context, options *option.Options) (blocked bool, cleanup func()) {
	cleanup = func() {}
	if options.Route == nil {
		return false, cleanup
	}
	sets := options.Route.RuleSet
	options.Route.RuleSet = nil
	if options.DNS == nil {
		return false, cleanup
	}
	referenced := make(map[string]bool)
	bootstrapDNSRuleSets(options.DNS.Rules, referenced)
	if len(referenced) == 0 {
		return false, cleanup
	}
	var directory string
	cleanup = func() {
		if directory != "" {
			_ = os.RemoveAll(directory)
		}
	}
	for _, set := range sets {
		for _, tag := range set.Tag {
			if !referenced[tag] {
				continue
			}
			local := set
			local.Tag = badoption.Listable[string]{tag}
			if set.Type == C.RuleSetTypeRemote {
				path := bootstrapLocalRuleSet(ctx, set, tag, &directory, len(options.Route.RuleSet))
				if path == "" {
					continue
				}
				local.Type = C.RuleSetTypeLocal
				local.LocalOptions.Path = path
			} else if set.Type == C.RuleSetTypeLocal {
				local.LocalOptions.Path = strings.ReplaceAll(set.LocalOptions.Path, C.RuleSetTagPlaceholder, tag)
			}
			delete(referenced, tag)
			options.Route.RuleSet = append(options.Route.RuleSet, local)
		}
	}
	if len(referenced) > 0 {
		options.Route.RuleSet = nil
		options.DNS.Rules = nil
		return true, cleanup
	}
	return false, cleanup
}

func bootstrapLocalRuleSet(ctx context.Context, set option.RuleSet, tag string, directory *string, index int) string {
	cacheOnly := set
	cacheOnly.RemoteOptions.InitialPath = ""
	if cache := service.FromContext[adapter.CacheFile](ctx); cache != nil && bootstrapRuleSetCached(ctx, tag, cacheOnly) {
		saved := cache.LoadRuleSet(tag)
		if saved == nil {
			return ""
		}
		if *directory == "" {
			path, err := os.MkdirTemp("", "spoofskipper-bootstrap-rules-")
			if err != nil {
				return ""
			}
			*directory = path
		}
		path := filepath.Join(*directory, strconv.Itoa(index))
		if err := os.WriteFile(path, saved.Content, 0o600); err == nil {
			return path
		}
		return ""
	}
	if set.RemoteOptions.InitialPath != "" && bootstrapRuleSetCached(ctx, tag, set) {
		return strings.ReplaceAll(set.RemoteOptions.InitialPath, C.RuleSetTagPlaceholder, tag)
	}
	return ""
}
