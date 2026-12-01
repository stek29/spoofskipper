// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/experimental/cachefile"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/service"
	"github.com/stek29/spoofskipper/engine/internal/render"
)

func bootstrapFixture(t *testing.T, origin, dead, path, extra string, experimental ...string) (*PreparedConfig, context.Context) {
	t.Helper()
	ctx := WithBasePath(RuntimeContext(context.Background(), true), t.TempDir())
	topLevel := ""
	if len(experimental) > 0 {
		topLevel = experimental[0]
	}
	raw := fmt.Sprintf(`{
		"outbounds":[
			{"type":"selector","tag":"picked","outbounds":["dead","working"],"default":"dead"},
			{"type":"http","tag":"dead","server":"127.0.0.1","server_port":%s},
			{"type":"direct","tag":"working"}
		],
		"http_clients":[{"tag":"startup","detour":%q,"version":1}],
		"route":{"rule_set":[
			{"type":"remote","tag":"first","format":"source","url":%q,"http_client":"startup"%s}
		]}%s
	}`, dead, path, origin+"/rules", extra, topLevel)
	tree, err := render.Decode([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := PrepareConfig(ctx, tree)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, ctx
}

func bootstrapDeadPort(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	listener.Close()
	return port
}

func TestBootstrapSelectsBeforeRequiredRequest(t *testing.T) {
	var head, get atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodHead && r.URL.Path == "/":
			head.Add(1)
		case r.Method == http.MethodGet && r.URL.Path == "/rules":
			if head.Load() == 0 {
				t.Error("rule set requested before connectivity gate")
			}
			get.Add(1)
			fmt.Fprintln(w, `{"version":3,"rules":[{"domain_suffix":["example.test"]}]}`)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	cfg, ctx := bootstrapFixture(t, server.URL, bootstrapDeadPort(t), "picked", "")
	startup, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	instance, err := StartBootstrap(ctx, startup, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	cancel()
	if instance.Context().Err() != nil || instance.Selections()["picked"] != "working" || get.Load() != 1 || head.Load() != 1 {
		t.Fatalf("unexpected bootstrap result, heads=%d requests=%d selection=%q", head.Load(), get.Load(), instance.Selections()["picked"])
	}
}

func TestBootstrapPreservesFixedLeafAndUsesInitialPathOffline(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(500)
	}))
	defer server.Close()
	cfg, ctx := bootstrapFixture(t, server.URL, bootstrapDeadPort(t), "dead", "")
	if instance, err := StartBootstrap(ctx, ctx, cfg, nil); err == nil {
		instance.Close()
		t.Fatal("dead fixed path unexpectedly started")
	}
	cache := filepath.Join(t.TempDir(), "first.json")
	if err := os.WriteFile(cache, []byte(`{"version":3,"rules":[{"domain_suffix":["example.test"]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, ctx = bootstrapFixture(t, server.URL, bootstrapDeadPort(t), "dead", fmt.Sprintf(`,"initial_path":%q`, cache))
	instance, err := StartBootstrap(ctx, ctx, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	if requests.Load() != 0 || instance.Selections()["picked"] != "dead" {
		t.Fatalf("offline bootstrap issued network requests or changed the selector: %d", requests.Load())
	}
}

func TestBootstrapStaleCacheCannotOverrideWinner(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			fmt.Fprintln(w, `{"version":3,"rules":[{"domain_suffix":["example.test"]}]}`)
		}
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "cache.db")
	cfg, ctx := bootstrapFixture(t, server.URL, bootstrapDeadPort(t), "picked", "",
		fmt.Sprintf(`,"experimental":{"cache_file":{"enabled":true,"path":%q}}`, path))
	cache := cachefile.New(ctx, logger.NOP(), option.CacheFileOptions{Path: path, Enabled: true})
	scope := adapter.NewScope(ctx, logger.NOP())
	if err := cache.Start(adapter.StartStateInitialize, scope); err != nil {
		t.Fatal(err)
	}
	if err := cache.StoreSelected("picked", "dead"); err != nil {
		t.Fatal(err)
	}
	if err := scope.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	resources, err := bootstrapResources(ctx, cfg.Options())
	if err != nil {
		t.Fatal(err)
	}
	startup, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	choices, _, err := discoverBootstrapChoices(startup, ctx, cfg.Options(), nil, resources)
	if err != nil || choices["picked"] != "working" {
		t.Fatalf("mini did not discover winner: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("mini mutated the cache file: %v", err)
	}
	instance, err := StartBootstrap(ctx, startup, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	persistent := service.FromContext[adapter.CacheFile](instance.Context())
	if instance.Selections()["picked"] != "working" || persistent.LoadSelected("picked") != "dead" {
		t.Fatal("startup did not isolate the proven choice from persistent cache")
	}
	if err := instance.CommitBootstrapSelections(); err != nil {
		t.Fatal(err)
	}
	if err := instance.Close(); err != nil {
		t.Fatal(err)
	}
	instance, err = StartBootstrap(ctx, startup, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	if instance.Selections()["picked"] != "working" {
		t.Fatal("restart did not retain the proven selection")
	}
}

func TestBootstrapDeadlineCancelsRuleSetBody(t *testing.T) {
	bodyCanceled := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			return
		}
		w.WriteHeader(200)
		fmt.Fprint(w, "{")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		close(bodyCanceled)
	}))
	defer server.Close()
	cfg, ctx := bootstrapFixture(t, server.URL, bootstrapDeadPort(t), "picked", "")
	startup, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if instance, err := StartBootstrap(ctx, startup, cfg, nil); err == nil {
		instance.Close()
		t.Fatal("startup succeeded with an incomplete rule-set body")
	}
	select {
	case <-bodyCanceled:
	case <-time.After(2 * time.Second):
		t.Fatal("rule-set request was not canceled")
	}
}
