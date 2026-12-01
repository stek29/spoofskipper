// SPDX-License-Identifier: GPL-3.0-or-later
package engine

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/service"
)

func TestBootstrapUIAliasAfterStartup(t *testing.T) {
	ctx := RuntimeContext(context.Background(), true)
	opts, err := Parse(ctx, []byte(`{"outbounds":[{"type":"direct","tag":"__spoofskipper_bootstrap_ui_"},{"type":"direct","tag":"__spoofskipper_bootstrap_ui"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	startup, cancel := context.WithCancel(ctx)
	defer cancel()
	ctx, alias, release := bootstrapClashContext(ctx, startup, opts, "")
	instance, err := Start(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	manager := service.FromContext[adapter.OutboundManager](instance.Context())
	if alias == opts.Outbounds[0].Tag || alias == opts.Outbounds[1].Tag {
		t.Fatal("alias shadows an authored outbound")
	}
	wrapped, ok := manager.Outbound(alias)
	if !ok || wrapped == manager.Default() {
		t.Fatal("missing startup-only timeout wrapper")
	}
	release()
	cancel()
	outbound, ok := manager.Outbound(alias)
	if !ok || outbound != manager.Default() {
		t.Fatal("later Clash UI upgrades do not use the original default")
	}
}

func TestBootstrapDNSRuleSetPolicy(t *testing.T) {
	ctx := RuntimeContext(context.Background(), true)
	path := filepath.Join(t.TempDir(), "list.json")
	if err := os.WriteFile(path, []byte(`{"version":3,"rules":[{"domain_suffix":["example.test"]}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, resource string
		blocked        bool
	}{
		{"local", fmt.Sprintf(`{"tag":"fixture","type":"local","format":"source","path":%q}`, path), false},
		{"initial", fmt.Sprintf(`{"tag":"fixture","type":"remote","format":"source","url":"http://127.0.0.1:1/set","initial_path":%q}`, path), false},
		{"missing", `{"tag":"fixture","type":"remote","format":"source","url":"http://127.0.0.1:1/set"}`, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			raw := fmt.Sprintf(`{"dns":{"rules":[{"rule_set":"fixture","server":"local"}],"servers":[{"type":"local","tag":"local"}]},"route":{"rule_set":[%s]}}`, test.resource)
			opts, err := Parse(ctx, []byte(raw))
			if err != nil {
				t.Fatal(err)
			}
			blocked, cleanup := bootstrapDNSResources(ctx, &opts)
			defer cleanup()
			if blocked != test.blocked {
				t.Fatalf("blocked=%v", blocked)
			}
			router := bootstrapDNSRouter{requiresRules: blocked}
			_, err = router.check(ctx, adapter.DNSQueryOptions{})
			if blocked {
				if err == nil {
					t.Fatal("DNS lookup bypassed unavailable policy")
				}
				return
			}
			if err != nil || len(opts.DNS.Rules) != 1 || len(opts.Route.RuleSet) != 1 || opts.Route.RuleSet[0].Type != "local" || opts.Route.RuleSet[0].LocalOptions.Path != path {
				t.Fatal("available DNS policy was lost")
			}
		})
	}
}

func TestBootstrapSkipsInactiveSelectorBranches(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer server.Close()
	ctx := RuntimeContext(context.Background(), true)
	raw := fmt.Sprintf(`{"outbounds":[{"type":"selector","tag":"root","outbounds":["dead","nested"]},{"type":"http","tag":"dead","server":"127.0.0.1","server_port":%s},{"type":"selector","tag":"nested","outbounds":["a","b","c"]},{"type":"direct","tag":"a"},{"type":"direct","tag":"b"},{"type":"direct","tag":"c"}]}`, bootstrapDeadPort(t))
	opts, err := Parse(ctx, []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	instance, err := Start(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	trial, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	selection := bootstrapSelection{instance: instance, remaining: 3}
	if err = selection.establish(trial, []bootstrapResource{{origin: server.URL, clash: true, detour: "root"}}); err != nil {
		t.Fatal(err)
	}
	if instance.Selections()["root"] != "nested" {
		t.Fatal("working path was not reached within gate budget")
	}
}

func TestBootstrapDiscoversDNSOnlySelector(t *testing.T) {
	ctx := RuntimeContext(context.Background(), true)
	opts, err := Parse(ctx, []byte(`{
 "dns":{"servers":[{"type":"tcp","tag":"resolver","server":"127.0.0.1","server_port":9953,"detour":"dns-path"}]},
 "route":{"default_domain_resolver":"resolver"},
 "outbounds":[
 {"type":"http","tag":"resource","server":"proxy.example.test","server_port":8090},
 {"type":"selector","tag":"dns-path","outbounds":["one","two"]},
 {"type":"direct","tag":"one"},{"type":"direct","tag":"two"}]
 }`))
	if err != nil {
		t.Fatal(err)
	}
	instance, err := Start(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	selection := bootstrapSelection{instance: instance, options: opts}
	dependencies := selection.selectors(bootstrapResource{clash: true, detour: "resource"})
	if len(dependencies) != 1 || dependencies[0].Tag() != "dns-path" {
		t.Fatalf("DNS-only selector missing: %v", dependencies)
	}
}
