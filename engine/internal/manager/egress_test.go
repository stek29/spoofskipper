// SPDX-License-Identifier: GPL-3.0-or-later

package manager

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stek29/spoofskipper/engine/internal/config"
	"github.com/stek29/spoofskipper/engine/internal/engine"
	"github.com/stek29/spoofskipper/engine/internal/render"
	"github.com/stek29/spoofskipper/engine/internal/settings"
)

func TestRouterProviderEgressColdWarmAndRecovered(t *testing.T) {
	const host = "provider-fixture.invalid"
	var lookups, requests, savedStarts, requestsAtRecovery, savedRejected atomic.Int32
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = socket.Close() })
	started := make(chan struct{})
	dnsServer := &dns.Server{PacketConn: socket, NotifyStartedFunc: func() { close(started) }, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, query *dns.Msg) {
		response := new(dns.Msg).SetReply(query)
		q := query.Question[0]
		if q.Name == host+"." {
			lookups.Add(1)
			if q.Qtype == dns.TypeA {
				response.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1}, A: net.IPv4(127, 0, 0, 1)}}
			}
		}
		_ = w.WriteMsg(response)
	})}
	go func() { _ = dnsServer.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = dnsServer.Shutdown() })
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Hwid") != "fixture" || r.Header.Get("X-Custom") != "test-value" {
			t.Error("provider headers not preserved")
		}
		requests.Add(1)
		fmt.Fprint(w, "vless://00000000-0000-4000-8000-000000000001@127.0.0.1:12345#fixture")
	}))
	t.Cleanup(provider.Close)
	_, port, _ := net.SplitHostPort(provider.Listener.Addr().String())
	fastBootstrapBackoff(t, 0.01, 300)
	source := func(resolver string) string {
		return fmt.Sprintf(`{
  schema_version: 1,
  runtime: { egress: { mode: 'system', dns_server: %q } },
  providers: { subscriptions: [{prefix:'test',url:%q,headers:{'X-Hwid':'fixture','X-Custom':'test-value'}}] },
  sing_box(subscriptions):: assert std.length(subscriptions.outbounds) > 0; {
    outbounds: [{type:'direct',tag:'direct'}] + subscriptions.outbounds,
    dns: {servers:[{type:'hosts',tag:'only-static',predefined:{%q:'127.0.0.1'}}]},
  },
}`, resolver, "http://"+net.JoinHostPort(host, port), host)
	}
	dir, err := os.MkdirTemp("", "ss-egress-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, config.DefaultEntrypoint), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	start := func() (*Service, func()) {
		t.Helper()
		s, err := New(Options{ConfigDir: dir, StateDir: dir, Log: func(event string, _ map[string]any) {
			if event == "saved_config_started" {
				requestsAtRecovery.Store(requests.Load())
				savedStarts.Add(1)
			}
			if event == "saved_egress_incompatible" {
				savedRejected.Add(1)
			}
		}})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- s.Run(ctx) }()
		stop := syncStop(t, cancel, done)
		t.Cleanup(stop)
		return s, stop
	}
	wait := func(s *Service, event string, running bool) {
		t.Helper()
		waitService(t, s, func(status Status) bool {
			return !status.Refreshing && status.Running == running && status.LastEvent == event
		})
	}
	force := func(s *Service) {
		t.Helper()
		if err := s.Request("refresh"); err != nil {
			t.Fatal(err)
		}
	}
	resolver := socket.LocalAddr().String()
	write(source(resolver))
	s, stop := start()
	wait(s, "refresh_completed", true)
	if requests.Load() != 1 || lookups.Load() == 0 || savedStarts.Load() != 0 {
		t.Fatal("cold activation did not resolve and fetch without a core")
	}
	coldLookups := lookups.Load()
	force(s)
	waitService(t, s, func(status Status) bool {
		return requests.Load() == 2 && !status.Refreshing && status.LastEvent == "refresh_completed"
	})
	// Once a core runs, refreshes dial through its default outbound, which
	// resolves the provider with the core's own DNS.
	if lookups.Load() != coldLookups {
		t.Fatal("warm refresh used the bootstrap resolver instead of the core")
	}
	previousLookups := lookups.Load()
	// Change only the runtime DNS endpoint. A full-policy reload is rejected
	// before metadata revocations, provider networking or builder execution.
	write(strings.Replace(source(resolver), resolver, "127.0.0.1:1", 1))
	force(s)
	wait(s, "egress_restart_required", true)
	if requests.Load() != 2 || lookups.Load() != previousLookups {
		t.Fatal("live egress change reached the provider network")
	}
	stop()

	// Invalid metadata cannot start the saved core even with provider state on disk.
	write(strings.Replace(source(resolver), resolver, "unresolved.invalid:53", 1))
	s, stopInvalid := start()
	wait(s, "refresh_failed", false)
	if savedStarts.Load() != 0 {
		t.Fatal("saved core started before runtime metadata was validated")
	}
	stopInvalid()
	write(source(resolver))
	s, stopRecovered := start()
	waitService(t, s, func(status Status) bool {
		return requests.Load() == 3 && !status.Refreshing && status.LastEvent == "refresh_completed"
	})
	if savedStarts.Load() != 1 || requestsAtRecovery.Load() != 2 {
		t.Fatal("restart did not recover the saved core before provider networking")
	}
	force(s)
	waitService(t, s, func(status Status) bool {
		return requests.Load() == 4 && !status.Refreshing && status.LastEvent == "refresh_completed"
	})
	if lookups.Load() != previousLookups {
		t.Fatal("refresh after recovery bypassed the recovered core")
	}
	stopRecovered()

	// A restart must also skip a persisted router core owned by another bypass mark.
	// Exercise the same check when a marker selects the previous generation.
	savedPath := filepath.Join(dir, "sing.json")
	saved, err := os.ReadFile(savedPath)
	if err != nil {
		t.Fatal(err)
	}
	var foreign map[string]any
	if err := json.Unmarshal(saved, &foreign); err != nil {
		t.Fatal(err)
	}
	for _, outbound := range foreign["outbounds"].([]any) {
		if entry := outbound.(map[string]any); entry["routing_mark"] != nil {
			entry["routing_mark"] = 5
		}
	}
	if saved, err = json.Marshal(foreign); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, "activating")
	for path, content := range map[string][]byte{
		filepath.Join(dir, "sing.prev.json"): saved,
		marker:                               []byte("activating\n"),
		savedPath:                            []byte(`{"outbounds":[{"type":"direct","tag":"interrupted"}]}`),
	} {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(fmt.Sprintf(`{schema_version:1,runtime:{egress:{mode:'system',dns_server:%q}},sing_box(subscriptions)::error 'fixture'}`, resolver))
	s, _ = start()
	wait(s, "refresh_failed", false)
	if savedStarts.Load() != 1 || savedRejected.Load() != 1 {
		t.Fatal("incompatible saved core was not held before startup")
	}
	if contents, err := os.ReadFile(savedPath); err != nil || !bytes.Equal(contents, saved) {
		t.Fatalf("interrupted generation was not restored on disk: %v", err)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale activation marker was not cleared: %v", err)
	}
}

func syncStop(t *testing.T, cancel context.CancelFunc, done <-chan error) func() {
	t.Helper()
	return func() {
		if cancel == nil {
			return
		}
		cancel()
		cancel = nil
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("service did not stop")
		}
	}
}

func TestRouterNativeEgressValidationAndRecovery(t *testing.T) {
	ctx := engine.RuntimeContext(t.Context(), true)
	policy := settings.EgressPolicy{Mode: "system", BypassMark: 0x40000000, DNSServer: netip.MustParseAddrPort("192.0.2.1:53")}
	const native = `{
  "outbounds": [{"type":"direct","tag":"direct"},{"type":"socks","tag":"proxy","server":"192.0.2.1","server_port":1080}],
  "route": {"default_mark":"0x40000000","rule_set":[{"type":"remote","tag":"rule","url":"https://resource.invalid/rule.json","http_client":{"detour":"proxy"}}]},
  "dns":{"servers":[{"type":"udp","tag":"upstream","server":"192.0.2.53"}]}
}`
	rendered, err := render.Decode([]byte(native))
	if err != nil {
		t.Fatal(err)
	}
	if err := runtimeConfig(rendered, policy); err != nil {
		t.Fatal(err)
	}
	prepared, err := engine.PrepareConfig(ctx, rendered)
	if err != nil {
		t.Fatal(err)
	}
	options := prepared.Options()
	if err := validateNativeEgress(options, policy); err != nil {
		t.Fatal(err)
	}
	if uint32(options.Route.DefaultMark) != policy.BypassMark || options.Route.AutoDetectInterface || options.Route.RuleSet[0].RemoteOptions.HTTPClient.Detour != "proxy" {
		t.Fatal("native route did not inherit router egress or preserve the detour")
	}
	for _, conflict := range []struct{ field, definition string }{
		{"route", `{"auto_detect_interface":true}`},
		{"route", `{"default_mark":"0x1"}`},
		{"route", `{"default_interface":"wan0"}`},
		{"inbounds", `[{"type":"tun","auto_route":true,"auto_redirect":true}]`},
		{"outbounds", `[{"type":"direct","tag":"direct","routing_mark":"0x1"}]`},
		{"dns", `{"servers":[{"type":"udp","server":"192.0.2.4","bind_interface":"wan0"}]}`},
		{"http_clients", `[{"tag":"test","bind_interface":"wan0"}]`},
		{"ntp", `{"enabled":true,"bind_interface":"wan0"}`},
		{"route", `{"rule_set":[{"type":"remote","tag":"rule","url":"https://resource.invalid/rule.json","http_client":{"routing_mark":"0x1"}}]}`},
	} {
		t.Run(conflict.field+"/"+conflict.definition, func(t *testing.T) {
			rendered, err := render.Decode([]byte(fmt.Sprintf(`{%q:%s}`, conflict.field, conflict.definition)))
			if err != nil {
				t.Fatal(err)
			}
			if err := runtimeConfig(rendered, policy); err != nil {
				if !strings.Contains(err.Error(), "runtime.egress") {
					t.Fatal(err)
				}
				return
			}
			c, err := engine.PrepareConfig(ctx, rendered)
			if err != nil {
				t.Fatal(err)
			}
			if err := validateNativeEgress(c.Options(), policy); err == nil {
				t.Fatal("accepted conflicting native socket ownership")
			}
		})
	}
	if _, err := (coreFactory{ctx: ctx, egress: policy}).PrepareSaved(prepared.Export()); err != nil {
		t.Fatal(err)
	}
	changed := policy
	changed.BypassMark++
	for _, incompatible := range []settings.EgressPolicy{{}, changed} {
		if _, err := (coreFactory{ctx: ctx, egress: incompatible}).PrepareSaved(prepared.Export()); !errors.Is(err, errSavedEgress) {
			t.Fatalf("incompatible saved core was not rejected: %v", err)
		}
	}
	legacy := []byte(`{"outbounds":[{"type":"direct","tag":"direct"}]}`)
	if _, err := (coreFactory{ctx: ctx, egress: policy}).PrepareSaved(legacy); !errors.Is(err, errSavedEgress) {
		t.Fatalf("accepted saved core without router ownership: %v", err)
	}
}
