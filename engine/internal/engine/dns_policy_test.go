// SPDX-License-Identifier: GPL-3.0-or-later

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/service"
	"github.com/stek29/spoofskipper/engine/internal/config"
	"github.com/stretchr/testify/require"
)

func TestFakeIPRuleSetAdmission(t *testing.T) {
	ctx := BaseContext(context.Background())
	raw := []byte(`{
	  "dns":{"servers":[{"type":"fakeip"}],"rules":[
	    {"type":"logical","mode":"and","server":"0","rules":[
	      {"rule_set":"required"},{"invert":true,"rule_set":"exclusion"}
	    ]}
	  ]},
	  "route":{"rule_set":[
	    {"type":"remote","url":"https://list.test/{tag}.srs","tag":["required","optional","exclusion"]},
	    {"type":"local","path":"manual.json","tag":"manual","require_nonempty":true}
	  ]}
	}`)
	opts, err := Parse(ctx, raw)
	require.NoError(t, err)
	require.Len(t, opts.Route.RuleSet, 4)
	for _, set := range opts.Route.RuleSet {
		require.Equal(t, set.Tag[0] == "required" || set.Tag[0] == "manual", set.RequireNonempty)
	}
	for _, test := range []struct {
		match   string
		invalid bool
	}{
		{`"query_type":"A","rule_set":[]`, true},
		{`"query_type":"A"`, false},
		{`"query_type":"A","rule_set":[],"domain":"qualified.test"`, false},
	} {
		for _, match := range []string{
			test.match,
			fmt.Sprintf(`"type":"logical","mode":"and","rules":[{"type":"logical","mode":"or","rules":[{%s}]}]`, test.match),
		} {
			raw := fmt.Sprintf(`{"dns":{"servers":[{"type":"fakeip","tag":"synthetic"}],"rules":[{"server":"synthetic",%s}]}}`, match)
			_, err := Parse(ctx, []byte(raw))
			require.Equal(t, test.invalid, err != nil, match)
		}
	}
}

// Return a real address or SVCB hint to make accidental upstream use observable.
func policyResolver(t *testing.T) (int, *atomic.Int32) {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	calls := new(atomic.Int32)
	ready := make(chan struct{})
	server := &mdns.Server{PacketConn: conn, NotifyStartedFunc: func() { close(ready) }, Handler: mdns.HandlerFunc(func(w mdns.ResponseWriter, r *mdns.Msg) {
		calls.Add(1)
		q := r.Question[0]
		var data string
		switch q.Qtype {
		case mdns.TypeA:
			data = "A 192.0.2.1"
		case mdns.TypeAAAA:
			data = "AAAA 2001:db8::1"
		case mdns.TypeHTTPS:
			data = "HTTPS 1 . ipv4hint=192.0.2.1"
		case mdns.TypeSVCB:
			data = "SVCB 1 . ipv4hint=192.0.2.1"
		}
		rr, err := mdns.NewRR(q.Name + " 300 IN " + data)
		if err != nil {
			t.Error(err)
			return
		}
		resp := new(mdns.Msg).SetReply(r)
		resp.Answer = []mdns.RR{rr}
		if err := w.WriteMsg(resp); err != nil {
			t.Error(err)
		}
	})}
	go func() {
		if err := server.ActivateAndServe(); err != nil {
			t.Error(err)
		}
	}()
	<-ready
	t.Cleanup(func() { require.NoError(t, server.Shutdown()) })
	return conn.LocalAddr().(*net.UDPAddr).Port, calls
}

type failingReservation struct{ adapter.CacheFile }

func (f failingReservation) FakeIPReserve(*adapter.FakeIPMetadata, netip.Addr, netip.Addr) error {
	return errors.New("synthetic allocation failure")
}

func TestTemplateFakeIPDNS(t *testing.T) {
	port, calls := policyResolver(t)
	dir := t.TempDir()
	template, err := os.ReadFile("../../../config/sing/spoofskipper.jsonnet")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "spoofskipper.jsonnet"), template, 0600))
	const site = `{ overrides(subscriptions):: {
	  default_dns: {type:"udp",server:"127.0.0.1",server_port:%d},
	  ipv6_only_rule_sets: [], proxy_geosites: [], proxy_rule_sets: ["protected"],
	  extra_rule_sets: [{type:"local",tag:["optional","protected"],path:"{tag}.json"}],
	  cache_file: {enabled:true,path:"cache.db",store_fakeip:true,store_dns:true},
	  auto_detect_interface:false,
	} }`
	require.NoError(t, os.WriteFile(filepath.Join(dir, "local-spoofskipper.jsonnet"), []byte(fmt.Sprintf(site, port)), 0600))
	ctx := BaseContext(WithBasePath(context.Background(), dir))
	g, err := config.Load(ctx, dir, "", true)
	require.NoError(t, err)
	tree, err := g.Build(ctx, nil, true)
	require.NoError(t, err)
	// Exercise the real DNS router without opening the template's TUN or port 53.
	delete(tree, "inbounds")
	delete(tree["route"].(map[string]any), "rules")
	tree["log"] = map[string]any{"disabled": true}
	raw, err := json.Marshal(tree)
	require.NoError(t, err)
	opts, err := Parse(ctx, raw)
	require.NoError(t, err)
	path := filepath.Join(dir, "protected.json")
	empty := []byte(`{"version":4,"rules":[]}`)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "optional.json"), empty, 0600))
	require.NoError(t, os.WriteFile(path, empty, 0600))
	_, err = Start(ctx, opts)
	require.ErrorContains(t, err, "required rule-set is empty")
	require.NoError(t, os.WriteFile(path, []byte(`{"version":4,"rules":[{"domain":"seed.test"}]}`), 0600))
	run := func(fail bool) *Instance {
		t.Helper()
		opts, err := Parse(ctx, raw)
		require.NoError(t, err)
		instance, err := startConfigured(ctx, opts, nil, false, func(ctx context.Context) error {
			if fail {
				service.MustRegister[adapter.CacheFile](ctx, failingReservation{service.FromContext[adapter.CacheFile](ctx)})
			}
			return nil
		})
		require.NoError(t, err)
		return instance
	}
	query := func(instance *Instance, kind uint16) (*mdns.Msg, error) {
		router := service.FromContext[adapter.DNSRouter](instance.Context())
		return router.Exchange(ctx, new(mdns.Msg).SetQuestion("warm.test.", kind), adapter.DNSQueryOptions{})
	}
	t.Run("warm cache then reload", func(t *testing.T) {
		instance := run(false)
		defer instance.Close()
		kinds := []uint16{mdns.TypeA, mdns.TypeAAAA, mdns.TypeHTTPS, mdns.TypeSVCB}
		for _, kind := range kinds {
			resp, err := query(instance, kind)
			require.NoError(t, err)
			require.Len(t, resp.Answer, 1)
			resp, err = query(instance, kind)
			require.NoError(t, err)
			require.Len(t, resp.Answer, 1)
		}
		require.Equal(t, int32(len(kinds)), calls.Load())
		require.NoError(t, os.WriteFile(path, []byte(`{"version":4,"rules":[{"domain_suffix":"test"}]}`), 0600))
		set, ok := service.FromContext[adapter.Router](instance.Context()).RuleSet("protected")
		require.True(t, ok)
		require.Eventually(t, func() bool { return set.Match(&adapter.InboundContext{Domain: "warm.test"}) }, 5*time.Second, 10*time.Millisecond)
		for _, kind := range kinds {
			resp, err := query(instance, kind)
			require.NoError(t, err)
			require.Equal(t, mdns.RcodeSuccess, resp.Rcode)
			switch kind {
			case mdns.TypeA:
				require.Len(t, resp.Answer, 1)
				require.True(t, netip.MustParsePrefix("48.0.0.0/21").Contains(netip.MustParseAddr(resp.Answer[0].(*mdns.A).A.String())))
			case mdns.TypeAAAA:
				require.Len(t, resp.Answer, 1)
				require.True(t, netip.MustParsePrefix("3000::/18").Contains(netip.MustParseAddr(resp.Answer[0].(*mdns.AAAA).AAAA.String())))
			default:
				require.Empty(t, resp.Answer)
			}
		}
		require.Equal(t, int32(len(kinds)), calls.Load())
	})
	t.Run("allocation failure", func(t *testing.T) {
		instance := run(true)
		defer instance.Close()
		before := calls.Load()
		router := service.FromContext[adapter.DNSRouter](instance.Context())
		for _, kind := range []uint16{mdns.TypeA, mdns.TypeAAAA} {
			msg, err := router.Exchange(ctx, new(mdns.Msg).SetQuestion("fresh.test.", kind), adapter.DNSQueryOptions{})
			require.ErrorContains(t, err, "synthetic allocation failure")
			require.Nil(t, msg)
		}
		require.Equal(t, before, calls.Load())
	})
	t.Run("authored resolver precedence", func(t *testing.T) {
		// Put the same name in the earlier IPv6-only group and the FakeIP group.
		require.NoError(t, os.WriteFile(filepath.Join(dir, "optional.json"), []byte(`{"version":4,"rules":[{"domain":"overlap.test"}]}`), 0600))
		overlapSite := strings.Replace(fmt.Sprintf(site, port), "ipv6_only_rule_sets: []", `ipv6_only_rule_sets: ["optional"]`, 1)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "local-spoofskipper.jsonnet"), []byte(overlapSite), 0600))
		g, err := config.Load(ctx, dir, "", true)
		require.NoError(t, err)
		tree, err := g.Build(ctx, nil, true)
		require.NoError(t, err)
		delete(tree, "inbounds")
		delete(tree["route"].(map[string]any), "rules")
		tree["log"] = map[string]any{"disabled": true}
		raw, err := json.Marshal(tree)
		require.NoError(t, err)
		opts, err := Parse(ctx, raw)
		require.NoError(t, err)
		instance, err := Start(ctx, opts)
		require.NoError(t, err)
		defer instance.Close()
		router := service.FromContext[adapter.DNSRouter](instance.Context())
		before := calls.Load()
		// The real AAAA record comes from the upstream, not the FakeIP range.
		resp, err := router.Exchange(ctx, new(mdns.Msg).SetQuestion("overlap.test.", mdns.TypeAAAA), adapter.DNSQueryOptions{})
		require.NoError(t, err)
		require.Equal(t, mdns.RcodeSuccess, resp.Rcode)
		require.Len(t, resp.Answer, 1)
		require.Equal(t, "2001:db8::1", resp.Answer[0].(*mdns.AAAA).AAAA.String())
		require.Equal(t, before+1, calls.Load())
		// A, HTTPS and SVCB get empty answers instead of FakeIP addresses.
		for _, kind := range []uint16{mdns.TypeA, mdns.TypeHTTPS, mdns.TypeSVCB} {
			resp, err := router.Exchange(ctx, new(mdns.Msg).SetQuestion("overlap.test.", kind), adapter.DNSQueryOptions{})
			require.NoError(t, err)
			require.Equal(t, mdns.RcodeSuccess, resp.Rcode)
			require.Empty(t, resp.Answer)
		}
		require.Equal(t, before+1, calls.Load())
	})

}
