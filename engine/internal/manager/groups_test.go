// SPDX-License-Identifier: GPL-3.0-or-later

package manager

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/config"
	"github.com/stek29/spoofskipper/engine/internal/measure"
	"github.com/stek29/spoofskipper/engine/internal/policy"
	"github.com/stek29/spoofskipper/engine/internal/settings"
	"github.com/stek29/spoofskipper/engine/internal/subs"
)

func TestProviderGroupsOnRefresh(t *testing.T) {
	dir := t.TempDir()
	const source = `{
	  schema_version: 1,
	  providers: {subscriptions: [{prefix: 'feed', url: 'https://example.test/'}]},
	  probes: {enabled: true},
	  selection: {
	    managed_selectors: ['choice'],
	    outbound_providers: {'fixed 🇫🇮': 'alias'},
	    provider_groups: [
	      {name: 'inside', provider: 'feed', tag_regex: '🇫🇮|🇪🇺|🇬🇧|🇨🇭'},
	      {name: 'outside', provider: 'feed', tag_regex: '[🇦-🇿]{2}', exclude_regex: '🇫🇮|🇪🇺|🇬🇧|🇨🇭'},
	      {name: 'turkey', provider: 'feed', tag_regex: '🇹🇷'},
	      {name: 'via', tag_regex: '^feed_🇰🇿.* via relay$'},
	    ],
	    provider_weights: {feed: 2, alias: 3},
	    selector_provider_weights: {choice: {feed: 4, outside: 5}},
	    provider_shortlist_sizes: {inside: 8, outside: 8},
	    selector_priorities: {
	      choice: [['outside'], ['inside']],
	      video: [['turkey'], ['feed']],
	      legacy: [['alias'], ['feed']],
	    },
	  },
	  sing_box(s):: {
	    local nodes = s.outbounds + [{type: 'trojan', tag: 'feed_🇰🇿 via relay', server: 'relay.invalid'}],
	    outbounds: nodes + [{type: 'selector', tag: 'choice', outbounds: [o.tag for o in nodes]}],
	  },
	}`
	if err := os.WriteFile(filepath.Join(dir, config.DefaultEntrypoint), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	g, err := config.Load(t.Context(), dir, "", true)
	if err != nil {
		t.Fatal(err)
	}
	p := &subs.Providers{Config: g.Providers}
	refresh := func(tags ...string) map[string]policy.Candidate {
		t.Helper()
		snap := &subs.Snapshot{}
		for _, tag := range tags {
			snap.Output.Outbounds = append(snap.Output.Outbounds, map[string]any{"type": "trojan", "tag": tag, "server": "example.test"})
		}
		next, err := prepare(t.Context(), g, p, map[string]*subs.Snapshot{"feed": snap}, true)
		if err != nil {
			t.Fatal(err)
		}
		result := map[string]policy.Candidate{}
		for _, c := range next.candidates {
			result[c.Key.Tag] = c
		}
		if len(next.candidates) != len(tags)+1 || len(result) != len(next.candidates) {
			t.Fatal("missing or duplicate leaf")
		}
		return result
	}
	old := refresh("🏴‍☠️ 🇫🇮 FN", "fixed 🇫🇮", "🏴‍☠️")
	if c := old["🏴‍☠️ 🇫🇮 FN"]; c.ProbeGroup != "inside" || c.Weight != 2 {
		t.Fatal(c)
	}
	if c := old["fixed 🇫🇮"]; c.Provider != "alias" || c.Weight != 3 || len(c.Groups) != 0 {
		t.Fatal(c)
	}
	if c := old["🏴‍☠️"]; len(c.Groups) != 0 {
		t.Fatal(c)
	}
	if c := old["feed_🇰🇿 via relay"]; !slices.Equal(c.Groups, []string{"via"}) || c.ProbeGroup != "" {
		t.Fatal(c)
	}
	fresh := refresh("🏴‍☠️ 🇹🇷 FN", "new 🇪🇺", "fixed 🇫🇮")
	if _, ok := fresh["🏴‍☠️ 🇫🇮 FN"]; ok {
		t.Fatal("renamed node retained")
	}
	a, b, x := fresh["🏴‍☠️ 🇹🇷 FN"], fresh["new 🇪🇺"], fresh["fixed 🇫🇮"]
	if !slices.Equal(a.Groups, []string{"outside", "turkey"}) || a.ProbeGroup != "outside" || b.ProbeGroup != "inside" {
		t.Fatal(a, b)
	}
	checkGroupPolicy(t, g.Settings, a, b, x)
}

func checkGroupPolicy(t *testing.T, cfg settings.Settings, a, b, x policy.Candidate) {
	t.Helper()
	cs := map[policy.Key]policy.Candidate{a.Key: a, b.Key: b, x.Key: x}
	ss := map[policy.Key]*policy.Sample{a.Key: policy.NewSample(), b.Key: policy.NewSample(), x.Key: policy.NewSample()}
	members := []string{a.Key.Tag, b.Key.Tag, x.Key.Tag}
	now := time.Unix(1000, 0)
	prove := func(k policy.Key) {
		ss[k].Record(measure.Result{Probe: measure.Throttle, OK: true, Bytes: measure.ThresholdBytes}, now, 2)
	}
	prove(b.Key)
	prove(x.Key)
	pol := policy.New()
	decide := func(selector, current string) policy.Decision {
		return pol.Decide(selector, current, cs, ss, now, cfg, members)
	}
	if d := decide("choice", a.Key.Tag); d.Reason != "priority_health_unknown" {
		t.Fatalf("unknown: %+v", d)
	}
	ss[a.Key].Health, ss[a.Key].FailedAt = policy.Failed, now
	if d := decide("choice", a.Key.Tag); d.Reason != "health_failover" || d.Target == nil || *d.Target != b.Key {
		t.Fatalf("fallback: %+v", d)
	}
	pol.Observe("choice", b.Key.Tag, now)
	prove(a.Key)
	now = now.Add(settings.Hold)
	if d := decide("choice", b.Key.Tag); d.Reason != "priority_return_test" {
		t.Fatalf("return test: %+v", d)
	}
	prove(a.Key)
	if d := decide("choice", b.Key.Tag); d.Reason != "priority_return" || d.Target == nil || *d.Target != a.Key {
		t.Fatalf("return: %+v", d)
	}
	for selector, want := range map[string]policy.Key{"video": a.Key, "legacy": x.Key} {
		if d := decide(selector, ""); d.Target == nil || *d.Target != want {
			t.Fatalf("%s: %+v", selector, d)
		}
	}
	details := pol.Explain("choice", b.Key.Tag, cs, ss, now, cfg, members)
	if len(details.Candidates) != len(cs) {
		t.Fatal("incomplete candidate status")
	}
	for _, detail := range details.Candidates {
		switch detail.Key {
		case a.Key:
			if detail.Tier == nil || *detail.Tier != 1 || detail.Eligibility != "eligible" || !detail.WeightOverride || detail.Score.Weight != 5 {
				t.Fatal(detail)
			}
		case b.Key:
			if detail.Tier == nil || *detail.Tier != 2 || detail.Eligibility != "higher_tier_preferred" || detail.Score.Weight != 4 {
				t.Fatal(detail)
			}
		case x.Key:
			if detail.Eligibility != "excluded_provider" {
				t.Fatal(detail)
			}
		}
	}
}
