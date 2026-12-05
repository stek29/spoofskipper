// SPDX-License-Identifier: GPL-3.0-or-later

package subs

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	linkparser "github.com/stek29/spoofskipper/engine/internal/subs/links"
	"github.com/stek29/spoofskipper/engine/internal/subs/transform"
)

// provider serves one subscription per path: /a, /b, ... A handler that is
// nil answers 500.
type provider struct {
	mu       sync.Mutex
	handlers map[string]http.HandlerFunc
	calls    []string
	requests []*http.Request
}

func (p *provider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	name := strings.TrimPrefix(r.URL.Path, "/")
	p.calls = append(p.calls, name)
	p.requests = append(p.requests, r)
	handler := p.handlers[name]
	p.mu.Unlock()
	if handler == nil {
		http.Error(w, "private-url-do-not-log", http.StatusInternalServerError)
		return
	}
	handler(w, r)
}

func (p *provider) set(name string, handler http.HandlerFunc) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.handlers[name] = handler
}

func (p *provider) takeCalls() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	calls := p.calls
	p.calls = nil
	return calls
}

func body(text string, headers ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		for i := 0; i+1 < len(headers); i += 2 {
			w.Header().Set(headers[i], headers[i+1])
		}
		w.Write([]byte(text))
	}
}

const trojan = "trojan://secret@localhost:443#one"

type fixture struct {
	t      *testing.T
	state  string
	server *httptest.Server
	served *provider
	specs  map[string]any
	events []string
	clock  time.Time
}

func newFixture(t *testing.T, prefixes ...string) *fixture {
	if len(prefixes) == 0 {
		prefixes = []string{"a", "b"}
	}
	f := &fixture{t: t, state: filepath.Join(t.TempDir(), "state"),
		served: &provider{handlers: map[string]http.HandlerFunc{}}, clock: time.Unix(1_000_000, 0)}
	f.server = httptest.NewServer(f.served)
	t.Cleanup(f.server.Close)
	var list []any
	for _, prefix := range prefixes {
		list = append(list, map[string]any{"prefix": prefix, "url": f.server.URL + "/" + prefix,
			"tag_template": "{prefix}_{name}", "group_template": "{prefix}"})
	}
	f.specs = map[string]any{"subscriptions": list}
	return f
}

func (f *fixture) spec(i int) map[string]any {
	return f.specs["subscriptions"].([]any)[i].(map[string]any)
}

func (f *fixture) providers() *Providers {
	f.t.Helper()
	p, err := f.tryProviders()
	if err != nil {
		f.t.Fatal(err)
	}
	return p
}

func (f *fixture) tryProviders() (*Providers, error) {
	encoded, err := json.Marshal(f.specs)
	if err != nil {
		return nil, err
	}
	var raw map[string]any
	if err := decodeSingleJSON(encoded, &raw); err != nil {
		return nil, err
	}
	config, err := ParseConfig(raw)
	if err != nil {
		return nil, err
	}
	p, err := NewProvidersFromConfig(config, f.state, 7200, Fetcher{Client: f.server.Client()}, func(event string, fields map[string]any) {
		data, _ := json.Marshal(map[string]any{"event": event, "fields": fields})
		f.events = append(f.events, string(data))
	})
	if p != nil {
		p.now = func() time.Time { return f.clock }
	}
	return p, err
}

func (f *fixture) refresh(p *Providers, attempts map[string]time.Time, force bool) map[string]*Snapshot {
	f.t.Helper()
	pending, err := p.Refresh(context.Background(), attempts, force, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	return pending
}

// Python: test_partial_cached_merge_addition_removal_noop_ages.
func TestPartialRefreshCommitAndRemoval(t *testing.T) {
	f := newFixture(t)
	f.served.set("a", body(trojan))
	first := f.providers()
	ticks := 0
	pending, err := first.Refresh(context.Background(), nil, false, func() { ticks++ })
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 || pending["a"] == nil || ticks != 2 {
		t.Fatalf("pending %v, ticks %d", pending, ticks)
	}
	if _, err := os.Stat(SnapshotPath(f.state, "a")); !os.IsNotExist(err) {
		t.Fatal("snapshot written before commit")
	}
	if err := first.Commit(pending); err != nil {
		t.Fatal(err)
	}
	oldAge := pending["a"].FetchedAt
	second := f.providers()
	if !reflect.DeepEqual(canonical(t, second.Snapshots["a"].Output), canonical(t, pending["a"].Output)) {
		t.Fatal("reloaded snapshot differs")
	}
	f.served.set("b", body(trojan))
	f.clock = f.clock.Add(time.Second)
	updated := f.refresh(second, nil, false)
	if len(updated) != 2 || updated["a"].FetchedAt <= oldAge {
		t.Fatalf("updated %v", updated)
	}
	events := strings.Join(f.events, "\n")
	for _, private := range []string{"private-url", "secret", f.server.URL} {
		if strings.Contains(events, private) {
			t.Fatalf("log leaks %q", private)
		}
	}
	if err := second.Commit(updated); err != nil {
		t.Fatal(err)
	}
	f.specs["subscriptions"] = f.specs["subscriptions"].([]any)[:1]
	if third := f.providers(); len(third.Snapshots) != 1 || third.Snapshots["a"] == nil {
		t.Fatalf("snapshots after removal: %v", third.Snapshots)
	}
}

// Python: test_empty_and_malformed_keep_last_good.
func TestEmptyAndMalformedKeepLastGood(t *testing.T) {
	f := newFixture(t)
	f.served.set("a", body(trojan))
	f.served.set("b", body(trojan))
	p := f.providers()
	if err := p.Commit(f.refresh(p, nil, false)); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"", "garbage", "vless://bad@:nonnumeric"} {
		f.served.set("a", body(text))
		f.served.set("b", body(text))
		if pending := f.refresh(p, nil, false); !reflect.DeepEqual(pending, p.Snapshots) {
			t.Errorf("%q replaced the last good snapshot", text)
		}
	}
}

// Python: test_provider_deadlines_use_override_or_capped_advertisement.
func TestRefreshDeadlines(t *testing.T) {
	f := newFixture(t, "a", "b", "c", "d")
	f.spec(2)["refresh_seconds"] = 20000
	for name, hours := range map[string]string{"a": "1", "b": "12", "c": "1", "d": ""} {
		if hours == "" {
			f.served.set(name, body(trojan))
		} else {
			f.served.set(name, body(trojan, "Profile-Update-Interval", hours))
		}
	}
	start := f.clock
	at := func(s int) time.Time { return start.Add(time.Duration(s) * time.Second) }
	attempts := map[string]time.Time{}
	providers := f.providers()
	commit := func(force bool) {
		t.Helper()
		if err := providers.Commit(f.refresh(providers, attempts, force)); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(want ...string) {
		t.Helper()
		if got := f.served.takeCalls(); !reflect.DeepEqual(got, want) {
			t.Fatalf("calls %v, want %v", got, want)
		}
	}
	commit(false)
	expect("a", "b", "c", "d")
	providers = f.providers()
	if next := providers.NextRefresh(attempts); !next.Equal(at(3600)) {
		t.Fatalf("next %v", next.Sub(start))
	}
	f.clock = at(3600)
	commit(false)
	expect("a")
	f.clock = at(7200)
	commit(false)
	expect("a", "b", "d")
	if next := providers.NextRefresh(attempts); !next.Equal(at(10800)) {
		t.Fatalf("next %v", next.Sub(start))
	}
	commit(true)
	expect("a", "b", "c", "d")
	f.clock = at(10800)
	for _, name := range []string{"a", "b", "c", "d"} {
		f.served.set(name, nil)
	}
	if pending := f.refresh(providers, attempts, false); !reflect.DeepEqual(pending, providers.Snapshots) {
		t.Fatal("failures replaced snapshots")
	}
	if next := providers.NextRefresh(attempts); !next.Equal(at(14400)) {
		t.Fatalf("next after failures %v", next.Sub(start))
	}
	// Removed providers are forgotten, so re-adding one is due at once.
	attempts["gone"] = f.clock
	providers.NextRefresh(attempts)
	if _, ok := attempts["gone"]; ok {
		t.Fatal("removed provider kept")
	}
}

// Python: test_invalid_refresh_seconds_are_rejected.
func TestInvalidRefreshSecondsRejected(t *testing.T) {
	for _, value := range []any{nil, "3600", true, 0, -1, "1e400"} {
		f := newFixture(t)
		if value == "1e400" {
			value = json.RawMessage("1e400") // overflows to inf in Python
		}
		f.spec(0)["refresh_seconds"] = value
		if _, err := f.tryProviders(); err == nil || !strings.Contains(err.Error(), "refresh_seconds") {
			t.Errorf("%v: got %v", value, err)
		}
	}
}

func TestParserProviderTags(t *testing.T) {
	if errors.Is(linkparser.ValidateOutbound(map[string]any{"type": "hysteria2"}), linkparser.ErrUnsupportedOutbound) {
		t.Skip("mixed protocol fixture requires a QUIC-enabled build")
	}
	const links = "vless://uuid@localhost:443?security=reality&pbk=public&sid=01#vl\n" +
		"trojan://secret@localhost:443?security=tls&type=ws&path=%2F#tr\n" +
		"ss://YWVzLTEyOC1nY206cGFzcw==@localhost:443#ss\n" +
		"vmess://eyJhZGQiOiAibG9jYWxob3N0IiwgInBvcnQiOiAiNDQzIiwgImlkIjogInV1aWQiLCAicHMiOiAidm0ifQ==\n" +
		"hy2://pass@localhost:443?sni=example.test#hy\n" +
		"hysteria2://pass@localhost:443?obfs=salamander&obfs-password=x#hyb"
	want := [][2]string{
		{"a_vl", "vless"}, {"a_tr", "trojan"}, {"a_ss", "shadowsocks"},
		{"a_vm", "vmess"}, {"a_hy", "hysteria2"}, {"a_hyb", "hysteria2"},
	}
	for _, encoded := range []string{links, base64.StdEncoding.EncodeToString([]byte(links))} {
		f := newFixture(t, "a")
		f.served.set("a", body(encoded))
		f.spec(0)["tag_template"] = "{prefix}_{name}"
		pending := f.refresh(f.providers(), nil, false)
		if pending["a"] == nil {
			t.Fatalf("refresh failed: %v", f.events)
		}
		outbounds := pending["a"].Output.Outbounds
		if len(outbounds) != len(want) {
			t.Fatalf("got %d outbounds, want %d", len(outbounds), len(want))
		}
		for i, outbound := range outbounds {
			if outbound["tag"] != want[i][0] || outbound["type"] != want[i][1] {
				t.Errorf("outbound %d: got tag/type %q/%q, want %q/%q",
					i, outbound["tag"], outbound["type"], want[i][0], want[i][1])
			}
		}
	}
}

func TestParserProviderWarningsAndExcludedXHTTP(t *testing.T) {
	options, err := transform.ParseOptions(map[string]any{"url": "https://example.test"})
	if err != nil {
		t.Fatal(err)
	}
	const input = "vless://uuid@localhost:443?type=xhttp&encryption=unsupported#excluded\n" +
		"vless://uuid@localhost:443?type=splithttp&encryption=unsupported#excluded\n" +
		"vless://uuid@localhost:443?sb.transport.type=splithttp&encryption=unsupported#excluded\n" +
		"trojan://secret@localhost:443?private-parameter=private-value#usable"
	calls := 0
	output, err := ParseBody(input, options, func(event string, fields map[string]any) {
		calls++
		if event != "subscription_link_warnings" || !reflect.DeepEqual(fields, map[string]any{"count": 1}) {
			t.Errorf("unexpected warning event %q with fields %v", event, fields)
		}
	})
	if err != nil || len(output.Outbounds) != 1 || output.Outbounds[0]["tag"] != "usable" || calls != 1 {
		t.Fatalf("got %d outbounds, %d warning events and error %v", len(output.Outbounds), calls, err)
	}
	options.ExcludeTransportTypes = nil
	for _, link := range strings.Split(input, "\n")[:3] {
		if _, err := ParseBody(link, options, nil); err == nil || !strings.Contains(err.Error(), "xhttp") {
			t.Fatalf("want xHTTP refusal, got %v", err)
		}
	}
}

// Python: test_fetch_is_bounded.
func TestFetchBounds(t *testing.T) {
	served := &provider{handlers: map[string]http.HandlerFunc{}}
	server := httptest.NewServer(served)
	defer server.Close()
	fetcher := Fetcher{Client: server.Client()}
	served.set("big", func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(strings.Repeat("x", MaxBodyBytes+1)))
	})
	if _, _, err := fetcher.Fetch(context.Background(), server.URL+"/big", nil); !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("big body: %v", err)
	}
	served.set("ok", body(" ok\n"))
	if text, _, err := fetcher.Fetch(context.Background(), server.URL+"/ok", nil); err != nil || text != "ok" {
		t.Fatalf("strip: %q %v", text, err)
	}
	for value, want := range map[string]float64{" 12 ": 43200, "": 0, "0": 0, "-2": 0, "2.5": 0, "garbage": 0} {
		served.set("meta", body("ok", "Profile-Update-Interval", value))
		_, metadata, err := fetcher.Fetch(context.Background(), server.URL+"/meta", nil)
		if err != nil || metadata.ProfileRefreshSeconds != want {
			t.Errorf("%q: %v %v", value, metadata, err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := fetcher.Fetch(ctx, server.URL+"/ok", nil); err != ErrFetchDeadline {
		t.Fatalf("cancelled: %v", err)
	}
	if _, _, err := fetcher.Fetch(context.Background(), server.URL+"/missing?token=private", nil); !errors.Is(err, ErrHTTPStatus) ||
		strings.Contains(err.Error(), "private") {
		t.Fatalf("status error: %v", err)
	}
	if _, _, err := fetcher.Fetch(context.Background(), "http://127.0.0.1:1/?token=private", nil); !errors.Is(err, ErrFetchFailed) {
		t.Fatalf("dial error: %v", err)
	}
}

// Python: test_provider_headers_reach_http_request_and_stay_provider_specific.
func TestProviderHeaders(t *testing.T) {
	f := newFixture(t)
	f.spec(0)["headers"] = map[string]any{"user-agent": "ExampleClient/1.0", "X-Hwid": "fixture-device-123", "Host": "virtual.example.test"}
	f.served.set("a", body(trojan, "Profile-Update-Interval", "6"))
	f.served.set("b", body(trojan))
	providers := f.providers()
	providers.Fetcher = Fetcher{}
	pending := f.refresh(providers, nil, false)
	if pending["a"].ProfileRefreshSeconds != 21600 {
		t.Fatalf("metadata %v", pending["a"].ProfileRefreshSeconds)
	}
	a, b := f.served.requests[0], f.served.requests[1]
	if a.Host != "virtual.example.test" || a.Host == b.Host || !a.Close || !b.Close {
		t.Fatal("expected provider-specific Host and one-shot connections")
	}
	if a.Header.Get("User-Agent") != "ExampleClient/1.0" || a.Header.Get("X-Hwid") != "fixture-device-123" {
		t.Fatalf("provider headers: %v", a.Header)
	}
	if b.Header.Get("User-Agent") != UserAgent || b.Header.Get("X-Hwid") != "" || b.Header.Get("Accept") != "*/*" {
		t.Fatalf("default headers: %v", b.Header)
	}
}

// Python: test_invalid_headers_are_rejected_without_values_in_errors.
func TestInvalidHeadersRejectedWithoutValues(t *testing.T) {
	for _, headers := range []any{[]any{}, map[string]any{"bad\nname": "private"},
		map[string]any{"x-hwid": "private\r\ninjected: yes"}, map[string]any{"x-hwid": 42},
		map[string]any{"User-Agent": "a", "user-agent": "b"}} {
		f := newFixture(t)
		f.spec(0)["headers"] = headers
		if _, err := f.tryProviders(); err == nil || strings.Contains(err.Error(), "private") {
			t.Errorf("%v: got %v", headers, err)
		}
	}
}

// Python: test_hwid_rejection_retains_snapshot_without_logging_headers.
func TestHWIDRejectionKeepsSnapshot(t *testing.T) {
	f := newFixture(t)
	f.served.set("a", body(trojan))
	f.served.set("b", body(trojan))
	p := f.providers()
	if err := p.Commit(f.refresh(p, nil, false)); err != nil {
		t.Fatal(err)
	}
	for _, header := range []string{"x-hwid-not-supported", "x-hwid-max-devices-reached", "x-hwid-limit"} {
		f.served.set("a", body(trojan, header, "true"))
		f.served.set("b", body(trojan, header, "1"))
		if pending := f.refresh(p, nil, false); !reflect.DeepEqual(pending, p.Snapshots) {
			t.Errorf("%s replaced snapshots", header)
		}
	}
	if !strings.Contains(strings.Join(f.events, "\n"), ErrHWIDRejected.Error()) {
		t.Fatal("HWID rejection not logged")
	}
}

// Python: test_conflict_and_unique_prefix (the prefix half).
func TestDuplicatePrefixRejected(t *testing.T) {
	f := newFixture(t)
	f.spec(1)["prefix"] = "a"
	if _, err := f.tryProviders(); err == nil {
		t.Fatal("expected an error")
	}
}

// Python: test_bootstrap_seeds_all_providers_or_nothing.
func TestBootstrapAllOrNothing(t *testing.T) {
	f := newFixture(t)
	f.served.set("a", body(trojan))
	if err := Bootstrap(context.Background(), f.providers()); err == nil {
		t.Fatal("partial bootstrap succeeded")
	}
	if _, err := os.Stat(filepath.Join(f.state, "providers")); !os.IsNotExist(err) {
		t.Fatal("partial bootstrap wrote snapshots")
	}
	if last := f.events[len(f.events)-1]; last != `{"event":"bootstrap_failed","fields":{"missing":["b"]}}` {
		t.Fatalf("last event %s", last)
	}
	f.served.set("b", body(trojan))
	if err := Bootstrap(context.Background(), f.providers()); err != nil {
		t.Fatal(err)
	}
	if p := f.providers(); len(p.Snapshots) != 2 {
		t.Fatalf("snapshots %v", p.Snapshots)
	}
}

// Snapshots are written like state.write_json and read back exactly.
func TestSnapshotFormat(t *testing.T) {
	state := t.TempDir()
	s := &Snapshot{Provider: "🇰🇿", FetchedAt: 1.5, ProfileRefreshSeconds: 3600, Output: Output{
		Outbounds: []map[string]any{{"tag": "🇰🇿 <x>", "type": "direct", "port": json.Number("9007199254740993")}},
		Groups:    map[string][]string{"g": {"🇰🇿 <x>"}}}}
	if err := WriteSnapshot(state, s); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(SnapshotPath(state, "🇰🇿"))
	text := string(data)
	if !strings.HasSuffix(text, "}\n") || !strings.Contains(text, "\n  \"provider\": \"🇰🇿\"") ||
		!strings.Contains(text, "<x>") || !strings.Contains(text, "9007199254740993") {
		t.Fatalf("format:\n%s", text)
	}
	info, _ := os.Stat(filepath.Join(state, "providers"))
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("providers dir mode %v", info.Mode())
	}
	read, err := ReadSnapshot(state, "🇰🇿")
	if err != nil || canonical(t, read) != canonical(t, s) {
		t.Fatalf("round trip: %v", err)
	}
	if matches, _ := filepath.Glob(filepath.Join(state, "providers", ".manager-*")); len(matches) != 0 {
		t.Fatalf("temporary files left: %v", matches)
	}
}

func canonical(t *testing.T, value any) string {
	t.Helper()
	if raw, ok := value.(json.RawMessage); ok {
		var decoded any
		decoder := json.NewDecoder(strings.NewReader(string(raw)))
		decoder.UseNumber()
		if err := decoder.Decode(&decoded); err != nil {
			t.Fatal(err)
		}
		value = decoded
	}
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	// Round-trip through any so struct fields and maps sort the same way.
	var generic any
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.UseNumber()
	if err := decoder.Decode(&generic); err != nil {
		t.Fatal(err)
	}
	data, _ = json.Marshal(generic)
	return string(data)
}

func utlsFingerprint(outbound map[string]any) string {
	tls, _ := outbound["tls"].(map[string]any)
	utls, _ := tls["utls"].(map[string]any)
	fingerprint, _ := utls["fingerprint"].(string)
	return fingerprint
}

func TestSubscriptionFingerprintModes(t *testing.T) {
	const reality = "vless://uuid@localhost:443?security=reality&pbk=public&sid=01"
	links := strings.Join([]string{
		"trojan://secret@localhost:443?fp=edge#edge",
		"trojan://secret@localhost:443?fp=IOS#ios",
		"trojan://secret@localhost:443?fp=android#android",
		reality + "&fp=qq#reality_qq",
		reality + "&fp=android#reality_android",
		reality + "#reality_none",
		"trojan://secret@localhost:443?fp=hellochrome_120#xray_name",
		"trojan://secret@localhost:443?fp=unsafe#unsafe",
		"trojan://secret@localhost:443?fp=private-unknown#unknown",
		"trojan://secret@localhost:443#none",
	}, "\n")
	f := newFixture(t, "inherit", "explicit", "own", "preserve", "empty")
	for _, prefix := range []string{"inherit", "explicit", "own", "preserve", "empty"} {
		f.served.set(prefix, body(links))
	}
	f.spec(1)["fingerprints"] = "inherit"
	f.spec(2)["fingerprints"] = []any{"firefox"}
	f.spec(3)["fingerprints"] = "preserve"
	f.spec(4)["fingerprints"] = []any{}
	f.specs["outbound_settings"] = map[string]any{"fingerprints": []any{"safari"}}
	pending := f.refresh(f.providers(), nil, false)

	all := func(fingerprint string) map[string]string {
		want := map[string]string{}
		for _, name := range []string{"edge", "ios", "android", "reality_qq", "reality_android",
			"reality_none", "xray_name", "unsafe", "unknown", "none"} {
			want[name] = fingerprint
		}
		return want
	}
	preserved := all("safari")
	maps.Copy(preserved, map[string]string{"edge": "edge", "ios": "ios", "android": "android", "reality_qq": "qq"})
	// No pool: the links as the parser reads them, Chrome's by default and none
	// for a name sing-box does not know.
	parsed := map[string]string{"edge": "edge", "ios": "ios", "android": "android", "reality_qq": "qq",
		"reality_android": "android", "reality_none": "chrome", "xray_name": "chrome", "unsafe": "",
		"unknown": "", "none": "chrome"}
	for prefix, want := range map[string]map[string]string{
		"inherit": all("safari"), "explicit": all("safari"), "own": all("firefox"),
		"preserve": preserved, "empty": parsed,
	} {
		snapshot := pending[prefix]
		if snapshot == nil {
			t.Fatalf("%s: refresh failed: %v", prefix, f.events)
		}
		got := map[string]string{}
		for _, outbound := range snapshot.Output.Outbounds {
			if _, marked := outbound[transform.SuppliedFingerprintKey]; marked {
				t.Errorf("%s: the mark of a supplied fingerprint was left in %v", prefix, outbound["tag"])
			}
			got[strings.TrimPrefix(outbound["tag"].(string), prefix+"_")] = utlsFingerprint(outbound)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got fingerprints %v, want %v", prefix, got, want)
		}
	}
}

func TestSubscriptionFingerprintSettingValidated(t *testing.T) {
	for _, invalid := range []any{nil, "keep", "own", "", "chrome", []any{"android"}, []any{"chrome", "private-unknown"},
		[]any{"chrome", "chrome"}, []any{1}, map[string]any{"mode": "preserve"}, json.Number("1")} {
		f := newFixture(t, "a")
		f.spec(0)["fingerprints"] = invalid
		_, err := f.tryProviders()
		if err == nil {
			t.Errorf("accepted fingerprints %#v", invalid)
		} else if strings.Contains(err.Error(), "private") || strings.Contains(err.Error(), f.server.URL) {
			t.Errorf("error quotes input: %v", err)
		}
	}
	for _, valid := range []any{"inherit", "preserve", []any{}, []any{"chrome", "randomized"}} {
		f := newFixture(t, "a")
		f.spec(0)["fingerprints"] = valid
		if _, err := f.tryProviders(); err != nil {
			t.Errorf("rejected fingerprints %#v: %v", valid, err)
		}
	}
}
