// SPDX-License-Identifier: GPL-3.0-or-later

package subs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/stek29/spoofskipper/engine/internal/subs/links"
	"github.com/stek29/spoofskipper/engine/internal/subs/transform"
)

// DefaultRefreshSeconds is Settings.refresh_seconds.
const DefaultRefreshSeconds = 7200

// Logger receives structured events. Fields never hold URLs, headers or
// upstream error text.
type Logger func(event string, fields map[string]any)

// Providers keeps the last-good snapshot of every configured subscription
// and refreshes them. It mirrors subscriptions.Providers.
type Providers struct {
	Config   Config
	StateDir string
	// RefreshSeconds is the default and the cap for advertised intervals.
	RefreshSeconds float64
	Fetcher        Fetcher
	Log            Logger
	Observe        func(Observation)
	// Snapshots are the committed snapshots by prefix.
	Snapshots map[string]*Snapshot

	now func() time.Time
}

// NewProvidersFromConfig reads snapshots for an already validated provider list.
func NewProvidersFromConfig(config Config, stateDir string, refreshSeconds float64, fetcher Fetcher, log Logger) (*Providers, error) {
	if refreshSeconds <= 0 {
		refreshSeconds = DefaultRefreshSeconds
	}
	if log == nil {
		log = func(string, map[string]any) {}
	}
	snapshots, err := readSnapshots(stateDir, config.Subscriptions)
	if err != nil {
		return nil, err
	}
	return &Providers{Config: config, StateDir: stateDir, RefreshSeconds: refreshSeconds,
		Fetcher: fetcher, Log: log, Snapshots: snapshots, now: time.Now}, nil
}

// RefreshAt is when spec is next due: its own refresh_seconds, or else the
// provider's advertised interval capped at RefreshSeconds, after the last
// attempt. A provider never attempted is due now.
func (p *Providers) RefreshAt(spec Spec, attempts map[string]time.Time) time.Time {
	last, ok := attempts[spec.Prefix]
	if !ok {
		return time.Time{}
	}
	return last.Add(seconds(p.RefreshInterval(spec)))
}

// RefreshInterval is the effective polling interval in seconds.
func (p *Providers) RefreshInterval(spec Spec) float64 {
	interval := spec.RefreshSeconds
	if interval == 0 {
		interval = p.RefreshSeconds
		if snapshot := p.Snapshots[spec.Prefix]; snapshot != nil && snapshot.ProfileRefreshSeconds > 0 {
			interval = min(snapshot.ProfileRefreshSeconds, p.RefreshSeconds)
		}
	}
	return interval
}

// NextRefresh is the earliest RefreshAt. It forgets attempts of removed
// providers, so re-adding one makes it due immediately.
func (p *Providers) NextRefresh(attempts map[string]time.Time) time.Time {
	configured := map[string]bool{}
	for _, spec := range p.Config.Subscriptions {
		configured[spec.Prefix] = true
	}
	for prefix := range attempts {
		if !configured[prefix] {
			delete(attempts, prefix)
		}
	}
	if len(p.Config.Subscriptions) == 0 {
		return p.now().Add(seconds(p.RefreshSeconds))
	}
	var next time.Time
	for i, spec := range p.Config.Subscriptions {
		if at := p.RefreshAt(spec, attempts); i == 0 || at.Before(next) {
			next = at
		}
	}
	return next
}

// Refresh fetches the due providers (all of them when attempts is nil or
// force is set) and returns the pending snapshots: refreshed ones replaced,
// failed ones kept as last good. between runs after each attempt. Only an
// invalid outbound_settings fails the whole refresh.
func (p *Providers) Refresh(ctx context.Context, attempts map[string]time.Time, force bool, between func()) (map[string]*Snapshot, error) {
	return p.refresh(ctx, attempts, force, between, true)
}

func (p *Providers) refresh(ctx context.Context, attempts map[string]time.Time, force bool, between func(), keepLastGood bool) (map[string]*Snapshot, error) {
	pending := make(map[string]*Snapshot, len(p.Snapshots))
	if keepLastGood {
		for prefix, snapshot := range p.Snapshots {
			pending[prefix] = snapshot
		}
	}
	global, types, err := transform.ReadOutboundSettings(p.Config.Raw)
	if err != nil {
		return nil, err
	}
	for _, spec := range p.Config.Subscriptions {
		if err := ctx.Err(); err != nil {
			return pending, err
		}
		prefix := spec.Prefix
		if attempts != nil && !force && p.now().Before(p.RefreshAt(spec, attempts)) {
			continue
		}
		p.observe(prefix, "fetching", nil)
		output, metadata, via, err := p.render(ctx, spec, global, types)
		if err == nil {
			pending[prefix] = &Snapshot{Provider: prefix, FetchedAt: unixSeconds(p.now()), Output: output,
				ProfileRefreshSeconds: metadata.ProfileRefreshSeconds, Metadata: &metadata}
			p.observe(prefix, "pending", nil)
			fields := map[string]any{"provider": prefix, "candidates": len(output.Outbounds)}
			if via != "" {
				fields["via"] = via
			}
			p.Log("provider_refreshed", fields)
		} else {
			p.observe(prefix, "error", err)
			fields := map[string]any{"provider": prefix, "error": errorKind(err), "missing": true,
				"snapshot_age_seconds": nil}
			if old := p.Snapshots[prefix]; old != nil {
				fields["missing"] = false
				fields["snapshot_age_seconds"] = unixSeconds(p.now()) - old.FetchedAt
			}
			if detail := errorDetail(err); detail != "" {
				fields["detail"] = detail
			}
			p.Log("provider_refresh_failed", fields)
		}
		if attempts != nil {
			attempts[prefix] = p.now()
		}
		if between != nil {
			between()
		}
	}
	return pending, ctx.Err()
}

// render is parser.render_subscription followed by the settings and
// fingerprint passes of Providers.refresh. It tries every fetch path in
// order until one yields a valid snapshot and returns that path's name. An
// HWID rejection concerns the account, not the path, so it stops the walk.
func (p *Providers) render(ctx context.Context, spec Spec, global map[string]any, types map[string]map[string]any) (Output, Metadata, string, error) {
	options, err := transform.ParseOptions(spec.Raw)
	if err != nil {
		return Output{}, Metadata{}, "", err
	}
	headers, err := transform.ReadHeaders(spec.Raw["headers"])
	if err != nil {
		return Output{}, Metadata{}, "", err
	}
	paths := p.Fetcher.paths()
	for i, path := range paths {
		output, metadata, err := p.renderVia(ctx, path.Client, spec, options, headers, global, types)
		if err == nil {
			return output, metadata, path.Name, nil
		}
		if i == len(paths)-1 || errors.Is(err, ErrHWIDRejected) || ctx.Err() != nil {
			return Output{}, Metadata{}, "", err
		}
		fields := map[string]any{"provider": spec.Prefix, "via": path.Name, "error": errorKind(err)}
		if detail := errorDetail(err); detail != "" {
			fields["detail"] = detail
		}
		p.Log("provider_path_failed", fields)
	}
	return Output{}, Metadata{}, "", ErrFetchFailed // unreachable: paths is never empty
}

func (p *Providers) renderVia(ctx context.Context, client *http.Client, spec Spec, options transform.Options, headers map[string]string, global map[string]any, types map[string]map[string]any) (Output, Metadata, error) {
	body, metadata, err := FetchVia(ctx, client, options.URL, headers)
	if err != nil {
		return Output{}, Metadata{}, err
	}
	output, err := ParseBody(body, options, func(event string, fields map[string]any) {
		fields["provider"] = spec.Prefix
		p.Log(event, fields)
	})
	if err != nil {
		return Output{}, Metadata{}, err
	}
	if output, err = transform.ApplyOutboundSettings(output, global, types); err != nil {
		return Output{}, Metadata{}, err
	}
	output = transform.AssignFingerprints(output, options.Fingerprints.Resolve(p.Config.Fingerprints))
	for _, outbound := range output.Outbounds {
		if err := links.ValidateOutbound(outbound); err != nil {
			return Output{}, Metadata{}, err
		}
	}
	if len(output.Outbounds) == 0 {
		return Output{}, Metadata{}, ErrEmptyProvider
	}
	return output, metadata, nil
}

// ErrNoLinks and ErrEmptyProvider report providers that yield no outbounds.
var (
	ErrNoLinks       = errors.New("no supported proxy links found in subscription")
	ErrEmptyProvider = errors.New("empty provider")
)

// ParseBody is the part of a provider update after the fetch: decode,
// extract and parse links, then transform tags and groups.
func ParseBody(body string, options transform.Options, log Logger) (Output, error) {
	decoded := links.DecodeBody(body)
	unsupported := links.CountUnsupported(decoded)
	warnings := 0
	if log != nil {
		defer func() {
			if unsupported > 0 {
				log("subscription_unsupported_entries", map[string]any{"count": unsupported})
			}
			if warnings > 0 {
				log("subscription_link_warnings", map[string]any{"count": warnings})
			}
		}()
	}
	found := links.ExtractLinks(decoded)
	proxyLinks := len(found)
	outbounds := make([]map[string]any, 0, len(found))
	for _, link := range found {
		parsed, err := links.ParseProviderLink(link)
		outbound, count := parsed.Outbound, parsed.Warnings
		if errors.Is(err, links.ErrHTTPNotProxy) {
			unsupported++
			proxyLinks--
			continue
		}
		if errors.Is(err, links.ErrXHTTP) && slices.Contains(options.ExcludeTransportTypes, "xhttp") {
			continue
		}
		if err != nil {
			return Output{}, err
		}
		warnings += count
		if parsed.SuppliedFingerprint && options.Fingerprints.Preserve() {
			outbound[transform.SuppliedFingerprintKey] = true
		}
		outbounds = append(outbounds, outbound)
	}
	if proxyLinks == 0 {
		return Output{}, ErrNoLinks
	}
	return transform.Transform(outbounds, options)
}

// Commit writes the pending snapshots that changed and makes them current.
func (p *Providers) Commit(pending map[string]*Snapshot) error {
	return p.commit(context.Background(), pending)
}

func (p *Providers) commit(ctx context.Context, pending map[string]*Snapshot) error {
	outputs := make(map[string]Output, len(pending))
	batch := make(map[string]*Snapshot)
	for prefix, snapshot := range pending {
		if !validSnapshot(prefix, snapshot) {
			return errors.New("invalid pending subscription snapshot")
		}
		outputs[prefix] = snapshot.Output
		if snapshot != p.Snapshots[prefix] {
			batch[prefix] = snapshot
		}
	}
	if _, err := Merge(p.Config.Subscriptions, outputs); err != nil {
		return errors.New("cannot merge pending subscription snapshots")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	committed, err := publishSnapshots(ctx, p.StateDir, batch, p.verifySnapshotBaseline)
	if !committed {
		return err
	}
	if err != nil && p.Log != nil {
		p.Log("provider_snapshot_materialization_deferred", nil)
	}
	p.Snapshots = pending
	return nil
}

// Verify the baseline under the writer lock so a stale refresh cannot
// publish against snapshots different from those used to prepare the core.
func (p *Providers) verifySnapshotBaseline() error {
	for _, spec := range p.Config.Subscriptions {
		prefix := spec.Prefix
		current, err := readFlatSnapshot(p.StateDir, prefix)
		if err != nil {
			return err
		}
		stored, err := encodeSnapshots(current)
		if err != nil {
			return err
		}
		expected, err := encodeSnapshots(p.Snapshots[prefix])
		if err != nil {
			return err
		}
		if !bytes.Equal(stored, expected) {
			return errors.New("provider snapshots changed before commit")
		}
	}
	return nil
}

// Bootstrap seeds a snapshot for every provider, or writes nothing: a partial
// seed would start the core without a provider's outbounds.
func Bootstrap(ctx context.Context, p *Providers) error {
	return BootstrapWithVerification(ctx, p, nil)
}

// BootstrapWithVerification checks the captured configuration after the
// fresh provider fetches, before saving any snapshots.
func BootstrapWithVerification(ctx context.Context, p *Providers, verify func() error) error {
	pending, err := p.refresh(ctx, nil, false, nil, false)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var missing []string
	for _, spec := range p.Config.Subscriptions {
		if pending[spec.Prefix] == nil {
			missing = append(missing, spec.Prefix)
		}
	}
	if len(missing) > 0 {
		p.Log("bootstrap_failed", map[string]any{"missing": missing})
		return fmt.Errorf("bootstrap: %d of %d providers failed", len(missing), len(p.Config.Subscriptions))
	}
	if verify != nil {
		if err := verify(); err != nil {
			return err
		}
	}
	if err := p.commit(ctx, pending); err != nil {
		return err
	}
	prefixes := make([]string, 0, len(pending))
	for prefix := range pending {
		prefixes = append(prefixes, prefix)
	}
	sort.Strings(prefixes)
	p.Log("bootstrap_completed", map[string]any{"providers": prefixes})
	return nil
}

// errorKind names an error class for logs without its text, which can quote
// URLs or credentials.
func errorKind(err error) string {
	for _, known := range []error{ErrFetchFailed, ErrHTTPStatus, ErrHWIDRejected, ErrBodyTooLarge,
		ErrFetchDeadline, ErrNoLinks, ErrEmptyProvider} {
		if errors.Is(err, known) {
			return known.Error()
		}
	}
	return fmt.Sprintf("%T", err)
}

// errorDetail is the log-only cause: the fetch detail, or the message of an
// error that has no named kind (link and transform errors carry no secrets).
func errorDetail(err error) string {
	if detail := ErrorDetail(err); detail != "" {
		return detail
	}
	if strings.HasPrefix(errorKind(err), "*") {
		return err.Error()
	}
	return ""
}

// seconds converts intervals up to the largest float, clamping instead of
// overflowing.
func seconds(value float64) time.Duration {
	if value*float64(time.Second) >= float64(math.MaxInt64) {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(value * float64(time.Second))
}

func unixSeconds(t time.Time) float64 {
	return float64(t.UnixNano()) / 1e9
}
