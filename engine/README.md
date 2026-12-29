# spoofskipper engine

A single Go binary that embeds sing-box and runs the outbound
manager. It evaluates a versioned Jsonnet configuration with go-jsonnet.

This directory is a separate Go module licensed **GPL-3.0-or-later** (see
`LICENSE`), because it links sing-box. The rest of the repository stays MIT.

## Manager

`spoofskipper serve` reads configuration from `-config-dir` (default `/config`)
and stores state under `-state-dir` (default `/data`). The OpenWrt package passes
its own paths.
It starts from the saved configuration when available. Eligible subscription
changes replace proxy leaves and managed selector memberships together,
preserving the core and its listeners. Other changes recreate the core,
preserving selector choices and URLTest history, with rollback if activation
fails. The activation marker supports recovery on restart.
The manager runs policy and scheduled probes through in-process outbound
dialers and stores measurement state under `/data`.

Manager events are JSON with a `level` field: normal lifecycle and selector
events are info, probe failures and uplink outages are warnings, and operational
failures are errors. Console output sends info to stdout and warnings/errors to
stderr. `serve -syslog` sends events to the local daemon facility with their
actual severity; the OpenWrt service enables this automatically.
Individual probe samples and discarded results require `-diagnostics` and use
debug severity. Without diagnostics, a probe failure is logged immediately,
continued failures are counted in a report at most every five minutes per
candidate/probe, and recovery is logged once. Status and measurement checkpoints
still receive every accepted result. Diagnostics can expose private data.

Cold startup prepares the outbound graph before downloading missing rule sets
and Clash UI assets. A temporary core starts the configured outbounds and their
DNS dependencies without client listeners or TUN. It tests the configured
download paths and transfers working selector choices into the serving core
before resource loading. It does not introduce a direct fallback or bypass an
explicitly configured download detour. Failed startup remains unready and uses
the manager's retry backoff.

Startup is bounded by `runtime.revision_timeout` (30 seconds by default);
rollback gets its own budget. Bootstrap uses short HTTP connectivity checks,
not throughput measurements. Valid cached rule sets and `initial_path` assets
can start offline. DNS rules needed for dialing must be available locally or
cached, or the dialer must use an explicit resolver independent of those rules.
A dependency on an unavailable rule set fails startup instead of bypassing DNS
policy. Trial choices use isolated state; accepted choices are saved only after
activation succeeds.

Positive rule-set references in DNS rules targeting a FakeIP server are required
to contain rules. The same check applies to fresh configuration, bootstrap and
saved-state recovery. Empty required downloads or file updates retain the last
loaded generation; without usable content startup fails. Optional rule sets can
still be empty, and native definitions can explicitly set `require_nonempty`.
HTTP 304 is accepted only for a validated representation requested conditionally.
Explicit empty `rule_set` lists on query-type-only DNS rules are rejected because
they would otherwise match every name, including inside logical rules.
Intentional precedence of earlier real-record DNS rules (such as the IPv6-only
group) over FakeIP remains unchanged.

The manager passes a prepared configuration in memory to validation, startup
and hot updates. Each core receives its own typed options; it does not reread
a temporary rendered file to start. Jsonnet still uses its normal JSON result
boundary. `/data/sing.json`, `sing.prev.json` and the activation marker remain
durable restart and rollback records and can contain credentials.

The Unix control socket defaults to `/data/manager.sock`, or
`manager.sock` under the configured state directory. Commands are queued
and their results appear in status and logs.

- `spoofskipper ctl reload` rereads configuration and saved snapshots without
  fetching subscriptions. `SIGHUP` requests the same operation.
- `spoofskipper ctl refresh` forces a subscription refresh. `SIGUSR1`
  requests the same operation.
- `spoofskipper ctl rebench [--provider NAME] [--selector NAME]` discards
  latency and throughput samples (in memory and in the checkpoint) for the
  scope, default all, so candidates are probed again. Selections and live
  connections stay; the current choice holds until new probes complete.
  Unknown names are rejected.
- `spoofskipper ctl memstats` prints the Go runtime's memory figures (heap in
  use, heap returned to the OS, total from the OS, bytes allocated since start,
  goroutines) as JSON.
- `spoofskipper ctl profile heap|allocs|goroutine [-o FILE]` saves a pprof
  profile for `go tool pprof`; it writes stdout unless that is a terminal.
  The heap profile collects garbage first. Profiles record code locations and
  sizes, not memory contents, and are served only on the Unix socket, never
  on the dashboard. To find growth, compare two heap profiles taken some
  hours apart: `go tool pprof -base heap-1.pb.gz heap-2.pb.gz`.
- `spoofskipper ctl status` prints JSON status. Setting `dashboard_listen`
  in the `runtime` section enables the optional read-only HTTP dashboard.
  The page uses embedded Go HTML templates and a local stylesheet, with
  selector decision tables, provider status and passive traffic. It requires no JavaScript
  or external assets; reload the page to update. `/status` serves the same JSON
  as the control command.

Provider status separates refresh attempts and successful fetches from the
snapshot currently used by the engine. Rows include the active snapshot's fetch
and activation times, next attempt, polling interval, outbound count, cached or
stale state, and a bounded error category. Unknown values are `null` in JSON
and a dash in HTML. A successful fetch does not make its metadata active until
the corresponding configuration is activated.

Provider polling shows the explicit override, when configured, and the effective
interval. Without an override, the advertised interval is capped by the global
refresh interval. The next attempt also accounts for manager retry backoff; it
is not a promise that a request will start at that instant. An activated
generation whose snapshot persistence fails remains visible as active data with
a persistence error; the previous durable snapshots remain available on disk.

Each managed selector shows its choice, decision reason and provider tiers,
followed by concise member rows with candidate/provider, health/role and effective
selector score. The current member appears first; other members retain their
reported order. Native selectors remain visible alongside managed selectors.
Candidate disclosures contain effective weights, score factors and paired samples,
eligibility, requested verification and probe scheduling. Decision disclosures
contain hold/challenge state and actual/unmeasured membership. The immediate
choice shows a resolved TCP outbound only when different; tag-only `via` lines
distinguish selector choices from detours and omit redundant resolved suffixes.
Original authored nesting is not recoverable after managed-selector flattening.

Selector scores apply the effective override and relevant score windows; fresh
verification and retained-history recovery calculations have their own labels
inside candidate details. The global base-score table is omitted from HTML;
its provider-weight, 48-hour scores remain available in JSON status.
Provider details expand to show fetch/activation times, polling and quota metadata;
passive traffic and the shared polling/decision rules are collapsed by default.
Settings shown on the page are
an explicit public projection of polling, sampling and switching rules, without
probe URLs or private configuration. Status inspection does not run selection
decisions or advance challenges. Snapshot and selection-inspection timestamps
identify stale observations, including when probes are disabled.

The engine retains these common subscription response headers when valid:

| Header | Meaning |
| --- | --- |
| `Subscription-Userinfo` | `upload`, `download`, `total` in bytes; `expire` as Unix seconds |
| `profile-title` | Plain UTF-8 or `base64:`-encoded provider title |
| `announce` | Plain UTF-8 or `base64:`-encoded provider announcement |
| `profile-update-interval` | Advertised refresh interval in hours |

These are client conventions, not a universal Xray subscription specification.
Quota values are provider-reported and separate from passive traffic counters.
Partial or invalid optional metadata remains unknown without rejecting valid
outbounds; a missing or zero expiry is not a date in 1970. Remaining quota is
clamped to zero when exceeded, with an explicit exceeded flag. Titles and
announcements are bounded, escaped text; they are never rendered as HTML or
automatically followed as links. Request URLs, headers and HWID values are not
exposed in provider status. Known request credentials echoed in text are
suppressed before persistence and status projection.

The service emits JSON events with redacted errors and suppresses core
logs by default. `serve -diagnostics` can expose configuration values in
logs and errors. The service bounds each render and allows only one
Jsonnet evaluation in flight, even if a timed-out evaluation is still
running.

Managed TUN inbounds use the `system` stack. The removed `gso` option is
stripped because sing-box 1.14 rejects it.

Subscription refresh and uplink checks use the core's dedicated
`__spoofskipper_uplink` direct outbound. Without `runtime.egress`, during Linux
bootstrap the fetcher binds to the main table's default interface before the
core is available. The downstream router still chooses the WAN. With
`runtime.egress`, bootstrap follows the configured
[provider DNS and egress policy](#provider-dns-and-egress). Configured
provider headers are preserved on same-origin redirects. Redirects to
other origins are rejected, and fetches ignore proxy environment variables.

The engine uses the existing measurement-file schema and retains compatible
evidence. Parser output changes can reset an outbound's history at cutover.
The engine uses a small `stek29/spoofskipper-sing-box` fork for atomic outbound/selector
updates, independently owned leaf resources, and synchronized URLTest choices.
Managed selectors keep their object identity across eligible updates.

The fork checks the latest stable upstream release weekly, opens a tested source
merge PR, and publishes an immutable fork tag after review. Renovate proposes
fork-tag updates here. After testing an update, bump `VERSION_ENGINE` and refresh
the generated image tag before publication.

Hot updates require unchanged routing, DNS, endpoints and static configuration,
and proven subscription ownership of every replaced leaf. Unknown references,
unsafe resolver/detour paths and updates during an earlier drain use full
recreation. After restart, saved routing runs immediately but hot updates wait
for a verified render. Retired resources close after 30 seconds; plain TCP
sockets can outlive an outbound's cleanup hooks.

Passive traffic counters report recent user traffic against the exact outbound
definition and resolved path. They omit ambiguous detours and do not count
manager fetches or direct probes. A healthy active leaf can defer a routine
throughput probe once per successful primary measurement for the current leaf
object and measurement settings. Its currently published leaf must have
downloaded at least the
configured skip plus evidence bytes (20 MiB by default, with a 256 KiB floor)
within the last minute, with a download in the last 10 seconds. Only buckets
collected entirely in that binding's measurement epoch count.
Hourly refreshes preserve the original deadline and consumed allowance for
surviving leaves. Replacing a leaf or changing the bulk probe settings starts
a new epoch. Each scheduling tick rechecks the evidence. When it
lapses, the probe becomes eligible immediately. A deferral ends within one
active throughput interval or at the original score's two-hour expiry,
whichever comes first.

With the default hourly interval, sustained downloads can defer up to every
other routine bulk probe. Gates and throttle checks still run, and recovery,
standby sampling and challenger verification retain their active tests.
Only active measurements update health, latency and scores. The status JSON
reports deferrals started in `measurements.throughput_deferrals`, with each
candidate's count, reason and current deadline. A deferral can end early.

## Configuration

Every configuration command loads `spoofskipper.jsonnet` from `-config-dir`.
Use `-config` to select an alternate entrypoint by absolute path or by a path
relative to `-config-dir`. Relative native asset paths and probe CA paths
resolve against `-config-dir`. Relative Jsonnet imports resolve from the
importing file.

The entrypoint returns an object with `schema_version: 1` and a hidden
`sing_box(subscriptions)` function. The shipped entrypoint explicitly imports
the ignored `local-spoofskipper.jsonnet` for private values and optional site
overrides. Keep credentials and site-specific expressions that embed them in
private imports. Apply changes to a complete, stable configuration revision
before requesting reload.

| Section | Contents |
| --- | --- |
| `providers` | Ordered `subscriptions`, default `refresh_seconds` and `outbound_settings` transforms |
| `selection` | `managed_selectors`, aliases, tag-based provider groups, weights, priorities, rotation and shortlist policy |
| `probes` | `enabled`, measurement endpoints, uplink endpoints, CA |
| `runtime` | Dashboard address, revision timeout, provider egress policy (required to serve), `subscription_outbounds` |

Omit metadata fields to use defaults. Probe timing, throughput budgets, worker
counts, shutdown timeout and bootstrap backoff are fixed and rejected as
unknown keys. Engine metadata is validated before
provider fetches. The native builder receives merged `outbounds` and `groups`
from saved or refreshed snapshots. With no subscriptions, it receives
`{outbounds: [], groups: {}}`. Provider URLs and headers belong in the static
metadata. Use the builder argument to compose native outbounds and selectors.
For the optional native Clash API, use sing-box's `experimental.clash_api`
configuration.

### Provider groups for managed selectors

`selection.provider_groups` is an ordered list of rules shared by selectors.
The engine compiles the patterns at load time and matches the final outbound
tags on each managed build, including subscription refreshes. Groups only
classify existing leaves. Each selector still needs its native member list,
and each leaf keeps one measurement history.

This example prefers flagged nodes outside a two-country region. A second
selector can prefer one country within the same pool.

```jsonnet
local region = '🇫🇮|🇸🇪';
{
  probes: { enabled: true },
  selection: {
    managed_selectors: ['general', 'video'],
    provider_groups: [
      { name: 'outside', provider: 'feed', tag_regex: '[🇦-🇿]{2}', exclude_regex: region },
      { name: 'inside', provider: 'feed', tag_regex: region },
      { name: 'turkey', provider: 'feed', tag_regex: '🇹🇷' },
    ],
    selector_priorities: {
      general: [['outside'], ['inside']],
      video: [['turkey'], ['feed']],
    },
    provider_shortlist_sizes: { outside: 8, inside: 8 },
    provider_rotation_seconds: { feed: 1800 },
  },
}
```

Each rule requires a unique `name` and a nonempty `tag_regex`. Optional
`exclude_regex` vetoes a match. Both use the subscription regex dialect
(Go RE2 with Unicode character classes) and search anywhere unless anchored.
`[🇦-🇿]{2}` matches two regional indicators, so a pirate flag alone does
not qualify. A tag without a matching flag is excluded from `general`.

Optional `provider` limits the rule to a base provider. The exact
`outbound_providers` alias takes precedence over the subscription prefix.
An independent leaf defaults to its tag. Omit `provider` to match across
providers. Group names must be distinct from base providers, including
aliases. Groups cannot refer to other groups.

* **Tiers.** All matching groups and the base provider count. The first
  matching tier in each selector wins. A tiered selector excludes unmatched
  leaves. Existing health checks, unknown-health blocking and priority return
  apply unchanged.
* **Weights.** In `selector_provider_weights[selector]`, the first matching
  group with a weight wins, followed by the base provider. If neither has a
  weight, the same lookup in `provider_weights` applies, defaulting to 1.
* **Probes.** By default a group shares the base provider's shortlist and
  rotation. The first matching rule named in `provider_shortlist_sizes` or
  `provider_rotation_seconds` gets its own shared budget and rotation clock.
  An omitted setting inherits from the rule's `provider`, or uses the global
  default for a cross-provider rule. Here a Turkish node uses the `outside`
  budget only. Splitting a provider can increase total probe traffic.

Status and the dashboard show the base provider, matching groups and any
separate probe group. Group patterns stay private.

### uTLS fingerprints

`providers.outbound_settings.fingerprints` is a global pool of uTLS
fingerprints: distinct values of `chrome`, `firefox`, `edge`, `safari`, `ios`,
`qq`, `random` and `randomized`. When the pool is not empty, it replaces the
fingerprint of every subscription outbound that can use uTLS. The pool is spread
over outbounds by a hash of the tag, so each outbound keeps its fingerprint
across refreshes. Outbounds over QUIC, Hysteria, TUIC, naive and non-Go TLS
engines are left unchanged.

Each subscription can set `fingerprints` to change this:

| Value | Effect |
| --- | --- |
| absent or `'inherit'` | Use the global pool (the default) |
| a list, e.g. `['firefox', 'safari']` | Use this pool instead. The values are the same as in the global pool. `[]` keeps the fingerprints the links give |
| `'preserve'` | Keep the fingerprint a link supplies; use the global pool for the others |

With `'preserve'`, a link's fingerprint is kept when its `fp` parameter names a
fingerprint sing-box knows. This check ignores case. The global pool applies
when `fp` is absent or has a name sing-box does not know, which includes
Xray-only names such as `hellochrome_120`, `unsafe` and unknown names. It also
applies to REALITY links that ask for `android` or `360`, because a REALITY
server needs a TLS 1.3 X25519 key share that these fingerprints do not offer.
Validation rejects other values before any provider is fetched. A change takes
effect when the provider is next fetched, for example after
`spoofskipper ctl refresh`.

### Provider DNS and egress

The managed service always uses system policy routing and requires
`runtime.egress: { dns_server: '192.0.2.53:53', bypass_mark: 32 }`; `mode: 'system'`
is accepted but optional. A profile without `dns_server` is rejected as invalid
metadata and nothing starts. The resolver address must be a literal IPv4 or
bracketed IPv6 address and port; choose a reachable resolver independent of this
engine. `bypass_mark` is optional and must be a nonzero unsigned 32-bit integer
when supplied. `check`, `render` and `run` do not need the block.

This policy applies to provider HTTP and DNS while no core runs: bootstrap
before the first startup. Once a core runs (including a recovered saved core),
each provider on every refresh tries `runtime.subscription_outbounds` in order,
for example `['proxy_main', 'proxy_openai', 'direct']`, until one path yields a
valid, non-empty subscription; nothing is remembered between refreshes. The
entry `direct` is this egress policy (system dialer and resolver), not the
core's `direct` outbound; every other entry must name an outbound of the built
config. Unset means the core's default outbound only (`route.final`, else the
first outbound). Proxy outbounds resolve the provider hostname remotely.

Each path has a 60-second deadline, with a dial or TLS handshake bounded at
15 seconds. Connection, HTTP status and parse failures move on to the next path
(logged as `provider_path_failed`, warning level); an HWID rejection stops the
walk. `provider_refreshed` names the path in `via`. A refresh that fails on
every path keeps the last-good snapshot. TLS still verifies the provider hostname. Native routing
uses the same default mark with automatic interface detection disabled;
conflicting native bind/mark policies and TUN automatic routing are rejected.
Authored resource download detours remain in effect. Capture profiles require
this policy with a matching capture bypass mark.

Changing this policy requires a service restart. Restrictive dashboard/probe
changes still take effect when a live egress change is rejected. Before starting
a saved core, the manager validates current metadata and saved socket ownership;
an incompatible saved generation stays dormant until a replacement succeeds.
The unmanaged `run` command uses native routing options directly.

## Other commands

- `spoofskipper render` renders native JSON from saved snapshots, expands
  `capture` and flattens configured managed selectors. The output contains credentials.
- `spoofskipper check` builds and checks the service's managed core
  configuration from saved snapshots, including the reserved uplink and
  managed TUN settings. The core stays stopped.
- `spoofskipper run` renders and runs the unmanaged core until SIGINT or
  SIGTERM. Native selector membership and defaults stay as authored.
- `spoofskipper subs refresh` fetches the configured providers and writes
  successful snapshots under `-state-dir`/providers. Failed providers keep
  their last good snapshot.
- `spoofskipper subs bootstrap` writes snapshots only if every provider succeeds.
- `spoofskipper subs parse -prefix P` parses a body from stdin for provider
  `P`. The output contains credentials.
- `spoofskipper ruleset from-cidrs` converts newline-delimited CIDRs from
  stdin to a sing-box source rule-set on stdout.
- `warpgen` writes a WARP endpoint and recovery state.

Snapshot batches publish through a single journal before updating the individual
provider files. Engine readers see one committed batch even after an interrupted
write, including on read-only mounts; the next write finishes pending file
updates. Back up the entire `providers` directory, including hidden files.
External tools reading individual files should wait until
`.snapshot-transaction.json` is absent.

By default, configuration commands redact errors and suppress Jsonnet
`std.trace`. The unmanaged run command caps core logs at `info` unless
`-diagnostics` is set. A Jsonnet evaluation is bounded at 60 seconds.

The subscription parser uses podkop-engine's `sharelink` to decode VLESS,
Trojan, Shadowsocks, VMess, SOCKS, HTTP(S), Hysteria 1 and 2, TUIC, AnyTLS
and NaiveProxy link syntax. The current engine build lacks NaiveProxy runtime
support and rejects those outbounds before accepting a provider snapshot.
Parsed outbounds are checked against the compiled runtime's option schema and
supported protocols, including after configured transformations and in
`subs parse`. This validation does not dial proxies or resolve references to
outbounds defined elsewhere in the configuration. Upstream sing-box lacks
xHTTP and VLESS encryption, which the
decoder refuses because the pinned core does not support them. Providers exclude
xHTTP by default. The decoder also refuses links with certificate hashes
(`pcs` or `pinSHA256`): sing-box supports public-key hashes, not certificate
hashes. REALITY links requesting `pqv` verification are also refused because
the embedded core cannot perform that server identity check. The provider log records only warning counts.
HTTP links with paths are treated as web pages, including paths containing
`@`; URL userinfo must encode reserved characters. Fallback transport options
are checked against their final type, and concrete Hysteria fallback ports are
normalized to the runtime's singleton-range format.
Regexes use Go's
`regexp` (RE2) with `\d`, `\w` and `\s` widened to Unicode; `\b`,
lookarounds and backreferences are not supported. Templates support `{field}`
only. Standalone `subs` commands fetch directly using the host's default
routing.

## Destination rule-sets

Use the existing route-subnets CIDR build stage as converter input. The
converter accepts IPv4 and IPv6 and skips blank lines and lines
starting with `#`. It masks host bits, deduplicates entries, and sorts the
canonical CIDRs. It rejects empty, invalid, or oversized lists. Write to a
temporary destination first so a conversion error preserves the current
rule-set:

From the route-subnets checkout, with a prebuilt `cidrs.jsonl` and the
`spoofskipper` binary on `PATH`:

```bash
(
  set -o pipefail
  python3 scripts/build_set.py cidrs.jsonl |
    spoofskipper ruleset from-cidrs > local-ss-tcp1620.json.new &&
    mv local-ss-tcp1620.json.new local-ss-tcp1620.json
)
```

Put the resulting file in the configuration directory and declare its tag in
`extra_rule_sets` inside `overrides` in `local-spoofskipper.jsonnet`. Use
`capture` to route matching traffic already entering the TUN. The example uses
TCP ports 80 and 443 and UDP port 443 for `ss-tcp1620`, and all ports for
`ss-telegram`, and keeps one host on the direct path.

```jsonnet
{
  extra_rule_sets+: [
    { tag: 'ss-tcp1620', type: 'local', format: 'source', path: 'local-ss-tcp1620.json' },
    { tag: 'ss-telegram', type: 'local', format: 'source', path: 'local-ss-telegram.json' },
  ],
  capture: {
    rules: [
      {
        rule_set: 'ss-tcp1620',
        match: [{ network: 'tcp', port: [80, 443] }, { network: 'udp', port: [443] }],
        exclude_source: ['192.0.2.9/32'],
      },
      { rule_set: 'ss-telegram', outbound: 'telegram-selector' },
    ],
  },
}
```

Each rule takes a `rule_set` tag or array of tags, whose rules are `ip_cidr`
with optional `network`, `port` and `port_range` (nothing is subtracted:
private ranges in a set are captured too). `outbound` names the outbound or selector to use and defaults
to `tun_outbound` in the shipped template; it is required with a custom
builder. `match` is an optional array of `{network, port, port_range}`
alternatives, where `network` is `tcp` or `udp`, `port` is an integer or array
of integers and `port_range` an array of `'first:last'` strings (ports without
a `network` mean tcp and udp). A packet is captured when an alternative and a
rule of the set both match. Omit `match` to capture all transports and ports.
`exclude_source` lists addresses or prefixes that bypass the rule and go to
`exclude_outbound` (default `direct`). The captured TUN is `capture.inbound`
(default `tun`).

For UDP on one destination port, [`match[].nft_extra`](internal/capture/README.md#learning-udp-flows-from-a-handshake)
can restrict kernel capture to flows learned from matching payload bytes.
The sing-box rule still covers the full destination and port scope inside the TUN.

The generated rules form one ordered block, source exclusions first, ahead of
every terminal route rule: only leading `sniff`, `resolve` and `route-options`
rules precede it, so the template's `hijack-dns`, `ip_is_private` and fallback
rules and your `extra_route_rules` all follow it and cannot override a capture.
Use `exclude_source` for exceptions. `route.final` remains the fallback. A
saved generation in the pre-`capture: {kernel, rules}` format stays dormant
until the migrated profile renders.

Without a `kernel` block the Go engine only expands `capture` to sing-box route
rules; host firewall and policy routing determine which traffic reaches the TUN.

Adding a `kernel` block to the same object opts in to the
[native capture backend](internal/capture/README.md): the same rules also
derive Linux nftables rules and policy routing, with the set contents read from
the local source JSON. `check` validates the bounded sets and `render` emits the
native configuration. `serve` owns and reconciles the kernel objects, supports
live local-source updates, and reports core/kernel convergence in `status.capture`.
Standalone `run` does not install capture. The earlier `capture: [...]` list,
top-level `kernel_capture` block and `kernel_capture: true` route-rule
annotations are rejected. See the backend documentation for the kernel block,
required privileges, egress configuration, update semantics, and offload limits.

## Build and test

```sh
make build    # bin/spoofskipper for this machine
make cross    # static linux/arm64 and linux/amd64 binaries
make vet      # go vet with the sing-box build tags
make test     # go test -race with the sing-box build tags
```

sing-box needs its release tags and `-checklinkname=0`; the Makefile sets
them. `with_gvisor` is needed by the WireGuard (WARP) endpoint.

The Go tests cover rendering the shipped Jsonnet template from synthetic
saved provider snapshots and parsing a subscription body from stdin. These
tests run offline with no private configuration.

## Native OpenWrt package

The [OpenWrt packages](../openwrt/README.md) provide a signed ARM64 APK repository
with procd supervision, independent capture cleanup, and separate durable state
and volatile measurements. An optional `spoofskipper-ui` package supplies pinned
Clash dashboard assets for local serving without a startup download.
Installation does not configure router firewall or DNS policy.
`make build-openwrt` omits only the separate native daemon API service, retaining
Clash API/UI, DNS, all proxy protocols and userspace WARP. `make build-openwrt-nowarp`
also drops the WireGuard endpoint and gVisor for the `spoofskipper-nowarp`
package. `make build` retains
the full service registry. See the package documentation for persistent FakeIP
routing and the router-specific build profile.
