# spoofskipper engine

A single Go binary that embeds sing-box and runs the outbound
manager. It renders the existing Jsonnet configuration with go-jsonnet.

This directory is a separate Go module licensed **GPL-3.0-or-later** (see
`LICENSE`), because it links sing-box. The rest of the repository stays MIT.

## Manager

`spoofskipper serve` reads configuration from `/config` and stores state
under `/data`. Use `-config-dir` and `-state-dir` to change those paths.
It starts from the saved configuration when available. Eligible subscription
changes replace proxy leaves and managed selector memberships together,
preserving the core and its listeners. Other changes recreate the core,
preserving selector choices and URLTest history, with rollback if activation
fails. The activation marker supports recovery on restart.
The manager runs policy and scheduled probes through in-process outbound
dialers and stores measurement state under `/data`.

The Unix control socket defaults to `/data/manager.sock`, or
`manager.sock` under the configured state directory. Commands are queued
and their results appear in status and logs.

- `spoofskipper ctl reload` rereads configuration and saved snapshots without
  fetching subscriptions. `SIGHUP` requests the same operation.
- `spoofskipper ctl refresh` forces a subscription refresh. `SIGUSR1`
  requests the same operation.
- `spoofskipper ctl status` prints JSON status. Setting `dashboard_listen`
  in `local-manager.json` enables the optional HTTP dashboard.

The service emits JSON events with redacted errors and suppresses core
logs by default. `serve -diagnostics` can expose configuration values in
logs and errors. The service bounds each render and allows only one
Jsonnet evaluation in flight, even if a timed-out evaluation is still
running.

Managed TUN inbounds use the `system` stack. The removed `gso` option is
stripped because sing-box 1.14 rejects it.

Subscription refresh and uplink checks use the core's dedicated
`__spoofskipper_uplink` direct outbound. During Linux bootstrap, before the
core is available, the fetcher binds to the main table's default
interface. The downstream router still chooses the WAN. Configured
provider headers are preserved on same-origin redirects. Redirects to
other origins are rejected, and fetches ignore proxy environment variables.

The engine uses the existing measurement-file schema and retains compatible
evidence. Parser output changes can reset an outbound's history at cutover.
The engine uses a small `stek29/sing-box` fork for atomic outbound/selector
updates, independently owned leaf resources, and synchronized URLTest choices.
Managed selectors keep their object identity across eligible updates.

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

## Other commands

- `spoofskipper render`: renders `sing.jsonnet` from `-config-dir` (default
  `/config`) with the merged provider snapshots from `-state-dir` (default
  `/data`), as the Python manager would, and prints the result. The output
  contains credentials.
- `spoofskipper check`: render, then build the sing-box instance without
  starting it (`sing-box check`).
- `spoofskipper run`: render and run the core until SIGINT/SIGTERM in
  unmanaged mode.
- `spoofskipper subs refresh`: fetch every provider in
  `local-subs-config.json` and write the snapshots that succeeded to
  `-state-dir`/providers; failed providers keep their last good snapshot.
- `spoofskipper subs bootstrap`: the same, but writes nothing unless every
  provider succeeds.
- `spoofskipper subs parse -prefix P`: parse a body from stdin as provider
  `P` and print the result (contains credentials; for parity checks).
- `spoofskipper ruleset from-cidrs`: convert a newline-delimited CIDR list
  from stdin to a sing-box source rule-set on stdout.
- `warpgen`: unchanged, moved here from the repository root.

The render, check, and run commands redact Jsonnet and sing-box errors
and suppress Jsonnet `std.trace` output by default. The unmanaged run
command caps core logs at `info` unless `-diagnostics` is set. Relative paths
in the core configuration resolve against `-config-dir`, and a render is
bounded at 60 seconds.

The subscription parser uses podkop-engine's `sharelink` to decode VLESS,
Trojan, Shadowsocks, VMess, SOCKS, HTTP(S), Hysteria 1 and 2, TUIC, AnyTLS
and NaiveProxy links. The current engine build lacks NaiveProxy runtime
support. Upstream sing-box lacks xHTTP and VLESS encryption, which the
decoder refuses until the planned fork adds support. Providers exclude
xHTTP by default. The decoder also refuses links with certificate hashes
(`pcs` or `pinSHA256`): sing-box supports public-key hashes, not certificate
hashes. Well-formed link tags stay compatible with Python while
outbound JSON can differ. The provider log records only warning counts.
Regexes use Go's
`regexp` (RE2) with `\d`, `\w` and `\s` widened to Unicode as in Python; `\b`,
lookarounds and backreferences are not supported. Templates support `{field}`
only. Standalone `subs` commands fetch directly using the host's default
routing.

Compared with the Python render, the Go render leaves out the loopback probe
inbound and its routes, the revision outbound and the injected loopback Clash
API. The manager controls the core in process.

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
`extra_rule_sets` in your `config.jsonnet`. Use `capture` to route matching
traffic already entering the TUN. For example, use TCP ports 80 and 443 and
UDP port 443 for `ss-tcp1620`, and all ports for `ss-telegram`:

```jsonnet
{
  extra_rule_sets+: [
    { tag: 'ss-tcp1620', type: 'local', format: 'source', path: 'local-ss-tcp1620.json' },
    { tag: 'ss-telegram', type: 'local', format: 'source', path: 'local-ss-telegram.json' },
  ],
  capture: [
    { rule_set: 'ss-tcp1620', network: 'tcp', port: [80, 443] },
    { rule_set: 'ss-tcp1620', network: 'udp', port: [443] },
    { rule_set: 'ss-telegram', outbound: 'telegram-selector' },
  ],
}
```

Each entry takes a `rule_set` tag or array of tags. `inbound` is a single TUN
tag and defaults to `tun` in the shipped template. `outbound` names the
outbound or selector to use and defaults to `tun_outbound` in Jsonnet. Direct `capture`
entries also default `inbound` to `tun`, but require `outbound`. `network` is
`tcp`, `udp`, or an array of those values. `port` is an array of integer port
numbers. Omit these two filters to match all transports and ports.

Capture entries form one ordered block before the first terminal default
rule whose only match is an optional inbound restriction covering a captured
TUN. Put explicit routing exceptions before that fallback. Without such a
rule, capture is appended to `route.rules` and `route.final` remains the
fallback. Logical rules are not interpreted as fallbacks.

The Go engine expands `capture` to sing-box route rules. Host firewall and
policy routing still determine which traffic reaches the TUN. Keep the
existing router fw4 rules, ipsets, and SSH delivery until the OpenWrt phase
implements kernel capture.

## Container image

The **Engine image** workflow builds and smoke-tests the container on
branches and pull requests. It publishes `ghcr.io/stek29/spoofskipper/engine`
for Linux amd64 and arm64 on `master` after vet and race tests pass. Its tag uses
`${REVISION_SINGBOX}-${REVISION_ALPINE_IMAGE}-${VERSION_ENGINE}` from the
repository's `.env`. The image contains the static Go binary and CA
certificates. It starts `serve` by default, uses the existing `/config` and
`/data` mount points, and provides `/reload` and `/refresh` as control socket
clients. A TUN deployment still needs the container's existing network
access and permissions.

Build and check the image locally from `engine/`.

```sh
docker build -t spoofskipper-engine:local .
docker run --rm --network none spoofskipper-engine:local version
```

Phase 2 prepares this image for the rasputin cutover. The existing
`sing-box` image remains available for rollback. Production cutover
requires separate approval.

## Build and test

```sh
make build    # bin/spoofskipper for this machine
make cross    # static linux/arm64 and linux/amd64 binaries
make test     # go test -race with the sing-box build tags
```

sing-box needs its release tags and `-checklinkname=0`; the Makefile sets
them. `with_gvisor` is needed by the WireGuard (WARP) endpoint.

`scripts/render-parity.py` compares the Go render with the Python manager's,
printing only differing JSON paths:

```sh
python3 scripts/render-parity.py --go-binary bin/spoofskipper --fixture testdata/parity
python3 scripts/render-parity.py --go-binary bin/spoofskipper \
  --config-dir ../config/sing --state-dir ../data
```

`scripts/subs-parity.py` fetches each configured provider once and compares
the Python and Go parsers on the same body. It reports per-provider counts
of tags seen on each side and differing outbound JSON paths for shared
tags. It intentionally always exits zero; inspect the report for differences
or providers that could not be compared. For an offline comparison, pass
`--bodies DIR`. Without it, the
script sends the configured subscription URLs and headers:

```sh
python3 scripts/subs-parity.py --go-binary bin/spoofskipper --config-dir ../config/sing
```
