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
manager fetches or direct probes. Idle traffic is not failure evidence. These
counters are observational; active probes continue to determine policy scores.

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
