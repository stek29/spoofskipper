# spoofskipper engine

A single Go binary that will replace the Python outbound manager and the
separate sing-box process: it embeds sing-box as a library (no fork yet) and
renders the same Jsonnet configuration with go-jsonnet.

This directory is a separate Go module licensed **GPL-3.0-or-later** (see
`LICENSE`), because it links sing-box. The rest of the repository stays MIT.

## Status: phase 1

- `spoofskipper render`: renders `sing.jsonnet` from `-config-dir` (default
  `/config`) with the merged provider snapshots from `-state-dir` (default
  `/data`), as the Python manager would, and prints the result. The output
  contains credentials.
- `spoofskipper check`: render, then build the sing-box instance without
  starting it (`sing-box check`).
- `spoofskipper run`: render and run sing-box until SIGINT/SIGTERM. No
  manager, refresh or probes yet; for experiments only.
- `spoofskipper subs refresh`: fetch every provider in
  `local-subs-config.json` and write the snapshots that succeeded to
  `-state-dir`/providers; failed providers keep their last good snapshot.
- `spoofskipper subs bootstrap`: the same, but writes nothing unless every
  provider succeeds.
- `spoofskipper subs parse -prefix P`: parse a body from stdin as provider
  `P` and print the result (contains credentials; for parity checks).
- `warpgen`: unchanged, moved here from the repository root.

Errors from Jsonnet and sing-box, Jsonnet `std.trace` output and sing-box
`debug`/`trace` logs (capped at `info`) are suppressed unless `-diagnostics`
is given, because they can quote private values. Relative paths in the core
configuration resolve against `-config-dir`, and a render is bounded at 60 s.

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
only. The fetch does not honour proxy environment variables and is not yet
bound to an interface.

Compared with the Python render, the Go render leaves out the loopback probe
inbound and its routes, the revision outbound and the injected loopback Clash
API; in-process control will not need them.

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
