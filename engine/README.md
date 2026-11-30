# spoofskipper engine

A single Go binary that will replace the Python outbound manager and the
separate sing-box process: it embeds sing-box as a library (no fork yet) and
renders the same Jsonnet configuration with go-jsonnet.

This directory is a separate Go module licensed **GPL-3.0-or-later** (see
`LICENSE`), because it links sing-box. The rest of the repository stays MIT.

## Status: phase 0

- `spoofskipper render`: renders `sing.jsonnet` from `-config-dir` (default
  `/config`) with the merged provider snapshots from `-state-dir` (default
  `/data`), as the Python manager would, and prints the result. The output
  contains credentials.
- `spoofskipper check`: render, then build the sing-box instance without
  starting it (`sing-box check`).
- `spoofskipper run`: render and run sing-box until SIGINT/SIGTERM. No
  manager, refresh or probes yet; for experiments only.
- `warpgen`: unchanged, moved here from the repository root.

Errors from Jsonnet and sing-box, Jsonnet `std.trace` output and sing-box
`debug`/`trace` logs (capped at `info`) are suppressed unless `-diagnostics`
is given, because they can quote private values. Relative paths in the core
configuration resolve against `-config-dir`, and a render is bounded at 60 s.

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
