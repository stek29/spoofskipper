# OpenWrt package

The release workflow builds ARM64 packages with the checksum-pinned OpenWrt
25.12.6 mediatek/filogic SDK (`aarch64_cortex-a53`). The `spoofskipper` package
contains the engine and a separate capture cleanup/supervision executable.
The optional `spoofskipper-ui` package contains architecture-independent Clash
dashboard assets. The default APK version is `VERSION_ENGINE.0.0-r1`.
The independent `zapret2` package ships the upstream nfqws2 desync tool for call
traffic (see [zapret2](#zapret2)); its version follows the pinned upstream release.

## Signed repository

The repository targets OpenWrt 25.12 and `aarch64_cortex-a53`. Check the device's
release and package architecture before installing. The signed index is hosted
on GitHub Pages; it points directly to immutable APK assets in versioned GitHub
Releases. APK files are not duplicated on Pages. PR builds are validation
artifacts; only tested master releases are signed and published.
Master builds publish when the selected package version is newer than every
published package release, including on a later push after a version bump.
Bump `VERSION_ENGINE` for new package contents; existing versions are immutable.
Other changes still build and validate packages. An explicit master workflow
dispatch can retry publication under the same revision and version checks.

Install the public signing key after checking its fingerprint, then add the
repository. Installation does not supply a routing profile. If a valid profile
already exists, the initial package installation can start the service:

```sh
(
set -eu
apk update
apk add wget-ssl
wget -O /tmp/spoofskipper.pem \
  https://stek29.github.io/spoofskipper/openwrt/spoofskipper.pem
echo 'e65888075d86756d4996114c6b766dcc2803d54efd5db4f22a8d4b1a174dd61d  /tmp/spoofskipper.pem' \
  | sha256sum -c -
cp /tmp/spoofskipper.pem /etc/apk/keys/spoofskipper.pem
chmod 0644 /etc/apk/keys/spoofskipper.pem
mkdir -p /etc/apk/repositories.d
echo 'https://stek29.github.io/spoofskipper/openwrt/25.12/aarch64_cortex-a53/packages.adb' \
  > /etc/apk/repositories.d/spoofskipper.list
apk update
apk add spoofskipper spoofskipper-ui
)
```

Use the official OpenWrt repositories for the `wget-ssl` prerequisite. The stock
`uclient-fetch` downloader timed out connecting to GitHub during acceptance;
the official GNU Wget/OpenSSL alternative successfully fetched the same release
URLs through the unmodified APK client. TLS and package signatures stay enabled.

Omit `spoofskipper-ui` for a headless installation. Keep signature verification
enabled. To update these packages, use `apk upgrade spoofskipper spoofskipper-ui`.
Versioned releases retain their signed index, packages, checksums and build
provenance so an older cached index still refers to available package bytes.

## Local Clash dashboard

`spoofskipper-ui` installs pinned, checksum-verified
[Yacd-meta](https://github.com/MetaCubeX/Yacd-meta) assets at
`/usr/share/spoofskipper/clash-ui`. This is the same UI sing-box downloads from
`MetaCubeX/Yacd-meta` when `external_ui` is empty, shipped so that no startup
download is needed. The package pins the upstream `gh-pages` build
`255466981cc24030151d27abb395b2b8e0ec7cc1` (deployed from master commit
`f5c9009b2bb3af536be6f6c0cf9e91d96c95210c`, five commits after v0.8.0) and
verifies its SHA-256 at build time. The MetaCubeX fork has no license file but declares MIT in package.json;
the package ships the MIT license of upstream haishanh/yacd (pinned by URL and
checksum) and the notices of the npm packages compiled into the bundle. The package does not enable the Clash
controller, open a listener, or alter existing configuration. In the native
sing-box configuration returned by your builder, set:

```json
{
  "experimental": {
    "clash_api": {
      "external_controller": "127.0.0.1:9090",
      "secret": "<secret>",
      "external_ui": "/usr/share/spoofskipper/clash-ui"
    }
  }
}
```

The controller serves the dashboard at `/ui/`. sing-box only downloads a UI when
`external_ui` is empty or missing, so the installed files are used as they are,
and the read-only `/usr/share` location is sufficient. On first use, enter the
controller address reachable from your browser and the configured secret in
Yacd's setup form. Always set a `secret` and choose listener access deliberately
before exposing the controller beyond loopback. Upgrade package-owned UI files
through APK, not by downloading. The manager's own status page remains embedded
in the engine and does not need this package. Updating the pin means changing the
commits and checksums in `openwrt/stage-clash-ui.py`.

The APK uses `make -C engine build-openwrt`. This profile omits the native
sing-box `services[].type: "api"` daemon management service (the binary is about
4.6 MB smaller). Clash API/UI, DNS, proxy protocols, gRPC transport, Jsonnet and
userspace WireGuard remain available.

`spoofskipper-nowarp` is the same package built with
`make -C engine build-openwrt-nowarp`, which also drops the WireGuard endpoint
and the gVisor stack (the binary is about 4.4 MB smaller). Profiles with
`wireguard` endpoints, such as userspace WARP, or `gvisor`/`mixed` TUN stacks
fail the configuration check; the `system` TUN stack and all other protocols
remain. Both packages install the same files, and apk installs only one.

apk removes the installed variant before it downloads the other, and the router
may have no internet while no engine runs. Download the package first, check
the configuration with its binary, then switch from the file:

```sh
apk fetch -o /tmp spoofskipper-nowarp
mkdir /tmp/nowarp
apk extract --destination /tmp/nowarp /tmp/spoofskipper-nowarp-*.apk
/tmp/nowarp/usr/bin/spoofskipper check -config-dir /etc/spoofskipper \
  -config spoofskipper.jsonnet -state-dir /etc/spoofskipper/state
apk add /tmp/spoofskipper-nowarp-*.apk '!spoofskipper'
# Record the name instead of the file's checksum, so upgrades still apply.
apk add spoofskipper-nowarp
rm -r /tmp/spoofskipper-nowarp-*.apk /tmp/nowarp
```

Switch back the same way with the names exchanged:
`apk add /tmp/spoofskipper-[0-9]*.apk '!spoofskipper-nowarp'`, then
`apk add spoofskipper`. Use the full `build` target for profiles
requiring that separate API service. The cleanup executable links only the
shared kernel-state recovery code, not the manager's configuration and capture
compilers.

Runtime dependencies are `ca-bundle`, `kmod-tun`, and `kmod-nft-core`. Capture
programs nf_tables and policy routing over netlink, so neither the `nft` nor the
`ip` executable (nor `nftables-json`) is required on the router.
The SDK records these dependencies without rebuilding the kernel feed. Check
kernel/package compatibility and enough space for installed files, dependencies,
state, upgrade staging and rollback before installation. Compressed APK size is
not the installed footprint.

## Configuration and state

The package requires an explicitly supplied
`/etc/spoofskipper/spoofskipper.jsonnet` profile. It does not ship private inputs
or change firewall zones, DNS forwarding, WAN policy, or offload settings.
Use the engine's strict v1 configuration format and explicit `capture`
configuration documented in [the engine README](../engine/README.md) and
[capture reference](../engine/internal/capture/README.md).

| Purpose | Path |
| --- | --- |
| Configuration and imported private files | `/etc/spoofskipper/` |
| Durable manager recovery/provider state | `/etc/spoofskipper/state/` |
| Volatile measurement checkpoint | `/var/run/spoofskipper/measurements.json` |
| Private control socket | `/var/run/spoofskipper/manager.sock` |

The configuration tree is listed for sysupgrade preservation. Measurements
start fresh after a reboot; ordinary writes also skip unchanged checkpoint
payloads. Native cache paths and required offline resource seeds remain the
profile's responsibility. The manager recovery journal alone does not provide
offline copies of every remote startup resource.

The service sends manager events directly to syslog as `spoofskipper`, using
`daemon.info`, `daemon.warn` or `daemon.err` as appropriate (`logread -e
spoofskipper`). Successful probe samples are omitted; persistent probe failures
are summarized at most every five minutes per candidate/probe, with initial
failure and recovery events retained. Retention and forwarding follow OpenWrt's
system logging configuration; the package does not create its own log file.

## Persistent FakeIP routing

FakeIP destinations must remain unreachable through ordinary WAN routing when
the engine stops. This can use native netifd configuration without enabling
`capture.kernel` or installing another runtime helper.

The synthetic [network example](testdata/fakeip-network) defines destination
rules for both FakeIP ranges and a dedicated routing table. The table contains
preferred routes through an externally created TUN and higher-metric
`unreachable` routes attached to the standard loopback interface. Netifd retains
the latter when the TUN disappears and restores the preferred routes when it
returns. Process stop and package cleanup do not remove this network policy.

Adapt the example explicitly: use exactly the ranges in the DNS FakeIP server,
the native TUN's `interface_name`, and unused table/priority values. The IPv6
documentation prefix in the example is only for the test lab. Destination rules
must run before competing WAN policy rules; placing routes only in the main
table is insufficient when an earlier policy lookup supplies a WAN default.
Use `auto_route: false` and `auto_redirect: false` for this static routing
profile, and configure the required firewall forwarding permission separately.
The package does not modify `/etc/config/network` automatically.

Keep client DNS forwarding limited to the policy-serving engine and intentional
domain-specific exceptions. With dnsmasq, retain `noresolv` and do not add WAN or
public resolvers to its ordinary upstream pool. A separate bootstrap resolver must
not become a client fallback that returns real addresses for protected names.
Verify both DNS and previously issued FakeIPs through stop, crash and restart
before switching clients. Route-subnets capture is optional and separate.

`test-fakeip-routing.sh` exercises the example with real OpenWrt netifd in an
offline disposable Linux container. It checks cold startup, live TUN routes,
TERM/SIGKILL and restart, with competing marked WAN routes and actual IPv4/IPv6
packet counters. Unrelated traffic must keep working while FakeIP traffic cannot
reach the ordinary WAN fixture without the TUN.

## Service controls

The procd service provides `start`, `stop`, `restart`, `reload`, `refresh`, and
`resync`, and `rebench`. Reload requests a configuration reload, refresh
requests provider refresh, resync queues a kernel capture audit, and rebench
invalidates latency and throughput measurements so everything is probed again
(see [Re-benchmarking after WAN changes](#re-benchmarking-after-wan-changes)).
Detailed state is available through:

```sh
spoofskipper ctl status -socket /var/run/spoofskipper/manager.sock
```

To investigate memory growth, record the runtime figures and save a heap
profile now and again some hours later (`/tmp` is RAM, so copy profiles off
the router), then compare them with `go tool pprof -base`:

```sh
spoofskipper ctl memstats -socket /var/run/spoofskipper/manager.sock
spoofskipper ctl profile heap -socket /var/run/spoofskipper/manager.sock \
  -o /tmp/heap-$(date +%s).pb.gz
```

An APK upgrade preserves a stopped service's state and boot setting. A running
service is re-registered with procd and restarts when its executable changes.

The foreground supervisor forwards signals and runs ownership-checked capture
cleanup after the engine exits. Cleanup also works independently of the main
binary and respects a live owner's lock. The engine's fixed 10-second shutdown timeout
bounds graceful engine shutdown; procd's external 20-second limit can shorten a
higher value. Cleanup after process exit has a separate bounded budget.

Interface hotplug events queue resync. The optional firewall script
`/usr/share/spoofskipper/fw4-resync` can be used as a firewall4 script include;
installation does not add that include. The engine's periodic audit also repairs
missing owned rules. It does not make firewall flushes interruption-free.

## Re-benchmarking after WAN changes

Measurements survive reloads and restarts, so scores go stale when a WAN comes
or goes (mwan3 moves traffic between uplinks). `rebench` drops the latency and
throughput samples, in memory and in the persisted checkpoint, and the normal
scheduler re-probes. It never closes connections or changes the current
selection: each selector keeps its choice until new probes complete, then
normal policy applies. Re-probing respects the usual worker and download
limits. Unknown names are rejected with an error.

```sh
/etc/init.d/spoofskipper rebench                          # everything
/etc/init.d/spoofskipper rebench --provider NAME          # one provider's candidates
/etc/init.d/spoofskipper rebench --selector NAME          # one selector's candidates
```

To run it on mwan3 interface events, add to `/etc/mwan3.user`:

```sh
case "$ACTION" in
ifup|ifdown|connected|disconnected)
	# Background with a short debounce so mwan3 is never blocked and a burst of
	# events (both WANs flapping) causes one rebench. Events arriving after
	# the sleep start a new cycle.
	if mkdir /var/run/spoofskipper-rebench.lock 2>/dev/null; then
		( sleep 10
		  rmdir /var/run/spoofskipper-rebench.lock
		  /etc/init.d/spoofskipper rebench >/dev/null 2>&1 ) &
	fi
	;;
esac
```

The engine's own probe connections leave through the router's normal output
path, so mwan3's default policy decides which WAN each one uses. With a
load-balancing policy (for example mwan3's `balanced`), consecutive probes can
leave through different WANs, so a candidate's scores mix both uplinks.
`rebench` discards stale samples after a WAN change but does not separate
scores per WAN; only a failover-style default policy makes probes measure a
single uplink.

## zapret2

`zapret2` packages the prebuilt static `nfqws2` from a pinned
[bol-van/zapret2](https://github.com/bol-van/zapret2) release, its three Lua
libraries and a procd service. It needs `firewall4` (for the `nft` tool and the
name of the WAN devices), `kmod-nft-queue` and `kmod-nft-core`, and is
independent of `spoofskipper`. Install it with `apk add zapret2`; the service is
enabled and started on installation.

The default strategy covers call traffic only: UDP to Discord voice, STUN and
FaceTime ports leaving the `wan` zone. nfqws2 sees the first packets of each
flow and sends a fake QUIC initial before it (`fake` with `repeats=6`) for
connections it classifies as `discord` or `stun`. All other traffic never
reaches it.

| Purpose | Path |
| --- | --- |
| nfqws2 strategy (the only conffile) | `/etc/zapret2/nfqws2.conf` |
| nft table body (package-owned, do not edit) | `/usr/share/zapret2/rules.nft` |
| WAN set helper, fw4 include, iface hotplug | `/usr/libexec/zapret2-wan-ifs`, `/usr/share/zapret2/fw4-include`, `/etc/hotplug.d/iface/95-zapret2` |
| Lua libraries, fake payload | `/usr/share/zapret2/lua/`, `/usr/share/zapret2/files/` |
| Upstream license | `/usr/share/licenses/zapret2/LICENSE` |

`nfqws2.conf` is the only conffile and `/etc/zapret2/` is kept across
sysupgrade. The queue rules are package mechanics tied to the flags the init
script passes to nfqws2, so they are replaced on every upgrade. There is no UCI
config.

**Own table.** The rules live in `table inet zapret2`, separate from fw4's
table. Nothing is added to fw4's rule templates or the `nftables.d` include
directories, so fw4 never reads a zapret2 file and a mistake in the rules cannot
make fw4 fail to load. `rules.nft` holds only the table body (sets and chains);
the init script defines `$ZAPRET2_QNUM` and `$ZAPRET2_MARK` and wraps it in
`table inet zapret2 { include "..." }` after deleting the old table. Before
validation it refuses any file with a line that
starts, or follows `}` or `;`, with a top-level command keyword (`table`,
`flush`, `delete`, `add`, `include` and the like), because unbalanced braces
could otherwise close the wrapper and run such a command (for example deleting
fw4's table). A refused file is logged and not loaded. This stops accidents and
the multi-line brace escape; it does not sandbox someone who deliberately edits
the init script. `fw4 start`, `stop`, `reload` and `restart` leave the table alone.

`fw4 flush` and `/etc/init.d/firewall stop` run `nft flush ruleset`-like
cleanup and remove every table, ours included. A fw4 script include
(`firewall.zapret2`, registered by `uci-defaults`, removed with the package)
restores it: after every fw4 start or reload, if the service is running, the
include recreates a missing table or refreshes the WAN set (so `firewall stop`
followed by `start` brings the rules back, and moving a network between zones
in LuCI is followed without an interface event). It does nothing while the
service is stopped or disabled. The include runs while fw4 holds its lock, so it
reads the zone devices from `/var/run/fw4.state` and never calls `fw4`; a
failure is logged to syslog and fw4 only warns. The package never reloads fw4.

**Strategy.** `nfqws2.conf` holds one argument per line; blank lines and lines
starting with `#` are ignored. Everything else is passed as one argument exactly
as written, so quotes and a trailing `# ...` are taken literally. It holds only
the strategy: blobs, filters and desync. The init script passes the options the
rules depend on, `--user=daemon`, `--qnum=200`, `--fwmark=0x40000000`,
`--bind-fix4` and `--bind-fix6`, and `--lua-init` for `zapret-lib`,
`zapret-antidpi` and `zapret-auto`. The queue number and mark are defined once
in the init script (`QNUM`, `FWMARK`) and reach the rules as nft defines, so
they cannot drift apart. A line in `nfqws2.conf` that sets one of those five
options or `--uid` (which would override `--user`), as `--opt`, `--opt=value`,
or `--opt` with its value on the next line, is dropped with a `daemon.warn`
message naming it, and the service starts with the init script's values. Only
the full option name is recognised: an abbreviation that nfqws2's option parser
would accept, such as `--qn=`, is passed through, so spell owned options in
full (better, remove them). After editing
it:

```sh
service zapret2 restart
```

**Ports and queueing.** The `zapret2_call_ports` set lists the UDP ports, and
STUN is also recognised by its magic cookie. IPv4 and IPv6 are queued alike. Packets among the first five of a
flow in the original direction (so replies to WAN-initiated flows such as port
forwards are not queued) are queued to nfqueue 200 after NAT. nfqws2 marks the
packets it generates with `0x40000000`; they skip the queue and conntrack
(`notrack` at output priority -401), which would otherwise mark them invalid.
`service zapret2 reload` reloads the rules without restarting nfqws2.

`zapret2_wan_ifs` names the egress interfaces. The init script, the fw4
include and the iface hotplug script fill it from the `wan` zone in fw4's state
file; the hotplug script (`ifup`/`ifdown`) refreshes only the set, once, after
fw4's own reload for that event, and does nothing while the table is absent.
A missing or empty `wan` zone is logged as a warning and leaves the set empty,
so nothing matches and nothing is queued.

**Validation and fail-open.** `start` and `reload` first validate the wrapped
file with `nft -c`. A file that fails validation is logged
(`logread -e zapret2`, `daemon.err`) and not loaded; `reload` then returns an
error and keeps the table already loaded, and `start` still starts nfqws2 with
no table, so nothing is queued. The queue rule uses `bypass`: if nfqws2 is not
running or has crashed, packets continue as if the rule did not exist, and
procd respawns it. `stop` deletes the table, as does removing the package.
`start`, `stop`, `restart` and `reload` can be repeated safely. A missing
`nfqws2.conf` is an error before anything is loaded, `reload` while the service
is stopped logs and fails without creating the table, and a package upgrade
does not start a service that was disabled (a disabled one that is still
running is kept registered with procd, so nfqws2 is not killed by the upgrade).

**No site policy.** The package only queues; it does not filter. Rejecting
IPv6 calls (so clients fall back to IPv4) or any other policy belongs in the
site's own firewall configuration, for example an fw4 nft include.

**Upgrading from r35 or earlier.** Up to r35 both `/etc/zapret2/nfqws2.conf`
and `/etc/zapret2/rules.nft` were conffiles, and the rules rejected IPv6 calls.
An unmodified `nfqws2.conf` is replaced by apk; a modified one is kept (with the
new default beside it as `nfqws2.conf.apk-new`) and starts as described above,
with a warning for each `--qnum`, `--fwmark`, `--user`, `--bind-fix4` or
`--bind-fix6` line. A leftover `/etc/zapret2/rules.nft` is never loaded: `start`
logs a one-line `daemon.notice` while it exists. Remove it by hand, and move any
IPv6 policy it carried into the site's firewall.

**Upstream pin and versions.** `openwrt/zapret2/upstream.env` holds the release
tag and the SHA-256 of its release tarball; the build fails on a mismatch. The
package version is that tag with the feed's major version as the revision (for
example `1.0.8-r35`). Renovate updates the tag and digest together. To pin by
hand, run `bash openwrt/zapret2/pin.sh vX.Y.Z`, which also checks the checksum
against GitHub's digest for the asset, then bump `VERSION_ENGINE`. The build
requires the feed version to be `X.0.0` (a different minor or patch would
republish the same zapret2 file name with other contents). Pin only newer
upstream releases: an older tag gives a lower APK version that apk will not
install over the current one.

## Building

Use the **OpenWrt package** workflow for the pinned SDK build. Local builds require
Linux, the SDK prerequisites, and stripped static Linux ARM64 executables named
`spoofskipper` and `spoofskipper-capture-cleanup` in one input directory,
together with `nowarp/spoofskipper` and the staged upstream files from
`bash openwrt/zapret2/fetch.sh BINARY_DIR/zapret2`:

```sh
bash openwrt/build.sh SDK_DIR X.Y.Z BINARY_DIR OUTPUT_DIR SOURCE_DATE_EPOCH
```

The build helper validates the executable architecture, narrows SDK configuration
to the selected packages, and checks that each APK was produced. Add
`--without-ui` to build only the engine package without fetching UI assets. Use a
disposable SDK directory: the helper changes its package selection and outputs.

Validation uses isolated Linux namespaces and an OpenWrt rootfs with real procd.
This does not replace device-specific firewall, routing, storage and upgrade
acceptance.
