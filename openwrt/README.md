# OpenWrt package

The artifact workflow builds an ARM64 APK with the checksum-pinned OpenWrt
25.12.6 mediatek/filogic SDK (`aarch64_cortex-a53`). It packages the engine and a
separate capture cleanup/supervision executable. Artifacts include checksums,
package metadata and Go build provenance; this is not a signed package feed.
The default APK version is `VERSION_ENGINE.0.0-r1`.

The APK uses `make -C engine build-openwrt`. This profile omits the native
sing-box `services[].type: "api"` daemon management service. Clash API/UI,
DNS, proxy protocols, gRPC transport, Jsonnet and userspace WireGuard remain
available. Use the full `build` target for profiles requiring that separate API
service. The cleanup executable links only the shared kernel-state recovery code,
not the manager's configuration and capture compilers.

Runtime dependencies are `ca-bundle`, `ip-full`, `kmod-tun`, and `nftables-json`.
The SDK records these dependencies without rebuilding the kernel feed. Check
kernel/package compatibility and enough space for installed files, dependencies,
state, upgrade staging and rollback before installation. Compressed APK size is
not the installed footprint.

## Configuration and state

The package requires an explicitly supplied
`/etc/spoofskipper/spoofskipper.jsonnet` profile. It does not ship private inputs
or change firewall zones, DNS forwarding, WAN policy, or offload settings.
Use the engine's strict v1 configuration format and explicit native capture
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

## Persistent FakeIP routing

FakeIP destinations must remain unreachable through ordinary WAN routing when
the engine stops. This can use native netifd configuration without enabling
`kernel_capture` or installing another runtime helper.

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
`resync`. Reload requests a configuration reload, refresh requests provider
refresh, and resync queues a kernel capture audit. Detailed state is available
through:

```sh
spoofskipper ctl status -socket /var/run/spoofskipper/manager.sock
```

An APK upgrade preserves a stopped service's state and boot setting. A running
service is re-registered with procd and restarts when its executable changes.

The foreground supervisor forwards signals and runs ownership-checked capture
cleanup after the engine exits. Cleanup also works independently of the main
binary and respects a live owner's lock. The configured `runtime.shutdown_timeout`
bounds graceful engine shutdown; procd's external 20-second limit can shorten a
higher configured value. Cleanup after process exit has a separate bounded budget.

Interface hotplug events queue resync. The optional firewall script
`/usr/share/spoofskipper/fw4-resync` can be used as a firewall4 script include;
installation does not add that include. The engine's periodic audit also repairs
missing owned rules. It does not make firewall flushes interruption-free.

## Building

Use the **OpenWrt package** workflow for the pinned SDK build. Local builds require
Linux, the SDK prerequisites, and stripped static Linux ARM64 executables named
`spoofskipper` and `spoofskipper-capture-cleanup` in one input directory:

```sh
bash openwrt/build.sh SDK_DIR X.Y.Z BINARY_DIR OUTPUT_DIR SOURCE_DATE_EPOCH
```

The build helper validates the executable architecture, narrows SDK configuration
to this package, and checks that exactly one APK was produced. Use a disposable
SDK directory: the helper changes its package selection and build outputs.

Validation uses isolated Linux namespaces and an OpenWrt rootfs with real procd.
This does not replace device-specific firewall, routing, storage and upgrade
acceptance.
