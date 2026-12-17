# Capture

`capture` is one explicit list that the engine expands twice: into sing-box
route rules and, with a `kernel` block, into the Linux nftables classifier
that steers matching packets into the TUN. They share destination and transport conditions. An explicit
`nft_extra` block can narrow which UDP flows enter the TUN.

```jsonnet
capture: {
  inbound: 'tun',                       // optional, default 'tun'
  // Optional. Omit it for route rules only (traffic already entering the TUN).
  kernel: {
    ingress_interfaces: ['br-lan', 'wghome'],
    output: false, mark: 1048576, mask: 1048576, bypass_mark: 0,
    table: 182, priority: 911,
  },
  rules: [
    {
      rule_set: 'route-subnets',        // tag or array of tags (union)
      outbound: 'proxy_main',           // defaults to tun_outbound in the template
      match: [                          // optional; omit to match every packet
        { network: 'tcp', port: [80, 443] },
        { network: 'udp', port: [443] },
      ],
      exclude_source: ['192.0.2.9/32'], // optional: these sources are not captured
      // exclude_outbound: 'direct',    // where excluded sources go (default 'direct')
    },
    { rule_set: 'telegram-subnets', outbound: 'proxy_main', match: [{ network: 'tcp' }] },
  ],
}
```

In the shipped Jsonnet template put this in `overrides(subscriptions)` as
`capture: { ... }` (a whole-object override) and declare the sets in
`extra_rule_sets`. With a custom builder return the object as top-level
`capture` of `sing_box`.

## Rules

- `rule_set`: one tag or an array of distinct tags (a union). A set must be an
  inline declaration or a local native source JSON file. Every rule in it is a
  default rule of `ip_cidr` (IPv4 and IPv6 mixed is fine) with an optional
  `network` (`tcp`/`udp`, string or list), `port` and `port_range`, which
  sing-box ANDs (`port` and `port_range` are alternatives of one another).
  Domains, other fields, logical rules and inversion are rejected.
- `match`: a non-empty array of alternatives, each a non-empty object with
  `network` (`tcp` or `udp`), `port` (integer or array of integers from 1 to
  65535) and `port_range` (array of `'first:last'` strings, either end
  optional). Ports without a `network` mean tcp and udp. Without `match` every
  transport and port matches, including ICMP.
- An entry is captured when some `match` alternative and some rule of the set
  both match (sing-box semantics). The classifier compiles each set rule
  group (rules sharing one transport restriction, destinations unioned) times
  each alternative to the intersection of their transports; disjoint pairs
  drop out.
- `exclude_source`: addresses or prefixes whose traffic to this rule's
  destinations is not captured. They are routed to `exclude_outbound`
  (`direct`) by sing-box and are never steered by the classifier. IPv4 and IPv6
  are independent: an IPv4-only exclusion does not affect IPv6 packets.
- `outbound` and `exclude_outbound` must name existing outbounds or endpoints.

Nothing is subtracted from a set: whatever it lists, private and
special-purpose ranges included, is captured in sing-box and in the
classifier. Use `exclude_source` for exceptions. Exclusions apply to the set
(with its own transport restrictions) regardless of `match`.

## Learning UDP flows from a handshake

Place `nft_extra` on a match with `network: 'udp'` and one destination port.
The example uses a STUN Binding request with a 53-byte USERNAME as its first
attribute and a colon after the 48-byte peer fragment. Other applications can
use the same layout. Choose a destination set that excludes local networks.

```jsonnet
{
  rule_set: 'voice-destinations',
  outbound: 'proxy_anthropic',
  match: [{
    network: 'udp', port: 3478,
    nft_extra: {
      payload: [
        { offset: 0,  hex: '0001' },
        { offset: 4,  hex: '2112a442' },
        { offset: 20, hex: '00060035' },
        { offset: 72, hex: '3a' },
      ],
      flow_timeout: '90s',
    },
  }],
}
```

The kernel requires all byte comparisons on the same datagram. Offsets count
from the first byte after the UDP header. Specify 1–16 checks, each with a
byte offset of 0–247 and 1–16 hex-encoded bytes. A short packet fails the
check. The timeout must be a whole number of seconds from 1s through 1h.
This option requires `capture.kernel`.

A match captures that first datagram and learns the directional UDP tuple
(source and destination addresses and ports). Further packets on the tuple
refresh the idle timeout, even when the payload changes. Each compiled
alternative and address family has its own set of up to 128 flows. A plan
may have up to 64 such sets. When full, the set admits no new flows until
space becomes available. Replacing the classifier clears learned flows.

**Routing scope:** sing-box sees only the usual inbound, destination set,
transport and port. Any matching traffic already entering the TUN through
another path can also select this outbound. Avoid overlapping TUN routes
to different outbounds on that port. The fingerprint is a routing hint and
provides no authentication.

## Generated route rules

All exclusion rules come first (rule order), then all capture rules (rule
order), as one block ahead of every terminal route rule. Only leading rules
with non-terminal actions (`sniff`, `resolve`, `route-options`, `bypass`
without an outbound) may precede it; the first rule with any other action
(route/outbound, `bypass` with outbound, `reject`, `hijack-dns`) and
everything after it follow the block, so no earlier rule can route captured
traffic differently from what the classifier steers. An unknown action in
`route.rules` fails `check`. `route.final` stays the fallback. A capture rule
is a logical AND of the inbound, the transport alternatives (an OR when there
are several) and the rule set, so a set cannot contribute transports of its
own to the match scope. The classifier uses the same order: exclusions return
before any capture rule steers.

## Removed forms

These fail `check` with an error pointing at the new form, so a stale profile
cannot silently change routing: the render-only `capture: [...]` list, the
top-level `kernel_capture` host block, and `kernel_capture: true` annotations
on native `route.rules`. A durable saved
generation in the old format is not started: recovery logs
`saved_capture_format_removed` and stays dormant until the migrated profile
has rendered and started, so migrate the profile together with the upgrade.

## Kernel block

`ingress_interfaces` lists the interfaces whose forwarded traffic is
classified. `output` also classifies host-originated packets and requires a
single-bit `bypass_mark` disjoint from `mask`. `mark` must fit in `mask`;
`bypass_mark` is optional otherwise. Mark, mask, bypass mark, table and
priority are unsigned integers. The capture table must differ from the
native TUN table. The target TUN needs a stable `interface_name` outside the
ingress scope, `stack: 'system'`, `dns_mode: 'disabled'` and no automatic
routing (`auto_route`, `auto_redirect` and `strict_route` off).

`check` validates the plan and the set contents alongside the native core
configuration. `render` emits the native view, including the captured contents
of referenced local sets, and keeps the `capture` block for the classifier
plan. On Linux, `serve` installs and reconciles the classifier and policy
routes. Standalone `run` rejects a kernel block; it does not manage kernel
state.

Referenced sets use one tag per declaration. Local paths resolve against the
configuration directory. A generation records and rechecks the exact bytes,
retaining them in its durable export for replay and inlining decoded rules in
the native view. Unreferenced sets keep their original declarations. Local and
inline set inputs have a 4 MiB per-set limit and an 8 MiB aggregate limit, at
most 4096 rules per set and 16 nesting levels in the source JSON.

`PreparedConfig.CapturePlan()` provides the read-only plan: the host settings,
the TUN interface and the ordered rules. A plan rule is one destination group
of a capture rule: the destination prefixes, the excluded source prefixes, the
set-side transport `Scope` (used by the exclusion) and the capture transport
alternatives already intersected with it. `Plan.Summary()` exposes digest and counts.
`Plan.Sources` holds the local tag, logical path and SHA-256 digest for
generation management. `capture.Refresh` builds a new candidate using a
caller-provided generation reader and leaves the old snapshot intact.

## Linux runtime

The example addresses, interface names, marks, table and priority are placeholders.
Choose an independent working literal DNS server, unused routing identifiers and
mark bits that do not overlap other routing/firewall services. The manager requires
`runtime.egress.mode: 'system'` and equal egress/capture bypass marks. It rejects
incompatible saved state and requires a restart to change the egress policy.

The runtime needs `/dev/net/tun`, network administration privileges and a kernel
with nf_tables (inet family, meta, payload, bitwise, lookup, counter, named
objects, interval and timeout sets). It talks to nf_tables and rtnetlink directly:
no `nft` or `ip` executable is run, and none needs to be installed. Every
transaction is one atomic nf_tables batch. The pre-switch validation that `nft -c`
used to provide is the same batch submitted without its end marker, which the
kernel validates in full and then aborts without applying anything.
It requires an unused TUN name, binds the created interface by index, and installs
IPv4/IPv6 rules and defaults only in the configured table/priority. It refuses
foreign ownership collisions. Existing routing rules at earlier priorities still
win; installation does not replace the host's routing policy.

The engine owns two `inet sscap_<table>_{a,b}` table slots. Prerouting and optional
output hooks run at priority -99, after standard destination NAT. Other mark bits
are preserved. Destination and port sets are declared once per table and shared
by the rules that use them. Large sets fill an unreachable slot and are read
back before one nf_tables transaction switches hooks. The engine does not rewrite
`inet fw4`, reload the firewall, or enable output capture implicitly.

Audits run every 15 seconds; failed reconciles retry after 1 to 10 seconds.
`spoofskipper ctl resync -socket /data/manager.sock` queues an immediate audit.
Deleting the tables creates a bypass interval until successful reconciliation.
A kernel lease expires after 60 seconds without renewal, disabling capture after
an unclean process exit. Graceful shutdown removes only owned objects. These
mechanisms do not make a whole-host firewall flush interruption-free.

## Updating local source JSON

Only active capture-referenced local tags can be installed through the private
control socket. For example:

```sh
spoofskipper ctl install-source -socket /data/manager.sock -tag route-subnets < route-subnets.json
spoofskipper ctl status -socket /data/manager.sock
```

The installer accepts at most 4 MiB and validates the whole candidate before core
publication. Direct file replacements are also detected every two seconds, with a
full content audit every minute. Unchanged bytes do not rewrite the serving state.
The dashboard exposes no write endpoint.

A successful install response can contain `ready: false`: the core accepted the
source but kernel convergence is pending. A delivery client must retain the
response's `desired` digest and wait until `status.capture.ready` is true and its
`desired`, `core`, and `kernel` digests all equal that digest. Exit zero alone does
not prove convergence. A different desired digest means another update superseded
that delivery. Ordinary pre-publication rejection leaves the watched source
unchanged. A timeout or recovery/I/O failure can leave the outcome uncertain;
retry the same payload and verify convergence rather than infer rollback.

Core and kernel publication are separate steps. During a kernel failure, the old
classifier remains while the manager retries the new generation. The activation
journal retains the last converged serving configuration for crash recovery.
Updates spanning several source tags are not atomically visible to core readers.
Live updates must preserve native rule-set metadata capabilities; changing the
predicate shape requires a core restart when metadata changes; an ordinary
source-only reload uses the same live preflight. Rejected preflight does not
publish a new source generation.

## Traffic limits

Rules classify packets on the regular nftables path. Flowtable and hardware
offload can bypass these hooks: managed traffic must be excluded from acceleration
when continuous classification is required. The engine does not change host
offload settings. Existing connections and NAT mappings can outlive a policy
change; changing a tuple's decision can split an existing flow.

Linux namespace tests cover dual-stack traffic, source/transport/port scope,
DNAT, untracked traffic, IPv4 fragmentation, IPv6 extension headers, failed
updates, damaged rules, lease expiry and recovery. Device-specific firewall,
offload and routing integration still needs validation before enabling capture.
