# Native capture

`check` validates the capture plan alongside the native core configuration.
`render` emits the native view, including the captured contents of referenced
local sets. On Linux, `serve` installs and reconciles the classifier and policy routes.
Standalone `run` rejects enabled capture; it does not manage kernel state.

In the shipped Jsonnet template, use these builder overrides:

```jsonnet
{
  runtime+: {
    egress: { mode: 'system', dns_server: '192.0.2.53:53', bypass_mark: 32 },
  },
  overrides(subscriptions):: {
    tun+: {
      interface_name: 'ss-tun', stack: 'system', dns_mode: 'disabled',
      auto_route: false, auto_redirect: false, strict_route: false,
    },
    auto_detect_interface: false,
    kernel_capture: {
      inbound: 'tun', ingress_interfaces: ['lan-test'], output: false,
      mark: 16, mask: 16, bypass_mark: 32, table: 180, priority: 1200,
    },
    extra_rule_sets: [{ type: 'local', tag: 'web', path: 'web.json' }],
    extra_route_rules: [{
      kernel_capture: true, type: 'logical', mode: 'and', outbound: 'direct',
      rules: [{ inbound: 'tun', network: 'tcp', port: 443 }, { rule_set: 'web' }],
    }],
  },
}
```

With a custom builder, place the host block in the object returned by
`sing_box` and the annotation on a top-level native `route.rules` entry.
The target TUN must have a stable interface name outside the ingress scope.
An enabled output hook requires a single-bit `bypass_mark` disjoint from
`mask`. The classifier plan describes ingress and optional output with
the same ordered rules. Mark, mask, bypass mark, table and priority are
unsigned JSON integers. The capture table is distinct from the native TUN table.

An annotated terminal route admits matching raw IP packets. An earlier
unannotated terminal route or bypass with an outbound exempts matching packets.
A bypass without an outbound continues to the next rule.
A positive inbound restriction for another inbound can exclude even a
sniff or DNS rule from projection. Other preceding actions or predicates
outside the supported subset fail validation with their rule index.

Supported predicates include source and destination IP prefixes, packet
network, destination ports and inclusive colon-separated port ranges.
Each admitted alternative needs a destination prefix. Port conditions need
an effective TCP or UDP constraint. Logical AND and OR preserve correlations.
On native default routes, a set containing a single default rule merges
its address and port groups with the route's corresponding groups by union.
Use separate logical AND children to require both complete predicates.
The planner supports the native positive private-address conditions on route
rules. Domain, inversion and sniff-dependent matches in projected rules
are rejected. Later ordinary core rules retain native semantics.

Referenced sets use one tag per declaration and can be inline or local native
source JSON. Local paths resolve against the configuration directory.
A generation records and rechecks the exact bytes, retaining them in its
durable export for replay and inlining decoded rules in the native view.
Unreferenced sets retain their original declarations. Local and inline set
inputs have a 4 MiB per-set limit and an 8 MiB aggregate limit. Projection
bounds nesting to 16 expression levels, rule nodes and plan alternatives to
4096 each, and cumulative work for normalization and intersections.

`PreparedConfig.CapturePlan()` provides the read-only plan. Each alternative
is a conjunction of source prefix, destination prefix, network and port
dimensions. Empty dimensions match any value. Prefix and port slices are
unions. The first matching rule supplies the capture decision, with an
implicit miss at the end. `Plan.Summary()` exposes digest and counts.
`Plan.Sources` holds the local tag, logical path and SHA-256 digest for
generation management. `capture.Refresh` builds a new candidate using a
caller-provided generation reader. It leaves the old snapshot intact.

## Linux runtime

The example addresses, interface names, marks, table and priority are placeholders.
Choose an independent working literal DNS server, unused routing identifiers and
mark bits that do not overlap other routing/firewall services. The manager requires
`runtime.egress.mode: 'system'` and equal egress/capture bypass marks. It rejects
incompatible saved state and requires a restart to change the egress policy.

The runtime needs `/dev/net/tun`, network administration privileges, `nft` with
JSON inventory support and iproute2's `ip` with JSON/detailed rule and route output.
OpenWrt's `ip-tiny` and `ip-full` both provide the required operations.
It requires an unused TUN name, binds the created interface by index, and installs
IPv4/IPv6 rules and defaults only in the configured table/priority. It refuses
foreign ownership collisions. Existing routing rules at earlier priorities still
win; installation does not replace the host's routing policy.

The engine owns two `inet sscap_<table>_{a,b}` table slots. Prerouting and optional
output hooks run at priority -99, after standard destination NAT. Other mark bits
are preserved. Large sets fill an unreachable slot and are read back before one
nft transaction switches hooks. The engine does not rewrite `inet fw4`, reload the
firewall, or enable output capture implicitly.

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
spoofskipper ctl install-source -socket /data/manager.sock -tag web < web.json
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
