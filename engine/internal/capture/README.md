# Native capture planning

`check` validates the capture plan alongside the native core configuration.
`render` emits the native view, including the captured contents of referenced
local sets. The standalone planner supports inspection and validation. Enabled
capture profiles require a classifier backend for runtime activation.

In the shipped Jsonnet template, use these builder overrides:

```jsonnet
{
  overrides(subscriptions):: {
    tun+: {
      interface_name: 'ss-tun', stack: 'system', dns_mode: 'disabled',
      auto_route: false, auto_redirect: false, strict_route: false,
    },
    auto_detect_interface: false,
    kernel_capture: {
      inbound: 'tun', ingress_interfaces: ['lan-test'], output: false,
      mark: 16, mask: 16, table: 180, priority: 1200,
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
