# Capture migration (temporary)

The `capture: [...]` list, the top-level `kernel_capture` host block and the
`kernel_capture: true` route-rule annotations are replaced by a single
`capture: {kernel, rules}` object. Old profiles now fail `spoofskipper check`
with `capture: {kernel, rules} replaces ...` instead of silently routing
differently. The general rule-projection planner is gone: sing-box route rules
and the classifier are both generated from the `rules` list only.

**Migrate the profile together with the engine upgrade.** A durable saved
generation (`sing.json` / `sing.prev.json` in the state directory) written in
the old annotated format is never started: recovery logs
`saved_capture_format_removed`, keeps the file, and the service stays dormant
(no core, no classifier) until a fresh render of the migrated profile has
started. Deploy the new profile and the new image in the same step; an old
profile with the new engine fails `check` and so never replaces the saved
generation.

## Production example

Old (`overrides` of the template, or the equivalent custom builder):

```jsonnet
kernel_capture: {
  inbound: 'tun', ingress_interfaces: ['br-lan', 'wghome'], output: false,
  mark: 1048576, mask: 1048576, bypass_mark: 0, table: 182, priority: 911,
},
extra_route_rules: [
  { type: 'logical', mode: 'and', outbound: 'direct', rules: [
    { inbound: 'tun', source_ip_cidr: ['192.0.2.9/32'] }, { rule_set: 'route-subnets' } ] },
  { type: 'logical', mode: 'and', outbound: 'direct', rules: [
    { inbound: 'tun', source_ip_cidr: ['192.0.2.9/32', '2001:db8::9/128'] }, { rule_set: 'telegram-subnets' } ] },
  { kernel_capture: true, type: 'logical', mode: 'and', outbound: 'proxy_main', rules: [
    { inbound: 'tun' },
    { type: 'logical', mode: 'or', rules: [{ network: 'tcp', port: [80, 443] }, { network: 'udp', port: 443 }] },
    { rule_set: 'route-subnets' } ] },
  { kernel_capture: true, type: 'logical', mode: 'and', outbound: 'proxy_main', rules: [
    { inbound: 'tun' }, { network: 'tcp' }, { rule_set: 'telegram-subnets' } ] },
],
extra_rule_sets: [ /* local source JSON sets 'route-subnets' and 'telegram-subnets' */ ],
```

New:

```jsonnet
capture: {
  kernel: {
    ingress_interfaces: ['br-lan', 'wghome'], output: false,
    mark: 1048576, mask: 1048576, bypass_mark: 0, table: 182, priority: 911,
  },
  rules: [
    {
      rule_set: 'route-subnets', outbound: 'proxy_main',
      exclude_source: ['192.0.2.9/32'],
      match: [{ network: 'tcp', port: [80, 443] }, { network: 'udp', port: [443] }],
    },
    {
      rule_set: 'telegram-subnets', outbound: 'proxy_main',
      exclude_source: ['192.0.2.9/32', '2001:db8::9/128'],
      match: [{ network: 'tcp' }],
    },
  ],
},
extra_rule_sets: [ /* unchanged */ ],
```

Remove `kernel_capture` and the four `extra_route_rules` entries; keep
`extra_rule_sets` and `ctl install-source` unchanged (the tags and the
digest/ready/status.capture protocol are the same). With the shipped template
`outbound` may be omitted to use `tun_outbound`. `inbound` (default `tun`) moved
from `kernel_capture.inbound` to `capture.inbound`.

The engine generates, in this order (the same order the nft rules use):

1. one `direct` rule per `exclude_source` (logical AND of
   `{inbound: tun, source_ip_cidr: [...]}` and the rule set), for every rule;
2. one capture rule per list entry: AND of `{inbound: tun}`, the `match`
   alternatives (an OR when there are several; omitted when `match` is) and the
   rule set, to `outbound`.

That is the old four rules with `action: "route"` added and `port: 443`
spelled `port: [443]`. All of them are inserted as one block ahead of the
first terminal route rule (see below). The nft classifier for the example is,
per address family, `daddr @route-subnets saddr 192.0.2.9 return`, the same for
telegram, then `daddr @route-subnets` + `tcp dport {80, 443}` /
`udp dport 443` and `daddr @telegram-subnets tcp` steering marks.

## Behavior differences to check before deploying

- **Placement (changed on purpose).** The block now precedes every terminal
  route rule. Only leading `sniff`, `resolve`, `route-options` (and `bypass`
  without outbound) rules may come before it; `hijack-dns`, route/outbound,
  `reject` come after. In the shipped template that puts it after the sniff
  rule and before `hijack-dns`, `ip_is_private -> direct`, `extra_route_rules`
  and the TUN fallback. The old entries sat wherever they were written in
  `extra_route_rules`, i.e. after `ip_is_private -> direct`. Consequently a
  custom terminal rule of yours can no longer override a capture for a
  destination the capture set lists: sing-box now always routes what the
  classifier steers. Express exceptions with `exclude_source` or remove the
  prefix from the set.
- **No private-range subtraction.** The old planner removed private and
  special-purpose destinations (`ip_is_private`) from what it steered, because
  the template routed them directly first. That subtraction and the
  "no public destination prefix" error are gone: whatever a set lists is
  captured, in sing-box and nft alike. If `route-subnets` or `telegram-subnets`
  contain 10/8, 172.16/12, 192.168/16, 127/8, 169.254/16, multicast or
  link-local/ULA ranges, those are now captured; delete them from the sets
  if that is unwanted.
- **Rule sets** are inline or local native source JSON whose rules are default
  rules of `ip_cidr` with optional `network`, `port` and `port_range`, with
  sing-box semantics: a packet is captured when a `match` alternative and some
  set rule both match. Domains, other fields, logical rules and `invert` are
  rejected (the old planner's general expression support for set contents is
  not restored). Exclusions use the set alone (any `match` is ignored), as the
  old direct rules did.
- **`match`** accepts `network` (`tcp` or `udp`), `port` (integer or array)
  and `port_range` (`'first:last'`, either end optional). Ports without a
  `network` mean tcp and udp. ICMP-specific matching is gone (omit `match` to
  capture every transport, including ICMP).
- `exclude_source` is a per-rule exemption for that rule's destinations only,
  like the old preceding direct rules; all exemptions precede all captures.
- Stale forms fail `check`; stale saved state is dormant (see top).
