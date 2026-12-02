# Capture migration (temporary)

The `capture: [...]` list, the top-level `kernel_capture` host block and the
`kernel_capture: true` route-rule annotations are replaced by a single
`capture: {kernel, rules}` object. Old profiles now fail `spoofskipper check`
with `capture: {kernel, rules} replaces ...` instead of silently routing
differently. The general rule-projection planner is gone: the classifier is
generated from the `rules` list only.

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

Remove `kernel_capture`, the four `extra_route_rules` entries and keep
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

That is the old four rules, with `action: "route"` added and `port: 443`
spelled `port: [443]`. The nft classifier for the example is, per address
family, `daddr @route-subnets saddr 192.0.2.9 return`, the same for telegram,
then `daddr @route-subnets` + `tcp dport {80, 443}` / `udp dport 443` and
`daddr @telegram-subnets tcp` steering marks.

## Differences to check before deploying

- **Placement.** The block is inserted before the first terminal default rule
  that only matches an inbound covering the TUN (the template's final
  `{inbound: tun, outbound: tun_outbound}`), i.e. after the template's
  sniff/DNS/`ip_is_private` rules and after any `extra_route_rules`. The old
  entries sat wherever they were written in `extra_route_rules`. A rule of
  yours placed earlier that matches TUN traffic to a captured destination now
  wins in sing-box while the classifier still steers the packet, because the
  classifier no longer models other route rules. Keep earlier custom rules
  away from captured destinations.
- **Rule sets must be plain `ip_cidr` lists** (what `ruleset from-cidrs`
  emits). Sets carrying ports, networks, domains or logical rules were
  accepted by the old planner and are now rejected; move those conditions into
  `match`.
- **Private destinations.** Private/special-purpose ranges are removed from
  the classifier's destinations (the old planner dropped them through the
  template's `ip_is_private` rule). A set that contains only such ranges fails
  with "no public destination prefix".
- **Transports** in `match` are `tcp` and `udp`; ICMP-specific matching is gone
  (omit `match` to capture every transport, including ICMP).
- **Ports** are integers; `port_range` strings are not supported.
- `exclude_source` is a per-rule exemption for that rule's destinations
  only, exactly like the old preceding direct rules. All exemptions precede all
  captures.
