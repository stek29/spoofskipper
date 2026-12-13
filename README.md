# spoofskipper
a set of tools to bypass censorship

## components

### zapret2

DPI bypass now ships as the `zapret2` OpenWrt package; see [openwrt/README.md](openwrt/README.md).
The former Docker stack (zapret2, unbound and TAYGA containers) has been retired.

### [sing-box](https://sing-box.sagernet.org)

core part - manages dns routing:
- to be proxied -- responds with `fakeip` addresses
- to be zapret'ed -- forwarded to the configured `zapret_dns` server
- others -- forwarded to upstream resolver, returned as-is

and runs tunnels themselves. it's expected that its `fakeip` range will be routed to the engine host,
so it can provide automatic tunneling of that address range

## how to run

### configure

The engine loads `config/sing/spoofskipper.jsonnet` from the configuration
mount. That tracked entrypoint defines the site's versionable sing-box policy
and explicitly imports `local-spoofskipper.jsonnet`. Create that ignored file
with `{}` to use the shipped defaults. Add subscriptions, credentials and any
private site overrides there.

```jsonnet
// config/sing/local-spoofskipper.jsonnet
{
  // Optional. Use the prefix to identify the provider's saved snapshot.
  // providers: { subscriptions: [{ prefix: 'primary', url: '<private URL>' }] },

  overrides(subscriptions):: {
    default_dns: {
      type: 'https',
      server: '77.88.8.8',
    },
    zapret_dns: {
      type: 'udp',
      server: '192.168.1.2',
    },

    tun_outbound: 'proxy',

    endpoints: [
      // std.parseJson(importstr 'local-warp.json'),
    ],

    outbounds: [
      {
        tag: 'proxy',
        // your proxy server config
      },
    ],

    zapret_geosites: ['youtube'],
    proxy_geosites: ['openai', 'notion'],
    proxy_rule_sets+: ['local-proxy'],
    extra_rule_sets+: [
      {
        tag: 'local-proxy',
        type: 'local',
        format: 'source',
        path: '/config/local-proxy.json',
      },
    ],
  },
}
```

The optional `overrides(subscriptions)` method can compose static outbounds
with `subscriptions.outbounds` and named `subscriptions.groups`.
Each group is an ordered list of outbound tags.

Requires sing-box 1.14 or newer. Remote rule-sets use `http_client` instead of
`download_detour`, as described in the [sing-box rule-set reference](https://sing-box.sagernet.org/configuration/rule-set/).
The template defines a shared `direct` HTTP client and selects it with
`route.default_http_client`. To download geosites through a proxy, set
`gs_http_client: { detour: 'proxy' }` inside `overrides`. Use the same
`http_client: { detour: 'proxy' }` on additional remote rule-sets.
Shared clients can be customized with `http_clients` and `default_http_client`.

#### IPv4-only DNS answers for selected domains

Set `ipv4_only_geosites: ['yandex']` inside `overrides` to return
empty `NOERROR` answers for `AAAA`, `HTTPS`, and `SVCB` queries that match the
Yandex geosite. `A` queries follow the existing DNS rules.

For manual domains, add `ipv4_only_rule_sets: ['local-ipv4-only']` and append
this object to your existing `extra_rule_sets` array:

```jsonnet
{
  tag: 'local-ipv4-only',
  type: 'local',
  format: 'source',
  path: '/config/local-ipv4-only.json',
}
```

Create `config/sing/local-ipv4-only.json` with your domain rules:

```json
{
  "version": 1,
  "rules": [
    { "domain": ["host.example"] },
    { "domain_suffix": ["site.example"] }
  ]
}
```

A match from either list applies the same DNS policy. The local JSON file and
`local-spoofskipper.jsonnet` are ignored by Git.

#### IPv6-only DNS answers through a proxy

Set `ipv6_only_geosites` and/or `ipv6_only_rule_sets` to return empty `NOERROR`
answers for `A`, `HTTPS`, and `SVCB` queries. Other records, including real
`AAAA` answers, use `ipv6_only_dns_server` (the `default` resolver unless
overridden). These rules run before Zapret and FakeIP, including when names
also match those lists.

For example, inside `overrides`:

```jsonnet
ipv6_only_geosites: ['google-deepmind'],
ipv6_only_rule_sets: ['local-deepmind'],
ipv6_only_dns_server: 'dns-proxy-main',
extra_dns_servers+: [{
  tag: 'dns-proxy-main',
  type: 'https',
  server: '1.1.1.1',
  detour: 'proxy_main',
}],
```

Define the `local-deepmind` rule-set in `extra_rule_sets` as with other local
lists. Remove these groups from `proxy_geosites`/`proxy_rule_sets` and remove
their dedicated proxy route and selector if no longer used. DNS requests use
the selected resolver's detour; connections to returned IPv6 addresses use
the host's ordinary routing. Clients need working IPv6, and destinations
without an AAAA answer have no IPv4 fallback. Existing DNS caches and
connections may need refreshing when changing this policy.

### WARP WireGuard endpoint

`warpgen` registers a WARP device through the `wgcf` library and writes a
current sing-box WireGuard endpoint plus a separate recovery-state file. Both
files contain credentials and are created with mode `0600`.

The endpoint tag defaults to `warp` and can be changed with `--tag`. Use
`--detour <outbound-tag>` to route the WireGuard peer's dial traffic through an
existing sing-box outbound; omit it to dial the peer directly.

```sh
# docker run --rm -it -v "$PWD:/src" -w /src golang:latest \
go -C engine run ./cmd/warpgen \
  --accept-tos \
  --detour proxy \
  --output ../config/sing/local-warp.json \
  --state ../config/sing/local-warp-state.json
```

Run the command locally with Go, or remove `# ` from the first line to run it
in Docker instead. The bind mount keeps the generated credential files on the
host. The pinned `wgcf` v2.3.0 module requires Go 1.26 or newer.

`warpgen` lives in the `engine/` Go module, which is licensed GPL-3.0-or-later
(see `engine/LICENSE`); the rest of the repository stays MIT. Because the
command runs with `-C engine`, output paths are relative to `engine/`.

To refresh an endpoint for the same WARP device without registering another
device, use the saved state file. This fetches the device's current connection
parameters and rewrites only the endpoint; it leaves the recovery state intact.
Use `--force` only if the endpoint file already exists.

```sh
go -C engine run ./cmd/warpgen \
  --regenerate \
  --state ../config/sing/local-warp-state.json \
  --output ../config/sing/local-warp.json \
  --detour proxy \
  --force
```

`local-*.json` is ignored by Git. Inside `overrides` in
`config/sing/local-spoofskipper.jsonnet`, add the generated endpoint to `endpoints`.

```jsonnet
endpoints: [
  std.parseJson(importstr 'local-warp.json'),
],
```

The generated entry is an ordinary sing-box endpoint; it can also be supplied
manually when credentials already exist. Its peer dial path may use an existing
outbound through `detour`. The following object is the return value of `overrides`.

```jsonnet
{
  endpoints: [
    {
      type: 'wireguard',
      tag: 'warp',
      address: [
        '172.16.0.2/32',
        '2606:4700:110:.../128',
      ],
      private_key: '<private-key>',
      peers: [
        {
          address: 'engage.cloudflareclient.com',
          port: 2408,
          public_key: '<peer-public-key>',
          allowed_ips: [
            '0.0.0.0/0',
            '::/0',
          ],
          persistent_keepalive_interval: 30,
          reserved: [123, 45, 67],
        },
      ],
      detour: 'proxy',
    },
  ],

  outbounds: [
    {
      tag: 'proxy',
      // existing proxy outbound config
    },
  ],
}
```

### run

The optional static status page shows provider refreshes and reported quota,
per-selector scores and decision rules, probe schedules, and passive traffic.
Selector overviews stay concise; expand details for score evidence, probe
history and shared settings.
Provider billing totals are separate from locally observed traffic.
For details, see [the engine README](engine/README.md#manager).

On a cold start, the manager establishes working configured outbound paths
before loading missing rule sets and the Clash UI. Readiness is reported only
after the serving core starts. Bootstrap does not add a direct download
fallback; keep the configured proxy and DNS dependencies reachable.

For native OpenWrt installation, use the [signed APK repository](openwrt/README.md).
The engine package includes procd supervision; an optional UI package supplies
pinned Yacd-meta Clash dashboard assets. Router DNS, firewall and persistent FakeIP routing
require explicit configuration as described in the package documentation.

## disclaimer
This project is provided “as is”, without any warranties or liabilities. Use at your own risk.
See LICENSE (MIT). The `engine/` directory is GPL-3.0-or-later; see `engine/LICENSE`.

## acknowledgements

This project was inspired by the work of the following projects:
- [Antizapret](https://antizapret.prostovpn.org) ([code](https://bitbucket.org/anticensority/workspace/repositories/))

This project uses following projects and relies on them:
- [bol-van/zapret2](https://github.com/bol-van/zapret2)
- [SagerNet/sing-box](https://github.com/SagerNet/sing-box)
- [ViRb3/wgcf](https://github.com/ViRb3/wgcf)
- [savely-krasovsky/antizapret-sing-box](https://github.com/savely-krasovsky/antizapret-sing-box)

Special thanks to the developers of these projects for their invaluable contributions.

It also relies on my prior work from [myazvpn](https://github.com/stek29/myazvpn), which might still be more suitable in some scenarios.
