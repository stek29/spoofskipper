// The site's metadata and optional builder overrides are private.
// The service (`serve`) requires private `runtime.egress`, e.g.
//   runtime: { egress: { dns_server: '192.0.2.53:53', bypass_mark: 32 } }
// provider DNS and HTTP then use system policy routing; see engine/README.md.
local private = import 'local-spoofskipper.jsonnet';

local default_config = {
  // logging settings -- keep default
  log: {},
  // default dns server to use
  default_dns: {
    type: 'udp',
    server: '77.88.8.8',
  },
  // dns server address of zapret's nat64 unbound
  zapret_dns: {
    type: 'udp',
    server: '8.8.8.8',
  },

  // define additional dns servers
  extra_dns_servers: [],
  // additional dns.rules: after zapret/antizapret, just before default
  extra_dns_rules: [],

  // settings for tun inbound
  auto_detect_interface: true,
  tun: {
    address: [
      '172.19.0.1/30',
      'fdfe:dcba:9876::1/126',
    ],
  },

  // settings for the dns server inbound
  dns_server: {
    listen: '::',
    listen_port: 53,
  },

  // always block
  // these are blocked to stop apple private dns/private relay,
  // and to stop firefox DoH
  blocked_domains: [
    'mask.icloud.com',
    'mask-h2.icloud.com',
    'mask-canary.icloud.com',
    'mask.apple-dns.net',
    'use-application-dns.net',
  ],

  fakeip_ttl: 300,

  fakeip_dns: {
    inet4_range: '48.0.0.0/21',
    inet6_range: '3000::/18',
  },


  // extra route rules: applied before default tun outbound rule
  extra_route_rules: [
    // {
    //   inbound: 'tun',
    //   outbound: 'some-other-outbound',
    //   // domain matching will only work for fakeip domains since sniff is explicity disabled
    //   domain: [
    //     'example.com',
    //   ],
    // },
  ],

  // outbound to use for tun traffic
  tun_outbound: 'direct',
  // Explicit destination capture, expanded by the Go engine into both the
  // sing-box route rules and (with `kernel`) the Linux nftables classifier.
  //   capture: {
  //     // omit `kernel` for route rules only (traffic already entering the TUN)
  //     kernel: {
  //       ingress_interfaces: ['br-lan'], output: false,
  //       mark: 16, mask: 16, bypass_mark: 0, table: 180, priority: 1200,
  //     },
  //     rules: [{
  //       rule_set: 'subnets',               // local source JSON or inline; ip_cidr rules with optional network/port/port_range
  //       outbound: 'proxy',                 // defaults to tun_outbound
  //       match: [{ network: 'tcp', port: [80, 443] }, { network: 'udp', port: [443] }],  // also port_range: ['1000:2000']
  //       exclude_source: ['192.0.2.9/32'],  // these sources go to `direct` instead
  //     }],
  //   }
  // `inbound` names the TUN (default 'tun'). Override with `capture: {...}`.
  // The generated block is placed ahead of every terminal route rule (only the
  // leading sniff rule precedes it): hijack-dns, `ip_is_private` -> direct,
  // extra_route_rules and the TUN fallback all come after it. Nothing is
  // subtracted from a set: private ranges listed in it are captured too.
  capture: { rules: [] },
  // HTTP client (shared tag or inline options) to use for geosites
  gs_http_client: 'direct',
  // explicit default client for remote rule-set downloads (sing-box 1.14+)
  http_clients: [
    { tag: 'direct', detour: 'direct' },
  ],
  default_http_client: 'direct',
  // extra endpoints
  endpoints: [],
  // extra outbounds
  outbounds: [],

  // sing-geosite names to route to zapret
  zapret_geosites: [
    'youtube',
  ],
  // extra rule_sets to route to zapret
  zapret_rule_sets: [],

  // sing-geosite names to route to proxy
  proxy_geosites: [],
  // extra rule_sets to route to proxy
  proxy_rule_sets: [
    // 'local-proxy',
    'antizapret',
  ],

  // geosites and extra rule-set tags whose AAAA, HTTPS, and SVCB queries get no answers
  ipv4_only_geosites: [],
  ipv4_only_rule_sets: [],

  // IPv6-only names get no A, HTTPS, or SVCB answers and bypass FakeIP.
  ipv6_only_geosites: [],
  ipv6_only_rule_sets: [],
  // DNS server tag for all remaining queries matching the IPv6-only lists.
  ipv6_only_dns_server: 'default',

  // extra rule sets
  extra_rule_sets: [
    // example for local rule_set
    // {
    //   tag: 'local-proxy',
    //   type: 'local',
    //   format: 'source',
    //   path: '/config/local-proxy.json',
    // },
    {
      tag: 'antizapret',
      type: 'remote',
      format: 'binary',
      url: 'https://github.com/savely-krasovsky/antizapret-sing-box/releases/latest/download/antizapret.srs',
      http_client: 'direct',
    },
  ],

  // cache settings
  cache_file: {
    enabled: true,
    path: '/data/cache.db',
    store_fakeip: true,
    store_dns: true,
    rdrc_timeout: '1h',
  },

  // no external Clash API by default
  clash_api: {},
};

{
  schema_version: 1,
  providers: std.get(private, 'providers', {}),
  selection: std.get(private, 'selection', {}),
  probes: std.get(private, 'probes', {}),
  // Dashboard, revision timeout and the mandatory service egress policy.
  runtime: std.get(private, 'runtime', {}),

  sing_box(subscriptions)::
    local config = default_config + (
      if std.objectHasAll(private, 'overrides') then private.overrides(subscriptions) else {}
    );
    local legacy = 'capture: {kernel, rules} replaces the `capture` list and `kernel_capture`; see engine/internal/capture/README.md';
    local capture_rules = assert std.isObject(config.capture) : legacy;
                          assert !std.objectHas(config, 'kernel_capture') : legacy;
                          assert std.isArray(std.get(config.capture, 'rules', [])) : 'capture.rules must be an array'; [
      { outbound: config.tun_outbound } + entry
      for entry in std.get(config.capture, 'rules', [])
    ];
    local capture = config.capture { rules: capture_rules };

    local geosite_rule_sets = [
      {
        tag: 'gs-%s' % geosite_name,
        type: 'remote',
        format: 'binary',
        url: 'https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-%s.srs' % geosite_name,
        http_client: config.gs_http_client,
      }
      for geosite_name in std.uniq(std.sort(
        config.proxy_geosites + config.zapret_geosites + config.ipv4_only_geosites
        + config.ipv6_only_geosites
      ))
    ];

    local geosite_tags(names) = ['gs-' + n for n in std.uniq(std.sort(names))];

    local proxy_rule_sets = std.sort(config.proxy_rule_sets + geosite_tags(config.proxy_geosites));
    local zapret_rule_sets = std.sort(config.zapret_rule_sets + geosite_tags(config.zapret_geosites));
    local hijack_rule_sets = std.sort(proxy_rule_sets + zapret_rule_sets);
    local ipv4_only_rule_sets = std.uniq(std.sort(
      config.ipv4_only_rule_sets + geosite_tags(config.ipv4_only_geosites)
    ));
    local ipv6_only_rule_sets = std.uniq(std.sort(
      config.ipv6_only_rule_sets + geosite_tags(config.ipv6_only_geosites)
    ));

    {
      log: config.log,
      http_clients: config.http_clients,
      dns: {
        servers: [
          config.default_dns {
            tag: 'default',
          },
          config.zapret_dns {
            tag: 'zapret',
          },
          config.fakeip_dns {
            tag: 'fakeip',
            type: 'fakeip',
          },
        ] + config.extra_dns_servers,
        rules: [
          {
            action: 'predefined',
            rcode: 'NOERROR',
            domain: config.blocked_domains,
          },
        ] + [rule for rule in [
          {
            action: 'predefined',
            rcode: 'NOERROR',
            query_type: ['AAAA', 'HTTPS', 'SVCB'],
            rule_set: ipv4_only_rule_sets,
          },
          {
            action: 'predefined',
            rcode: 'NOERROR',
            query_type: ['A', 'HTTPS', 'SVCB'],
            rule_set: ipv6_only_rule_sets,
          },
          {
            // Resolve real records before overlapping Zapret or FakeIP lists.
            server: config.ipv6_only_dns_server,
            rule_set: ipv6_only_rule_sets,
          },
          {
            server: 'zapret',
            query_type: ['A', 'AAAA', 'CNAME'],
            rule_set: zapret_rule_sets,
          },
          {
            server: 'fakeip',
            rewrite_ttl: config.fakeip_ttl,
            query_type: ['A', 'AAAA', 'CNAME'],
            rule_set: proxy_rule_sets,
          },
          {
            // block HTTPS and SVCB records for domains which need to be hijacked
            action: 'predefined',
            rcode: 'NOERROR',
            query_type: ['SVCB', 'HTTPS'],
            rule_set: hijack_rule_sets,
          },
        ] if std.length(rule.rule_set) > 0] + config.extra_dns_rules,
      },
      inbounds: [
        { auto_route: true, strict_route: true } + config.tun { type: 'tun', tag: 'tun' },
        config.dns_server {
          type: 'direct',
          tag: 'dns-server',
          sniff: false,
        },
      ],
      endpoints: config.endpoints,
      outbounds: config.outbounds + [
        {
          type: 'direct',
          tag: 'direct',
        },
      ],
      route: {
        // The engine inserts the capture block after the leading sniff rule and
        // before the first terminal rule (hijack-dns below).
        rules: [
                 {
                   inbound: 'dns-server',
                   action: 'sniff',
                 },
                 {
                   inbound: 'dns-server',
                   protocol: 'dns',
                   action: 'hijack-dns',
                 },
                 {
                   ip_is_private: true,
                   outbound: 'direct',
                 },
               ]
               + config.extra_route_rules +
               [
                 {
                   inbound: 'tun',
                   outbound: config.tun_outbound,
                 },
               ],
        rule_set: config.extra_rule_sets + geosite_rule_sets,
        auto_detect_interface: config.auto_detect_interface,
        default_http_client: config.default_http_client,
        default_domain_resolver: {
          server: 'default',
        },
      },
      experimental: {
        cache_file: config.cache_file,
        clash_api: config.clash_api,
      },
    } + (if std.length(capture_rules) == 0 && !std.objectHas(capture, 'kernel') then {} else { capture: capture }),
}
