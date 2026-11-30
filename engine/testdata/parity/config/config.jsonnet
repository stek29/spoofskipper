// Synthetic stand-in for the private config.jsonnet: same shapes, no secrets.
local sub_data = std.extVar('subscription_outbounds');
local excluded = ['🇷🇺'];
local has(tag, s) = std.length(std.findSubstr(s, tag)) > 0;
local general = [o.tag for o in sub_data.outbounds if std.length([f for f in excluded if has(o.tag, f)]) == 0];
local kz_detoured = [
  o { tag: o.tag + ' via warp_upstream', detour: 'warp_upstream' }
  for o in sub_data.outbounds
  if std.startsWith(o.tag, 'pb_') && has(o.tag, '🇰🇿')
];
local kz = [o.tag for o in sub_data.outbounds + kz_detoured if has(o.tag, '🇰🇿')];
local warp = std.parseJson(importstr 'local-warp.json') {
  detour: 'warp_upstream',
  domain_resolver: { server: 'default', strategy: 'ipv4_only' },
};
local nested = { type: 'selector', tag: 'nested_de', outbounds: [t for t in general if has(t, '🇩🇪')] };
{
  log: { level: 'warn' },
  default_dns: { type: 'https', server: '192.0.2.53' },
  zapret_dns: { type: 'udp', server: '192.0.2.4' },
  extra_dns_rules: [
    { action: 'predefined', rcode: 'NXDOMAIN', domain_suffix: ['lan'], source_ip_cidr: ['192.0.2.2/32'] },
  ],
  tun_outbound: 'proxy_main',
  gs_http_client: { detour: 'pa_🇩🇪 Germany' },
  endpoints: [warp],
  outbounds: [
    { type: 'selector', tag: 'proxy_main', outbounds: ['warp', 'nested_de'] + general, default: 'warp', interrupt_exist_connections: true },
    { type: 'selector', tag: 'proxy_kz', outbounds: kz, interrupt_exist_connections: true },
    { type: 'selector', tag: 'warp_upstream', outbounds: general, interrupt_exist_connections: true },
    nested,
  ] + sub_data.outbounds + kz_detoured,
  ipv4_only_geosites: ['yandex'],
  proxy_geosites: ['openai'],
  proxy_rule_sets: ['local-proxy'],
  extra_rule_sets: [
    { tag: 'local-proxy', type: 'local', format: 'source', path: 'local-proxy.json' },
  ],
  extra_route_rules: [
    { inbound: 'tun', outbound: 'proxy_kz', rule_set: ['gs-openai'] },
  ],
  clash_api: { external_controller: '127.0.0.1:9090' },
}
