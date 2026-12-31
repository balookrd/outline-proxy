import { describe, it, expect } from 'vitest';
import type { ServerConfigResponse } from './types';
import {
  ENDPOINT_KIND_OPTIONS,
  TUNING_FIELD_SPECS,
  TUNING_PRESETS,
  sharedFromConfig,
  perNodeFromConfig,
  buildSharedPatch,
  buildPerNodePatch,
  validateSharedSettings,
  buildSymmetricPeers,
} from './serverConfigForm';

const sampleConfig: ServerConfigResponse = {
  config_path: '/etc/outline-server/config.toml',
  restart_pending: false,
  cluster: null,
  server: {
    listen: '0.0.0.0:443',
    cert_path: '/etc/ssl/cert.pem',
    key_path: '/etc/ssl/key.pem',
    max_connections_per_ip: 64,
    certs: [],
    h3_listen: '0.0.0.0:443',
    h3_cert_path: null,
    h3_key_path: null,
    h3_certs: null,
    h3_alpn: ['h3'],
    h3_initial_mtu: 1400,
    h3_mtu_first_probe: null,
    h3_udp_datagrams: true,
  },
  shadowsocks: { method: '2022-blake3-aes-256-gcm' },
  http_root: { auth: true, realm: 'Fleet' },
  access_keys: {
    public_host: 'edge.fleet.example',
    public_scheme: 'wss',
    url_base: null,
    write_dir: '/var/lib/keys',
    nodes: ['relay-a.fleet.example', 'relay-b.fleet.example'],
  },
  session_resumption: {
    enabled: true,
    orphan_ttl_tcp_secs: 60,
    orphan_ttl_udp_secs: 60,
    orphan_per_user_cap: 4,
    orphan_global_cap: 1000,
    downlink_buffer_bytes: 0,
  },
  outbound: {
    prefer_ipv4: false,
    ipv6_prefix: '2001:db8::/64',
    ipv6_interface: null,
    ipv6_prefix_interface: null,
    ipv6_refresh_secs: 300,
    ipv6_sticky: true,
    ipv6_sticky_ttl_secs: 1800,
    block_private_ips: true,
    allowed_subnets: ['198.51.100.0/24'],
  },
  padding: { min_bytes: 0, max_bytes: 128, cover: false },
  http_fallback: { backend: 'http://127.0.0.1:8080', apply_to_h1: true, apply_to_h3: false },
  sni_fallback: null,
  tuning_profile: 'medium',
  tuning: { ws_data_channel_capacity: 64 },
  metrics: { listen: '127.0.0.1:9100', path: '/metrics' },
  control: { listen: '127.0.0.1:9191', access_keys_enabled: true },
  endpoints: [{ path: '/xhttp', kind: 'xhttp_ss', protocol: 'shadowsocks', transport: 'xhttp', padded: false }],
};

describe('serverConfigForm', () => {
  it('never sends removed access_keys.file_extension from stale form state', () => {
    const init = sharedFromConfig(sampleConfig);
    const curr = structuredClone(init);
    (curr.accessKeys as unknown as Record<string, unknown>).file_extension = '.legacy';
    expect(buildSharedPatch(curr, init).patch).not.toHaveProperty('access_keys');
  });

  it('omits removed H3 tuning keys from specs, presets, and patches', () => {
    const removed = ['h3_write_buffer_bytes', 'h3_max_backpressure_bytes'] as const;
    const specKeys = TUNING_FIELD_SPECS.map((s) => s.key as string);
    for (const key of removed) {
      expect(specKeys).not.toContain(key);
      expect(TUNING_PRESETS.small as Record<string, unknown>).not.toHaveProperty(key);
      expect(TUNING_PRESETS.medium as Record<string, unknown>).not.toHaveProperty(key);
      expect(TUNING_PRESETS.large as Record<string, unknown>).not.toHaveProperty(key);
    }

    const init = sharedFromConfig(sampleConfig);
    const curr = structuredClone(init);
    (curr.tuningOverrides as Record<string, unknown>).h3_write_buffer_bytes = 256 * 1024;
    (curr.tuningOverrides as Record<string, unknown>).h3_max_backpressure_bytes = 4 * 1024 * 1024;
    expect(buildSharedPatch(curr, init).patch).not.toHaveProperty('tuning');
  });

  it('produces minimal patch and emits explicit null when optional fields are cleared', () => {
    const init = sharedFromConfig(sampleConfig);
    const curr = structuredClone(init);
    curr.accessKeys.nodesText = '';
    curr.httpFallback.backend = '';
    curr.tuningOverrides.ws_data_channel_capacity = null;
    curr.endpoints = [...curr.endpoints, { path: '/vless', kind: 'xhttp_vless', padded: true, cookie_name: '' }];

    const { patch, dirtySections } = buildSharedPatch(curr, init);
    expect(dirtySections).toEqual(['endpoints', 'http_fallback', 'access_keys', 'tuning']);
    expect(patch.access_keys).toEqual({ nodes: null });
    expect(patch.http_fallback).toBeNull();
    expect(patch.tuning).toEqual({ ws_data_channel_capacity: null });
    expect(patch.endpoints).toEqual([
      { path: '/xhttp', kind: 'xhttp_ss', padded: false },
      { path: '/vless', kind: 'xhttp_vless', padded: true },
    ]);
  });

  it('tracks per-node field clears and custom h3_certs toggle', () => {
    const init = perNodeFromConfig(sampleConfig);
    const curr = structuredClone(init);
    curr.ipv6_prefix = '';
    curr.h3CertsCustom = true;
    curr.h3_certs = [];

    const { patch, dirtySections } = buildPerNodePatch(curr, init);
    expect(dirtySections).toEqual(['node_server', 'node_outbound']);
    expect(patch.server).toEqual({ h3_certs: [] });
    expect(patch.outbound).toEqual({ ipv6_prefix: null });
  });

  it('validates endpoint paths, public_scheme, and padding bounds', () => {
    const model = sharedFromConfig(sampleConfig);
    model.endpoints = [
      { path: 'no-slash', kind: 'xhttp_ss', padded: false, cookie_name: '' },
    ];
    expect(validateSharedSettings(model)).toContain("must start with '/'");

    model.endpoints = [
      { path: '/dup', kind: 'xhttp_vless', padded: false, cookie_name: '' },
      { path: '/dup', kind: 'xhttp_ss', padded: false, cookie_name: '' },
    ];
    expect(validateSharedSettings(model)).toContain('Duplicate endpoint path');

    model.endpoints = [{ path: '/ok', kind: 'xhttp_ss', padded: false, cookie_name: '' }];
    model.accessKeys.public_scheme = 'https' as any;
    expect(validateSharedSettings(model)).toContain('ws');
  });

  it('builds symmetric peer tables and rejects duplicate shards', () => {
    const res = buildSymmetricPeers([
      { name: 'relay-a', shard_id: 0, mesh_addr: '198.51.100.10:9443' },
      { name: 'relay-b', shard_id: 1, mesh_addr: '198.51.100.11:9443' },
    ]);
    expect(res.error).toBeNull();
    expect(res.peersByNode['relay-a']).toEqual([{ shard: 1, addr: '198.51.100.11:9443' }]);
    expect(res.peersByNode['relay-b']).toEqual([{ shard: 0, addr: '198.51.100.10:9443' }]);

    const dup = buildSymmetricPeers([
      { name: 'relay-a', shard_id: 0, mesh_addr: '198.51.100.10:9443' },
      { name: 'relay-b', shard_id: 0, mesh_addr: '198.51.100.11:9443' },
    ]);
    expect(dup.error).toContain('Duplicate shard_id');
  });

  it('supports OWF endpoints in ENDPOINT_KIND_OPTIONS, sharedFromConfig, and buildSharedPatch', () => {
    expect(ENDPOINT_KIND_OPTIONS.some((o) => o.kind === 'owf')).toBe(true);

    const cfgWithOwf: ServerConfigResponse = {
      ...sampleConfig,
      endpoints: [
        {
          path: '/api/v1/sync',
          kind: 'owf' as never,
          protocol: 'owf',
          transport: 'owf',
          padded: false, // server/form must enforce padded=true for owf
          cookie_name: '__Host-s',
        } as never,
        {
          path: '/api/v1/default',
          kind: 'owf' as never,
          protocol: 'owf',
          transport: 'owf',
          padded: true,
          cookie_name: 'sid',
        } as never,
      ],
    };

    const init = sharedFromConfig(cfgWithOwf);
    expect(init.endpoints[0]).toMatchObject({
      path: '/api/v1/sync',
      kind: 'owf',
      padded: true,
      cookie_name: '__Host-s',
    });
    expect(init.endpoints[1]).toMatchObject({
      path: '/api/v1/default',
      kind: 'owf',
      padded: true,
    });

    const curr = structuredClone(init);
    curr.endpoints = [
      { path: '/api/v1/sync', kind: 'owf', padded: false, cookie_name: '__Host-custom' } as never,
      { path: '/api/v1/default', kind: 'owf', padded: true, cookie_name: 'sid' } as never,
      { path: '/api/v1/blank', kind: 'owf', padded: true, cookie_name: '   ' } as never,
    ];
    const { patch, dirtySections } = buildSharedPatch(curr, init);
    expect(dirtySections).toContain('endpoints');
    expect(patch.endpoints).toEqual([
      { path: '/api/v1/sync', kind: 'owf', padded: true, cookie_name: '__Host-custom' },
      { path: '/api/v1/default', kind: 'owf', padded: true },
      { path: '/api/v1/blank', kind: 'owf', padded: true },
    ]);
  });

  it('validateSharedSettings enforces OWF path/cookie_name, matchit chars, and downlink_buffer_bytes cap', () => {
    const base = sharedFromConfig(sampleConfig);

    const rootOwf = structuredClone(base);
    rootOwf.endpoints = [{ path: '/', kind: 'owf', padded: true, cookie_name: '' }];
    expect(validateSharedSettings(rootOwf)).toMatch(/owf/i);

    const trailingOwf = structuredClone(base);
    trailingOwf.endpoints = [{ path: '/sync/', kind: 'owf', padded: true, cookie_name: '' }];
    expect(validateSharedSettings(trailingOwf)).toMatch(/trailing/i);

    const reservedCookie = structuredClone(base);
    reservedCookie.endpoints = [{ path: '/sync', kind: 'owf', padded: true, cookie_name: 'auth_attempts' }];
    expect(validateSharedSettings(reservedCookie)).toMatch(/auth_attempts/);

    const badCookie = structuredClone(base);
    badCookie.endpoints = [{ path: '/sync', kind: 'owf', padded: true, cookie_name: 'bad;name' }];
    expect(validateSharedSettings(badCookie)).toMatch(/cookie/i);

    const matchitPath = structuredClone(base);
    matchitPath.endpoints = [{ path: '/xhttp/{id}', kind: 'xhttp_ss', padded: false, cookie_name: '' }];
    expect(validateSharedSettings(matchitPath)).toMatch(/matchit|\{|\}|\*/i);

    const tooLargeReplay = structuredClone(base);
    tooLargeReplay.sessionResumption.downlink_buffer_bytes = 2 * 1024 * 1024 + 1;
    expect(validateSharedSettings(tooLargeReplay)).toMatch(/downlink_buffer_bytes|2097152|2 MiB/i);

    const queryPath = structuredClone(base);
    queryPath.endpoints = [{ path: '/api/sync?x=1', kind: 'owf', padded: true, cookie_name: '' }];
    expect(validateSharedSettings(queryPath)).toMatch(/\?|query|owf/i);

    const fragPath = structuredClone(base);
    fragPath.endpoints = [{ path: '/api/sync#h', kind: 'owf', padded: true, cookie_name: '' }];
    expect(validateSharedSettings(fragPath)).toMatch(/#|fragment/i);

    const dotSegOwf = structuredClone(base);
    dotSegOwf.endpoints = [{ path: '/api/../sync', kind: 'owf', padded: true, cookie_name: '' }];
    expect(validateSharedSettings(dotSegOwf)).toMatch(/dot|segment|\.\./i);

    const unpaddedOwf = structuredClone(base);
    unpaddedOwf.endpoints = [{ path: '/api/sync', kind: 'owf', padded: false, cookie_name: '' }];
    expect(validateSharedSettings(unpaddedOwf)).toMatch(/padded/i);
  });
});
