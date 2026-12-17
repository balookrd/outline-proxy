import { describe, it, expect } from 'vitest';
import {
  TRANSPORTS,
  OWF_MODES,
  buildUplinkPayload,
  validateUplinkForm,
  fieldsFromConfig,
  emptyUplinkFields,
  buildFallbackPayload,
  validateFallbackForm,
  fallbackFieldsFromConfig,
  fallbacksFromConfig,
  emptyFallbackFields,
} from './uplinkForm';
import type { UplinkConfig, FallbackConfig } from './types';
import type { UplinkFormFields, FallbackFormFields } from './uplinkForm';

// Mirrors ws/uplinks.html's FIELDS / collectForm() / submitForm() for the
// legacy-parity subset, extended to the full top-level `UplinkPayload`
// (bins/outline-client/src/http/control/uplinks_crud/payload.rs) and to the
// share-link-vs-explicit mode split fixed in Task 8b (see
// `expand_share_link` in
// bins/outline-client/src/config/load/uplinks/wire_shape.rs for why the two
// are mutually exclusive on the wire), and to the per-uplink `fallbacks[]`
// repeatable sub-form added in Task 8c (`FallbackPayload` in the same
// payload.rs).

describe('validateUplinkForm', () => {
  it('create requires a name', () => {
    expect(validateUplinkForm(emptyUplinkFields(), false)).toBe('name is required');
  });
  it('create passes once name is set', () => {
    expect(validateUplinkForm({ ...emptyUplinkFields(), name: 'cloud1' }, false)).toBeNull();
  });
  it('create fails when name is whitespace-only', () => {
    expect(validateUplinkForm({ ...emptyUplinkFields(), name: '   ' }, false)).toBe('name is required');
  });
  it('edit never requires a name', () => {
    expect(validateUplinkForm(emptyUplinkFields(), true)).toBeNull();
  });

  it('create in share-link mode requires a link', () => {
    const fields = { ...emptyUplinkFields(), name: 'cloud1', useShareLink: true };
    expect(validateUplinkForm(fields, false)).toBe('link is required in share-link mode');
  });
  it('create in share-link mode passes once link is set', () => {
    const fields = { ...emptyUplinkFields(), name: 'cloud1', useShareLink: true, link: 'vless://uuid@host:443' };
    expect(validateUplinkForm(fields, false)).toBeNull();
  });
  it('edit in share-link mode does not require a link (blank means "leave untouched")', () => {
    const fields = { ...emptyUplinkFields(), useShareLink: true };
    expect(validateUplinkForm(fields, true)).toBeNull();
  });
});

describe('buildUplinkPayload — create, explicit mode', () => {
  it('minimal create sends name + default transport + empty fallbacks only', () => {
    const fields = { ...emptyUplinkFields(), name: 'cloud1' };
    expect(buildUplinkPayload(fields, false, [])).toEqual({ name: 'cloud1', transport: 'ss', fallbacks: [] });
  });

  it('empty optional fields are omitted, not sent as empty strings', () => {
    const fields = { ...emptyUplinkFields(), name: 'cloud1' };
    const out = buildUplinkPayload(fields, false, []);
    expect(out).not.toHaveProperty('method');
    expect(out).not.toHaveProperty('password');
    expect(out).not.toHaveProperty('vless_id');
    expect(out).not.toHaveProperty('tcp_ws_url');
    expect(out).not.toHaveProperty('tcp_xhttp_url');
    expect(out).not.toHaveProperty('udp_ws_url');
    expect(out).not.toHaveProperty('udp_xhttp_url');
    expect(out).not.toHaveProperty('vless_ws_url');
    expect(out).not.toHaveProperty('vless_xhttp_url');
    expect(out).not.toHaveProperty('ss_ws_url');
    expect(out).not.toHaveProperty('ss_xhttp_url');
    expect(out).not.toHaveProperty('ss_mode');
    expect(out).not.toHaveProperty('link');
    expect(out).not.toHaveProperty('weight');
    expect(out).not.toHaveProperty('fwmark');
    expect(out).not.toHaveProperty('ipv6_first');
    expect(out).not.toHaveProperty('ipv4_only');
    expect(out).not.toHaveProperty('shuffle_wires');
    expect(out).not.toHaveProperty('shuffle_timer');
    expect(out).not.toHaveProperty('padding');
  });

  it('weight 0 is sent (numeric zero is a provided value, not empty)', () => {
    const fields = { ...emptyUplinkFields(), name: 'x', weight: 0 };
    expect(buildUplinkPayload(fields, false, [])).toMatchObject({ weight: 0 });
  });

  it('fwmark is truncated to an integer (parseInt(raw, 10) parity)', () => {
    const fields = { ...emptyUplinkFields(), name: 'x', fwmark: 3.9 };
    expect(buildUplinkPayload(fields, false, [])).toMatchObject({ fwmark: 3 });
  });

  it('ipv6First "true"/"false" map to booleans; "" is omitted', () => {
    expect(buildUplinkPayload({ ...emptyUplinkFields(), name: 'x', ipv6First: 'true' }, false, [])).toMatchObject({
      ipv6_first: true,
    });
    expect(buildUplinkPayload({ ...emptyUplinkFields(), name: 'x', ipv6First: 'false' }, false, [])).toMatchObject({
      ipv6_first: false,
    });
    expect(buildUplinkPayload({ ...emptyUplinkFields(), name: 'x' }, false, [])).not.toHaveProperty('ipv6_first');
  });

  it('ipv4Only "true"/"false" map to booleans; "" is omitted', () => {
    expect(buildUplinkPayload({ ...emptyUplinkFields(), name: 'x', ipv4Only: 'true' }, false, [])).toMatchObject({
      ipv4_only: true,
    });
    expect(buildUplinkPayload({ ...emptyUplinkFields(), name: 'x', ipv4Only: 'false' }, false, [])).toMatchObject({
      ipv4_only: false,
    });
    expect(buildUplinkPayload({ ...emptyUplinkFields(), name: 'x' }, false, [])).not.toHaveProperty('ipv4_only');
  });

  it('padding "true"/"false" map to booleans; "" is omitted', () => {
    expect(buildUplinkPayload({ ...emptyUplinkFields(), name: 'x', padding: 'true' }, false, [])).toMatchObject({
      padding: true,
    });
    expect(buildUplinkPayload({ ...emptyUplinkFields(), name: 'x', padding: 'false' }, false, [])).toMatchObject({
      padding: false,
    });
    expect(buildUplinkPayload({ ...emptyUplinkFields(), name: 'x' }, false, [])).not.toHaveProperty('padding');
  });

  it('shuffleWires "true"/"false" map to booleans; "" is omitted', () => {
    expect(buildUplinkPayload({ ...emptyUplinkFields(), name: 'x', shuffleWires: 'true' }, false, [])).toMatchObject({
      shuffle_wires: true,
    });
    expect(buildUplinkPayload({ ...emptyUplinkFields(), name: 'x', shuffleWires: 'false' }, false, [])).toMatchObject({
      shuffle_wires: false,
    });
    expect(buildUplinkPayload({ ...emptyUplinkFields(), name: 'x' }, false, [])).not.toHaveProperty('shuffle_wires');
  });

  it('shuffleTimer trimmed is sent; empty is omitted', () => {
    expect(buildUplinkPayload({ ...emptyUplinkFields(), name: 'x', shuffleTimer: ' 10m ' }, false, [])).toMatchObject({
      shuffle_timer: '10m',
    });
    expect(buildUplinkPayload({ ...emptyUplinkFields(), name: 'x', shuffleTimer: '' }, false, [])).not.toHaveProperty(
      'shuffle_timer',
    );
  });

  it('all explicit fields filled round-trip onto the payload with snake_case keys', () => {
    const fields: UplinkFormFields = {
      name: 'cloud1',
      useShareLink: false,
      link: '',
      transport: 'vless',
      tcpWsUrl: 'wss://cloud1/tcp',
      tcpXhttpUrl: 'https://cloud1/tcp-xhttp',
      tcpMode: 'ws_h2',
      udpWsUrl: 'wss://cloud1/udp',
      udpXhttpUrl: 'https://cloud1/udp-xhttp',
      udpMode: 'ws_h3',
      vlessWsUrl: 'wss://cloud1/vless',
      vlessXhttpUrl: 'https://cloud1/xhttp',
      vlessMode: 'xhttp_h3',
      vlessId: 'uuid-1',
      ssWsUrl: 'wss://cloud1/ss',
      ssXhttpUrl: 'https://cloud1/ss-xhttp',
      ssMode: 'xhttp_h1',
      owfUrl: '',
      owfMode: '',
      owfSecret: '',
      owfCookieName: '',
      method: 'chacha20-ietf-poly1305',
      password: 'secret',
      weight: 12.5,
      fwmark: 7,
      dscp: 59,
      ipv6First: 'true',
      ipv4Only: 'true',
      shuffleWires: 'true',
      shuffleTimer: '15m',
      padding: 'true',
      allowExit: 'false',
    };
    expect(buildUplinkPayload(fields, false, [])).toEqual({
      name: 'cloud1',
      transport: 'vless',
      tcp_ws_url: 'wss://cloud1/tcp',
      tcp_xhttp_url: 'https://cloud1/tcp-xhttp',
      tcp_mode: 'ws_h2',
      udp_ws_url: 'wss://cloud1/udp',
      udp_xhttp_url: 'https://cloud1/udp-xhttp',
      udp_mode: 'ws_h3',
      vless_ws_url: 'wss://cloud1/vless',
      vless_xhttp_url: 'https://cloud1/xhttp',
      vless_mode: 'xhttp_h3',
      vless_id: 'uuid-1',
      ss_ws_url: 'wss://cloud1/ss',
      ss_xhttp_url: 'https://cloud1/ss-xhttp',
      ss_mode: 'xhttp_h1',
      method: 'chacha20-ietf-poly1305',
      password: 'secret',
      weight: 12.5,
      fwmark: 7,
      dscp: 59,
      ipv6_first: true,
      ipv4_only: true,
      shuffle_wires: true,
      shuffle_timer: '15m',
      padding: true,
      allow_exit: false,
      fallbacks: [],
    });
  });
});

describe('buildUplinkPayload — edit, explicit mode', () => {
  it('name is never included, regardless of the name field value', () => {
    const fields = { ...emptyUplinkFields(), name: 'should-not-appear', method: 'x' };
    expect(buildUplinkPayload(fields, true, [])).not.toHaveProperty('name');
  });

  it('unchanged (pre-filled) values are resent as a normal PATCH, not diffed away', () => {
    const fields = fieldsFromConfig({ transport: 'ss', weight: 10 });
    expect(buildUplinkPayload(fields, true, [])).toEqual({ transport: 'ss', weight: 10, fallbacks: [] });
  });

  it('fields left blank stay omitted entirely (server keeps the existing value)', () => {
    const out = buildUplinkPayload(emptyUplinkFields(), true, []);
    expect(out).toEqual({ transport: 'ss', fallbacks: [] });
  });
});

describe('buildUplinkPayload — share-link vs explicit emit rule (Task 8b core fix)', () => {
  it('share-link mode emits link + name/weight/fwmark/ipv6_first, never transport or any carrier/cred field', () => {
    const fields: UplinkFormFields = {
      ...emptyUplinkFields(),
      name: 'cloud1',
      useShareLink: true,
      link: 'vless://uuid@host:443?type=ws#cloud1',
      weight: 5,
      fwmark: 10,
      ipv6First: 'true',
      // Stale explicit values left over from before the toggle was flipped —
      // must never leak into the payload regardless.
      transport: 'vless',
      tcpWsUrl: 'wss://leftover/tcp',
      tcpXhttpUrl: 'https://leftover/tcp',
      udpWsUrl: 'wss://leftover/udp',
      vlessWsUrl: 'wss://leftover/vless',
      vlessId: 'leftover-uuid',
      ssWsUrl: 'wss://leftover/ss',
      method: 'aes-256-gcm',
      password: 'leftover-secret',
    };
    const out = buildUplinkPayload(fields, false, []);
    expect(out).toEqual({
      name: 'cloud1',
      link: 'vless://uuid@host:443?type=ws#cloud1',
      weight: 5,
      fwmark: 10,
      ipv6_first: true,
      fallbacks: [],
    });
    expect(out).not.toHaveProperty('transport');
    expect(out).not.toHaveProperty('tcp_ws_url');
    expect(out).not.toHaveProperty('tcp_xhttp_url');
    expect(out).not.toHaveProperty('udp_ws_url');
    expect(out).not.toHaveProperty('vless_ws_url');
    expect(out).not.toHaveProperty('vless_id');
    expect(out).not.toHaveProperty('ss_ws_url');
    expect(out).not.toHaveProperty('method');
    expect(out).not.toHaveProperty('password');
  });

  it('explicit mode emits transport + carrier fields, never link', () => {
    const fields: UplinkFormFields = {
      ...emptyUplinkFields(),
      name: 'cloud1',
      useShareLink: false,
      transport: 'ss',
      ssXhttpUrl: 'https://cloud1/ss',
      ssMode: 'xhttp_h2',
      method: 'chacha20-ietf-poly1305',
      password: 'secret',
      // Leftover link value from a mode toggle — must never leak either.
      link: 'ss://leftover',
    };
    const out = buildUplinkPayload(fields, false, []);
    expect(out).toMatchObject({
      transport: 'ss',
      ss_xhttp_url: 'https://cloud1/ss',
      ss_mode: 'xhttp_h2',
      method: 'chacha20-ietf-poly1305',
      password: 'secret',
    });
    expect(out).not.toHaveProperty('link');
  });

  it('share-link edit sends only link + common fields, omitting even a present name/other explicit values', () => {
    const fields: UplinkFormFields = {
      ...fieldsFromConfig({ link: 'ss://old-link' }),
      link: 'ss://new-link',
      weight: 3,
    };
    expect(buildUplinkPayload(fields, true, [])).toEqual({ link: 'ss://new-link', weight: 3, fallbacks: [] });
  });

  it('share-link edit with a blank link omits link entirely (PATCH leaves it untouched, not cleared)', () => {
    const fields = fieldsFromConfig({ link: 'ss://existing' });
    fields.link = '';
    const out = buildUplinkPayload(fields, true, []);
    expect(out).not.toHaveProperty('link');
    expect(out).not.toHaveProperty('transport');
  });
});

describe('fieldsFromConfig', () => {
  it('populates every explicit field from an existing config', () => {
    const cfg: UplinkConfig = {
      transport: 'vless',
      tcp_ws_url: '/tcp',
      tcp_xhttp_url: '/tcp-xhttp',
      tcp_mode: 'ws_h2',
      udp_ws_url: '/udp',
      udp_xhttp_url: '/udp-xhttp',
      udp_mode: 'ws_h3',
      vless_ws_url: '/vless',
      vless_xhttp_url: '/xhttp',
      vless_mode: 'xhttp_h2',
      vless_id: 'uuid',
      ss_ws_url: '/ss',
      ss_xhttp_url: '/ss-xhttp',
      ss_mode: 'xhttp_h1',
      method: 'aes-256-gcm',
      password: 'p',
      weight: 12,
      fwmark: 5,
      ipv6_first: false,
      ipv4_only: false,
      shuffle_wires: false,
      shuffle_timer: '10m',
      padding: true,
      allow_exit: false,
    };
    expect(fieldsFromConfig(cfg)).toEqual({
      name: '',
      useShareLink: false,
      link: '',
      transport: 'vless',
      tcpWsUrl: '/tcp',
      tcpXhttpUrl: '/tcp-xhttp',
      tcpMode: 'ws_h2',
      udpWsUrl: '/udp',
      udpXhttpUrl: '/udp-xhttp',
      udpMode: 'ws_h3',
      vlessWsUrl: '/vless',
      vlessXhttpUrl: '/xhttp',
      vlessMode: 'xhttp_h2',
      vlessId: 'uuid',
      ssWsUrl: '/ss',
      ssXhttpUrl: '/ss-xhttp',
      ssMode: 'xhttp_h1',
      owfUrl: '',
      owfMode: '',
      owfSecret: '',
      owfCookieName: '',
      method: 'aes-256-gcm',
      password: 'p',
      weight: 12,
      fwmark: 5,
      dscp: null,
      ipv6First: 'false',
      ipv4Only: 'false',
      shuffleWires: 'false',
      shuffleTimer: '10m',
      padding: 'true',
      allowExit: 'false',
    });
  });

  it('null/missing config (no on-disk entry) becomes blank fields, transport defaults to ss', () => {
    expect(fieldsFromConfig(null)).toEqual(emptyUplinkFields());
    expect(fieldsFromConfig(undefined)).toEqual(emptyUplinkFields());
    expect(fieldsFromConfig({})).toEqual(emptyUplinkFields());
  });

  it('ipv6_first unset (not present in config) stays the blank tri-state, not "false"', () => {
    expect(fieldsFromConfig({ transport: 'ss' }).ipv6First).toBe('');
  });

  it('shuffle_wires and padding unset stay the blank tri-state, not "false"', () => {
    expect(fieldsFromConfig({ transport: 'ss' }).shuffleWires).toBe('');
    expect(fieldsFromConfig({ transport: 'ss', shuffle_wires: false }).shuffleWires).toBe('false');
    expect(fieldsFromConfig({ transport: 'ss', shuffle_wires: true }).shuffleWires).toBe('true');
    expect(fieldsFromConfig({ transport: 'ss' }).padding).toBe('');
    expect(fieldsFromConfig({ transport: 'ss', padding: false }).padding).toBe('false');
    expect(fieldsFromConfig({ transport: 'ss', padding: true }).padding).toBe('true');
    expect(fieldsFromConfig({ transport: 'ss' }).shuffleTimer).toBe('');
    expect(fieldsFromConfig({ transport: 'ss', shuffle_timer: '1h' }).shuffleTimer).toBe('1h');
    expect(fieldsFromConfig({ transport: 'ss' }).allowExit).toBe('');
    expect(fieldsFromConfig({ transport: 'ss', allow_exit: false }).allowExit).toBe('false');
    expect(fieldsFromConfig({ transport: 'ss', allow_exit: true }).allowExit).toBe('true');
    expect(buildUplinkPayload({ ...emptyUplinkFields(), name: 'x' }, false, [])).not.toHaveProperty('allow_exit');
    expect(buildUplinkPayload({ ...emptyUplinkFields(), name: 'x', allowExit: 'false' }, false, [])).toMatchObject({
      allow_exit: false,
    });
    expect(buildUplinkPayload({ ...emptyUplinkFields(), name: 'x', allowExit: 'true' }, false, [])).toMatchObject({
      allow_exit: true,
    });
  });

  it('link present ⇒ share-link mode, prefilled from config (Task 8b edit-mode detection)', () => {
    const out = fieldsFromConfig({ link: 'vless://uuid@host:443', weight: 4 });
    expect(out.useShareLink).toBe(true);
    expect(out.link).toBe('vless://uuid@host:443');
    expect(out.weight).toBe(4);
  });

  it('link absent ⇒ explicit mode', () => {
    expect(fieldsFromConfig({ transport: 'ss', tcp_ws_url: '/tcp' }).useShareLink).toBe(false);
  });

  it('link present but blank/whitespace-only ⇒ explicit mode (not a real link)', () => {
    expect(fieldsFromConfig({ link: '' }).useShareLink).toBe(false);
    expect(fieldsFromConfig({ link: '   ' }).useShareLink).toBe(false);
  });
});

describe('emptyUplinkFields', () => {
  it('is the create-mode default: blank strings, null weight/fwmark, transport ss, explicit mode', () => {
    expect(emptyUplinkFields()).toEqual({
      name: '',
      useShareLink: false,
      link: '',
      transport: 'ss',
      tcpWsUrl: '',
      tcpXhttpUrl: '',
      tcpMode: '',
      udpWsUrl: '',
      udpXhttpUrl: '',
      udpMode: '',
      vlessWsUrl: '',
      vlessXhttpUrl: '',
      vlessMode: '',
      vlessId: '',
      ssWsUrl: '',
      ssXhttpUrl: '',
      ssMode: '',
      owfUrl: '',
      owfMode: '',
      owfSecret: '',
      owfCookieName: '',
      method: '',
      password: '',
      weight: null,
      fwmark: null,
      dscp: null,
      ipv6First: '',
      ipv4Only: '',
      shuffleWires: '',
      shuffleTimer: '',
      padding: '',
      allowExit: '',
    });
  });
});

// ---- Task 8c: per-uplink fallbacks[] ----
//
// `FallbackFormFields` is the same wire-shape as `UplinkFormFields` minus
// `name`/`weight` (see uplinkForm.ts's `WireFields`/`FallbackPayload`'s own
// doc comment for why), so buildFallbackPayload/fallbackFieldsFromConfig are
// exercised the same way their top-level counterparts are above — this is
// deliberate: it's what proves the shared buildWireFields helper gives both
// surfaces byte-identical emit rules.

describe('buildFallbackPayload — explicit mode', () => {
  it('all explicit fields filled round-trip onto the payload with snake_case keys (no name/weight — a fallback has neither)', () => {
    const fields: FallbackFormFields = {
      useShareLink: false,
      link: '',
      transport: 'vless',
      tcpWsUrl: 'wss://fb/tcp',
      tcpXhttpUrl: 'https://fb/tcp-xhttp',
      tcpMode: 'ws_h2',
      udpWsUrl: 'wss://fb/udp',
      udpXhttpUrl: 'https://fb/udp-xhttp',
      udpMode: 'ws_h3',
      vlessWsUrl: 'wss://fb/vless',
      vlessXhttpUrl: 'https://fb/xhttp',
      vlessMode: 'xhttp_h3',
      vlessId: 'uuid-fb',
      ssWsUrl: 'wss://fb/ss',
      ssXhttpUrl: 'https://fb/ss-xhttp',
      ssMode: 'xhttp_h1',
      owfUrl: '',
      owfMode: '',
      owfSecret: '',
      owfCookieName: '',
      method: 'chacha20-ietf-poly1305',
      password: 'fbsecret',
      fwmark: 9,
      dscp: 46,
      ipv6First: 'true',
      ipv4Only: 'false',
    };
    expect(buildFallbackPayload(fields)).toEqual({
      transport: 'vless',
      tcp_ws_url: 'wss://fb/tcp',
      tcp_xhttp_url: 'https://fb/tcp-xhttp',
      tcp_mode: 'ws_h2',
      udp_ws_url: 'wss://fb/udp',
      udp_xhttp_url: 'https://fb/udp-xhttp',
      udp_mode: 'ws_h3',
      vless_ws_url: 'wss://fb/vless',
      vless_xhttp_url: 'https://fb/xhttp',
      vless_mode: 'xhttp_h3',
      vless_id: 'uuid-fb',
      ss_ws_url: 'wss://fb/ss',
      ss_xhttp_url: 'https://fb/ss-xhttp',
      ss_mode: 'xhttp_h1',
      method: 'chacha20-ietf-poly1305',
      password: 'fbsecret',
      fwmark: 9,
      dscp: 46,
      ipv6_first: true,
      ipv4_only: false,
    });
  });

  it('empty optional fields are omitted — only the always-concrete transport <select> default is sent', () => {
    expect(buildFallbackPayload(emptyFallbackFields())).toEqual({ transport: 'ss' });
  });
});

describe('buildFallbackPayload — share-link vs explicit emit rule (mirrors Task 8b, per fallback wire)', () => {
  it('share-link mode emits link + fwmark/ipv6_first only, never transport or any carrier/cred field', () => {
    const fields: FallbackFormFields = {
      ...emptyFallbackFields(),
      useShareLink: true,
      link: 'ss://ZmFrZTpmYWtl@host:8443',
      fwmark: 4,
      ipv6First: 'false',
      // Stale explicit values left over from before the toggle was flipped —
      // must never leak into the payload regardless (same guarantee Task 8b
      // established for the primary wire — see buildWireFields).
      transport: 'vless',
      tcpWsUrl: 'wss://leftover/tcp',
      vlessWsUrl: 'wss://leftover/vless',
      vlessId: 'leftover-uuid',
      method: 'aes-256-gcm',
      password: 'leftover-secret',
    };
    const out = buildFallbackPayload(fields);
    expect(out).toEqual({
      link: 'ss://ZmFrZTpmYWtl@host:8443',
      fwmark: 4,
      ipv6_first: false,
    });
    expect(out).not.toHaveProperty('transport');
    expect(out).not.toHaveProperty('tcp_ws_url');
    expect(out).not.toHaveProperty('vless_ws_url');
    expect(out).not.toHaveProperty('vless_id');
    expect(out).not.toHaveProperty('method');
    expect(out).not.toHaveProperty('password');
  });

  it('explicit mode emits transport + carrier fields, never link', () => {
    const fields: FallbackFormFields = {
      ...emptyFallbackFields(),
      transport: 'ss',
      tcpWsUrl: 'wss://fb/tcp',
      tcpMode: 'ws_h1',
      // Leftover link value from a mode toggle — must never leak either.
      link: 'ss://leftover',
    };
    const out = buildFallbackPayload(fields);
    expect(out).toEqual({ transport: 'ss', tcp_ws_url: 'wss://fb/tcp', tcp_mode: 'ws_h1' });
    expect(out).not.toHaveProperty('link');
  });
});

describe('fallbackFieldsFromConfig', () => {
  it('populates every field from an existing fallback config (no name/weight in the shape)', () => {
    const cfg: FallbackConfig = {
      transport: 'vless',
      tcp_ws_url: '/tcp',
      tcp_xhttp_url: '/tcp-xhttp',
      tcp_mode: 'ws_h2',
      udp_ws_url: '/udp',
      udp_xhttp_url: '/udp-xhttp',
      udp_mode: 'ws_h3',
      vless_ws_url: '/vless',
      vless_xhttp_url: '/xhttp',
      vless_mode: 'xhttp_h2',
      vless_id: 'uuid',
      ss_ws_url: '/ss',
      ss_xhttp_url: '/ss-xhttp',
      ss_mode: 'xhttp_h1',
      method: 'aes-256-gcm',
      password: 'p',
      fwmark: 5,
      ipv6_first: false,
      ipv4_only: true,
    };
    expect(fallbackFieldsFromConfig(cfg)).toEqual({
      useShareLink: false,
      link: '',
      transport: 'vless',
      tcpWsUrl: '/tcp',
      tcpXhttpUrl: '/tcp-xhttp',
      tcpMode: 'ws_h2',
      udpWsUrl: '/udp',
      udpXhttpUrl: '/udp-xhttp',
      udpMode: 'ws_h3',
      vlessWsUrl: '/vless',
      vlessXhttpUrl: '/xhttp',
      vlessMode: 'xhttp_h2',
      vlessId: 'uuid',
      ssWsUrl: '/ss',
      ssXhttpUrl: '/ss-xhttp',
      ssMode: 'xhttp_h1',
      owfUrl: '',
      owfMode: '',
      owfSecret: '',
      owfCookieName: '',
      method: 'aes-256-gcm',
      password: 'p',
      fwmark: 5,
      dscp: null,
      ipv6First: 'false',
      ipv4Only: 'true',
    });
  });

  it('null/missing/empty config becomes blank fields, transport defaults to ss', () => {
    expect(fallbackFieldsFromConfig(null)).toEqual(emptyFallbackFields());
    expect(fallbackFieldsFromConfig(undefined)).toEqual(emptyFallbackFields());
    expect(fallbackFieldsFromConfig({})).toEqual(emptyFallbackFields());
  });

  it('link present ⇒ share-link mode', () => {
    const out = fallbackFieldsFromConfig({ link: 'vless://uuid@host:443' });
    expect(out.useShareLink).toBe(true);
    expect(out.link).toBe('vless://uuid@host:443');
  });

  it('link absent ⇒ explicit mode', () => {
    expect(fallbackFieldsFromConfig({ transport: 'ss', tcp_ws_url: '/tcp' }).useShareLink).toBe(false);
  });

  it('link present but blank/whitespace-only ⇒ explicit mode (not a real link)', () => {
    expect(fallbackFieldsFromConfig({ link: '' }).useShareLink).toBe(false);
    expect(fallbackFieldsFromConfig({ link: '   ' }).useShareLink).toBe(false);
  });
});

describe('fallbacksFromConfig', () => {
  it('no `fallbacks` key on the config (the common case — an uplink with none doesn\'t have the key at all) ⇒ no rows', () => {
    expect(fallbacksFromConfig(null)).toEqual([]);
    expect(fallbacksFromConfig(undefined)).toEqual([]);
    expect(fallbacksFromConfig({})).toEqual([]);
    expect(fallbacksFromConfig({ transport: 'ss', tcp_ws_url: '/tcp' })).toEqual([]);
  });

  it('a non-array `fallbacks` value (unexpected server response) fails open to no rows rather than throwing', () => {
    expect(fallbacksFromConfig({ fallbacks: 'not-an-array' } as unknown as UplinkConfig)).toEqual([]);
  });

  it('multiple fallback entries preserved in order, each independently detecting share-link vs explicit', () => {
    const config: UplinkConfig = {
      transport: 'ss',
      tcp_ws_url: '/primary',
      fallbacks: [
        { link: 'vless://uuid-a@host-a:443' },
        { transport: 'ss', tcp_ws_url: '/fallback-b', tcp_mode: 'ws_h1' },
        { link: 'ss://fallback-c@host-c:443' },
      ],
    };
    const out = fallbacksFromConfig(config);
    expect(out).toHaveLength(3);
    expect(out[0].useShareLink).toBe(true);
    expect(out[0].link).toBe('vless://uuid-a@host-a:443');
    expect(out[1].useShareLink).toBe(false);
    expect(out[1].transport).toBe('ss');
    expect(out[1].tcpWsUrl).toBe('/fallback-b');
    expect(out[1].tcpMode).toBe('ws_h1');
    expect(out[2].useShareLink).toBe(true);
    expect(out[2].link).toBe('ss://fallback-c@host-c:443');
  });
});

describe('emptyFallbackFields', () => {
  it('is the "Add fallback" default: blank strings, null fwmark, transport ss, explicit mode (no name/weight)', () => {
    expect(emptyFallbackFields()).toEqual({
      useShareLink: false,
      link: '',
      transport: 'ss',
      tcpWsUrl: '',
      tcpXhttpUrl: '',
      tcpMode: '',
      udpWsUrl: '',
      udpXhttpUrl: '',
      udpMode: '',
      vlessWsUrl: '',
      vlessXhttpUrl: '',
      vlessMode: '',
      vlessId: '',
      ssWsUrl: '',
      ssXhttpUrl: '',
      ssMode: '',
      owfUrl: '',
      owfMode: '',
      owfSecret: '',
      owfCookieName: '',
      method: '',
      password: '',
      fwmark: null,
      dscp: null,
      ipv6First: '',
      ipv4Only: '',
    });
  });
});

describe('validateFallbackForm', () => {
  it('share-link mode with a blank link fails', () => {
    expect(validateFallbackForm({ ...emptyFallbackFields(), useShareLink: true })).toBe(
      'link is required in share-link mode',
    );
  });
  it('share-link mode with a link set passes', () => {
    expect(
      validateFallbackForm({ ...emptyFallbackFields(), useShareLink: true, link: 'ss://x@host:1' }),
    ).toBeNull();
  });
  it('explicit mode never requires a link, regardless of other fields', () => {
    expect(validateFallbackForm(emptyFallbackFields())).toBeNull();
    expect(validateFallbackForm({ ...emptyFallbackFields(), transport: 'vless' })).toBeNull();
  });
});

describe('buildUplinkPayload — fallbacks (Task 8c)', () => {
  it('fallbacks is a required parameter: an empty array is always emitted as [] on create', () => {
    const fields = { ...emptyUplinkFields(), name: 'cloud1' };
    const out = buildUplinkPayload(fields, false, []);
    expect(out.fallbacks).toEqual([]);
  });

  it('an empty array is always emitted as [] on edit too — this is what clears an uplink\'s existing fallbacks', () => {
    const fields = fieldsFromConfig({ transport: 'ss' });
    const out = buildUplinkPayload(fields, true, []);
    expect(out).toEqual({ transport: 'ss', fallbacks: [] });
  });

  it('non-empty fallbacks are built and preserved in order, mixing share-link and explicit entries', () => {
    const fields = { ...emptyUplinkFields(), name: 'cloud1' };
    const fb1: FallbackFormFields = {
      ...emptyFallbackFields(),
      useShareLink: true,
      link: 'vless://uuid@host:443',
    };
    const fb2: FallbackFormFields = {
      ...emptyFallbackFields(),
      tcpWsUrl: 'wss://fb2/tcp',
      tcpMode: 'ws_h1',
    };
    const out = buildUplinkPayload(fields, false, [fb1, fb2]);
    expect(out.fallbacks).toEqual([
      { link: 'vless://uuid@host:443' },
      { transport: 'ss', tcp_ws_url: 'wss://fb2/tcp', tcp_mode: 'ws_h1' },
    ]);
  });

  it('round-trip: config -> fieldsFromConfig/fallbacksFromConfig -> buildUplinkPayload reproduces the original fallbacks shape', () => {
    const config: UplinkConfig = {
      transport: 'ss',
      tcp_ws_url: '/primary',
      tcp_mode: 'ws_h1',
      fallbacks: [
        { transport: 'vless', vless_ws_url: '/fb1', vless_mode: 'ws_h2', vless_id: 'uuid-1' },
        { link: 'ss://ZmFrZTpmYWtl@host:8443' },
      ],
    };
    const fields = fieldsFromConfig(config);
    const fallbackRows = fallbacksFromConfig(config);
    const out = buildUplinkPayload(fields, true, fallbackRows);
    expect(out).toEqual({
      transport: 'ss',
      tcp_ws_url: '/primary',
      tcp_mode: 'ws_h1',
      fallbacks: [
        { transport: 'vless', vless_ws_url: '/fb1', vless_mode: 'ws_h2', vless_id: 'uuid-1' },
        { link: 'ss://ZmFrZTpmYWtl@host:8443' },
      ],
    });
  });
});

describe('dscp support on uplinks and fallbacks (0..=63, clear-null, share-link)', () => {
  it('validates dscp bounds 0..=63 and rejects negative/out-of-range/fractional values', () => {
    for (const valid of [null, 0, 59, 63]) {
      expect(validateUplinkForm({ ...emptyUplinkFields(), name: 'up', dscp: valid }, false)).toBeNull();
      expect(validateFallbackForm({ ...emptyFallbackFields(), dscp: valid })).toBeNull();
    }
    for (const invalid of [-1, 64, 255, 1.5, Number.NaN]) {
      const errUp = validateUplinkForm({ ...emptyUplinkFields(), name: 'up', dscp: invalid }, false);
      expect(errUp).toBeTruthy();
      expect(errUp).toMatch(/0.*63/);
      const errFb = validateFallbackForm({ ...emptyFallbackFields(), dscp: invalid });
      expect(errFb).toBeTruthy();
      expect(errFb).toMatch(/0.*63/);
    }
  });

  it('serializes explicit dscp including 0 on both explicit and share-link payloads', () => {
    const upZero = buildUplinkPayload({ ...emptyUplinkFields(), name: 'up', dscp: 0 }, false, []);
    expect(upZero).toMatchObject({ dscp: 0 });

    const upLink = buildUplinkPayload(
      {
        ...emptyUplinkFields(),
        name: 'up',
        useShareLink: true,
        link: 'vless://uuid@host:443?type=ws',
        dscp: 59,
      },
      false,
      [],
    );
    expect(upLink).toEqual({
      name: 'up',
      link: 'vless://uuid@host:443?type=ws',
      dscp: 59,
      fallbacks: [],
    });

    const fbZero = buildFallbackPayload({ ...emptyFallbackFields(), dscp: 0 });
    expect(fbZero).toMatchObject({ dscp: 0 });
  });

  it('reads dscp: 0 from config without treating 0 as unset, and emits null on edit clear only when previously set', () => {
    const cfgWithZero: UplinkConfig = { transport: 'ss', dscp: 0, fallbacks: [{ transport: 'ss', dscp: 0 }] };
    const fields = fieldsFromConfig(cfgWithZero);
    const fbFields = fallbackFieldsFromConfig(cfgWithZero.fallbacks![0]);
    expect(fields.dscp).toBe(0);
    expect(fbFields.dscp).toBe(0);

    // Clearing dscp when original config had dscp emits explicit null to remove the TOML key on PATCH.
    fields.dscp = null;
    expect(buildUplinkPayload(fields, true, [], cfgWithZero)).toMatchObject({ dscp: null });

    // Clearing/leaving blank when original config had no dscp omits the key.
    expect(buildUplinkPayload(fields, true, [], { transport: 'ss' })).not.toHaveProperty('dscp');
  });
});

describe('OWF transport and share-link support on uplinks and fallbacks', () => {
  it('TRANSPORTS includes owf and OWF_MODES restricts modes to xhttp_h3/h2/h1', () => {
    expect(TRANSPORTS).toContain('owf');
    expect(OWF_MODES).toEqual(['', 'xhttp_h3', 'xhttp_h2', 'xhttp_h1']);
  });

  it('round-trips explicit OWF fields on primary uplink and fallbacks', () => {
    const cfg: UplinkConfig = {
      name: 'owf-main',
      transport: 'owf',
      owf_url: 'https://example.com:443/api/v1/sync',
      owf_mode: 'xhttp_h3',
      owf_secret: 'A'.repeat(43),
      owf_cookie_name: '__Host-s',
      fallbacks: [
        {
          transport: 'owf',
          owf_url: 'https://fb.example.com:443/api/v1/sync',
          owf_mode: 'xhttp_h2',
          owf_secret: 'B'.repeat(43),
          owf_cookie_name: 'sid2',
        },
      ],
    } as never;

    const fields = fieldsFromConfig(cfg) as unknown as Record<string, unknown>;
    expect(fields.transport).toBe('owf');
    expect(fields.owfUrl).toBe('https://example.com:443/api/v1/sync');
    expect(fields.owfMode).toBe('xhttp_h3');
    expect(fields.owfSecret).toBe('A'.repeat(43));
    expect(fields.owfCookieName).toBe('__Host-s');

    const fbFields = fallbacksFromConfig(cfg);
    expect(fbFields).toHaveLength(1);
    const fbRec = fbFields[0] as unknown as Record<string, unknown>;
    expect(fbRec.transport).toBe('owf');
    expect(fbRec.owfUrl).toBe('https://fb.example.com:443/api/v1/sync');
    expect(fbRec.owfMode).toBe('xhttp_h2');
    expect(fbRec.owfSecret).toBe('B'.repeat(43));
    expect(fbRec.owfCookieName).toBe('sid2');

    const payload = buildUplinkPayload(fieldsFromConfig(cfg), true, fbFields);
    expect(payload).toEqual({
      transport: 'owf',
      owf_url: 'https://example.com:443/api/v1/sync',
      owf_mode: 'xhttp_h3',
      owf_secret: 'A'.repeat(43),
      owf_cookie_name: '__Host-s',
      fallbacks: [
        {
          transport: 'owf',
          owf_url: 'https://fb.example.com:443/api/v1/sync',
          owf_mode: 'xhttp_h2',
          owf_secret: 'B'.repeat(43),
          owf_cookie_name: 'sid2',
        },
      ],
    });
  });

  it('supports owf:// share-link mode on primary uplink and fallbacks without leaking explicit fields', () => {
    const link = 'owf://' + 'A'.repeat(43) + '@example.com:443/api/v1/sync?sni=example.com&fp=chrome';
    const fields = {
      ...emptyUplinkFields(),
      name: 'owf-link',
      useShareLink: true,
      link,
      transport: 'owf',
      owfUrl: 'https://stale.example.com/sync',
      owfSecret: 'C'.repeat(43),
    };
    const fb = {
      ...emptyFallbackFields(),
      useShareLink: true,
      link: 'owf://' + 'D'.repeat(43) + '@fb.example.com:443/api/v1/sync?fp=firefox',
      transport: 'owf',
      owfUrl: 'https://stale-fb.example.com/sync',
    };
    const out = buildUplinkPayload(fields, false, [fb]);
    expect(out).toEqual({
      name: 'owf-link',
      link,
      fallbacks: [{ link: fb.link }],
    });
  });

  it('validateUplinkForm rejects padding="false" when uplink or fallback uses OWF', () => {
    const owfExplicit = {
      ...emptyUplinkFields(),
      name: 'owf-edge',
      transport: 'owf',
      padding: 'false' as const,
    };
    expect(validateUplinkForm(owfExplicit, false)).toMatch(/padding/i);

    const owfLink = {
      ...emptyUplinkFields(),
      name: 'owf-link',
      useShareLink: true,
      link: 'owf://' + 'A'.repeat(43) + '@example.com:443/api/v1/sync',
      padding: 'false' as const,
    };
    expect(validateUplinkForm(owfLink, false)).toMatch(/padding/i);

    const vlessWithOwfFallback = {
      ...emptyUplinkFields(),
      name: 'hybrid',
      transport: 'vless',
      padding: 'false' as const,
    };
    const owfFb = {
      ...emptyFallbackFields(),
      transport: 'owf',
    };
    expect(validateUplinkForm(vlessWithOwfFallback, false, [owfFb])).toMatch(/padding/i);
  });
});
