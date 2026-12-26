# Uplink configurations and fallback behavior

Defines the four supported `[[outline.uplinks]]` shapes, with a minimal
config block and the dial-time fallback chain for each.

Configuration examples use demonstrative stand-in hostnames and addresses (RFC 2606 / RFC 5737): `exit-a`…`exit-e` are demonstrative exit node names.

Each fallback step fires only when the previous step returns an error
during the dial / handshake. Once an "advanced" mode (`ws_h3`,
`xhttp_h3`) fails for an uplink, a per-uplink downgrade window opens:
subsequent dials within the window skip the broken mode entirely. The
window closes when an explicit recovery probe confirms the advanced mode
is reachable again — at that point the uplink is restored to the
configured mode.

*Russian version: [UPLINK-CONFIGURATIONS.ru.md](UPLINK-CONFIGURATIONS.ru.md)*

---

## 1. Shadowsocks over WebSocket (H3)

WebSocket carrier on HTTP/1.1, /2, or /3. `ws_h3` (alias `h3`) is
recommended when the server supports it — H3 dials are a single 1-RTT
QUIC handshake versus TCP+TLS+HTTP for H2.

```toml
[[outline.uplinks]]
name = "ss-ws-h3"
group = "main"
transport = "ss"
tcp_ws_url = "wss://example.com/SECRET/tcp"
udp_ws_url = "wss://example.com/SECRET/udp"
tcp_mode = "h3"
udp_mode = "h3"
method = "chacha20-ietf-poly1305"
password = "Secret0"
weight = 1.0
```

- TCP fallback chain: `ws_h3 → ws_h2 → ws_h1`. Inline fallback
  inside `connect_transport`. Each step is a fresh
  handshake on the same `tcp_ws_url`. Failure of `ws_h3` also records a
  host-level cap in `ws_mode_cache`, so subsequent dials within the
  cache TTL skip H3 even before the per-uplink downgrade window kicks
  in.
- UDP fallback chain: `ws_h3 → ws_h2 → ws_h1`. Same logic on the
  UDP-WS path.
- Resume: the TCP Session ID belongs to the session, not to the
  uplink: a fresh dial presents no `X-Outline-Resume` and the server
  mints a new ID for it; only a redial of that same session (mid-session
  retry, cluster soft-switch) presents the ID that session was issued.
  UDP keeps its own `global_resume_cache` slot (`<uplink>#udp`). Inline
  H3→H2→H1 fallback inside `connect_transport` carries whatever
  `resume_request` the dial started with across all three carriers.

## 2. Shadowsocks over XHTTP

`tcp_mode = "xhttp_h3"` (or `xhttp_h2` / `xhttp_h1`) carries the
Shadowsocks AEAD stream over the XHTTP packet-up / stream-one driver
instead of WebSocket — the same carrier VLESS uses, but with the SS
payload. The base URL goes into `tcp_xhttp_url` (not `tcp_ws_url`); the
per-session id is appended at dial time as one path segment. Use it
when WebSocket Upgrade is blocked but plain HTTP POST/GET pass (CDN
gateways, captive-portal middleboxes).

```toml
[[outline.uplinks]]
name = "ss-xhttp-h3"
group = "main"
transport = "ss"
tcp_xhttp_url = "https://ss.example.com/SECRET/xhttp"
tcp_mode = "xhttp_h3"
# Optional: carry SS-UDP over XHTTP too (separate base path on the server).
udp_xhttp_url = "https://ss.example.com/SECRET/xhttp-udp"
udp_mode = "xhttp_h3"
method = "chacha20-ietf-poly1305"
password = "Secret0"
weight = 1.0
```

- Carrier vs URL: `tcp_mode` selects the carrier family; an XHTTP
  mode dials `tcp_xhttp_url`, a WS mode dials `tcp_ws_url`. Setting the
  wrong URL for the mode (or both at once) is rejected at config load.
  One wire carries one family — switch WS↔XHTTP with a separate
  fallback wire.
- TCP fallback chain: `xhttp_h3 → xhttp_h2 → xhttp_h1`, identical to
  the VLESS-XHTTP descent (see section 4). The h1 carrier coerces
  stream-one to packet-up exactly as VLESS does.
- Submode: packet-up (default) or stream-one, selected via `?mode=`
  on `tcp_xhttp_url` — same rules as the VLESS-XHTTP submode table.
- Server: the matching server endpoint is `[[endpoint]]` with
  `kind = "xhttp_ss_tcp"` (VLESS uses `kind = "xhttp_vless"`; one path
  serves one kind).
- UDP: set `udp_xhttp_url` with `udp_mode = xhttp_h*` to carry SS-UDP
  datagrams over XHTTP too. Unlike VLESS (which muxes TCP + UDP on one
  path), SS keeps TCP and UDP on separate base paths — the server
  serves the UDP datagrams on a `kind = "xhttp_ss_udp"` endpoint, the
  same split as `ws_ss_tcp` / `ws_ss_udp` on WebSocket. TCP-only uplinks
  leave the UDP fields unset.

### Combined path: one URL for TCP and UDP

TCP and UDP can share one base path, so a censor sees a single endpoint
instead of two. Set `ss_xhttp_url` (one URL for both legs) and `ss_mode`
instead of the split `tcp_*` / `udp_*` fields, and on the server declare one
`[[endpoint]]` with `kind = "xhttp_ss"` (`ws_ss` for WebSocket) instead of the
split `xhttp_ss_tcp` + `xhttp_ss_udp` pair. The client then encodes the TCP-vs-UDP discriminator into
the first character of the per-session id — invisible inside TLS, statistically
indistinguishable from a random id — so the server routes each request to the
right relay with no second path.

```toml
[[outline.uplinks]]
name = "ss-xhttp-combined"
group = "main"
transport = "ss"
ss_xhttp_url = "https://ss.example.com/SECRET/xhttp"   # one URL for TCP + UDP
ss_mode = "xhttp_h2"
method = "chacha20-ietf-poly1305"
password = "Secret0"
weight = 1.0
```

For a WebSocket carrier use `ss_ws_url` + a WS `ss_mode` instead (the
discriminator then rides a `/{token}` URL segment the client appends at dial
time):

```toml
ss_ws_url = "wss://ss.example.com/SECRET/ws"
ss_mode = "ws_h2"
```

`ss_xhttp_url` and `ss_ws_url` are mutually exclusive, and `ss_mode` must match
the chosen carrier (an XHTTP `ss_mode` for `ss_xhttp_url`, a WS one for
`ss_ws_url`). The combined fields are also mutually exclusive with the split
`tcp_*` / `udp_*` URLs — config load rejects mixing them.

### Share-link URI (`ss://`)

The combined-path SS uplink above can also be configured through a single
`ss://BASE64(method:password)@HOST:PORT?...#NAME` URI — the SS analogue of the
VLESS share link (section 5). Set the `link` field instead of writing the
`ss_*_url` / `ss_mode` / `method` / `password` fields by hand:

```toml
[[outline.uplinks]]
name = "ss-share"
group = "main"
link = "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpTZWNyZXQw@ss.example.com:443?type=ws&security=tls&path=%2Fsecret%2Fss&alpn=h2#edge"
weight = 1.0
```

The userinfo is the SIP002 form — url-safe base64 of `method:password` (the
same encoding Outline / Shadowsocks clients emit). The loader expands the URI
into the combined-path fields, so dial / fallback / resume behaviour is
identical to the long-form TOML above. Setting `transport` is optional — an
`ss://` `link` implies `transport = "ss"`.

#### Recognised query parameters

| URI element / param                | Maps to                                           |
|------------------------------------|---------------------------------------------------|
| `BASE64(method:password)` (userinfo) | `method` + `password` (SIP002 url-safe base64)  |
| `HOST:PORT` (authority)            | dial URL host + port (port is required)           |
| `type=ws` (default)                | `ss_mode = ws_h1` (with `alpn`: `ws_h2`/`ws_h3`), URL → `ss_ws_url` |
| `type=xhttp`                       | `ss_mode = xhttp_h2` (with `alpn=h3`: `xhttp_h3`; with `alpn=h1` / `http/1.1`: `xhttp_h1`), URL → `ss_xhttp_url` |
| `security=tls` / `reality`         | URL scheme → `wss://` (ws) or `https://` (xhttp)  |
| `security=none` (or absent)        | URL scheme → `ws://` / `http://`                  |
| `path=...`                         | URL path (percent-decoded; leading `/` added if missing) |
| `alpn=h3` / `h2` / `h1` / `h2,h3`  | picks the H1/H2/H3 mode variant; first token wins |
| `mode=packet-up` / `stream-one`    | propagated as `?mode=` on the XHTTP dial URL      |
| `#NAME`                            | uplink name (percent-decoded)                     |

#### How the URI maps onto config fields (worked example)

Take the link from the example above:

```
ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpTZWNyZXQw@ss.example.com:443?type=ws&security=tls&path=%2Fsecret%2Fss&alpn=h2#edge
```

It is decomposed piece by piece:

| URI piece | Decoded value | Becomes |
|-----------|---------------|---------|
| userinfo `Y2hh…cmV0MA` | base64url-decode → `chacha20-ietf-poly1305:Secret0`, split on the first `:` | `method = chacha20-ietf-poly1305`, `password = Secret0` |
| scheme `ss://` | — | `transport = "ss"` (combined-path) |
| `type=ws` + `security=tls` | WS carrier, TLS | dial-URL scheme → `wss://`, URL → `ss_ws_url` |
| `alpn=h2` | first token | `ss_mode = ws_h2` |
| `ss.example.com:443` | authority | dial-URL host + port |
| `path=%2Fsecret%2Fss` | percent-decode → `/secret/ss` | dial-URL path |
| `#edge` | percent-decode | `name = edge` |

The resulting `UplinkConfig` (and the long-form TOML it is exactly
equivalent to):

```toml
[[outline.uplinks]]
name = "edge"
transport = "ss"
ss_ws_url = "wss://ss.example.com:443/secret/ss"   # type=ws → ss_ws_url (ss_xhttp_url stays unset)
ss_mode = "ws_h2"
method = "chacha20-ietf-poly1305"
password = "Secret0"
```

An XHTTP link (`…?type=xhttp&security=tls&path=%2Fxhttp&alpn=h3&mode=stream-one`)
maps the URL into `ss_xhttp_url` instead, the scheme becomes `https://`, and the
submode rides the dial-URL query:

```toml
ss_xhttp_url = "https://ss.example.com:443/xhttp?mode=stream-one"   # type=xhttp → ss_xhttp_url
ss_mode = "xhttp_h3"
```

There is no dedicated dial logic for the link: it fills the same
combined-path fields, which then flow through the identical `combined_ss`
validation and `resolve_primary_credentials` path as a hand-written TOML uplink.

#### Constraints and conflicts

- The URI must have an explicit `:port` — there is no scheme default.
- The userinfo must be SIP002 base64 of `method:password`; the legacy plaintext
  `ss://method:password@host` form (a literal `:` in the authority) is rejected.
- `method` must be one of the supported ciphers (`chacha20-ietf-poly1305`,
  `aes-128-gcm`, `aes-256-gcm`, `2022-blake3-*`).
- `link` is mutually exclusive with `method`, `password`, every `ss_*` /
  `tcp_*` / `udp_*` field, and the `vless_*` fields. Mixing them errors at
  config load; use the URI or the explicit fields.
- `type=quic` is not supported — raw QUIC has been removed as a carrier; use a
  `ws` or `xhttp` carrier instead.
- `sni=` and `host=` are only accepted when they match the authority host
  (the transport stack reuses the URL host for both SNI and the HTTP `Host`
  header), mirroring the VLESS share link.

The same `link` field is accepted by the CLI flag (`--link` / `--vless-link` /
`OUTLINE_VLESS_LINK`) and the `/control/uplinks` REST endpoints (`link`, alias
`share_link`) — the scheme (`ss://` vs `vless://`) selects the transport.

For the split two-path SS layout (separate `tcp_*` and `udp_*` URLs) there
is no single-URL share-link form — use the long-form TOML above.

## 3. VLESS over WebSocket (H3)

WebSocket carrier with VLESS framing. The VLESS server exposes a single
WS path (`[[endpoint]]` with `kind = "ws_vless"`) shared by TCP and UDP — VLESS UDP rides the
same WS session as TCP with mux.cool / XUDP framing.

```toml
[[outline.uplinks]]
name = "vless-ws-h3"
group = "main"
transport = "vless"
vless_ws_url = "wss://vless.example.com/SECRET/vless"
vless_mode = "h3"
vless_id = "11111111-2222-3333-4444-555555555555"
weight = 1.0
```

- TCP fallback chain: `ws_h3 → ws_h2 → ws_h1`. Inline
  `connect_transport` fallback, same as SS-over-WS.
- UDP fallback chain: `ws_h3 → ws_h2 → ws_h1`. UDP is multiplexed
  in the same WS session as TCP, so the carrier is shared and the
  downgrade marker propagates across both directions.
- Resume: the TCP Session ID is per-session (presented only when
  that session redials). UDP rides the same WS session, so it follows
  TCP's reconnects implicitly (no separate UDP resume token).

## 4. VLESS over XHTTP (H3)

`vless_mode = "xhttp_h3"` selects XHTTP packet-up over QUIC + HTTP/3.
The driver opens one long-lived GET (downlink) and pipelines POSTs
(uplink) sequenced by `X-Xhttp-Seq`. The base URL goes into
`vless_xhttp_url` (not `vless_ws_url`); the per-session id is appended
at dial time as one path segment after the base path. Use it when
WebSocket Upgrade is blocked on the network path (CDN gateways,
captive-portal middleboxes).

```toml
[[outline.uplinks]]
name = "vless-xhttp-h3"
group = "main"
transport = "vless"
vless_xhttp_url = "https://vless.example.com/SECRET/xhttp"
vless_mode = "xhttp_h3"
vless_id = "11111111-2222-3333-4444-555555555555"
weight = 1.0
```

- TCP fallback chain: `xhttp_h3 → xhttp_h2 → xhttp_h1`. The
  dispatcher reuses the same `resume_request` token across each
  carrier switch, so a parked upstream re-attaches without producing
  a new VLESS session. The h1 carrier is the last-resort fallback
  for paths that block both QUIC and h2 ALPN; throughput is strictly
  worse (no multiplexing — see "h1 carrier shape" below) but the
  wire URL stays identical (`<base>/<session>/<seq>`) so the same
  `kind = "xhttp_vless"` endpoint serves it.
- UDP fallback chain: `xhttp_h3 → xhttp_h2 → xhttp_h1`. XHTTP is
  a bidirectional packet-up driver on the same connection, so UDP
  rides alongside TCP in the same carrier and downgrades
  synchronously.
- Resume: a redialing session's own token is reused across every
  step of the `xhttp_h3 → xhttp_h2 → xhttp_h1` carrier switch — the
  same `resume_request` is presented on each carrier, so the server
  re-attaches that session's parked upstream instead of opening a fresh
  session. A first dial carries no token. UDP rides the same XHTTP
  carrier and inherits TCP's reconnect behaviour.

#### h1 carrier shape

Unlike h2 / h3, HTTP/1.1 cannot multiplex a
streaming GET against concurrent POSTs on a single connection, so the
h1 carrier dials two keep-alive sockets per session: one
dedicated to the long-lived downlink GET (chunked response body), and
one for strictly serialised uplink POSTs (one in-flight request at a
time). Pipelining is intentionally avoided — it is too brittle through
CDN / proxy intermediaries to rely on. As a result:

- Throughput is bounded by single-stream POST round-trip time; expect
  it to lag h2 noticeably under load.
- A single POST failure tears the uplink socket down and the driver
  exits, so the upstream sees a clean session drop rather than
  partial corruption. The next dial reattaches via the resume token.
- Stream-one submode is not carried on h1 — h1 cannot multiplex
  a streaming GET against a streaming POST on a single connection,
  so `?mode=stream-one` with `vless_mode = xhttp_h1` (or a chain that
  falls through to h1) is silently coerced to packet-up at dial time.
  The carrier shape switches to packet-up; the wire URL stays
  identical (`<base>/<session>/<seq>`). The defensive `packet-up only`
  bail in the inner h1 driver is preserved for direct callers that
  bypass the public `connect_xhttp` entry point.

## 5. VLESS share-link URIs

The VLESS shapes above (sections 3–4, including the `ws_h1` / `ws_h2` /
`ws_h3` carrier variants) can also be configured through a single
`vless://UUID@HOST:PORT?...#NAME` URI — the share-link format used by
Xray / V2Ray clients. Set the `link` field instead of writing the
`vless_id` / `vless_*_url` / `vless_mode` triple by hand:

```toml
[[outline.uplinks]]
name = "vless-share"
group = "main"
link = "vless://11111111-2222-3333-4444-555555555555@vless.example.com:443?type=ws&security=tls&path=%2Fsecret%2Fvless&alpn=h3&encryption=none#edge"
weight = 1.0
```

The loader expands the URI into the same internal fields the long-form
TOML produces, so the dial / fallback / resume behaviour is identical
to the corresponding section above. Setting `transport` is optional —
`link` implies `transport = "vless"`.

### Recognised query parameters

| URI element / param                | Maps to                                           |
|------------------------------------|---------------------------------------------------|
| `UUID` (userinfo)                  | `vless_id`                                        |
| `HOST:PORT` (authority)            | dial URL host + port (port is required)           |
| `type=ws`                          | `vless_mode = ws_h1` (with `alpn`: `ws_h2`/`ws_h3`), URL → `vless_ws_url` |
| `type=xhttp`                       | `vless_mode = xhttp_h2` (with `alpn=h3`: `xhttp_h3`; with `alpn=h1` / `http/1.1`: `xhttp_h1`), URL → `vless_xhttp_url` |
| `security=tls` / `reality`         | URL scheme → `wss://` (ws) or `https://` (xhttp) |
| `security=none` (or absent)        | URL scheme → `ws://` / `http://`                  |
| `path=...`                         | URL path (percent-decoded; leading `/` added if missing) |
| `alpn=h3` / `h2` / `h1` / `h2,h3`  | picks the H1/H2/H3 mode variant; first token wins |
| `mode=packet-up` / `stream-one`    | propagated as `?mode=` on the XHTTP dial URL      |
| `encryption=none` (or absent)      | accepted (VLESS has no other encryption modes)    |
| `#NAME`                            | uplink name (percent-decoded)                     |

### How the URI maps onto config fields (worked example)

Take the link from the example above:

```
vless://11111111-2222-3333-4444-555555555555@vless.example.com:443?type=ws&security=tls&path=%2Fsecret%2Fvless&alpn=h3&encryption=none#edge
```

It is decomposed piece by piece:

| URI piece | Decoded value | Becomes |
|-----------|---------------|---------|
| userinfo `11111111-…-555555555555` | validated UUID | `vless_id = 11111111-2222-3333-4444-555555555555` |
| scheme `vless://` | — | `transport = "vless"` |
| `type=ws` + `security=tls` | WS carrier, TLS | dial-URL scheme → `wss://`, URL → `vless_ws_url` |
| `alpn=h3` | first token | `vless_mode = ws_h3` |
| `vless.example.com:443` | authority | dial-URL host + port |
| `path=%2Fsecret%2Fvless` | percent-decode → `/secret/vless` | dial-URL path |
| `encryption=none` | — | accepted, no field (VLESS has no other modes) |
| `#edge` | percent-decode | `name = edge` |

The resulting `UplinkConfig` (and the long-form TOML it is exactly
equivalent to):

```toml
[[outline.uplinks]]
name = "edge"
transport = "vless"
vless_ws_url = "wss://vless.example.com:443/secret/vless"   # type=ws → vless_ws_url (vless_xhttp_url stays unset)
vless_mode = "ws_h3"
vless_id = "11111111-2222-3333-4444-555555555555"
```

An XHTTP link (`…?type=xhttp&security=tls&path=%2Fxhttp&alpn=h3&mode=stream-one`)
maps the URL into `vless_xhttp_url` instead, the scheme becomes `https://`, and
the submode rides the dial-URL query:

```toml
vless_xhttp_url = "https://vless.example.com:443/xhttp?mode=stream-one"   # type=xhttp → vless_xhttp_url
vless_mode = "xhttp_h3"
```

There is no dedicated dial logic for the link: it fills the same
`vless_*` fields, which then flow through the identical per-transport validation
and `resolve_primary_credentials` path as a hand-written TOML uplink.

### Constraints and conflicts

- The URI must have an explicit `:port` — there is no scheme default.
- `link` is mutually exclusive with `vless_id`, `vless_ws_url`,
  `vless_xhttp_url` and `vless_mode`. Mixing them fails the config
  load; use the URI or the explicit fields.
- `flow=...` (xtls-rprx-vision) and `encryption=` other than `none`
  are rejected — no client-side implementation.
- `sni=` and `host=` parameters are only accepted when they match the
  authority host. The current transport stack reuses the URL host for
  both SNI and the HTTP `Host` header, so divergent values would be
  silently dropped — the loader fails fast instead.
- `type=tcp` / `type=grpc` / `type=h2` are rejected — the codebase
  has no carrier for them. A link without `type` is read as `type=tcp`
  and rejected too.
- Reality-specific parameters (`pbk`, `sid`, `spx`, `fp`) are accepted
  but have no effect; treat `security=reality` as a synonym for
  `security=tls` until reality lands.

The same `link` field is accepted by:

- The CLI flag `--link <URI>` (alias `--vless-link`) / `OUTLINE_VLESS_LINK`
  env var.
- The `/control/uplinks` REST endpoints, as `link` (alias `share_link`)
  inside the `uplink` JSON payload.

The `link` field also accepts an `ss://` Shadowsocks share link — see
"Share-link URI (`ss://`)" under section 2. The scheme selects the transport.

### Submode: packet-up vs stream-one

The wire submode is selected purely from the `?mode=` query string on
`vless_xhttp_url` — there is no separate config field. `XhttpSubmode`
is read on every dial, so flipping the URL is enough.

| URL                                              | Submode                |
|--------------------------------------------------|------------------------|
| `https://host/path/xhttp`                        | `packet-up` (default)  |
| `https://host/path/xhttp?mode=packet-up`         | `packet-up` (explicit) |
| `https://host/path/xhttp?mode=stream-one`        | `stream-one`           |
| `https://host/path/xhttp?mode=stream_one`        | `stream-one` (alias)   |

- packet-up (default) — one long-lived GET (downlink) plus a
  pipeline of POSTs (uplink) sequenced via `X-Xhttp-Seq`. Each uplink
  chunk is its own short request. Most tolerant to CDNs and
  middleboxes that buffer or close long-running POST bodies. Start
  here.
- stream-one — one bidirectional POST whose request body carries
  the uplink and response body carries the downlink. Less per-chunk
  overhead and lower small-packet latency. Requires `xhttp_h2` /
  `xhttp_h3` and a path that does not buffer POST bodies — proxies
  that wait for end-of-request before forwarding will stall the first
  byte. On h3 the `RequestStream` is split so uplink and downlink
  halves run on dedicated tasks. On `xhttp_h1` the carrier silently
  uses packet-up (h1 has no equivalent shape).

Both submodes share the same `connect_xhttp` driver, so resume
behaviour, the h-version fallback chain
(`xhttp_h3 → xhttp_h2 → xhttp_h1`), and downgrade-window mechanics
are identical. The submode itself has its own one-step fallback —
see below.

#### `stream-one → packet-up` fallback

Stream-one's single long-lived POST is sensitive to middleboxes that
buffer or close streaming request bodies (CDNs, corporate proxies,
some mobile NATs). When the dial-time stream-one open fails on
`xhttp_h2` / `xhttp_h3`, the carrier retries packet-up on the same
TCP/TLS/h2 (or QUIC/h3) connection and records the failure in the
per-host XHTTP submode cache. Subsequent dials skip stream-one
upfront for `mode_downgrade_secs` and go straight to packet-up,
avoiding the doomed handshake on every connect. A successful
stream-one dial clears the block early.

The submode and h-version axes are independent: a stream-one block
on a host does not lower the h-version cap, and an h-version
downgrade does not refresh the stream-one block.

The uplink snapshot carries the submode state:

- `tcp_xhttp_submode` / `udp_xhttp_submode` — submode parsed from
  the dial URL (`packet-up` / `stream-one`); `None` outside VLESS.
- `tcp_xhttp_submode_block_remaining_ms` /
  `udp_xhttp_submode_block_remaining_ms` — remaining TTL on the
  per-host stream-one block; `None` when the block has expired or
  was never set.

---

## Share-link URI (`owf://`)

An OWF uplink (`transport = "owf"`) can be configured either via explicit
fields (`owf_url`, `owf_secret`, `owf_mode`, `owf_cookie_name`) or via a single
canonical `owf://` share-link URI:

```toml
[[outline.uplinks]]
name = "owf-edge"
group = "main"
link = "owf://<43-char-base64url-secret>@example.com:443/api/v1/sync?sni=example.com&fp=chrome#owf-edge"
weight = 1.0
```

Canonical format:

```text
owf://<base64url(owf_secret)>@HOST:PORT/BASE_PATH?sni=HOST&fp=chrome#NAME
```

### Mapping of URI elements to internal fields

| URI element / query param | Decoded / validated value | Maps to internal field |
|---|---|---|
| scheme `owf://` | — | `transport = "owf"` |
| `<secret>` (userinfo) | 32-byte unpadded base64url (43 chars) | `owf_secret` |
| `HOST:PORT` (authority) | host + explicit `:port` (required) | `owf_url` host and port |
| `/BASE_PATH` (or `?path=...`) | non-empty base path (trailing `/` stripped) | `owf_url` path |
| `security=tls` (default) / `security=none` | TLS vs plain HTTP | `owf_url` scheme (`https://` / `http://`) |
| `alpn=h3` (default for TLS) / `alpn=h2` (default for `security=none`) / `alpn=h1` (`http/1.1`) | first token in `alpn=` | `owf_mode` (`xhttp_h3`, `xhttp_h2`, `xhttp_h1`) |
| `fp=chrome` / `firefox` / `safari` | optional per-uplink browser TLS/HTTP fingerprint pin (omitted by default so the client uses its OS-aware `process_stable` / `fingerprint_profile_pin` strategy) | propagated as `?fp=` on `owf_url` |
| `cookie=<name>` | RFC 6265 token (`"sid"` if omitted) | `owf_cookie_name` |
| `sni=` / `host=` | must match authority host if present | validated against `HOST` |
| `#NAME` (fragment) | percent-decoded label | uplink `name` (ignored inside fallbacks) |

Worked example expansion (equivalent long-form TOML):

```toml
[[outline.uplinks]]
name = "owf-edge"
group = "main"
transport = "owf"
owf_url = "https://example.com:443/api/v1/sync?fp=chrome"
owf_mode = "xhttp_h3"
owf_secret = "<43-char-base64url-secret>"
owf_cookie_name = "sid"
```

### Constraints and fallback usage

- **Always-on padding:** `?pad=` and `?padding=` query parameters are **rejected**
  in `owf://` links because OWF padding (`0..=256` B) and `EarlyShaper` are
  always enabled. Similarly, server `[[endpoint]] kind = "owf"` rejects
  `padded = false`.
- **Explicit non-zero port and non-empty path:** `:port` (`1..=65535`, `:0`
  is rejected) and a non-empty normalized base path (such as `/api/v1/sync`, via
  either the URI path or `?path=`) are required. Unencoded `?` or `#` inside the
  base path / `?path=` and malformed percent-encoding are rejected.
- **Strict query parameters:** unknown or duplicate query keys are rejected.
  Only `sni`, `fp`, `alpn`, `path`, `host`, `security`, and `cookie` are
  accepted.
- **`sni=` and `host=` validation:** `sni=` must be a hostname matching the
  authority host (IP literals and bracketed hosts are rejected); `?host=` (if
  present) must match the authority host and optional `:port`.
- **`security=none` vs `alpn=h3`:** `alpn=h3` requires TLS and is rejected when
  combined with `security=none` (plain HTTP defaults to `xhttp_h2`).
- **`security=none` only on loopback:** OWF frames carry no transport encryption
  of their own, so a plaintext `http://` `owf_url` (or `security=none` in an
  `owf://` link) is accepted only for loopback hosts (`127.0.0.1`, `::1`,
  `localhost`). A non-loopback plaintext OWF uplink or fallback is rejected when
  the config is loaded; use `https://` / `security=tls` instead.
- **`cookie=<name>`:** emitted only when the endpoint uses a cookie name other
  than `"sid"`, and must not match the reserved root auth cookie.
- **Fallbacks (`[[outline.uplinks.fallbacks]]`):** `owf://` links work inside
  `[[outline.uplinks.fallbacks]]` alongside `vless://` or `ss://` wires (for
  example, keeping `vless://` as an observation fallback under an `owf://`
  primary during rollout, see [`docs/OWF-ROLLOUT.md`](../../../docs/OWF-ROLLOUT.md)).

---

## Fallback chains by configuration

| Configuration         | TCP chain                  | UDP chain                            | TCP resume          | UDP resume                |
|-----------------------|----------------------------|--------------------------------------|---------------------|---------------------------|
| OWF / H3              | `owf_h3 ↔ owf_h2 ↔ owf_h1` | `owf_h3 ↔ owf_h2 ↔ owf_h1`           | yes (in `OPEN`)     | yes (in `OPEN` + parked)  |
| SS / WS / H3          | `ws_h3 → ws_h2 → ws_h1`    | `ws_h3 → ws_h2 → ws_h1`              | yes (per-session)   | yes (`#udp`)              |
| VLESS / WS / H3       | `ws_h3 → ws_h2 → ws_h1`    | `ws_h3 → ws_h2 → ws_h1`              | yes (per-session)   | shared with TCP carrier   |
| VLESS / XHTTP / H3    | `xhttp_h3 → xhttp_h2→ xhttp_h1` | `xhttp_h3 → xhttp_h2 → xhttp_h1` | yes (per-session) | shared with TCP carrier   |

## Top-level `[outline]` shape

The `[outline]` table groups everything that drives the proxying engine —
transports, uplinks, probing, load balancing — separately from host-level
concerns (`[socks5]`, `[metrics]`, `[control]`, `[tcp_timeouts]`,
`[tun]`, `[[route]]`). Two configuration shapes are supported.

### Inline single-uplink shorthand

Writing `transport`, `tcp_ws_url`,
`udp_ws_url`, `vless_ws_url`, `vless_xhttp_url`, `tcp_mode` / `udp_mode` /
`vless_mode`, `link`, `method`, `password`,
`fwmark`, `ipv6_first`, `ipv4_only`, `device_id` directly under `[outline]` (or — for backward
compatibility — at the top level) declares a single implicit uplink. CLI
flags (`--tcp-ws-url`, `--password`, …) target this shape. It is not used
together with `[[outline.uplinks]]` / `[[uplink_group]]`.

```toml
[outline]
transport = "ss"                  # "ss" (default; alias "shadowsocks"); "ws"/"websocket" deprecated | "vless"
tcp_ws_url = "wss://example.com/SECRET/tcp"
udp_ws_url = "wss://example.com/SECRET/udp"
tcp_mode = "h3"
udp_mode = "h3"
method = "chacha20-ietf-poly1305"
password = "Secret0"
```

`outline.transport` accepts:

| value             | wire shape                                                                       |
|-------------------|----------------------------------------------------------------------------------|
| `ss`              | Shadowsocks AEAD framing inside a WebSocket or XHTTP carrier (default; alias `shadowsocks`) |
| `ws` / `websocket`| deprecated aliases for `ss`, still accepted; to be dropped in a future release |
| `vless`           | VLESS over WebSocket or XHTTP (h1/h2/h3) — see §§ 3–4                            |

### Multi-uplink shape with groups

This is the shape used in production. `[[outline.uplinks]]`
declares uplinks; `[[uplink_group]]` (top-level, *not* nested under
`[outline]`) declares groups; each uplink names its group via
`group = "..."`. In this shape every uplink carries its own `transport`
field, so the inline `outline.transport` is unused.

## Load-balancing reference

Two equivalent surfaces, picked by config shape:

- `[outline.load_balancing]` — applies in inline single-uplink
  shorthand (no `[[uplink_group]]` declared). Folded into the implicit
  default group at load time (`load_groups` in
  [groups.rs](../src/config/load/groups.rs)).
- Fields directly under `[[uplink_group]]` — apply per group when
  `[[uplink_group]]` is in use (the `[outline.load_balancing]` block is
  silently ignored in this shape; `load_balancing_config_from_group` in
  [groups.rs](../src/config/load/groups.rs)).

Field names and defaults are identical between the two surfaces. All
fields are optional; omitted fields fall back to the defaults below.

| field                                | default            | unit  | purpose                                                                                           |
|--------------------------------------|--------------------|-------|---------------------------------------------------------------------------------------------------|
| `mode`                               | `"active_active"`  | enum  | `active_active` spreads per-flow / per-uplink load; `active_passive` keeps one active, others as failover |
| `routing_scope`                      | `"per_flow"`       | enum  | `per_flow` (per-session selection) / `per_uplink` (sticky by host:port) / `per_client` (sticky per ingress source IP, `active_active` only) / `global` (single active for the whole instance) |
| `shared_resume`                      | `false`            | bool  | mark the group's uplinks as edges of one server-side `[cluster]` mesh; shares session-resume state across uplinks, enables Level 2 Exit Affinity (`X-Outline-Home-Affinity`), and defaults `single_exit` to `true` under `active_active` |
| `single_exit`                        | `true` under `active_active` + `shared_resume`; else `false` | bool | pin a single exit host across all uplinks in `active_active` + `shared_resume` while distributing ingress weighted-randomly across all healthy uplinks; only valid with `mode = "active_active"` and `shared_resume = true`. Set `single_exit = false` to opt out. See "Two-Level Exit Affinity" below |
| `sticky_ttl_secs`                    | `300`              | s     | how long a `(host, port)` keeps its assigned uplink                                               |
| `hysteresis_ms`                      | `50`               | ms    | minimum gap between two `active` switches; suppresses flapping                                    |
| `failure_cooldown_secs`              | `10`               | s     | how long after a failure the uplink is excluded from selection                                    |
| `tcp_chunk0_failover_timeout_secs`   | `10`               | s     | wait for the first response byte from origin before failing over to the next uplink               |
| `auto_failback`                      | `false`            | bool  | return to the originally-preferred uplink once it recovers                                        |
| `health_weighted_selection`          | `true`             | bool  | rank the wire (sub-uplink) and carrier-family (H3/H2/H1) choices by liveness — weighted-random with a decaying penalty so a flaky candidate is dialed less but still retried and recovers over time; `false` restores the legacy fixed cyclic wire order + binary carrier downgrade cap |
| `health_weight_floor`                | `0.05`             | [0,1] | minimum selection weight under `health_weighted_selection`, so a persistently-failing wire / carrier keeps a small retry probability; the anti-DPI `shuffle_timer` reroll excludes any wire whose weight has decayed down to this floor as "not a live alternative" (see below) — `1.0` is a degenerate but accepted value: every weight clamps to `1.0`, so the reroll instead treats every non-active wire as a candidate |
| `warm_standby_tcp`                   | `0`                | int   | pre-warmed TCP connections to keep on standby uplinks                                             |
| `warm_standby_udp`                   | `0`                | int   | same for UDP                                                                                      |
| `warm_probe_keepalive_secs`          | `20`               | s     | keepalive cadence for cached warm-probe pipes (`0` disables)                                      |
| `rtt_ewma_alpha`                     | `0.3`              | (0,1] | smoothing factor for the per-uplink RTT EWMA used in selection scoring                            |
| `rtt_ewma_halflife_secs`             | `300`              | s     | half-life of an RTT measurement's influence on ranking: a per-wire RTT slot keeps weight `0.5^(age / halflife)`, fading toward the next measurement in the chain, and stops counting as measured after four half-lives. Also arms a fallback-wire refresh probe once the active wire's slot is a half-life old. `0` disables both. See "Ageing RTT measurements" below |
| `loss_latency_penalty_k`             | `0.0`              | ≥0    | strength of carrier-loss latency inflation (`latency × (1 + k · loss)`); `0.0` measures without acting — selection is unchanged. See "Carrier loss in uplink selection" below |
| `loss_latency_inflation_max`         | `4.0`              | [1,100] | ceiling on that multiplier — bounds how far one bad sampling window can push an uplink down the ranking |
| `loss_sample_interval_secs`          | `30`               | s     | sampling grid for the carrier-loss counters, independent of `probe.interval`; `0` disables sampling entirely (carriers still register probes, nothing ever differences them) |
| `loss_sample_min_packets`            | `50`               | int   | minimum packets a wire must send within one sampling window for that window's loss ratio to count |
| `loss_ewma_alpha`                    | `0.2`              | (0,1] | smoothing factor for the per-wire carrier-loss EWMA                                               |
| `loss_failover_ratio`                | `0.0`              | [0,1] | loss ratio above which the strict active uplink counts as degraded for loss-driven failover; `0.0` disables the check entirely — this is the one part of the carrier-loss feature that moves traffic without an operator asking. See "Carrier loss in uplink selection" below |
| `loss_failover_secs`                 | unset (disabled)   | s     | how long `loss_failover_ratio` must be exceeded continuously before the active uplink yields to a clean, equal-or-higher-weight sibling; one tick back at or below the ratio restarts the clock. Unset disables the check independently of `loss_failover_ratio`; `0` is equivalent to unset |
| `failure_penalty_ms`                 | `500`              | ms    | initial RTT penalty added on a fresh runtime failure                                              |
| `failure_penalty_max_ms`             | `30000`            | ms    | cap on the cumulative failure penalty                                                             |
| `failure_penalty_halflife_secs`      | `60`               | s     | half-life of the failure-penalty exponential decay                                                |
| `runtime_failure_window_secs`        | `60`               | s     | window over which back-to-back data-plane failures stack toward a health flip; `0` = legacy (no decay) |
| `mode_downgrade_secs`                | `60`               | s     | cooldown before retrying the configured advanced mode (H3 / `xhttp_h{2,3}`) after fallback. Legacy alias: `h3_downgrade_secs` |
| `mode_downgrade_max_secs`            | `15 × mode_downgrade_secs` (`900`) | s | upper bound for exponential backoff of loss-driven H3→H2 downgrade windows (`base → 2× → 4× → … → max`); must be `>= mode_downgrade_secs` |
| `loss_downgrade_ratio`               | `0.0`              | [0,1] | loss ratio above which an active QUIC/H3 carrier counts as loss-degraded for H3→H2 downgrade; `0.0` disables the check independently of `loss_downgrade_secs` |
| `loss_downgrade_secs`                | unset (disabled)   | s     | how long `loss_downgrade_ratio` must be exceeded continuously on an active H3 wire before all H3 wires of that uplink (for that transport) are capped to H2 with exponential backoff and recovery probes parked until window expiry; `0` is equivalent to unset |
| `global_udp_strict_health`           | `false`            | bool  | in `routing_scope = "global"`, also gate the active uplink on UDP health; default lenient — UDP failures are informational |
| `udp_ws_keepalive_secs`              | `60`               | s     | WS Ping cadence on idle UDP-WS sockets (`0` disables; ignored on the H3 carrier — QUIC keep-alive owns liveness there, and a WS Ping/Pong on a quiet H3 datagram stream risks `H3_INTERNAL_ERROR`) |
| `tcp_ws_keepalive_secs`              | `60`               | s     | WS Ping cadence on idle VLESS-over-WS TCP sessions (`0` disables; SS-over-WS ignores)             |
| `tcp_ws_standby_keepalive_secs`      | `20`               | s     | WS Ping cadence on warm-standby TCP sockets (`0` disables)                                        |
| `tcp_active_keepalive_secs`          | `20`               | s     | SS2022 0-length keepalive on active SOCKS TCP sessions (`0` disables; SS1 ignores)                |
| `tcp_mid_session_retry_buffer_bytes` | `262144`           | bytes | per-session ring-buffer cap for the Ack-Prefix mid-session retry path (`0` disables retry; see "Mid-session retry" below) |
| `tcp_mid_session_retry_budget`       | `1`                | int   | maximum number of mid-session redial attempts per session (`0` disables retry — equivalent to `tcp_mid_session_retry_buffer_bytes = 0`) |
| `tcp_mid_session_retry_overflow_policy` | `"soft"`        | enum  | behaviour on a chunk larger than the retry buffer cap: `"soft"` (default) keeps the session alive and surfaces `failed_replay` on future retries; `"hard"` drops the session immediately to guarantee retryability for the rest |
| `tcp_mid_session_retry_consume_timeout_secs` | `5`            | s     | hard upper bound on how long the orchestrator waits for the v1 Ack-Prefix control frame on a successful resume hit; bounds a misbehaving server from stalling the pinned relay invisibly |
| `tcp_symmetric_replay_enabled`       | `true`             | bool  | opt into the v2 Symmetric Downlink Replay protocol on retry redials; flip to `false` to suppress the v2 advertise without disabling v1.x retry (e.g. while staging the server-side rollout) |
| `tcp_symmetric_replay_max_bytes`     | `1048576`          | bytes | hard cap on accepted v2 `replay_len` from the server; replies above this drop the session — protection against a hostile peer forcing unbounded buffering |
| `tun_suppress_icmp_reply_when_down`  | `false`            | bool  | stop answering TUN-side ICMP echo (ping) for destinations routed to this group while the group has no healthy uplink on either transport — turns a ping through the tunnel into a liveness signal for external watchdogs. Replies also stay suppressed after startup until the first probe (or first successful flow) confirms an uplink |
| `bypass_when_down`                   | `false`            | bool  | bypass the tunnel while the group has no healthy uplink: traffic routed to this group dispatches `direct` (host's own networking stack, with `direct_fwmark`) instead of failing on a dead group, and returns to the tunnel as soon as any uplink recovers. See "Bypass on a fully-down group" below |
| `vless_udp_max_sessions`             | `256`              | int   | hard cap on concurrent VLESS UDP sessions (LRU-evicted on overflow)                               |
| `vless_udp_session_idle_secs`        | `60`               | s     | evict VLESS UDP sessions idle longer than this (`0` disables eviction)                            |
| `vless_udp_janitor_interval_secs`    | `15`               | s     | how often the VLESS UDP janitor scans for idle sessions                                           |
| `reselect_at`                        | unset (disabled)   | list  | wall-clock `"HH:MM"` local-time slots for scheduled weighted re-selection of the strict active uplink (`active_passive` with `global`/`per_uplink`) or the pinned exit host (`active_active` with `single_exit`); mutually exclusive with `reselect_interval`. See "Scheduled re-selection" below |
| `reselect_interval`                  | unset (disabled)   | duration | fixed-period equivalent of `reselect_at` (`"90m"`, `"1h30m"`; a bare integer is read as seconds, so write the unit suffix); minimum `60s`; mutually exclusive with `reselect_at`         |
| `reselect_sync`                      | `false`            | bool  | derive the scheduled re-selection order deterministically from group name, uplink names, local day and slot index, so that independent nodes sharing this group config pick the same uplink without coordinating. Requires `reselect_at`. See "Synchronized re-selection" below |

For OWF TCP, an H3 → H2 downgrade stays in effect for the entire configured window, even if recovery probes succeed. A resumed TCP flow also uses the effective carrier. Set `mode_downgrade_secs = 180` for a three-minute base window.

The keepalive periods above (`warm_probe_keepalive_secs`, `udp_ws_keepalive_secs`, `tcp_ws_keepalive_secs`, `tcp_ws_standby_keepalive_secs`, `tcp_active_keepalive_secs`) are upper bounds: each gap is drawn anew as 70–100 % of the configured value, so keepalives on an idle connection do not arrive at a constant period. The same applies to the probe cycle (`[probe] interval_secs`).

Source of defaults:
[`src/config/load/balancing.rs`](../src/config/load/balancing.rs); the
`vless_udp_*` defaults come from `VlessUdpMuxLimits::default()` in
[`crates/outline-transport/src/vless/udp_mux_core.rs`](../../../crates/outline-transport/src/vless/udp_mux_core.rs).

Routing-scope cheat sheet:

- `per_flow` — the default. Each new SOCKS/TUN session picks
  an uplink based on weight, RTT EWMA and current penalties; existing
  sessions stay on their uplink for the whole flow, so one uplink
  failure only affects the sessions pinned to it.
- `per_uplink` — assigns flows that share a `(host, port)` to the
  same uplink for `sticky_ttl_secs`. Use it when an origin is sensitive
  to source-IP churn (anti-fraud, sticky session cookies bound to
  client IP).
- `per_client` — pins each ingress client to one balancer-chosen
  uplink for `sticky_ttl_secs` (refreshed while the client stays
  active), keyed by the client's source IP: the SOCKS5 peer IP, or the
  LAN device IP behind a TUN router. Distinct clients spread across the
  uplinks, but any single client keeps a stable egress instead of having
  its flows fanned out — the per-source-IP analogue of `per_flow`. The
  client fails over to another uplink when its pinned one goes
  unhealthy. `active_active` only (it behaves like `per_flow` under
  `active_passive`). Clients that cannot be attributed to a source IP
  fall back to one shared key.
- `global` — exactly one uplink is `active` instance-wide; failover
  is gated by `hysteresis_ms` + `failure_cooldown_secs`. Use it on
  devices that should have a single egress (routers, a home
  gateway).

Mode-vs-scope interaction:

- `active_active` + `per_flow` is the only combination that exercises
  weighted load distribution at per-session granularity.
- `active_active` + `per_client` keeps that weighted distribution but at
  per-client granularity — each client lands on one uplink and stays
  there, so its egress IP is stable across all its flows.
- `active_passive` + `global` mirrors the classic primary/backup
  pattern — one uplink carries everything, others wait.
- `active_passive` + `per_flow` is legal but has reduced meaning:
  passive uplinks act only as failover targets, not weighted siblings.

Strict reselection in `active_passive`:

Whenever the active uplink changes (probe-driven failover, manual
control-plane switch, `auto_failback` decision) the proxy enforces
egress consistency by tearing down sessions that are still pinned to
the now-passive uplink — different uplinks usually have different
egress IPs and leaving an inflight session on the stale uplink would
break source-IP-bound state on the destination side.

- SOCKS5 TCP: the pinned-relay watcher observes the active-uplink
  switch and forcibly closes the SOCKS5 client socket with TCP RST
  (`SO_LINGER {l_onoff=1, l_linger=0}` + drop). The client
  application sees a hard reset on its TCP and reconnects through the
  new active uplink. Counted on
  `outline_ws_socks_tcp_strict_aborts_total{reason="global_switch"}`.
- SOCKS5 UDP: the per-group downlink loop subscribes to the same
  signal and atomically replaces the transport on switch
  (`reconcile_global_udp_transport`); the client never sees an L4
  close (UDP has no analogue) but the next datagram already uses the
  new uplink.
- TUN TCP: mirrors the SOCKS5 behaviour but at L3 — the TUN
  engine emits a `RST+ACK` segment to the in-kernel TCP of the client
  app. See `outline_ws_tun_tcp_events_total{event="global_switch"}`.

The behaviour is opt-in by virtue of running in `active_passive` (any
scope); `active_active` is unaffected — the strict-abort watcher
never fires there because there is no single "active" uplink to
diverge from. Operators who want session-by-session migration without
the abort should stay on `active_active` + `per_flow`.

### Soft switch: migrate instead of RST

On a cluster group
(`shared_resume = true`, i.e. the uplinks are edges of one server-side
mesh `[cluster]`) an operator *soft* switch migrates live SOCKS5 TCP
sessions to the new active uplink instead of resetting them. The
pinned-relay watcher, on the switch, re-dials the new active edge with
the group `X-Outline-Resume` id and replays the in-flight uplink tail
(and, under v2, the downlink suffix) so the session continues without
the client ever seeing a reset — the server re-attaches the parked
upstream via the mesh relay. It falls back to the hard RST teardown
above when the switch was an operator *drain*, the group is not a
cluster, mid-session retry is disabled (no replay ring), the new active
is not a WS-family uplink, or the resume redial fails.

The gate is the published `SwitchIntent` (`try_soft_switch_migrate` in
`pinned_relay.rs` reads `snapshot.intent`), not which mechanism
triggered the switch. Three values:

| Intent | Set by | Live sessions |
| --- | --- | --- |
| `OperatorHard` | `/control/activate {"soft":false}`, a hard scheduled reselect, any soft request clamped off a cluster | RST |
| `OperatorSoft` | `/control/activate {"soft":true}` on a cluster group | migrate |
| `Failover` | probe/runtime failover, auto-failback, carrier-degraded failover, loss-driven failover, initial selection | migrate on a cluster |

Only an operator drain tears sessions down, and for a concrete
reason: under a mesh a migrated session is relayed back to its *home*,
which is the node being drained, so migrating it would defeat the
drain. A health failover is not that decision — nobody chose to end
those sessions, and the uplink the pointer left is usually the
unhealthy one, which is exactly when a resume is worth attempting: the
parked upstream lives on the *server*, and the mesh reaches it from the
new edge without the client's broken path to the old one. (Before this
was three-valued, every machine-driven repoint published `soft = false`
and was indistinguishable from a drain — so a mass carrier death reset
every session it stranded, beating each session's own carrier-death
migration to the punch.) The `outline-ui` dashboard shows a
Soft switch (cluster resume) button next to Activate (hard switch)
on cluster groups (only when `cluster_resume_enabled`); it sends
`soft: true`, which reaches `/control/activate`, and the response's `soft`
field reports whether the migration was applied or clamped to a
hard switch.

### UDP cross-node migration

Under `shared_resume` the UDP resume scope is
group-shared too (it was previously pinned per-uplink to sidestep a then-broken
relay leg). So a soft switch — and any UDP wire re-selection — keeps a live UDP
flow on its original home instead of re-establishing it on the new edge:

- SS-UDP funnels every destination through one id keyed `<group>#udp`. The
  new edge decodes the id's home shard and relays the datagram carrier to the
  home, which re-attaches the parked NAT entry — one upstream source port
  survives the switch.
- VLESS-UDP fans one uplink out to many single-destination sessions, so it
  keeps a durable per-target id keyed `<group>#<target>`. Each target migrates
  independently: the fresh mux the manager builds for the new edge re-presents
  that target's shard-carrying id, and the home resumes the parked per-target
  socket. VLESS-UDP rides the VLESS-TCP mesh carrier on the home, so no
  dedicated UDP carrier kind exists.

Those keys name a slot, and who owns the slot matters as much as the key.
Each carrier's owner holds its own (`UdpResumeStore::Private`): one per
tunnelled TUN UDP flow, one per SOCKS5 UDP association. The process-wide caches
they used to share are sound only where one carrier exists per scope — which
SOCKS *nearly* satisfies and TUN does not, since it dials one carrier per flow.
Sharing meant a fresh flow presented whatever the last closed flow had parked,
and a hit on that is not a missed resume but a hit on another session: the
server re-points that flow's NAT entries at this carrier, and the TUN reader
re-sources every reply from its own remote, so one flow's peer traffic reached
the client wearing another flow's address.

The redial is preceded by closing the old carrier, on both ingresses. The server
parks a datagram session only once its stream has closed, so a redial that went
out first would look the id up against a still-live session, be told
`miss-unknown`, and be handed a fresh upstream on a fresh source port — the
whole point of the migration, lost to ordering alone.

When `warm_standby_udp > 0`, SS-UDP checks the flow/association `SessionId` in
its `UdpResumeStore` *before* consulting the warm-standby pool. A pre-warmed
socket has already completed its HTTP/H3 upgrade with an empty
`X-Outline-Resume` and holds a fresh server-issued ID, so handing it to a
migrating or redialing session would overwrite the session's home-shard ID and
silently drop resume continuity. When a stored ID is present, SS-UDP
intentionally bypasses the pool (without consuming a pooled carrier or recording
`outline_ws_warm_standby_acquire_total{outcome="miss"}`) and dials on-demand
with `X-Outline-Resume`. Brand-new flows with no stored ID still take a 0-RTT
carrier from the pool and save its `X-Outline-Session` into their private
`UdpResumeStore` for any future migration.

Off a cluster (`shared_resume = false`) UDP stays per-uplink and every wire
resolves locally, exactly as before — sharing a UDP id across unrelated homes
would only ever miss.

### Scheduled re-selection (`reselect_at` / `reselect_interval`)

Independent of failover, a group in `active_passive` mode can rotate its
strict active uplink on a timer — forcing traffic off a working uplink on
a schedule, not only when something fails:

```toml
# reselect_at = ["03:00", "10:10"]   # wall-clock slots, system local time
# reselect_interval = "10h"          # ...or a fixed period ("90m", "1h30m"); minimum 60s
```

- `reselect_interval` shares `parse_human_duration` with `shuffle_timer`:
  a bare integer (e.g. `"300"`) is still read as seconds, but write the
  unit suffix for this key: a bare-integer typo one keystroke
  off the intended unit (`"10"` instead of `"10h"`) is exactly the kind of
  mistake the 60 s floor below exists to catch, and it only catches values
  below that floor, not a bare integer that lands above it by accident
  (e.g. `"600"` meant as `"600m"`).
- Mutually exclusive, and both require either `mode = "active_passive"` with
  `routing_scope = "global"` / `"per_uplink"`, or `mode = "active_active"`
  with `shared_resume = true` and `single_exit = true` (the config loader
  rejects any other combination). Under `active_passive`, re-selection moves the
  strict active slot; under `active_active` + `single_exit`, it rotates the
  pinned exit host (excluding all uplinks that share the current exit
  `primary_host` when another healthy host is available) without resetting live
  sessions.
- The draw is a forced rotation. The current active is always
  excluded, so every tick actually moves the slot (barring
  `no_candidate`, below) rather than only "maybe" switching. Among the
  remaining uplinks that are administratively enabled, healthy, and not
  in `failure_cooldown_secs`, one is picked with probability proportional
  to `penalty_weight × weight` — the same decaying-failure-penalty score
  `health_weighted_selection` uses elsewhere — floored by
  `health_weight_floor` so a currently-penalised uplink keeps a small
  chance rather than being permanently skipped. If no eligible candidate
  remains (a single-uplink group, or every other uplink is down,
  disabled, or cooling down) the tick is a no-op
  (`outcome = "no_candidate"`).
- `routing_scope = "per_uplink"` draws TCP and UDP independently —
  each transport's slot is gated on that transport's own
  health/cooldown/penalty and excludes only that transport's own current
  active, so the two transports can legitimately land on different
  uplinks from the same tick.
- Scheduling. `reselect_at` entries are local-time `"HH:MM"` slots,
  parsed, sorted, and deduplicated by the config loader. The wall-clock
  loop polls every 30 s and treats a slot as due for up to roughly 90 s
  *after* its configured time — never before it; a slot slept through
  entirely (host suspend, a stalled process) is skipped once noticed
  late rather than fired retroactively. This loop also seeds an
  "already fired today" guard from the clock at spawn, so a process
  restart or hot-apply landing inside a slot's tolerance window is
  treated as already handled instead of firing that slot a second time.
  A slot configured within that ~90 s window of local midnight has its
  effective window truncated at the day rollover instead of wrapping
  into the next day — avoid scheduling slots that close to midnight if
  the full window matters. `reselect_interval` is a different, simpler
  mechanism: a plain monotonic sleep loop counted from process start (or
  the last `/control/apply` hot-apply), unrelated to wall-clock time and
  with no "already fired" guard of its own — a restart or hot-apply
  restarts the countdown from zero, so the next re-selection always
  fires one full `interval` measured from the moment of the restart
  itself, never sooner. Relative to the schedule that would have run had
  the restart never happened, this can only push the next firing later,
  by anywhere up to almost a full extra `interval` (worst case: the
  restart lands an instant before the undisturbed schedule's next tick
  was due) — it never brings a firing forward.
- Soft switch. The scheduled or manually-triggered rotation requests a
  soft (resume-preserving) switch, same as the carrier-degraded automatic
  failover; it is clamped to a hard switch off a `shared_resume` cluster
  group, same as `/control/activate` and `/control/reselect`. See "Soft
  switch" above.
- Accumulated state is not reset. Unlike the clean-slate reset a
  manual operator switch performs via `/control/activate`, a scheduled or
  manual re-selection leaves every uplink's accumulated
  health/RTT-EWMA/failure-penalty state untouched — only the active slot
  moves.
- Manual trigger. `POST /control/reselect` performs the same
  weighted draw on demand ("reselect now"), outside of the schedule — see
  the README's control-plane reference for the request/response shape.
- Interaction with `auto_failback = true`. `auto_failback` only ever
  moves the active slot *up*: from a probe-healthy active to a candidate
  with strictly higher `weight` (or equal weight and a lower config
  index), and only once that candidate has stayed probe-healthy for
  `probe.min_failures` consecutive successful probe cycles — it is
  otherwise a no-op while the active stays healthy. A scheduled
  re-selection has no such priority rule; it is a pure weighted draw, so
  it can land on a *lower*-weight uplink than the one it
  replaced. If it does, and `auto_failback = true`, the next stretch of
  consecutive-healthy probes on the higher-weight uplink triggers a
  failback that silently reverts the scheduled move — the group ends up
  back on the higher-weight uplink on `auto_failback`'s timetable, not
  the one configured for scheduled re-selection. Give the group's
  uplinks equal `weight` if a scheduled re-selection is meant to actually
  stick until the next slot, or keep `auto_failback` off (the default)
  when relying on this feature.
- Metric: `outline_ws_uplink_reselect_total{group,outcome}` —
  `outcome` is `switched` (the slot moved), `no_candidate` (nothing
  eligible besides the current active), or `skipped` (the group is not
  in `active_passive` mode, or has no single strict active slot to
  rotate).

### Synchronized re-selection (`reselect_sync`)

```toml
[[uplink_group]]
name = "main"
mode = "active_passive"
reselect_at = ["03:20"]
reselect_sync = true
```

Two nodes that serve the same users — a cloned pair behind one hostname, say —
normally rotate independently: each seeds its own draw from the OS, so after
the first slot they sit on different uplinks and their clients leave from
different egress addresses. `reselect_sync` replaces the draw with a function
of data both nodes already have: the group name, the uplink names, the local
calendar day and the slot index, hashed (BLAKE3) into a seed and turned into a
full preference order weighted by the configured `weight` alone. The active
uplink becomes the first entry of that order which is healthy *on this node*.

- No coordination. Nothing is exchanged between the nodes; a dead
  neighbour changes nothing about this node's choice.
- Health stays local. A node whose leg dies fails over immediately, on its
  own. If only one node sees the failure, the two diverge until the next slot —
  there is no intra-day re-convergence.
- Rotation is preserved by excluding the previous slot's *deterministic*
  winner (computed the same way, without health filtering, so every node
  excludes the same uplink). The exclusion is dropped when honouring it would
  leave nothing healthy — converging on the single working leg matters more.
- Local penalty state is deliberately ignored in the order. It differs per
  node, and weighting by it would defeat the shared seed; it still governs
  ordinary failover, which this flag does not touch.
- Startup follows the slot, not the state store. A restarted node lands
  where a freshly started one does, instead of resuming the leg it happened to
  be on when it stopped — that leg may be a failover leftover its twin never
  followed. Startup probes first, then applies the slot decision.
- `POST /control/reselect` becomes idempotent within a slot: it re-applies
  the slot's decision (`outcome = "skipped"` when the node is already correct)
  rather than drawing something new. Pressing it on both nodes is the fastest
  way to converge them without waiting for the next slot.

Requirements and caveats: `reselect_at` is mandatory — `reselect_interval`
fires relative to each process's own start and cannot agree across nodes, so
the loader rejects that combination. All nodes of one sync domain must share a
timezone, since slots and the day key are local time. The uplink list is part
of the seed, so adding a leg on one node only moves that node into a different
sync domain instead of changing the pair's shared decision. Finally, the order
is derived from configuration rather than from secrets: it is reproducible by
anyone who knows the group and uplink names.

### Bypass on a fully-down group (`bypass_when_down`)

- With `bypass_when_down = true` on a group, any flow or datagram whose
  route resolves to that group is dispatched `direct` — out the host's
  own networking stack, exactly like a `via = "direct"` route — for as
  long as the group has no healthy uplink. The decision is re-evaluated
  live (per TCP dial, per UDP datagram, per TUN flow), so traffic
  returns to the tunnel as soon as any uplink in the group recovers.
- The health criterion matches the existing route-fallback decision:
  on the SOCKS5 path it is per-transport (`has_any_healthy` for TCP or
  UDP respectively — a TCP-healthy group keeps tunnelling TCP even
  while its UDP side is fully down), on the TUN path the group must be
  down on both transports, same as
  `tun_suppress_icmp_reply_when_down`.
- Precedence: an explicit `fallback_via` / `fallback_direct` /
  `fallback_drop` on the matching `[[route]]` rule wins. The bypass
  then still applies to the group the fallback lands on, one level
  deep, if that group also opted in and is down. Routes without a
  declared fallback — including the implicit "everything to the
  default group" dispatch when no `[[route]]` is configured — get the
  bypass directly.
- On TUN hosts (and SOCKS5 hosts where TUN holds the default route)
  set `direct_fwmark` and the matching `ip rule … lookup …` so the
  bypassed sockets escape the TUN routing loop; startup logs a warning
  for the missing combination on Linux. Combined with
  `tun_suppress_icmp_reply_when_down`, pings keep being answered while
  the bypass is active — the path is alive but not tunnelled.
- Note: right after startup a group has no probe verdict yet and
  counts as down, so the first moments of traffic may go direct until
  the first probe (or first successful flow) confirms an uplink.
  Bypassed traffic is visible in metrics under the `direct` group
  label, like any policy-direct traffic.
- Visibility: the `outline-ui` dashboard shows a chip in the group
  header — `bypass armed` while every transport still has a
  healthy uplink, `bypass: direct` while the bypass is live. The state is
  exported as `outline_ws_group_bypass_active{group, transport}`
  (`1` = diverting direct, `0` = tunnelling; series exist only for
  opted-in groups) and rides through `/control/topology` as the
  group-level `bypass_when_down` / `bypass_active_tcp` /
  `bypass_active_udp` fields (omitted while `false`). The packaged
  Grafana dashboard has a matching stat + timeline in the Routing
  Policy section. Alert example:
  `max by (group) (outline_ws_group_bypass_active) == 1`.

### Mid-session retry (Ack-Prefix Protocol v1)

- When a pinned SOCKS TCP session loses its upstream transport
  mid-stream (H3 APPLICATION_CLOSE, NAT eviction, server-initiated
  reset, etc.), the relay can opt into a one-shot transparent
  re-dial against the same SS-WS uplink. The new dial advertises
  `X-Outline-Resume-Ack-Prefix: 1`; an `outline-server` server with
  the feature emits a 14-byte control frame on resume hit reporting
  the exact upstream byte offset it has acked. The client replays
  the buffered uplink tail from that offset so the upstream sees
  every byte exactly once.
- `tcp_mid_session_retry_buffer_bytes` sets the per-session ring-
  buffer cap. Default `262144` (256 KiB); with N concurrent sessions
  the worst case is N × 256 KiB. Set to `0` to disable retry
  entirely (the buffer is never allocated).
- `tcp_mid_session_retry_budget` caps the number of redial attempts
  per session. Default `1`. Each attempt costs one full buffer
  replay even on persistent failure. `0` disables retry entirely
  (same effect as setting the buffer cap to `0`).
- `tcp_mid_session_retry_overflow_policy` decides what happens when
  a single uplink chunk is larger than
  `tcp_mid_session_retry_buffer_bytes`. The chunk on its own cannot
  be replayed, so the session's retry-correctness contract is
  irrecoverably broken from this point. `"soft"` (default) fires the
  `outcome="buffer_overflow"` metric, sends the chunk through anyway,
  and continues — future retries on this session will surface
  `failed_replay`. `"hard"` drops the session immediately. Pick
  `"hard"` when retry-correctness for the whole deployment matters
  more than keeping one outlier session alive (e.g. interactive
  RPCs where a torn replay would corrupt state); pick `"soft"`
  (the default) for general-purpose web traffic where session
  liveness is the user-visible metric.
- `tcp_mid_session_retry_consume_timeout_secs` bounds how long the
  orchestrator waits for the server to emit the v1 Ack-Prefix
  control frame on a successful resume hit. The server's emit
  happens immediately on resume; the timeout exists to fail fast
  when the path is broken or the server is misbehaving. Default `5`.
- v1 sweet spot: HTTP request bodies, idempotent RPCs. NOT for
  SSH-style downlink-heavy sessions on its own — v1 does not
  replay the downlink direction. The v2 Symmetric Downlink Replay
  protocol (see below) closes that gap.
- Gated on `transport = "ss"` or `"vless"` (`retry_eligible` in
  `pinned_relay.rs`), on any carrier of those transports. These are the
  only two transports, so the gate passes for every uplink once the
  buffer and budget are non-zero.
- The redial dials the wire the manager currently considers
  active for this transport (`active_wire`), not unconditionally
  the primary. When an earlier primary failure has advanced
  `active_wire` to a fallback, the retry dials that fallback with
  the same Ack-Prefix / Symmetric Downlink Replay capability the
  primary path uses, instead of slamming the dead primary URL and
  inflating the parent uplink's runtime-failure streak.
- Outcomes are exposed on
  `outline_ws_uplink_mid_session_retries_total{outcome}` with
  `outcome ∈ {success, failed_redial, failed_replay,
  buffer_overflow, downlink_truncated}`. Wire format:
  [`bins/outline-server/docs/SESSION-RESUMPTION.md`](../../outline-server/docs/SESSION-RESUMPTION.md),
  section "Ack-Prefix Protocol (v1)".

### Symmetric Downlink Replay (v2)

- Optional opt-in extension on top of v1.x. Closes the
  byte-loss gap in the downstream direction (server→client)
  that v1 leaves open: bytes the server emitted to the WebSocket
  but the client never observed before the carrier TCP died are
  replayed on the next resume hit, in order, BEFORE any fresh
  upstream traffic flows. Required for SSH and other protocols
  that treat the byte stream as a single ordered log; an
  application-layer-retried protocol (HTTP request bodies,
  idempotent RPCs) can leave this off and rely on v1 only.
- Wire side: client advertises
  `X-Outline-Resume-Symmetric-Replay: 1` AND reports its current
  `client_acked_offset` via `X-Outline-Resume-Down-Acked: <decimal>`.
  Server emits a 14-byte `"ORDR"` control frame + replay payload
  (bytes `[client_acked_offset, total_sent_downlink)`) immediately
  after the v1 `"ORSM"` frame on the resume hit. Server gates v2
  on (a) v1 also being negotiated and (b) its
  `[session_resumption].downlink_buffer_bytes > 0` config knob
  (default `0` = disabled). Full spec: section "Symmetric Downlink
  Replay (v2)" of the same `SESSION-RESUMPTION.md`.
- `tcp_symmetric_replay_enabled` (default `true`) — operator
  switch. The capability is engaged at runtime only when (a)
  v1.x retry is enabled (`tcp_mid_session_retry_buffer_bytes > 0`
  AND `tcp_mid_session_retry_budget > 0`), (b) this knob is on,
  AND (c) the server echoes both v1 and v2 capabilities. Setting
  to `false` suppresses the v2 advertise without touching v1.x.
- `tcp_symmetric_replay_max_bytes` (default `1048576` = 1 MiB) —
  hard cap on the v2 `replay_len` the client will accept. Server
  replies above this drop the session per spec; protects against
  a hostile peer forcing unbounded buffering. A server with
  `downlink_buffer_bytes` below 1 MiB never trips it.
- Truncation policy: when the server signals
  `REPLAY_TRUNCATED` (its ring rolled past the client-reported
  offset, e.g. very long park or very small server buffer), the
  client respects `tcp_mid_session_retry_overflow_policy`:
  `"soft"` continues the session under an irrecoverable
  downstream gap and increments
  `outline_ws_uplink_mid_session_retries_total{outcome="downlink_truncated"}`;
  `"hard"` drops the session immediately. Use the same value as
  for the v1 buffer-overflow case to keep policy consistent.
- Same eligibility gate as v1.

### Ageing RTT measurements

An RTT measurement used to rank an uplink forever,
however old it was. That is a self-sustaining trap for any wire that is
not primary: a bad score keeps the balancer from sending the uplink
traffic, and traffic is what would produce a new measurement. On
2026-08-10 a node whose MTU had been fixed hours earlier was still
ranked on the 4.18 s sample taken while it was broken — its base
latency probed at 0.253 s the whole time, its carrier loss was not even
measured, and a separate client pinned to the very same carrier
measured 0.199 s. The only cure was deleting the uplink from the config
and re-applying it, because that is what creates empty slots.

#### What ages

Each wire's RTT EWMA carries the instant it last moved.
When selection ranks an uplink, a slot keeps weight
`0.5^(age / rtt_ewma_halflife_secs)` and the remainder goes to the next
link of the same chain the ranking already walks: the active wire's
slot, then primary's EWMA, then the last probe sample. Past four
half-lives a slot stops counting as measured at all.

#### What decay does not do

Decay never makes an uplink look better than
something actually measured about it: a stale slot fades toward another
*measurement*, never toward zero, and a slot with nothing behind it in
the chain keeps its full weight however old it is — dropping it would
remove the uplink from ranking, which claims much more than "this
number is old". A carrier that just failed is also still held down by
machinery that does not decay on this curve at all: the per-wire
liveness penalty (`health_weighted_selection`) and the carrier-descent
window's penalty surcharge. Fresh bad samples land at full weight
immediately, through the EWMA, exactly as before.

#### Refresh probe

Decay alone would decide by assumption rather
than by measurement, so once the active wire's slot is one half-life
old, the fallback-wire probe (previously run only when the primary
probe failed) runs on that uplink's cycle as well. That is at most one
extra handshake per multi-wire uplink per half-life; the rate follows
`rtt_ewma_halflife_secs`, not `probe.interval`, so tightening the probe
schedule does not multiply these. Uplinks with no fallbacks never pay
it — primary's slot is refreshed by the regular probe every cycle.

#### RTT age metrics

| series | meaning |
| ------ | ------- |
| `outline_ws_uplink_active_wire_rtt_ewma_seconds` | what was measured on the wire carrying traffic; absent once the slot has expired |
| `outline_ws_uplink_active_wire_rtt_age_seconds`  | how old that measurement is |
| `outline_ws_uplink_latency_inflated_seconds`     | what ranking actually uses, after loss inflation and age-weighting |

A gap between the first and the third has two causes, and the age is
what tells them apart: a large age means ranking has largely stopped
believing the slot, a small one means carrier loss is inflating a fresh
measurement. Setting `rtt_ewma_halflife_secs = 0` disables both the
decay and the refresh probe, restoring the pre-1.6 behaviour where the
first link with any value wins outright.

### Carrier loss in uplink selection

Selection ranks uplinks by RTT — and RTT alone is
blind to loss. On 2026-08-02 a gateway sat six and a half hours on an
uplink whose path was dropping packets while its RTT stayed a steady
0.21–0.32 s EWMA, the best score in the group, `health = 1` on every
probe cycle, and a runtime-failure counter that never moved once.
Nothing selection looked at saw the loss. This feature measures loss on
the carrier socket itself and lets it multiply the latency selection
ranks by. It ships off by default, because there is no
coefficient that fits every fleet; see "Choosing `loss_latency_penalty_k`"
below.

#### What is measured, and where

For the wire currently carrying
traffic (primary, or the active fallback), the manager samples the
carrier socket's OS-level loss counters on a fixed grid
(`loss_sample_interval_secs`, default `30s`): QUIC `PathStats`
(lost/sent packets) on an H3/QUIC carrier, `TCP_INFO`
(retransmits/segments-out) on a TCP carrier. This is deliberately
not the LAN leg to the local SOCKS5/TUN client, and not the
probe connection — a probe dials its own short-lived socket and never
carries user traffic. Sampling runs on its own timer, independent of
`probe.interval`: probe cycles are routinely skipped for an uplink
that is already carrying real traffic (`probe.skip_when_active`), but
differencing cumulative kernel counters into a ratio needs an even
sampling grid regardless of whether a probe happened to run.

#### Send direction only

QUIC's `lost_packets` and
TCP's `tcpi_total_retrans` both count packets *this endpoint sent* that
it had to declare lost or retransmit — never packets the peer failed to
deliver to us. A path that is lossy predominantly server→client
(downlink) — the 2026-08-02 incident was downlink video — registers on
this signal only indirectly, through the delayed or dropped ACKs that
inflate the client's own retransmission count, not as a direct downlink
measurement. Keep this in mind when calibrating `loss_latency_penalty_k`
or `loss_failover_ratio` against a downlink-shaped symptom: the number
you are tuning against is "how much this endpoint had to resend", not
"how much the other side lost".

The five knobs live under `[outline.load_balancing]` (or the
per-group equivalent — see the reference table above for the row with
each default):

- `loss_latency_penalty_k` (default `0.0`) — strength of the inflation.
- `loss_latency_inflation_max` (default `4.0`, valid range `[1.0,
  100.0]`) — ceiling on the multiplier.
- `loss_sample_interval_secs` (default `30`) — the sampling grid. `0` is a
  documented off switch: `spawn_loss_sampler_loop` never spawns the
  timer, so carriers still register probes but nothing ever
  differences them into a verdict — a way to ship the probe wiring
  without paying for the sampling loop, e.g. while staging the feature.
  Not entirely free, though: eviction of dead/idle probes happens only
  inside the sampling tick, so with the timer off each (uplink,
  transport, wire) can accumulate up to `MAX_PROBES_PER_WIRE` (64)
  duplicated descriptors before the registry's own newest-wins bound
  starts pushing the oldest out on the next dial. The growth is bounded
  by that cap.
- `loss_sample_min_packets` (default `50`) — minimum volume per window, counted in packets this side sent.
- `loss_ewma_alpha` (default `0.2`) — smoothing for the per-wire EWMA.

#### Default: measure without acting

`loss_latency_penalty_k = 0.0` yields a multiplier of exactly `1.0`
(`LossEwma::inflation`), so turning this feature on with its defaults
changes nothing about which uplink gets selected — it only starts
publishing `outline_ws_uplink_carrier_loss_ratio`. The ratio is sampled
and published unconditionally, regardless of `loss_latency_penalty_k`;
turning it into an actual failover signal is a deliberate second step
once you know what loss levels your own fleet sees (below).

#### `/control/apply` resets the loss signal

The new manager's
carrier-loss registry always starts empty — carriers already dialed
under the previous manager stay registered there, not here. Those
carriers contribute no loss signal until they are naturally redialed
(session end, wire flip, standby refill), so a ratio that looks freshly
reset right after an apply recovers within one dial cycle.

#### Loss metrics

Three gauges, all labelled `{group, transport,
uplink}`:

- `outline_ws_uplink_carrier_loss_ratio` — the smoothed loss ratio
  (EWMA, `loss_ewma_alpha`) for the wire currently carrying traffic.
- `outline_ws_uplink_carrier_loss_observed_packets` — packets that ratio
  is based on, cumulative since the wire's last reset (a fresh dial,
  or the wire losing its last registered carrier — see reason 4 below),
  not since process start. It tells you *how long this wire has been
  measured*, not *how confident the current ratio is*: the ratio is a
  fixed-memory EWMA over roughly the last ten qualifying windows
  (`loss_ewma_alpha = 0.2`), so a wire with a million packets observed
  over a week is scored on the same amount of recent history as one with
  a thousand observed in the last hour. Use this counter to tell "not
  enough traffic yet" apart from "measured" (reason 1 below), not to
  judge how much to trust the ratio's current value.
- `outline_ws_uplink_latency_inflated_seconds` — the latency selection
  actually ranks by once carrier loss is folded in
  (`base_latency × (1 + loss_latency_penalty_k × loss)`, clamped to
  `loss_latency_inflation_max`), next to the existing
  `outline_ws_uplink_rtt_ewma_seconds`. With the shipped default
  (`loss_latency_penalty_k = 0.0`) this equals the plain RTT EWMA; once
  `k` is set, comparing the two series is what shows the penalty
  actually being applied.

When both planes share a wire, `tcp` and `udp` are the same
measurement twice, not two independent ones. `CarrierLossRegistry::register`
(`crates/outline-uplink/src/loss.rs`) de-duplicates probes by
`(transport, wire, identity)` — `transport` is part of the key, not a
filter on what gets measured. On a carrier that is genuinely shared
across planes (the fleet's `xhttp_h3` wires: one QUIC connection serving
every session, TCP and UDP alike), the *same* `quinn::Connection` gets
registered once under `transport = "tcp"` and once under
`transport = "udp"`, and each registration reads that connection's whole
`PathStats`. Neither series is wrong on its own; the pair is one carrier
counted twice under two labels. Whether this applies to a given uplink
at a given moment depends on whether its TCP and UDP planes are on the
same *carrier* — which is not the same question as whether they are on
the same wire. A shared wire index is necessary for the duplication but
not sufficient: VLESS builds its UDP mux per destination, separate from
the TCP connections, so both planes can report `active_wire_index = 0`
and still be measuring two different QUIC connections. Measured on
`exit-c` while its planes both sat on wire 0: `tcp` read 19.58% loss over
49 142 packets while `udp` read 0.0038% over 144 167 — four orders of
magnitude apart, on the same wire index. The reliable tell is the values
themselves: duplication makes the two series identical packet-for-packet,
so equal numbers mean one carrier and diverging numbers mean two,
whatever the indices say.

Measured on the fleet, packets sampled per 2-minute interval on uplink
`exit-c` (`wire tcp`/`wire udp` are `active_wire_index` per plane):

```
wire tcp=0 udp=1 | pkts tcp=5133    udp=10504     different
wire tcp=0 udp=1 | pkts tcp=7506    udp=7390      different
wire tcp=3 udp=3 | pkts tcp=14455   udp=14455   ← identical
wire tcp=3 udp=3 | pkts tcp=10796   udp=10796   ← identical
wire tcp=3 udp=3 | pkts tcp=9920    udp=9920    ← identical
wire tcp=1 udp=2 | pkts tcp=50539   udp=16389     different
```

In that sample the correlation was exact — but read it as evidence of
what duplication looks like, not as a rule for detecting it: different
wire indices always mean two carriers, while equal indices only *may*
mean one (see the `exit-c` counter-example above). This is how the
duplication was first noticed — an operator watching a `tcp`-labelled
loss row rise in step with a user's QUIC video traffic, because the row
was, in fact, describing the QUIC connection carrying that video. The
registry, sampler and metrics are deliberately left as-is: an uplink
whose planes share a wire is a real, common configuration (it is the
fleet's default), and de-duplicating the pair would require attributing
loss to "the carrier" rather than "the plane", a bigger change than this
caveat justifies. Read a `tcp` row on a shared-wire uplink as describing
the carrier, including whatever `udp` traffic rides it — not as an
isolated TCP-only measurement.

The limit of this caveat: on different wires, the two planes are
fully independent measurements. Measured minutes later on the same
uplink, with `tcp` on wire 0 and `udp` on wire 3:

```
udp: 463 897 packets, loss 0.56%
tcp: 117 951 packets, loss 1.30%
```

That is a node streaming video over QUIC: the UDP plane correctly
carries about four times the TCP plane's volume, and the two loss
numbers are genuinely different because they come from two different
carriers. The rule for reading either the dashboard or `/metrics`
directly: compare the two planes' `outline_ws_uplink_active_wire_index`
before comparing their loss numbers. Equal wire index means "same
carrier, don't double-count it as two data points"; different wire
index means "trust both numbers independently."

#### Absent series: not measured, not "no loss"

There are
four distinct reasons a wire may have no `carrier_loss_ratio` series
at a given moment, and none of them is "this path is clean":

1. It has not sent `loss_sample_min_packets` (default `50`) packets
   within a sampling window yet. This gate is deliberate: on a
   near-idle carrier, one lost packet out of ten is not "10 % loss",
   it is rounding noise, and feeding it into the EWMA would make a
   quiet uplink look catastrophically lossy. Cross-check
   `outline_ws_uplink_carrier_loss_observed_packets` to tell "not
   enough traffic yet" apart from "measured and clean".
2. The wire is `xhttp_h1`. That carrier dials two independent plain
   sockets — a long-lived downlink GET and a serialised uplink-POST
   socket — instead of one shared connection, so there is no single
   carrier to attribute loss to. This carrier family never registers a
   loss probe, by construction.
3. The wire is VLESS-UDP. `VlessUdpSessionMux` dials a fresh carrier
   lazily, per destination, the first time it is needed — at the point
   where a loss probe would normally be registered, no carrier exists
   yet to register.
4. The wire's carriers all went away (retired locally, or a standby that
   stopped being dialed) and the registry noticed — either because the
   carrier genuinely closed, or because it went idle long enough to be
   evicted as stale even though it was still technically open. Either
   way, once a wire has zero registered carriers its verdict is reset
   to unmeasured. Without this, a ratio measured while the wire carried
   real traffic would otherwise survive indefinitely — a stale penalty
   on precisely the standby an operator would want to fail over *to*.

These are structural or lifecycle properties of a wire, not faults to
chase. Do not read "no series" on an `xhttp_h1` wire, a VLESS-UDP wire,
or one that just lost its last carrier as "no loss": no verdict is
published for it.

#### Choosing `loss_latency_penalty_k`

There is no principled default —
`0.0` is not "a small value", it is "off". Derive a value from your own
fleet's numbers instead of guessing:

1. Collect `outline_ws_uplink_carrier_loss_ratio` across the group's
   uplinks for a representative period — a week covers most diurnal and
   day-of-week variation. Compare the spread between your best and
   worst uplinks; the 2026-08-02 incident path ran 2–3 % loss on its bad
   stretch while a healthy uplink in the same group measured near zero.
2. `k` controls how much loss it takes before a lossy path's *inflated*
   latency crosses a clean candidate's *plain* latency:
   `inflated_latency = latency × (1 + k × loss)`, clamped to
   `loss_latency_inflation_max`.
3. Worked example: at `k = 20`, a path
   with a `210 ms` RTT and `2 %` measured loss scores
   `210 ms × (1 + 20 × 0.02) = 210 ms × 1.4 = 294 ms` — it still *beats*
   a clean `300 ms` candidate; `2 %` loss alone does not move it at this
   `k`. It takes `3 %` loss to cross over:
   `210 ms × (1 + 20 × 0.03) = 210 ms × 1.6 = 336 ms`, which *does* lose
   to the `300 ms` clean path. If `2 %` is already the loss level you
   consider bad enough to want a failover, `k = 20` is too low for that
   pair of uplinks — raise `k` until the crossover lands where your own
   numbers say it should.
4. Re-run this arithmetic against your own uplinks' actual RTTs and
   observed loss ratios before committing a value in `config.toml` — the
   spread that matters is the one in your metrics, not the one in this
   example.

`loss_latency_inflation_max` bounds the damage of one bad window.
The multiplier `(1 + k × loss)` is clamped to this ceiling (default
`4.0`, validated at load time to `[1.0, 100.0]`) before it is applied,
so a single catastrophic sampling window cannot send an uplink's
scoring latency to an absurd value. A lossy uplink is never removed
from candidacy by `loss_latency_penalty_k` — only ranked lower. It
may be the only live path in the group, and an outright exclusion
would pull it out of rotation entirely instead of letting it keep
carrying traffic at reduced preference.

Ranking lower is not the same as being left — that is
`loss_failover_ratio` / `loss_failover_secs`, below. In `mode =
"active_active"` a lower rank is enough: the balancer picks among
candidates on every selection, so a lossy uplink loses more of
those picks to its cleaner siblings. But the fleet's actual shape is
`mode = "active_passive"` with `auto_failback = false`: one uplink is
*pinned* active, and `strict_transport_candidates` keeps it the moment
probe calls it healthy — `score`, and therefore
`loss_latency_penalty_k` no matter how it is tuned, is never consulted
on that path (`crates/outline-uplink/src/manager/candidates.rs`, the
`strict_transport_candidates` function). This is exactly what happened
on 2026-08-02: a healthy-per-probe, unremarkable-RTT, but lossy active
uplink held the pinned slot for six and a half hours, and no value of
`k` would have moved it.

### Loss-driven failover for a pinned active uplink

`loss_failover_ratio` (default `0.0`, disabled) and `loss_failover_secs`
(default unset, disabled) are the mechanism that makes a pinned strict
active actually yield on loss — the counterpart to
`carrier_degraded_failover_secs` (which reacts to a silent carrier
downgrade, e.g. `ws_h3 → ws_h2`) for the loss signal instead. Both knobs
must be set for the check to run, and each disables it independently:
`loss_failover_ratio = 0.0` (the default) turns the check off outright, and
`loss_failover_secs` unset (or `0`) does the same regardless of the ratio.
This is the one part of the whole carrier-loss feature that moves
production traffic without an operator asking for it, so — like every
other knob in this section — it ships inert.

#### Requires loss sampling

`loss_sample_interval_secs = 0` — the
documented off switch for the loss-*sampling* timer itself (see above) —
spawns no sampling loop at all, so the "elevated since" episode is never
maintained and `loss_failover_ratio` / `loss_failover_secs` stay silently
inert regardless of their own values. If you set either knob, keep
`loss_sample_interval_secs` at its default (`30`) or another nonzero value.

#### Requires probing

The candidate stability bar below
(`probe.min_failures` consecutive successes) is counted purely from probe
outcomes. With probing disabled for a group (no `[probe.ws]` /
`[probe.http]` / `[probe.dns]` / `[probe.tcp]` / `[probe.tls]` configured),
`consecutive_successes` never leaves `0`, so no candidate can ever clear
the streak bar and the loss-driven failover can never fire — whatever
`loss_failover_ratio` / `loss_failover_secs` say. Inherited from
`carrier_degraded_failover_secs`, which has the same requirement for the
same reason.

#### Decision rule

On every carrier-loss sampling tick
(`loss_sample_interval_secs`), the manager reassesses the strict active
uplink's active-wire loss ratio against `loss_failover_ratio` and
maintains a continuous "elevated since" timestamp for it: a tick whose
ratio is strictly above the threshold starts (or extends) the episode; a
tick at or below it clears the episode. That ratio is the same
`loss_ewma_alpha`-smoothed value the rest of this feature scores by, not
the raw per-window ratio — so it does not instantly reflect a path that
just went clean. With the default `loss_ewma_alpha = 0.2`, decaying a
smoothed `0.9` back under a `0.05` threshold takes on the order of a
dozen-plus consecutive *qualifying* clean windows, not one; until the
smoothed ratio itself crosses back under the threshold, every tick still
reads "elevated" and the episode keeps aging even though the path has
already recovered. A tick is only reassessed on a *fresh* ratio — the
wire's last *qualifying* measurement (one that met `loss_sample_min_packets`)
must be within `3 × loss_sample_interval_secs` (`loss_max_staleness`). Without this, a wire that measured
high loss once and then only carries light traffic under the volume floor
(sparse keepalives, an overnight lull) would keep reading its last,
no-longer-current ratio as ongoing evidence indefinitely — the episode
would "age" on a measurement that stopped being observed, and the actual
duration of loss the operator configured would stop meaning what it says.
A stale or entirely absent ratio (e.g. `loss_sample_min_packets` has never
been reached) clears the episode the same as a smoothed-clean tick does.
Once the episode has run continuously for at least `loss_failover_secs`,
the active yields to a candidate that is:

- probe-healthy, of equal-or-higher weight (operator priority still stands
  — this is a failover, not a failback), and has `probe.min_failures`
  consecutive probe successes — the same stability bar the carrier-degraded
  check applies. This last clause is required: in
  `routing_scope = "global"`, a candidate can be "healthy" purely by
  bootstrap admission (an uplink with `[[outline.uplinks.fallbacks]]`
  configured that has never proven a single successful dial is still let
  into candidacy, so the active-wire dial loop can attempt the fallback —
  see "Sticky fallback + auto-failback (active-wire state machine)"
  below). Without the streak requirement, a dead
  standby in exactly that state — no probe verdict ever confirmed, no loss
  verdict either (unmeasured reads as clean) — would take the leg from a
  lossy-but-working primary, immediately fail the very next dispatch's
  health check, fail back to the lossy primary, and re-trigger on the
  following tick: a switch on every connection.
- itself at or below `loss_failover_ratio`, on a fresh reading — the
  same "last qualifying measurement within `3 × loss_sample_interval_secs`" test
  described above for the active, applied to the candidate's own ratio. A
  candidate with no loss verdict of its own counts as clean: absence
  means "not measured", never "no loss" and never "measured lossy" (see
  the four reasons a series can be absent, above) — refusing to switch to
  an unmeasured candidate would strand the gateway on the lossy path for
  no reason. A candidate that *does* have a verdict but it has gone
  stale — a warm-standby wire pinged too lightly to ever clear
  `loss_sample_min_packets` again — is not treated as clean just
  because the frozen number happens to read low: a reading nobody has
  reconfirmed is not proof the candidate is currently clean, only that it
  once was.

If no such candidate exists the active uplink stays — a lossy path
still carrying traffic beats none, and switching between two lossy
uplinks would be churn, not recovery. The switch is published as
`SwitchIntent::Failover` (see the `SwitchIntent` table above), so on a
cluster group live sessions migrate to the new active instead of being
reset, exactly like the carrier-degraded check. The log line and the
manual-switch reason both name the two uplinks and the observed loss
ratio, so the decision is legible on its own without cross-referencing
metrics.

#### One continuous episode

An uplink flapping
around the threshold — one tick over, one tick under, repeat — never
crosses `loss_failover_secs`: the very first clean tick resets the
episode to "not started", the same discipline
`carrier_degraded_failover_secs` applies to a descending carrier window.

#### Conflict with `auto_failback = true`

This check runs before
the weight-driven auto-failback block, so it can move the active to an
equal-weight, higher-index sibling — and `auto_failback`'s own filter
excludes neither a lossy nor a carrier-degraded candidate, so the very
next dispatch can fail straight back to it. The same gap already exists
for `carrier_degraded_failover_secs`; this knob only widens the exposure.
The fleet runs `auto_failback = false` (the default), where this does not
arise — the mismatch only matters if you turn both features on together.

#### Picking values

Follow "Choosing `loss_latency_penalty_k`" above to
find your fleet's actual loss spread first — `loss_failover_ratio` should
sit at or above the level of loss you have already decided is
unacceptable, not below it (a threshold set too low turns ordinary noise
into a failover trigger). `loss_failover_secs` should be long enough that
a single bad sampling window cannot fire it alone: use at least a few
multiples of `loss_sample_interval_secs`, mirroring the `3 ×
mode_downgrade_secs` default `carrier_degraded_failover_secs` uses for the
same reason.

#### Metrics before the switch

Two more series, alongside the ones
above:

- `outline_ws_uplink_loss_elevated_seconds{group, transport, uplink}` —
  how long the current episode has been running. Absent while no episode
  is running (feature off, ratio not currently above threshold, or the
  last qualifying measurement went stale). Compare against
  `loss_failover_secs` to see how close an uplink is to switching before
  it actually does.
- `outline_ws_uplink_loss_failovers_total{transport, group, from_uplink,
  to_uplink}` — counts each switch this check causes, distinct from
  `outline_ws_uplink_failovers_total` (data-plane / runtime failovers, not
  this strict-mode active-slot switch). `transport` is the transport
  whose loss episode actually gated the decision, not necessarily the
  transport of the dispatch that triggered the reassessment — under
  `routing_scope = "global"` the gate is always TCP, so a UDP dispatch
  that surfaces a TCP-loss-driven switch is counted under
  `transport="tcp"`, not `"udp"`.

### Latency-driven failover for a pinned active uplink

In `mode = "active_passive"` with `auto_failback = false`, an active uplink
whose path suffers high RTT / bufferbloat while probes still pass and packet
loss stays low would otherwise remain pinned until `reselect_at`. Three knobs
on `[outline.load_balancing]` / `[[uplink_group]]` enable continuous
latency-driven soft-failover (`SwitchIntent::Failover`):

- `latency_failover_delta_ms` (`u64`, default `0` / unset) — minimum absolute
  RTT gap (`active_rtt >= best_rtt + delta`) against the fastest healthy,
  probe-stable (`consecutive_successes >= probe.min_failures`),
  equal-or-higher-weight sibling. `0` disables the check.
- `latency_failover_ratio` (`f64`, default `1.0`, must be `>= 1.0`) — optional
  relative multiplier (`active_rtt >= best_rtt * ratio`) required alongside
  `latency_failover_delta_ms`. At `1.0` only the delta applies.
- `latency_failover_secs` (`u64`, default `0` / unset) — how long the gap must
  persist **continuously** before switching to the fastest eligible sibling.

Companion metrics:
- `outline_ws_uplink_latency_elevated_seconds{group, transport, uplink}` —
  duration of the active latency-failover episode (`0` when armed and quiet;
  absent when disabled).
- `outline_ws_uplink_latency_failovers_total{transport, group, from_uplink,
  to_uplink}` — switches triggered by `latency_failover_*`.

### Load-balancing config example

`[outline.load_balancing]` for the inline shape, and the same
fields lifted onto a group:

```toml
# Inline single-uplink shorthand
[outline.load_balancing]
mode = "active_active"
routing_scope = "per_flow"
sticky_ttl_secs = 300
hysteresis_ms = 50
failure_cooldown_secs = 10
warm_standby_tcp = 1
warm_standby_udp = 1
rtt_ewma_alpha = 0.3
rtt_ewma_halflife_secs = 300
failure_penalty_ms = 500
failure_penalty_max_ms = 30000
failure_penalty_halflife_secs = 60
mode_downgrade_secs = 60
runtime_failure_window_secs = 60
global_udp_strict_health = false
auto_failback = false

# Equivalent for multi-group shape — same field names directly on the group:
[[uplink_group]]
name = "main"
mode = "active_active"
routing_scope = "per_flow"
sticky_ttl_secs = 300
hysteresis_ms = 50
warm_standby_tcp = 1
# … etc.
```

## Per-group probe overrides

`[outline.probe]` is a template inherited by every `[[uplink_group]]`.
Individual groups can override probe parameters via `[uplink_group.probe]`,
which is bound to the most recently declared `[[uplink_group]]` table —
place the override block immediately after the group it should apply to and
before the next `[[uplink_group]]`.

Merge rules:

- Scalar fields (`interval_secs`, `timeout_secs`, `max_concurrent`,
  `max_dials`, `min_failures`, `attempts`) are merged field-by-field with
  the template — fields not set in the override fall back to
  `[outline.probe]`.
- Sub-tables (`ws` / `http` / `dns` / `tcp` / `tls`) are replaced
  wholesale. If a group sets `[uplink_group.probe.http]`, the template's
  `[outline.probe.http]` is dropped for that group — repeat every field
  you still want.
- Activation requires at least one of `ws` / `http` / `dns` / `tcp` /
  `tls` in the resulting (post-merge) probe config; otherwise the
  probe loop will not start for that group.
- Application-level sub-probes are mutually exclusive. Only one of
  `tls` / `http` / `tcp` runs per cycle to bound the per-cycle handshake
  count. Priority is `tls` → `http` → `tcp`: when `[outline.probe.tls]`
  is set, the `http` and `tcp` sub-tables are silently skipped each
  cycle. `ws` and `dns` always run alongside whichever of the three is
  active.

Example — the `backup` group probes less aggressively, swaps the HTTP
target, and reuses the template's WS / DNS sub-tables:

```toml
[outline.probe]
interval_secs  = 30
timeout_secs   = 10
max_concurrent = 4
max_dials      = 2

[outline.probe.ws]
enabled = true

[outline.probe.http]
url = "http://example.com/"

[outline.probe.dns]
server = "1.1.1.1"
port   = 53
name   = "example.com"


[[uplink_group]]
name = "main"
mode = "active_active"
# … inherits [outline.probe] verbatim …


[[uplink_group]]
name = "backup"
mode = "active_passive"
routing_scope = "global"

# Override applies to "backup" (the most recent [[uplink_group]] above):
[uplink_group.probe]
interval_secs = 60   # poll the fallback path less often
min_failures  = 2    # tolerate a single transient blip

# Replaces [outline.probe.http] entirely for this group:
[uplink_group.probe.http]
url = "http://backup-canary.example.net/"

# [uplink_group.probe.ws] / .dns are not overridden, so the group inherits
# the template's `ws` and `dns` sub-tables unchanged.
```

#### Disabling a probe type in a single group

- `ws`: set `[uplink_group.probe.ws] enabled = false` in the override —
  `WsProbeConfig` carries an explicit `enabled` flag.
- `http` / `dns` / `tcp` / `tls`: cannot be disabled per group. The merge
  uses `override.or(template)` (`merge_probe_section` in
  [groups.rs](../src/config/load/groups.rs)),
  so an omitted sub-table inherits the template's value, and there is no
  syntax for "explicit none". To run a group without one of these probes
  while another group keeps it, remove the sub-table from
  `[outline.probe]` and re-declare it only inside the groups that need
  it via `[uplink_group.probe.<kind>]`.

## TLS handshake-only data-path probe (`[outline.probe.tls]`)

The plain HTTP probe drives a `HEAD` request through the tunnel against
a configured `http://...` URL — it never exercises TLS, so an upstream
filter that silently drops `ServerHello` records for specific SNIs is
invisible to it. The user-flow `chunk0_timeout` failure mode (handshake
to the uplink server succeeds, ClientHello is forwarded to the upstream
target, no response bytes ever come back) therefore goes unnoticed:
`uplink_health` stays `1`, the streak that would flip it never reaches
`probe.min_failures`, and per-flow rescue keeps absorbing the symptom.

`[outline.probe.tls]` covers that case. It opens the same tunnel as the
HTTP probe and then drives a real `ClientHello → ServerHello /
Certificate → Finished → close_notify` handshake against a configured
`(SNI, port)` target. No HTTP exchange follows — the goal is to
reproduce the chunk-0 wait-for-server-bytes shape exactly, so the
probe fails on the same conditions user flows do and the runtime
escalation path (`probe-driven healthy=false → uplink dropped from
selection → global active slides off`) actually fires.

```toml
[outline.probe.tls]
# Each target is one of:
#   - full URL:           "https://www.youtube.com/"
#   - URL with port:      "https://www.youtube.com:8443/"
#   - bare host:port:     "www.youtube.com:443"
#   - bare host:          "www.instagram.com"     # → port 443
#   - bracketed IPv6:     "[::1]:8443"
# The URL form accepts only `https://` (TLS-handshake-only probe makes
# no sense over `http://`). Path/query/fragment are ignored — this probe
# never sends an HTTP request, only a TLS handshake.
# The probe rotates one entry per cycle so per-SNI filtering surfaces
# instead of being masked by one always-reachable target.
targets = [
  "https://www.youtube.com/",
  "www.instagram.com",
]
```

Choosing targets:

- Pick SNIs the deployment's user traffic actually hits, not stub
  origins like `example.com`. The probe is only useful when its target
  is sensitive to the same upstream filter the user flows are.
- Use two to four targets. The probe makes one fresh handshake per
  uplink per cycle and takes the next target from the list each cycle.
- Skip self-hosted SNIs (your own uplink server's WS host) — the WS
  sub-probe already covers that path.

Metrics emit `probe="tls"`. Split it out from `probe="http"` /
`probe="ws"` on the Grafana dashboard's "Probe Runs (success/error, by
sub-probe)" panel. In a TLS-DPI
episode the `probe="tls" result="error"` series should track the
user-flow `runtime_failure_signatures_total{signature="chunk0_timeout"}`
shape; if it stays flat while user flows pile up, the chosen targets
are not under the same filter and need rotating.

Mutually exclusive with `[outline.probe.http]` and `[outline.probe.tcp]`
inside one cycle (priority: `tls` → `http` → `tcp`). It is fine to
leave a `[outline.probe.http]` block in the template for groups that
do not declare `tls` — the cycle picks the highest-priority block that
is set.

## Downgrade window mechanics

Recorded in two layers:

1. Per-host caches (short TTL, one per axis).
   - `ws_mode_cache` — set when an h3/h2 WS handshake fails. Caps
     subsequent dials to the same host at the recorded ceiling
     (`WsH2` after a `WsH3` failure, `WsH1` after a `WsH2` failure).
   - `xhttp_mode_cache` — sibling cache for the XHTTP h-version
     chain. Set when an `xhttp_h3` or `xhttp_h2` dial fails; caps
     subsequent dials at `XhttpH2` / `XhttpH1` respectively.
     Independent from the WS cache so a `record_failure` on one
     chain cannot clobber the other's cap when several uplinks
     share a `(host, port)` but use different transports.
   - `xhttp_submode_cache` — orthogonal axis: tracks per-host
     stream-one failures. Set when a `?mode=stream-one` dial fails
     on `xhttp_h2` / `xhttp_h3`; clamps subsequent submode
     selections to `packet-up` for the TTL window. Independent from
     the h-version cache so a stream-one failure does not refresh
     the h-version cap and vice versa.

   All three caches are keyed by destination `host:port` (the
   dial URL, not the local interface), so they survive across
   uplinks pointing at the same upstream and across changes in the
   local route / `fwmark`. The shared `mode_downgrade_secs` knob
   governs the TTL for all three.

2. Per-uplink `mode_downgrade_until` + family-aware
   `mode_downgrade_capped_to`. Set by a runtime failure
   (`report_runtime_failure_for_wire`), a probe failure, or a dial that
   silently fell back (`note_silent_transport_fallback`), each attributed
   to the wire it happened on. `effective_tcp_mode` /
   `effective_udp_mode` return the cap (not the configured mode) while
   the window is open, so probes, standby refills and direct dials all
   stop hammering the broken advanced mode. Family-aware: `WsH3`
   collapses to `WsH2`, `XhttpH3` collapses to `XhttpH2`,
   `XhttpH2` to `XhttpH1`. Multi-step XHTTP downgrades
   (`XhttpH3 → XhttpH2 → XhttpH1`) converge over consecutive dials —
   each silent-fallback observation lowers the cap one rank inside the
   active window and never raises it. Cleared by a successful H3
   recovery probe (WS path) or by natural TTL expiry (XHTTP path —
   no recovery probe). The cap is published through the snapshot
   (`tcp_mode_capped_to` / `udp_mode_capped_to`), and the
   `tcp_mode_effective` / `udp_mode_effective` fields of
   `/control/topology` show the carrier the dispatcher will use.

When both layers report the same constraint, `effective_*_mode` is
authoritative for routing and the host cache governs the inline
`connect_transport` clamp.

## Session resumption mechanics

A Session ID is server-minted and owned by one session. On a resume
hit the server ignores the target in the new handshake — the parked
target is authoritative — and re-attaches whatever upstream is parked
under the presented ID. So an ID may only ever be presented back by the
session it was issued to.

TCP. Every dial advertises `X-Outline-Resume-Capable: 1`, so the
server mints an ID and returns it in `X-Outline-Session: <hex>`. The
client reads that ID off the carrier
(`TransportStream::issued_session_id()`) and stores it *on the session*:

- A fresh dial presents no `X-Outline-Resume`. It is a new session
  and has nothing to resume. (There is deliberately no per-uplink cache
  to read from: one shared slot per uplink meant a fresh dial of session
  B could present session A's parked ID and get spliced onto A's
  destination.)
- A redial of an existing session presents that session's own ID —
  the mid-session retry path (`redial_for_mid_session_retry`) and the
  cluster soft-switch migration. The redial hit mints a new ID, which
  replaces the old one on the session.
- Within one dial, the token (whatever it is — `None` on a fresh dial)
  is carried across an inline carrier fallback: `h3 → h2 → h1` on the WS
  path, `xhttp_h3 → xhttp_h2 → xhttp_h1` on the XHTTP path.

`outline_ws_resume_lookup_total{transport="tcp",result}` counts `hit` for
a redial that carried an ID and `miss` for a dial that had none.

UDP keys its ids `<resume-scope>#udp` (plus
`<resume-scope>#<target>` for VLESS-UDP), but the slot those keys name
belongs to one carrier's owner — one tunnelled TUN UDP flow, one
SOCKS5 UDP association (`UdpResumeStore::Private`). The process-wide
caches those keys used to live in are last-write-wins, which is sound
only where one carrier exists per scope. TUN dials one carrier per
*flow*, so under a shared slot a fresh flow presented the id the
previously-closed flow had parked, and a hit on that re-attaches
that flow's upstream — a cross-session splice, not a missed resume.
When `warm_standby_udp > 0`, SS-UDP bypasses the warm-standby pool whenever
the slot already holds a `SessionId` so `X-Outline-Resume` is sent during the
upgrade handshake; fresh flows with an empty slot still reuse a pooled carrier
and record its `X-Outline-Session`.
Configurations where UDP rides the TCP carrier (VLESS/WS, VLESS/XHTTP)
keep no UDP slot — UDP follows TCP's lifetime.

## UDP over HTTP/3 datagrams

`ws_h3` and `xhttp_h3` can carry client UDP in HTTP/3 DATAGRAM frames (RFC 9297) instead of inside the carrier stream. The datagram is bound to the request stream that anchors the session (the WebSocket CONNECT stream, the xhttp GET or the stream-one stream), so authentication, NAT, session resumption and the uplink lifetime stay exactly as they were. On the wire a datagram is the QUIC varint of `stream_id >> 2` followed by the payload; outside the encrypted QUIC it is indistinguishable from stream data, so the fingerprint is unchanged.

### Switches and negotiation

| Side | Key | Default |
| --- | --- | --- |
| Client | `[quic] udp_datagrams` | `true` |
| Server | `[server.h3] udp_datagrams` | `true` |

The client offers datagrams with the request header `x-outline-udp-datagram: 1`; the server agrees by echoing the header in its response. The client offers only when `[quic] udp_datagrams` is on, the carrier is `ws_h3` or `xhttp_h3`, the plan is UDP, and the dial's browser profile advertises `max_datagram_frame_size` (Chromium, Firefox, no profile). The Safari profile advertises none and never offers. The server agrees only when its switch is on, the client sent the header and the connection has a datagram size. Both sides send HTTP/3 SETTINGS `H3_DATAGRAM=1` (the server also `ENABLE_CONNECT_PROTOCOL=1`). With no agreement nothing on the wire changes.

### Sizes and fallback

The choice is made per packet: if the varint plus the payload fit the connection's current `max_datagram_size()`, the packet is a datagram; otherwise it goes over the stream. Right after connect the client's MTU is 1200 (before PMTUD), so most full-size packets use the stream until PMTUD raises the room. The server's maximum UDP payload size is 1452 (it was 1350) and its starting MTU is 1400 (`[server.h3] initial_mtu` overrides it; a node pinned to 1200 sends about 10% of packets at 1200). Measured: a browser's QUIC inside the tunnel is about 1250 bytes and, with SS2022 and the stream id, about 1312, which fits the downlink after PMTUD. Datagram send and receive buffers are 1 MiB on both sides; when quinn's send buffer is full it drops the oldest datagram, so `datagrams_total{up}` counts packets handed to quinn. On a padded path the datagram carries padding cut to the room left in it (drawn from the scheme's range clipped to that room, possibly below `min_bytes`), so a packet that fits unpadded is not pushed to the stream by padding; the stream keeps full-range padding.

### Per protocol

- Shadowsocks / SS2022: one datagram carries one UDP packet in the same encrypted form as a WebSocket binary frame.
- VLESS: plain UDP command only; mux and XUDP stay on the stream. The first packet (the VLESS header) always goes over the stream and the client sends datagrams only after the response header. The server sends downlink datagrams only after the first uplink datagram, so a datagram never overtakes the header. One `len||payload` record per datagram.
- xhttp: datagrams bind to the GET (`packet-up`) or the stream-one stream and carry the bare packet without an xhttp record. A re-attached GET recounts the agreement; on VLESS the downlink waits on the stream until the next uplink datagram.
- Cover traffic (padding): while datagrams flow the server holds cover frames; cover never travels as a datagram.

An unknown stream id, a malformed varint or an overflowing per-stream receive queue (`queue_full` for a burst, `queue_stalled` when its consumer had not read for 50 ms) drops the datagram and bumps `datagram_dropped_total{reason}`; the connection is not closed. Datagrams that quinn evicts from its own send buffer are not counted: `datagrams_total{up}` counts datagrams handed to quinn.

### Datagram metrics

Client: `outline_ws_udp_h3_datagrams_total{direction,transport,proto}`, `outline_ws_udp_h3_datagram_fallback_total{direction,transport,proto,reason}` (`up`: `unarmed`, `too_large`, `send_failed`; `down`: `stream`), `outline_ws_udp_h3_datagram_dropped_total{reason}` (`unknown_stream`, `closed_stream`, `malformed`, `queue_full`, `queue_stalled`, `early`) and `outline_ws_udp_h3_datagram_sessions_total{transport,state}` (`negotiated` / `declined`; counts anchor streams, including standby-pool refills and probe dials). Server: `outline_ss_udp_h3_datagrams_total{direction,transport,proto}`, `outline_ss_udp_h3_datagram_fallback_total{direction,transport,proto,reason}`, `outline_ss_udp_h3_datagram_dropped_total{reason}` and `outline_ss_udp_h3_datagram_sessions_total{transport,state}`. A healthy rollout shows `datagrams_total` growing on both sides and `sessions_total{state="negotiated"}` dominating `declined`. Both Grafana dashboards have a "UDP over HTTP/3 datagrams" row.

### Rollout and rollback

Deploy servers before clients so datagrams can engage; either order is safe because no agreement means the stream, as before. Both switches are read once at startup, so a change takes effect after a service restart. Roll back by setting `udp_datagrams = false` on the side that misbehaves and restarting that service (no rebuild needed).

## Browser fingerprint diversification

WS / XHTTP dials can mix in browser-style identification headers
(`User-Agent`, `Accept-*`, Sec-CH-UA family, Sec-Fetch-*) so a passive
DPI rule keying on "WS upgrade missing User-Agent" stops separating
this client from real browser traffic. The catalog ships six profiles:
Chrome 159 (macOS, Linux, Android), Firefox 162 (macOS, Linux),
Safari 27 (macOS). There is no Windows client, so there is no Windows
pool.

The profile is picked only from the pool of the OS the client really
runs on, because the TCP SYN (TTL, option layout) is visible to a DPI
next to the ClientHello and a Safari hello from a Linux stack is an
incompatible pair: macOS — Chrome, Firefox, Safari; Linux — Chrome,
Firefox; Android — Chrome; any other OS uses the Linux pool. The strategies below work within that pool. The TLS
family does not vary by OS: Chrome on Android sends the desktop Chromium
ClientHello, confirmed by measurement on 2026-10-30 (Chrome Android
156.0.8078.73 on Android 17 matches desktop Chrome 156 byte for byte,
trust anchors included). Chrome 157 (2026-11-04), Firefox 160 (2026-11-17),
and Chrome 159 / Firefox 162 (the drift monitor's run of 2026-12-15; Firefox 162 also dropped `Priority: u=4` on `fetch()` requests)
changed only `User-Agent` and `sec-ch-ua` against 156/159.
0-RTT is not aligned with the browsers.

The headers follow the request the carrier really makes, as Chrome 156,
Firefox 159 (measured 2026-10-30) and Safari 27.0.1 (2026-10-31) send it
(same-origin requests), separately for HTTP/1.1, HTTP/2 and HTTP/3: xhttp's
downlink GET is a `fetch()` GET, its uplink POST a `fetch()` POST, and the
`ws_*` carriers open a WebSocket. So a Chrome WebSocket carries
`Pragma`/`Cache-Control: no-cache`, `Origin` and `Sec-WebSocket-Extensions`
but no client hints, `Sec-Fetch-*` or `Accept`; a fetch carries `Accept: */*`,
`Referer`, `Priority` (and `Origin` on a POST); Firefox adds `te: trailers` on
h2 and sends `Sec-Fetch-Dest: empty` for a WebSocket. Safari has its own table
per request kind (its GET and POST differ in order), `Priority: u=3, i`,
`Accept-Encoding` with `zstd`, and opens a WebSocket over h2 as an extended
CONNECT. On HTTP/3 Chromium sends exactly its h2 headers; Firefox's fetch is
its h2 set without `te: trailers` and with `alt-used: <authority>`. Two
assumptions remain: Safari's h3 is not measured and uses its h2 tables, and
`alt-used` was measured on a non-default port (on 443 the authority is written
without the port). HTTP/1.1 header names go out in the browser's case on every
carrier (`ws_h1` writes the request itself, `xhttp_h1` through a vendored
hyper, see `PATCHES.md`). xhttp's POST body is binary, so there is no
`Content-Type`, as in all three browsers (measured). With `random` or per-wire
overrides, warm/idle H3 carriers are counted per (server, family), so there
can be up to one warm set per family per server. The carrier's own
`X-Outline-*` headers follow the browser ones. Without a profile no browser
header is sent at all.

Two stable strategies are offered. `process_stable` (recommended)
picks one identity at process start and uses
it for every dial regardless of which uplink fires — matching how a
real user with a single browser appears to an on-path observer:
one source IP, one User-Agent. The pick is seeded from the OS-level
hostname (`gethostname(2)` on Unix, `%COMPUTERNAME%` from the
process environment on Windows), so identity stays stable across
restarts on the same machine. In containers / sandboxes started
without an explicit hostname (`docker run --hostname=""`,
`unshare --uts /bin/sh -c …` and friends), the syscall returns no
useful value and the seed falls back to a fresh `rand` pick at
process start — still stable for the duration of the process,
rotates on restart. Operators who want a deterministic identity in
a container should pass `--hostname` (Docker), `Hostname=` (systemd)
or the equivalent runtime knob; reading the shell variable
`$HOSTNAME` will *not* work because daemons don't inherit it.

`per_host_stable` is the legacy peer-split: profile is hashed from
`(host, port)`, so each peer sees one consistent identity but
different peers see different identities from the same source
IP. Use it only when peers are fully decoupled across observers
(different ASes, different jurisdictions, no global DPI on the
client's path). For most deployments this leaks "automated
multi-pseudo-client" because a global observer correlates: the
same source IP shouldn't produce four browser identities in 30
seconds against four different hosts. Prefer `process_stable`
unless you have a specific reason.

The default is `process_stable`: a config that does not set the key gets one
browser identity for the whole process. Set the top-level `fingerprint_profile`
key in `config.toml` to choose another strategy or to turn the headers off:

```toml
# top-level — sibling of [socks5], [metrics], [outline], [[uplink_group]]
fingerprint_profile = "stable"   # alias for `process_stable` — recommended
```

Accepted values:

- `"off"` / `"none"` / `"disabled"` — no browser headers beyond
  `X-Outline-Resume-*`. TLS dials still send the Chromium ClientHello, so the
  request behind it has no `User-Agent`; whatever terminates TLS (a CDN, a
  reverse proxy) sees a browser handshake followed by a request no browser
  sends.
- `"stable"` / `"process"` / `"process_stable"` / `"process-stable"` / omitted —
  default. One identity for the entire process.
- `"per_host_stable"` / `"per-host-stable"` / `"per-host"` — legacy
  per-peer split; see caveat above.
- `"random"` — fresh profile on every dial: for testing, or
  when a stable per-peer identity is undesirable.

The bare `stable` shorthand previously aliased to `per_host_stable`;
it now resolves to `process_stable`. To keep the per-peer split, spell
`per_host_stable` in full.

The same value can be set on the command line or via environment,
which overrides the top-level TOML key (per-uplink overrides
still win on top of either source — same precedence as
`--listen` / `--metrics-listen` over their TOML keys):

```sh
outline-client --fingerprint-profile stable
# or:
OUTLINE_FINGERPRINT_PROFILE=random outline-client
```

Accepts the same alias set as the TOML key, so a deployed config can be
tested with a profile without editing the file.

For embedded callers (tests, custom binaries) the strategy can also be
wired directly via the Rust API; the bootstrap binary picks the
config value at startup:

```rust
use outline_transport::{
    init_fingerprint_profile_strategy, FingerprintProfileStrategy,
};

init_fingerprint_profile_strategy(FingerprintProfileStrategy::ProcessStable);
```

### Weighted pick and pinning

The profile is drawn from the pool of the OS the client runs on with
per-browser weights chosen by the operator as an approximation of browser
shares, set in the `PROFILES` table: Linux — Chrome 70,
Firefox 30; macOS — Chrome 60, Safari 30, Firefox 10; Android — Chrome.
The seed (hostname for `process_stable`, `host:port` for `per_host_stable`)
goes through FNV-1a + splitmix64, so the choice does not change across Rust
toolchain upgrades.

Weights describe the odds of one node, not the split of a small fleet: four
Linux nodes all land on Chrome with probability ≈ 0.24. To fix a node's
identity, pin the browser:

```toml
fingerprint_profile = "stable"   # alias of process_stable
fingerprint_profile_pin = "chrome"   # chrome | firefox | safari
```

The value is a browser without a version: the client uses that browser's
current profile from its OS pool (on Linux today `chrome-159-linux`), so a
profile refresh in a new release does not touch the config. Versioned names
(`chrome-159-linux`) are rejected. The pin applies wherever the effective
strategy is `process_stable`; other strategies ignore it. A browser missing
from the OS pool (`safari` on Linux, `firefox` on Android) or an unknown value
fails the config load. Older binaries reject the key
(`deny_unknown_fields`): deploy the binary first, then add the key. The key
is read at startup; a change takes effect after the client restarts.

### Fingerprint logs and metrics

`tracing::info!` logs each `(host, port, profile)` triple the first
time it is observed in the process; use it to check that the
strategy engaged after a config change.

Prometheus exposes `outline_ws_uplink_fingerprint_profile_strategy_info`
with labels `group`, `uplink`, and `strategy` (one of `none`,
`per_host_stable`, `process_stable`, `random`). The gauge is `1` on the active strategy
and `0` on the others, published unconditionally — an absent series
points at a snapshot-pipeline bug, not at the feature being off.
The series reflects the effective strategy: per-uplink override
when set, otherwise the process-wide default. The same string is
available in `GET /control/topology` as the
`fingerprint_profile_strategy` field on each uplink entry; the field
is omitted from the JSON when the strategy resolves to `none`.

The bundled Grafana dashboard has a stat panel "Fingerprint
Strategy" in the top-status row next to `Selection Mode`,
`Routing Scope` and `Active Uplink`. Each cell shows how many uplinks
in the selected `group` filter sit on each strategy.

The `outline-ui` dashboard shows the active profile as a chip: one chip
in the group header when every uplink of the group has the same identity
(`process_stable`, `random`), one per row under `per_host_stable`.
Uplinks on `none` get no chip.

The active profile is computed in the snapshot builder by running
`select_with_strategy(primary_dial_url, effective_strategy)` —
`tcp_dial_url()` first, falling back to `udp_dial_url()` for
UDP-only uplinks, and skipped entirely for any uplink with no
dial URL (no URL → no profile). Surfaced as
`UplinkSnapshot::fingerprint_profile_name` and forwarded through
the topology JSON as `fingerprint_profile_name` (omitted when
absent).

### Per-uplink override

Each `[[outline.uplinks]]` entry can override the top-level value with
its own `fingerprint_profile` key. Use it when one uplink must keep a
byte-identical xray-style wire shape while siblings on the same host
opt into per-host-stable identities:

```toml
fingerprint_profile = "stable"  # default for all uplinks below

[[outline.uplinks]]
name = "cdn-fronted"
group = "main"
tcp_ws_url = "wss://cdn.example.com/secret/tcp"
# inherits "stable" from the top-level

[[outline.uplinks]]
name = "xray-shaped"
group = "main"
tcp_ws_url = "wss://xray.example.com/secret/tcp"
fingerprint_profile = "off"      # explicit opt-out for byte-identity
```

The override propagates through a per-dial task-local scope inside
`outline-uplink::dial::dial_in_uplink_scope`, so probes, warm-standby
refills, and live dispatches all use the same value for a given
uplink. The scope drops when the dial future returns; spawned
post-handshake tasks (drivers, body-drain loops) inherit nothing,
because the only `select` call is at the dial entry point.

This module only picks the profile and adds headers. The lower layers
follow the picked profile's browser family in other modules:

- TLS ClientHello: `tcp_tls_profile` (TCP carriers, the certificate
  check, the HTTPS probe) and `quic::tls_profile` (H3), through the
  vendored rustls `client_hello_shape` patch (see
  [`PATCHES.md`](../../../PATCHES.md)).
- HTTP/2 SETTINGS, windows and header order: `h2_profile`, as far as
  `hyper` / `h2` allow — pseudo-header order, the priority flag,
  Firefox's first stream id, Safari's SETTINGS order and id 9 and the
  always-sent `MAX_HEADER_LIST_SIZE` stay hyper's.
- QUIC transport parameters: `crate::quic`, through the vendored
  `quinn-proto` patches.

Not aligned with the browsers: resumed / 0-RTT hellos. The ALPN list
follows the carrier (`h2, http/1.1` or `http/1.1`), not the profile, so
the Firefox profile on an `http/1.1`-only carrier differs from Firefox,
which offers `h2, http/1.1` for WebSocket too.

## Egress without UDP GSO (`disable_udp_gso`)

QUIC carriers (`ws_h3`, `xhttp_h3`) let quinn batch outgoing datagrams into
one `sendmsg` with `UDP_SEGMENT` (GSO) whenever the host supports it. The
kernel accepts such a send only if the egress device does the UDP checksum
in hardware; otherwise it fails the whole batch with `EIO`. quinn then turns
GSO off for that socket, but the batch is already lost, and every dial binds
a fresh socket — so each new QUIC connection drops its first handshake flight
and comes up only after a PTO (about a second).

The usual trigger is a second ISP reached through `fwmark` policy routing
onto a VLAN sub-interface whose NIC driver gives VLANs no TX checksum offload
(`ethtool -k <vlan>` shows `tx-checksumming: off` with the sub-features
`[fixed]`, while the parent NIC has it on). Symptoms: `quinn_udp: sendmsg
error ... Input/output error ... segment_size: Some(..)` in the log, only for
the marked uplinks, and an RTT about a second higher on them.

Opt such an uplink out:

```toml
[[outline.uplinks]]
name            = "exit-a-bee"
group           = "main"
fwmark          = 18      # policy route onto the second ISP
disable_udp_gso = true    # its VLAN rejects segmented sends
link            = "vless://…"

  [[outline.uplinks.fallbacks]]
  link = "vless://…"      # inherits fwmark and disable_udp_gso
```

- Default `false`: GSO stays on wherever the egress handles it.
- Allowed on `[[outline.uplinks]]` and `[[outline.uplinks.fallbacks]]`;
  fallbacks inherit the parent's value unless they set their own, like
  `fwmark`.
- Only QUIC sockets change. TCP carriers (`*_h1` / `*_h2`) ignore it, and h2
  connections are still shared between uplinks that differ only in this key.
  Receive-side GRO is untouched.
- QUIC carriers opened with and without GSO never share a pooled connection.
- Like the rest of `[[outline.uplinks]]`, it takes effect on
  `POST /control/apply` or a restart; `/control/uplinks` accepts it too.

## Per-uplink fallback transports

A single `[[outline.uplinks]]` entry can carry an ordered list of
fallback transports that the dial loop tries when the primary
transport on this uplink fails to dial. The typical case is a
VLESS endpoint that gets blocked at the network path: instead of
demoting the whole uplink and failing over to a different one in the
group, the loop falls through to a WS or VLESS wire on the
same uplink, keeping the operator's identity / weight / group
attribution unchanged.

```toml
[[outline.uplinks]]
name        = "edge-1"
group       = "main"
weight      = 1.0
transport   = "vless"
vless_xhttp_url = "https://cdn.example.com/SECRET/xhttp"
vless_id        = "00000000-0000-0000-0000-000000000000"
vless_mode      = "xhttp_h3"
method          = "2022-blake3-aes-256-gcm"
password        = "BASE64=="

  [[outline.uplinks.fallbacks]]
  transport   = "ss"
  tcp_ws_url  = "wss://ws.example.com/tcp"
  udp_ws_url  = "wss://ws.example.com/udp"
  tcp_mode    = "ws_h2"
  udp_mode    = "ws_h1"
  # method / password / fwmark / disable_udp_gso / ipv6_first / ipv4_only / fingerprint_profile
  # are inherited from the parent uplink unless overridden here.

  [[outline.uplinks.fallbacks]]
  transport       = "vless"
  vless_ws_url    = "wss://vless.example.com/SECRET/vless"
  vless_mode      = "ws_h2"
  vless_id        = "11111111-2222-3333-4444-555555555555"
```

### Fields

Every fallback entry carries its own wire-shape fields, mirroring the
top-level `[[outline.uplinks]]` schema minus the identity attributes
that belong to the parent (`name`, `weight`, `group`):

| Field | Required for | Notes |
|---|---|---|
| `transport` | unless `link` is set | `ss` / `vless` / `owf` (`ss` also accepts the deprecated `ws` / `websocket` aliases). Omit it next to a `link` — the URI scheme supplies it; a value that disagrees with the scheme is rejected at load. No uniqueness restriction — same-transport-as-parent and duplicate-transport entries are explicitly allowed. The most common cross-family shape is a VLESS primary on `xhttp_h*` with a VLESS fallback on `ws_h*` (same `transport = "vless"`, different carrier family, different dial URL), or an `owf://` primary with a `vless://` fallback during Phase 4 rollout; two VLESS fallbacks at distinct hosts also work. The dial loop and per-wire mode tracking treat each fallback as its own wire regardless of `transport`. |
| `link` | — | Share-link URI for this wire (`owf://…`, `vless://…`, or `ss://…`), the same format "Share-link URI (`owf://`)", section 5, and "Share-link URI (`ss://`)" describe. Expands into the wire fields of its transport plus the credentials it carries, so a link-configured fallback needs no other field. Mutually exclusive with the explicit wire fields (`tcp_*`, `udp_*`, `vless_*`, `ss_*`, `owf_*`, `vless_id`; `method` / `password` conflict with an `ss://` link only). `#NAME` is ignored — identity belongs to the parent uplink. There is no single-URL form for the split `tcp_*` / `udp_*` SS layout; use the long form for it. |
| `tcp_ws_url`, `udp_ws_url`, `tcp_mode`, `udp_mode` | `transport = "ss"` | `tcp_ws_url` mandatory; `udp_ws_url` optional (UDP fallback opt-in). |
| `vless_ws_url`, `vless_xhttp_url`, `vless_mode`, `vless_id` | `transport = "vless"` | URL field must match the chosen `vless_mode` (xhttp\_\* → `vless_xhttp_url`; ws\_\* → `vless_ws_url`). `vless_id` is per-wire-credential and not inherited from the parent — different VLESS endpoints use different uuids by definition. |
| `method`, `password` | inherited | Default to the parent uplink's value. Override here to dial a fallback that uses a different shared secret. A wire configured by an `ss://` `link` takes them from the URI instead, and never falls back to the parent's. |
| `fwmark`, `disable_udp_gso`, `ipv6_first`, `ipv4_only`, `fingerprint_profile` | inherited | Same: default to the parent's, override per-fallback if needed. When `ipv4_only = true`, IPv6 addresses are filtered out and `ipv6_first` is ignored. Inheritance is unaffected by `link` — these are dial properties, not wire shape. |

An uplink whose wires are all share links — the shape a subscription-driven
config takes:

```toml
[[outline.uplinks]]
name   = "edge-links"
group  = "main"
weight = 1.0
link   = "vless://00000000-0000-0000-0000-000000000000@cdn.example.com:443?type=xhttp&security=tls&alpn=h3&mode=stream-one&path=%2FSECRET%2Fxhttp"

  [[outline.uplinks.fallbacks]]
  link = "vless://00000000-0000-0000-0000-000000000000@cdn.example.com:443?type=ws&security=tls&alpn=h3&path=%2FSECRET%2Fws"

  [[outline.uplinks.fallbacks]]
  link = "ss://BASE64URL@cdn.example.com:443?type=ws&security=tls&alpn=h3&path=%2FSECRET%2Fss"
```

Credentials ride inside each URI, so the parent's `method` / `password` are not
consulted for these wires — an `ss://` fallback under a VLESS parent needs no
explicit secret. Everything that is *not* wire shape still comes from the
parent: `fwmark`, `disable_udp_gso`, `ipv6_first`, `ipv4_only` and `fingerprint_profile` are inherited exactly
as they are for a hand-written fallback.

### Wire chain behaviour

#### Which ingress walks the wire chain

Everything below this point — the dial loop, the sticky-fallback state
machine, `shuffle_wires`, the per-wire RTT/carrier-loss tracking — describes
one mechanism (`dial_over_wires`) shared by both ingresses. That sharing is
recent. Until `[load_balancing] tun_wire_dial` existed, this chain was
reachable only from the SOCKS ingress: a TUN flow always dialed the uplink's
primary carrier (wire 0), full stop. A broken primary therefore cost the
*whole uplink* on TUN — the state machine below existed and kept moving
`active_wire`, but nothing on the TUN plane read it before dialing, so with
three fallbacks and `shuffle_wires = true` every TUN dial still went to
wire 0.

With `tun_wire_dial = true` the TUN ingress calls the same `dial_over_wires`
loop the SOCKS ingress always has, on both the TCP and UDP planes: a fresh
TUN dial walks the configured fallback chain, the warm-standby pool is
prewarmed on the uplink's current active wire, and a live TCP flow whose
carrier dies migrates onto that active wire instead of redialing wire 0.
UDP migration of a live flow only carries state across wires of the *same*
proxy protocol (SS↔SS, VLESS↔VLESS) — the server's SS-UDP datagram park and
VLESS-UDP mux park are separate mechanisms with no handoff between them, so a
wire-level protocol change mid-flow starts a fresh UDP session rather than
resuming the old one.

The flag is per group (`[[uplink_group]] tun_wire_dial = true`, or
`[outline.load_balancing]` in the inline single-uplink shape) and defaults
to `false`; roll it out one node at a time. With the flag off every TUN dial
asks for wire 0 and never touches the wire state machine, as before
`tun_wire_dial` existed.

#### Per-session dial loop

- For each new session the dial loop iterates wires in
  `wire_dial_order` — starting at the active wire (initially `0` =
  primary; advanced by the sticky-fallback state machine described
  below) and wrapping through the rest of the chain so primary is
  still tried as a last resort even when active is pinned to a
  fallback. The first wire that successfully dials carries the session.
- A successful dial is invisible to the load-balancer beyond an
  `outline_ws_uplink_selected_total` metric tick. The parent's
  `report_runtime_failure` counter is only bumped when every wire on
  this uplink (primary + all fallbacks) has failed in the same
  session — so transient single-wire outages no longer demote the
  whole uplink as long as another wire works.
- Runtime failures attributed to a specific wire (chunk-0 failures
  carrying the failed wire's index, mid-session resets carrying the
  current relay wire's index) are gated on the same active-wire match
  the dial loop uses: a failure pinned to a wire that the manager has
  already moved away from is treated as session-local fallback churn,
  recorded only as a suppressed metric
  (`outline_ws_uplink_runtime_failures_suppressed_total`), and
  does not stack onto the parent uplink's penalty / cooldown /
  consecutive-runtime-failures streak. Single-wire uplinks (no
  fallbacks declared) behave exactly as before — no "non-active wire"
  to suppress against.

#### Sticky fallback + auto-failback (active-wire state machine)

- After `probe.min_failures` consecutive dial failures of the wire
  that new sessions currently start with (`active_wire`), the dial
  loop advances `active_wire` to the next wire in the chain and pins
  it for `LoadBalancingConfig::mode_downgrade_duration` (one knob,
  two uses — per-wire mode downgrades and per-uplink active-wire
  pinning). Subsequent new sessions start at the sticky wire; the
  primary is still in the dial chain at the end so a recovered
  primary can still serve traffic if every other wire fails.
- When the pin expires `active_wire` snaps back to `0` (primary) so
  the next session retries the operator's first-choice wire. If
  primary is still broken the failure streak rebuilds and we end up
  pinned to the same fallback again — the timer is the rate-limit on
  retry, not a one-shot.
- Early failback via probe recovery. The primary probe drives an
  immediate snap-back to primary as soon
  as it accumulates `probe.min_failures` consecutive successes — the
  pin timer is not a hard wait. So a primary that recovers within a
  few probe cycles (typically 2 × `probe.interval_secs`) returns
  traffic to itself well before the 60-second pin would expire on its
  own. The same `min_failures` knob is the failure threshold and the
  success-stability threshold (one mental model: N consecutive probe
  outcomes flip the active wire in either direction).
- State is per-transport: TCP and UDP advance independently
  (`PerTransportStatus::active_wire` is split per transport).
  `outline_ws_uplink_active_wire_index{transport}` exposes the
  current wire to dashboards.

#### Random forward-only rotation (`shuffle_wires = true`)

Per-uplink toggle (default `false`) that replaces the operator-ordered,
wrap-forever chain with a randomised, forward-only round:

```toml
[[outline.uplinks]]
name        = "edge-shuffled"
group       = "main"
transport   = "vless"
vless_xhttp_url = "https://cdn-a.example.com/SECRET/xhttp"
vless_id        = "00000000-0000-0000-0000-000000000000"
vless_mode      = "xhttp_h3"
shuffle_wires   = true

  [[outline.uplinks.fallbacks]]
  transport       = "vless"
  vless_xhttp_url = "https://cdn-b.example.com/SECRET/xhttp"
  vless_id        = "11111111-1111-1111-1111-111111111111"
  vless_mode      = "xhttp_h3"

  [[outline.uplinks.fallbacks]]
  transport       = "vless"
  vless_xhttp_url = "https://cdn-c.example.com/SECRET/xhttp"
  vless_id        = "22222222-2222-2222-2222-222222222222"
  vless_mode      = "xhttp_h3"
```

Semantics:

- At config load: the wire chain `[primary, fallbacks[0], …]` is
  reshuffled once with `rand::thread_rng()`. Each process restart
  picks a different ordering — the operator-configured primary may
  land at any position. The shuffle preserves the wire-set exactly
  (no wires dropped, duplicated, or corrupted) and parent-level
  identity (`name`, `weight`, `group`, `fingerprint_profile`) stays
  with the uplink regardless of which wire ended up at slot 0.
- Collision-free per group: when several uplinks in the same
  `group` opt into `shuffle_wires`, the loader assigns each of
  them a wire permutation that does NOT match any other already
  used in the group. With three 3-wire uplinks, naive independent
  `rand::thread_rng()` shuffles would land two of them on the same
  permutation ≈ 44% of the time at process start — purely
  statistical noise, but it defeats the operator's intent of
  spreading dials across distinct wire orders. The
  `shuffle_wire_chains_per_group` pass in `load_uplinks` re-rolls
  the permutation up to 32 times when a collision is detected,
  honouring the natural ceiling `N ≤ total_wires!` (you can't have
  more distinct permutations than there are physically). Groups
  are isolated — two uplinks in different groups may still
  coincidentally share a permutation, since the dedup is intended
  to spread *within* a group, not across the whole config.
- At runtime, all three failure sources drive forward-only wire
  rotation through the same `record_wire_outcome` state machine:

  - dial failures (a fresh session can't connect on the active
    wire) — handled by the same dial-loop path as the legacy chain;
  - probe failures (`process_probe_err` /
    `run_fallback_wire_probe`) — advance `active_wire` on the
    probe-driven path and bump the round counter;
  - runtime failures (`report_runtime_failure*` — e.g.
    `ws upstream read idle for 300s on datagram channel`, mid-session
    transport resets, chunk-0 timeouts) — feed the per-wire streak
    so an established session repeatedly failing on the active wire
    advances rotation, not only flips uplink-level health.

  Without the runtime-failure feed, the dominant production failure
  mode (idle WS read on an established session) would never tick
  `active_wire` and dashboards would show no rotation despite the
  wire being demonstrably broken.

  Payload-integrity errors are not one of these sources. A
  datagram the AEAD could not open, a truncated one, or an SS2022
  replay/reorder rejection describes the *bytes*, not the carrier
  that delivered them, so `report_runtime_failure*` routes it to
  `report_payload_integrity_failure` instead: counted on
  `outline_ws_uplink_payload_integrity_errors_total{cause}` and
  otherwise inert — no cooldown, no penalty, no runtime-failure
  streak, no wire-round tick, no carrier cap. Only the affected flow
  is torn down (`payload_error` on the TUN UDP path); the SOCKS5 UDP
  downlink drops the datagram and keeps its transport. The
  field case behind this: a ~0.1% corrupt-datagram rate opened 682
  `xhttp_h3 → xhttp_h2` windows in 16 h on one node, holding it in
  UDP-over-TCP 69.6% of the time. This is the data-plane half of the
  same invariant the probe enforces with `carrier_ok` vs
  `transport_ok` — a carrier descends only on evidence about the
  carrier.
- Round counter: a per-transport `wires_failed_in_round`
  increments each time the active wire advances, regardless of which
  failure source drove the advance. The moment it reaches
  `total_wires` (every wire has been the active wire of a failed
  round since the last success), the uplink is forcibly marked
  `healthy = Some(false)` and pushed onto `failure_cooldown` — the
  load balancer picks another uplink for new sessions.
- Round-gated healthy flip: until the round counter reaches
  `total_wires`, the *uplink-level* `healthy = Some(false)` flip is
  gated off on the same uplink — both on the probe-driven path
  (`record_transport_failure`) and the runtime-driven path
  (`report_runtime_failure_inner`). Per-wire failure counters
  (`consecutive_failures`, `consecutive_runtime_failures`) still
  accumulate, but the LB does not drop the uplink from candidates
  prematurely — wire rotation gets a chance to traverse the chain
  before uplink-failover. Once the chain is exhausted, the gate
  releases and the flip lands.
- Vertical carrier cascade before wire-rotation: for WS-family
  and VLESS-XHTTP wires the wire-advance step itself is also gated
  on the active wire's effective mode having reached the floor
  of its family. While the active wire is at `ws_h3` / `ws_h2` /
  `xhttp_h3` / `xhttp_h2`, runtime / probe / dial failures are
  funnelled into the existing `extend_mode_downgrade` machinery
  (caps the wire one rank lower: `ws_h3 → ws_h2 → ws_h1`,
  `xhttp_h3 → xhttp_h2 → xhttp_h1`) rather than the per-wire
  advance counter. Only when the wire reaches `ws_h1` / `xhttp_h1`
  does the next failure on the
  active wire trigger the actual wire-rotation step. This gives
  the operator's `min_failures × carrier_ranks` budget on each
  wire before rotating to the next one — matching the legacy
  `h3 → h2 → http1` descent contract on the active leg.
  The cascade is per-wire: the cap for wire 0 lives in the
  primary's descent slot (read by `effective_tcp_mode`), the cap for
  a fallback wire in `fallback_mode_downgrades[wire - 1]` (read by
  `effective_tcp_mode_for_wire`). A failure on one wire never caps
  another — including a runtime failure on an active fallback, which
  would otherwise clamp the carrier of every wire-0 dial. Each wire's
  cap is driven by that wire's own signals: real traffic on it, a
  dial that fell back on it, and — for the active fallback — the
  fallback-wire probe, which dials the wire's *effective* carrier and
  so walks the cascade down (and back up) just as the primary probe
  does for wire 0. One asymmetry to know: only primary has a
  configured-carrier recovery probe, so a fallback wire's cap is
  reclaimed one rank at a time by the walk-up, and the final hop back
  onto its configured carrier waits out the `mode_downgrade_secs`
  window.
- Recovery probe holds the cap: with `shuffle_wires = true`, the
  configured-carrier recovery probe in
  [`UplinkManager::note_recovery_probe_success`] does not clear
  the mode-downgrade cap even after the
  `RECOVERY_SUCCESS_STREAK_THRESHOLD` (2 consecutive successes) is
  met. The cap can still expire naturally via its
  `mode_downgrade_until` deadline (default 60 s). Reason: a
  handshake-only recovery probe on `xhttp_h3` routinely succeeds
  even when real data-plane traffic still fails (the production case
  in the original log this iteration was built for); clearing the
  cap on that signal yanks traffic back to the broken configured
  carrier and re-triggers the same descent on the next failure,
  looping at the upper rank instead of walking down to the floor.
- Reset on any-wire success: a successful dial of *any* wire
  (primary or fallback) zeroes the round counter and stamps
  `last_any_wire_success`; a successful probe also zeroes it
  (`record_transport_success`). Traffic stabilising on one wire
  restarts the round; the next failure resumes forward rotation
  from the wire that just worked, not from a fixed slot zero.
- Per-wire failure budgets: when active wire advances (via any
  path — dial, probe, runtime), `consecutive_failures` and
  `consecutive_runtime_failures` are reset to `0` so the new wire
  gets its own `min_failures` budget before being judged broken.

When to use it:

- You have several near-equivalent fallback endpoints (multiple
  CDNs, multiple SNIs to the same upstream, mirror upstream
  servers) and want different process restarts / replicas to
  spread load across them without the leftmost entry always taking
  the first hit.
- You want a definite "give up on this uplink" signal after one full
  pass through the chain rather than the legacy wrap-forever
  behaviour, so the load balancer reaches for the next uplink
  promptly when every wire of this uplink is degraded.

When to leave it off:

- You have a clearly-preferred primary (fast, cheap) with fallbacks
  that exist only as last-resort overflow. Leave `shuffle_wires`
  off so the operator-ordered chain is respected and `auto_failback`
  drives recovery back to the configured primary.

With the default `false`, the operator-ordered chain and the
wrap-forever state machine are unchanged.

#### Disabling the per-wire carrier cascade (`carrier_downgrade = false`)

Per-uplink opt-out of the vertical `h3 → h2 → h1` (and
`xhttp_h3 → xhttp_h2 → xhttp_h1`) descent inside each WS /
VLESS-XHTTP wire:

```toml
[[outline.uplinks]]
name        = "edge-no-cascade"
group       = "main"
transport   = "vless"
vless_xhttp_url = "https://cdn.example.com/SECRET/xhttp"
vless_id        = "00000000-0000-0000-0000-000000000000"
vless_mode      = "xhttp_h3"
shuffle_wires   = true
carrier_downgrade = false
```

With the flag off:

- `extend_mode_downgrade` is a no-op for this uplink: no
  `mode_downgrade_*` state ever installs and there is no
  `mode_downgrade_secs` window per rank.
- `wire_is_at_carrier_floor` reports every wire as "at floor". Under
  `shuffle_wires = true` this collapses the per-wire cascade into a
  direct wire-to-wire rotation — failures move straight to the next
  wire on the very next `min_failures` threshold rather than spending
  one downgrade window per intermediate carrier first.
- Without `shuffle_wires`, the legacy "stay sticky on the active
  wire" behaviour is preserved, the only difference is that the dial
  loop never gets capped to a lower carrier.

When to use it:

- The operator knows the intermediate ranks are also dead — DPI
  drops the whole upstream regardless of HTTP version, the server
  doesn't advertise lower-rank carriers, the cap window adds pure
  latency before the inevitable wire rotation.
- Combined with `shuffle_wires = true` and a few near-equivalent
  fallback endpoints, this gives a "skip h2/h1, try the next wire"
  failover policy with fewer steps than the full vertical cascade.

The flag defaults to `true`, which keeps the vertical descent.

#### Periodic active-wire reroll (`shuffle_timer`)

Per-uplink interval at which a background task rerolls
`active_wire` for both transports to a random wire of the chain.
Accepts human-readable durations:

```toml
[[outline.uplinks]]
shuffle_timer = "1h"      # every hour
# shuffle_timer = "30s"   # every 30 seconds
# shuffle_timer = "1h30m" # compound durations also supported
# shuffle_timer = "3600"  # bare integer = seconds
```

Each tick, for TCP and UDP independently:

* Picks a random wire from every wire other than the one currently
  active on that transport, so a reroll always actually changes the
  wire — it never "rerolls" back onto the same one by chance. A wire
  whose liveness weight (the same decaying penalty
  `health_weighted_selection` scores wires by) has decayed all the way
  down to `health_weight_floor` is excluded too, alongside the active
  wire: it is not a *live* alternative. Under `health_weighted_selection
  = true` the draw among the remaining candidates is biased toward the
  healthier ones (same weighting as elsewhere); with it `= false` the
  draw is uniform among the same candidate set — either way the
  exclusion is identical, so whether a reroll changes the wire never
  depends on that flag.
* If a transport has no live alternative (every other wire is
  currently at the floor), that transport's active wire is left
  untouched for this tick: no pin refresh, no
  failure-accounting reset, nothing applied. The journal logs this
  case explicitly (`"no live TCP/UDP alternative ... active wire left
  unchanged"`). TCP and UDP are independent: one transport
  having no live alternative never blocks the other from rerolling.
* When a reroll *does* land on a new wire, it zeroes out
  `active_wire_streak`, `wires_failed_in_round`,
  `consecutive_failures`, `consecutive_runtime_failures`, and
  `chunk0_consecutive_failures` — the new wire starts with a
  fresh failure budget rather than inheriting the old wire's
  streak history.
* Clears any in-flight `mode_downgrade_*` cap (the new wire's
  carrier stack is independent of the wire it replaces; a stale
  cap installed for the previous wire would otherwise skew the
  dial-time mode for the new one).
* Pins the new wire for `mode_downgrade_duration`, except when
  the roll happens to land back on primary (matches the
  dial- / probe-path pin policy).

A wire excluded from one tick's draw is not permanently unreachable:
its penalty decays on the usual `failure_penalty_halflife` curve,
proven end-to-end delivery on it zeroes the penalty outright, and
`wire_dial_order` (which the per-session dial cascade walks) still
returns a complete permutation that includes floored wires — so a
"floored" wire keeps carrying traffic inside a session and can become
`active_wire` again via the ordinary dial / probe path, independently
of `shuffle_timer`. The exclusion applies to one tick only.

When to use it:

* Against time-based DPI heuristics: an uplink that has been working on
  one wire for hours still moves to another wire on every tick, so it
  does not stay a long-lived flow on one URL / mode.
* Forced wire diversification at a known cadence (e.g. switch
  through three CDN edges every 30 minutes during peak hours).

Independent of `shuffle_wires` (which only controls the initial
chain ordering at config load) — the two can be combined or set
independently. No-op for uplinks without any fallbacks.

The interval is stored in the uplink snapshot (`UplinkSnapshot`) as
`shuffle_timer_secs: Option<u64>`, and a transport that actually
rerolled (i.e. had a live alternative) records
`outline_ws_uplink_failovers_total{transport="tcp_shuffle_timer"}`
(and the `udp_shuffle_timer` counterpart) — a tick that left a
transport untouched for lack of a live alternative does not record
that transport's metric.

Probe-driven early failback is suppressed while
`shuffle_timer = Some(_)` is in effect. The default behaviour of
`record_transport_success` is to snap `active_wire` back to primary
the moment a primary probe has succeeded `probe.min_failures` times
in a row (the "primary recovered, return traffic" path); under
`shuffle_timer` that snap-back would silently undo the reroll on
the very next probe cycle (~30 s with `min_failures = 2`), making
the rotation invisible. The reroll is therefore the authoritative
source of `active_wire` until the next tick, and probe success on
primary is treated as informational (counter still ticks, health
still flips back to true, recovery probe still clears the
mode-downgrade cap) but no longer changes `active_wire`.

#### Mid-session handover (chunk-0 wire-aware failover)

- If a session's chunk-0 stalls (no first byte from upstream within
  `tcp_chunk0_failover_timeout`), the chunk-0 failover loop now first
  tries every other wire on the same uplink (Phase A) before
  jumping to a different uplink (Phase B). The wire-handover dial is a
  fresh dial: it presents no `X-Outline-Resume` token, so the new
  wire opens a new upstream conversation (chunk-0 stall means no
  upstream bytes had arrived anyway). Wire-handover events surface on the
  failover counter as `transport="tcp_wire"`; cross-uplink failovers
  keep `transport="tcp"`.

#### Resume across wire switches

- Resume follows the session, not the wire. A session that is
  redialled mid-stream (mid-session retry, cluster soft-switch) presents
  the `X-Outline-Resume` token *it* was issued on the wire that just
  died — whichever wire it lands on next. So a session established on a
  primary VLESS wire and redialled onto a fallback WS wire still
  re-attaches its parked upstream server-side. Works for any combination
  where both wires carry the WS-resume header (WS, VLESS-WS,
  VLESS-XHTTP).
- What is not shared is the token itself: there is no per-uplink
  resume slot any more, so a dial can never present a token minted for a
  different session (which, on a hit, would have re-attached that
  session's upstream and silently connected this one to the wrong
  destination).

#### Liveness override

- Without help, probe health on the primary wire would gate the whole
  uplink out of selection (`selection_health` → `effective_health` →
  false) and the fallback wire would never get a chance. To prevent
  that, an uplink with at least one fallback configured is treated as
  selectable when any wire — primary or fallback — has dialed
  successfully within `runtime_failure_window`. Single-wire uplinks
  keep their probe-only health gating intact (no false-positive
  liveness from stale primary successes).
- Bootstrap pass-through. The recent-success override needs at
  least one prior wire success to latch onto. When primary is
  probe-marked unhealthy from the very first probe (or comes up failing
  after a restart) and no wire has stamped `last_any_wire_success`
  yet, the selection layer admits the uplink anyway — provided
  fallbacks are configured and the transport is not in cooldown — so
  the dial loop has a chance to attempt the fallback. Without this,
  the dial loop (which used to be the only path that could stamp
  `last_any_wire_success`) and candidate filtering deadlock each
  other. Snapshot-side effective health does NOT use this
  bootstrap pass-through: a fallback wire that has not yet succeeded
  does not count as healthy there until a fallback dial lands or the
  per-wire probe walk (below) validates it.
- Per-wire probe walks. When the primary probe fails this cycle
  AND the uplink has at least one fallback configured, the scheduler
  follows up with a probe targeted at the active fallback wire — wire
  index `max(active_wire, 1)` — using a synthetic per-wire view of the
  uplink (`UplinkConfig::wire_view`). On success, the fallback-wire
  probe stamps `last_any_wire_success` directly, so passive uplinks
  carrying no client traffic still get their fallback validated and
  surface as `*_health_effective = true`. Bypasses
  warm-standby slots and skips parent-level penalty / cooldown bookkeeping — that
  scoring state is sized for primary's traffic patterns. The
  fallback-wire probe DOES feed its measured latency into the
  fallback wire's own per-wire EWMA slot, so cross-uplink scoring
  ranks this uplink by the wire actually carrying traffic instead of
  primary's (possibly stale) measurement.
- The same any-wire signal also drives effective health on the
  snapshot / Prometheus / dashboard. `UplinkSnapshot::tcp_health_effective`
  (and the corresponding `outline_ws_uplink_health_effective` gauge)
  reflects "is this uplink delivering traffic?": probe-confirmed OR
  any-wire-recent-success. The legacy `tcp_healthy` /
  `outline_ws_uplink_health` keeps the probe-only verdict for
  dashboards that care about the primary wire. The `outline-ui`
  row tone reads `*_health_effective`, so an uplink whose primary is
  probe-down but whose fallback is delivering traffic is shown as
  healthy.

#### Bypass list

- The warm-standby pool serves one wire per transport
  (`StandbyCtx::wire`): the uplink's `active_wire` when `tun_wire_dial`
  is on, otherwise always wire 0. A dial on any other wire bypasses the
  pool, because a pooled carrier of another wire would have the wrong
  transport or credentials. The mode-downgrade
  window, by contrast, is already per-wire (see
  `fallback_mode_downgrades` and `effective_*_mode_for_wire`), so a
  fallback wire that observes its own carrier downgrade caps only
  its own slot.
- The DNS cache and the per-uplink fingerprint scope are preserved
  across wire switches, and so is a redialling session's own resume
  token (it travels with the session, not with the wire).
- The RTT EWMA is per-wire. Primary's measurement lives in
  the existing `rtt_ewma` slot on `PerTransportStatus`; each fallback
  wire has its own slot in `fallback_rtt_ewma` (lazy-extended on
  first write, indexed by `wire_index - 1`). The per-wire probe walk
  feeds the fallback wire's probe latency into its own slot, and
  cross-uplink scoring (`scoring_base_latency`) reads the EWMA of the
  currently active wire — so when the dial loop has flipped
  `active_wire` to a fallback, that fallback's measured RTT is what
  ranks this uplink against its peers, not primary's (possibly
  stale, possibly belonging to a now-broken wire) value. Cold start
  right after a wire flip — fallback slot still empty — falls back to
  primary's EWMA for one probe cycle until the per-wire probe stamps
  in.
- Two Prometheus gauges expose RTT EWMA at different semantic
  layers. `outline_ws_uplink_rtt_ewma_seconds{transport,uplink}`
  keeps the legacy primary-only verdict — useful for seeing the
  carrier health of the configured primary regardless of which wire
  is currently doing the work. `outline_ws_uplink_active_wire_rtt_ewma_seconds{transport,uplink}`
  reports the EWMA of the wire actually carrying traffic; equals the
  legacy gauge when `active_wire == 0`, reads the matching
  `fallback_rtt_ewma` slot otherwise. Operators graphing user-visible
  latency / setting alerts on real-traffic RTT use the active-wire
  gauge; primary-health alerts stay on the legacy gauge.

#### UDP candidacy

- The UDP candidate filter (`supports_transport_for_scope`) consults
  `UplinkConfig::supports_udp_any()` so an uplink whose primary is
  TCP-only (e.g. a WS uplink with no `udp_ws_url`) but whose
  fallback is UDP-capable still shows up for UDP dispatch.

#### VLESS-fallback wire types

- Both wire shapes work as VLESS fallbacks: `ws_h1` /
  `ws_h2` / `ws_h3` (WS family) and `xhttp_h1` / `xhttp_h2` / `xhttp_h3`
  (XHTTP family). Each fallback wire is tracked independently — its
  per-wire mode-downgrade slot is separate from primary's, so a
  fallback wire's carrier downgrade caps only its own slot without
  polluting primary's mode tracking.

### Inline `[outline]` shorthand

The single-uplink inline shape (`tcp_ws_url` etc. directly on
`[outline]`) does not expose fallback configuration — declare an
explicit `[[outline.uplinks]]` array entry to use fallbacks.

## TLS certificate-expiry monitoring

Independently of the data-path probes, the proxy runs a low-rate
background check (every 6 hours, plus once at startup and after a config
reload) that opens a direct TLS connection to each uplink's own endpoint
— every `wss://` / `https://` host across the primary and fallback wires,
deduplicated by `(host, port)` and dialed with the uplink's `fwmark` — and
reads the leaf certificate's `notAfter`. The connection accepts the
certificate regardless of validity (so an already-expired cert is still
read) and is dropped immediately without exchanging any data. This is the
outer certificate the uplink server itself presents — distinct from
the `[outline.probe.tls]` data-path probe, which validates an external
SNI reached *through* the tunnel.

The soonest `notAfter` across an uplink's endpoints is surfaced two ways:

- Prometheus: `outline_ws_uplink_cert_expiry_timestamp_seconds{group,uplink,endpoint}`
  — the expiry as a Unix timestamp in seconds, labelled with the `host:port`
  (or `[ipv6]:port`) of the soonest-expiring endpoint. Absent until the first
  check completes and for uplinks with no TLS endpoint. Alert with
  your own threshold, e.g.
  `outline_ws_uplink_cert_expiry_timestamp_seconds - time() < 14 * 86400`.
- Control API: `GET /control/topology` reports
  `cert_not_after_unix_ms` (Unix milliseconds) and `cert_endpoint` (`host:port`)
  per uplink; both fields are omitted until the first check completes and for
  uplinks with no TLS endpoint.

The check is built with the `metrics` feature (it enables
`outline-uplink/cert-check`, which pulls the X.509 parser through
`outline-transport/cert-check`); a `--no-default-features` build without
`metrics` omits the check and the parser.

## `/control/uplink_groups` (CRUD)

GET lists `[[uplink_group]]` sections (`{name, uplink_count, config}`); POST
creates an (empty) group; PATCH merges policy into an existing group by name
(name is immutable); DELETE removes a group that has no uplinks. All mutations
stage the change to `config.toml`; `POST /control/apply` hot-applies the new
group set (`registry.apply_new_groups`) without a restart. Per-group LB/reselect
policy is validated on every mutation with the same loader used at startup.

## Fast L4 Unreachability Detection & Wire Cascade Collapse

To avoid 30–120 s stalls when an upstream `host:port` is blackholed at L4 while
preserving browser-like traffic shape:

- **Two-phase L4 connect budget (`l4_connect_timeout`)**: bare L4 reachability
  (TCP `connect()` or receiving the first UDP datagram of a QUIC handshake) is
  bounded to `2/10` of `fresh_connect_timeout()` clamped to `[1500ms, 15s]`
  (`2.0 s` at the default `10 s` budget; `6.0 s` on Android 3G; `12.0 s` on 2G).
  Once the peer responds at L4, the full `fresh_connect_timeout()` remains
  available for TLS/HTTP handshakes.
- **QUIC soft hedge & H2→H1 skip**: QUIC dial racing uses a single soft hedge at
  `800 ms` (`HEDGE_SCHEDULE`). When an H2/H1 dial fails at L4 (`L4ConnectError`),
  the meaningless HTTP/1.1 retry to the same `host:port` is skipped and the
  error is tagged with `EndpointUnreachable`.
- **Wire cascade collapse**: `UplinkManager::dial_over_wires` tracks unreachable
  `(host, port, fwmark, dscp, ipv6_first, ipv4_only)` keys per dial and skips
  remaining fallback wires pointing to the same dead endpoint, reducing a
  4-wire dead uplink failure from ~120 s to `2–4 s`.
- **Immediate health flip & parallel probe watchdog**: `EndpointUnreachable` on
  a single-endpoint uplink bypasses `shuffle_wires` round gating and
  `min_failures`, immediately marking the plane unhealthy. The background probe
  runs a parallel `endpoint_check` watchdog after `endpoint_check_timeout` to
  abort wedged probes, and probe wakeup debounce adapts to `probe.interval`
  (`2 s` when `interval < 60s`, `15 s` on battery-safe mobile profiles).

## Two-Level Exit Affinity

When automatic failover (`SwitchIntent::Failover`) switches away from a failing
uplink, Exit Affinity preserves the exit server where possible:

1. **Level 1 (same host, different ISP/route)**: `failover_order` prefers a
   healthy uplink sharing the failed uplink's primary `host` before other
   equal-weight cluster neighbors, regardless of RTT differences.
2. **Level 2 (cluster mesh `X-Outline-Home-Affinity`)**: in a `shared_resume`
   cluster group, after an automatic failover to a neighbor node `B`, brand-new
   sessions send `X-Outline-Home-Affinity: <pinned_home_id>`. Edge `B` mints a
   unique `SessionId` carrying home shard `A` and opens the new session over the
   cluster mesh (`9443/udp`) so egress stays on `A` (with a `1.2 s` Phase-1
   fallback to local egress on `B` if `A` is completely dead on mesh).
3. **Reset on manual or scheduled switch**: manual switches
   (`/control/activate`, `/switch`) and scheduled/manual reselects
   (`reselect_at`, `reselect_interval`, `/control/reselect`) clear
   `home_affinity_active` and `pinned_home_id`, routing new sessions directly
   from the newly selected server.

### Single-exit mode in `active_active` (`single_exit`)

When a cluster group uses `mode = "active_active"` and `shared_resume = true`,
`single_exit` defaults to `true` (set `single_exit = false` explicitly to
disable it; enabling `single_exit = true` without `active_active` +
`shared_resume` is rejected at config load):

- **Multi-uplink ingress, single exit**: new flows are distributed weighted-randomly
  across all healthy uplinks (`weight × penalty_weight × loss_factor`), ignoring
  small RTT differences and disabling RTT-`hysteresis` switching on live sticky
  routes (`per_flow`, `per_client`, `per_uplink`) so all healthy paths carry
  ingress concurrently. Meanwhile, `active_uplinks.global` tracks the pinned exit
  uplink/host and every uplink sends `X-Outline-Home-Affinity: <pinned_home_id>`
  so all flows egress through that one cluster node.
- **Cold-start seeding**: while `pinned_home_id` is empty, only uplinks pointing
  to the selected exit host may seed it (unless every uplink on that exit host
  is currently unhealthy).
- **Exit failure & manual / scheduled switches**: if the exit node dies, a
  neighbor `Edge` falls back locally and seeds the new exit shard (no
  `auto_failback` moves traffic back automatically when the old exit recovers).
  Operator switches (`/control/activate`, `/switch`) and reselects
  (`reselect_at`, `reselect_interval`, `reselect_sync`, `/control/reselect`) move
  the pinned exit to another host and clear `pinned_home_id` without resetting
  active flows. Pre-opened `warm_standby` pools are purged across epochs, and
  `outline-server` transparently re-opens aged (`>= 3 s`) `home_affinity` mesh
  streams on `attach_fresh`.
