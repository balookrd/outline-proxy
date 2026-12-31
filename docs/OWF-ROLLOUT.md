# OWF rollout and rollback runbook

*Русская версия: [OWF-ROLLOUT.ru.md](OWF-ROLLOUT.ru.md)*

Operational procedure for rolling out OWF (Outline Wire Format,
`[[endpoint]] kind = "owf"`, `owf://` share links, `transport = "owf"`) across
a fleet of `outline-server` and `outline-client` nodes, `outline-ui`, and
desktop/mobile apps (`Android`, `macOS`, `Windows`) with zero-downtime parallel
coexistence alongside `VLESS`/`SS` and sub-30-second client rollback.

All hostnames and paths in this document are demonstrative placeholders
(`relay-a.fleet.example`, `exit-a.fleet.example`, `example.com`,
`<keys-dir>`, `__KEYS_PREFIX__`).

---

## 1. Prerequisites

Before enabling `OWF` on any node, verify all three preconditions across the
fleet:

1. **Unified fresh build of `outline-server` and `outline-client`.**
   - Every server and client node must run the Phase 4 build so both sides speak
     the OWF wire codec (`OPEN` / `OPEN_OK`, `H3 DATAGRAM`, `owf://`) and mesh
     nodes share `OPEN_VERSION = 5`
     (`bins/outline-server/src/server/cluster/mesh/frame.rs`).
   - Mixed mesh versions refuse cross-node relays at setup without dropping
     traffic (sessions fall back to local serving on the edge).
2. **NTP system time synchronization.**
   - OWF `Cookie` authentication tokens enforce a **`±300 s`** clock-skew
     window.
   - If a client or server clock drifts outside `±300 s`, the server rejects the
     cookie and responds with `[http_fallback]` / `unmatched_route_response`.
     The client receives `200 OK` without a valid `accept_tag`, logs a `WARN`
     prompting to check `owf_secret` and the system clock, and **does not**
     cascade down to `owf_h2` / `owf_h1`.
   - Verify `timedatectl status` (or `chronyc tracking`) on all nodes before
     rollout.
3. **Session resumption enabled on servers.**
   - Enable `[session_resumption]` with a `64 KiB` downlink replay ring so
     cross-transport `owf_h3 ↔ owf_h2 ↔ owf_h1` migration and cluster
     `shared_resume` replay downstream bytes without holes:
     ```toml
     [session_resumption]
     enabled = true
     downlink_buffer_bytes = 65536
     ```

---

## 2. Stage 1 — Node-by-node server upgrade (`outline-server`)

Upgrade **strictly one server node at a time** (for example `exit-a.fleet.example`,
then `relay-a.fleet.example`). Do not restart peer nodes simultaneously in a
mutual topology.

### 2.1. Generate `owf_secret` for `[[users]]`

Generate a 32-byte unpadded base64url secret (43 characters) for each user:

```bash
openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n'; echo
```

Add `owf_secret` to existing `[[users]]` entries while **preserving existing
`vless_id` and `password` fields** so `VLESS` and `SS` continue serving
uninterrupted:

```toml
[[users]]
id = "alice"
password = "<existing-ss-password>"
vless_id = "<existing-vless-uuid>"
owf_secret = "<43-char-base64url-secret>"
```

- In a `[cluster]` deployment, keep the exact same `id` across all cluster
  nodes (`mesh_relay` keys session parks on user `id`). Each user's
  `owf_secret` can be identical across nodes or per-node.

### 2.2. Add `[[endpoint]] kind = "owf"` alongside XHTTP endpoints

Add the OWF endpoint alongside the configured XHTTP endpoints:

```toml
[[endpoint]]
path = "/api/v1/sync"
kind = "owf"
cookie_name = "sid"   # optional; default is "sid"
```

- **Do not set `padded = false`** on `kind = "owf"` — `0..=256` B TLV padding
  and `EarlyShaper` are always active and `padded = false` is rejected by
  config validation at startup.
- `cookie_name` must be a valid RFC 6265 token and must not collide with the
  reserved root basic-auth cookie name.

### 2.3. Update `access-keys/` and regenerate subscriptions

Deploy the updated `access-keys/` scripts to `/opt/outline/access-keys/` on the
node, dry-run first, then regenerate:

```bash
sudo python3 -B /opt/outline/access-keys/generate_keys.py --dry-run
sudo python3 -B /opt/outline/access-keys/generate_keys.py --prune
```

Verify the generated outputs (never print full credentials with `cat`):

- `<user>.json` carries `VLESS` over `XHTTP` (`xhttp-h3` and `xhttp-h2` in
  `stream-one`; `xhttp-h1` in `packet-up`) for third-party `Happ` / `Xray`
  clients.
- `<user>.toml` places the `owf://` wire first in each uplink chain when
  `shuffle_wires = false`, so `OWF` stays primary. The only fallback wires are
  XHTTP (`vless-xhttp` / `ss-xhttp`). `[padding] enabled` is determined by
  non-OWF wires; OWF has built-in padding and stays in the chain regardless.
- `<user>.txt` includes the `owf://` share link alongside `ss://` and
  `vless://` XHTTP share links.

### 2.4. Per-node verification gate before moving to the next server

Restart `outline-server` on the single upgraded node and run all checks before
touching the next node:

1. **Service health:**
   ```bash
   systemctl is-active outline-server
   ```
2. **Active-probing camouflage check (unauthenticated request):**
   ```bash
   curl -isk https://relay-a.fleet.example/api/v1/sync
   ```
   Confirm:
   - Status and body match `[http_fallback]` / `unmatched_route_response`
     byte-for-byte.
   - No `x-padding` header and no proxy-specific status codes (`409`, `410`,
     `503`, `505`).
3. **Adjacent nodes:** check metrics/logs on peer nodes to verify there are no
   connectivity drops or unexpected failovers before moving to the next server.

---

## 3. Stage 2 — Node-by-node client fleet switch (`outline-client`)

Start Stage 2 **only after all server nodes have passed Stage 1**. Switch
**strictly one `outline-client` node at a time**.

### 3.1. Back up the working config

Save a timestamped or `.pre-owf` backup of the working `outline-client`
configuration on the node before editing:

```bash
cp -a /etc/outline-client/config.toml /etc/outline-client/config.toml.pre-owf
```

### 3.2. Switch uplinks to `owf://`

Update each uplink's `link` to the canonical `owf://` share-link URI. During
the Phase 4 observation window, keeping a legacy `vless://` fallback wire under
`[[outline.uplinks.fallbacks]]` is permitted:

```toml
[[outline.uplinks]]
name = "relay-a"
group = "main"
weight = 1.0
link = "owf://<secret>@relay-a.fleet.example:443/api/v1/sync?sni=relay-a.fleet.example#relay-a"

  # Optional during Phase 4 observation window:
  [[outline.uplinks.fallbacks]]
  link = "vless://<uuid>@relay-a.fleet.example:443?type=xhttp&security=tls&alpn=h3&mode=stream-one&path=%2Flegacy%2Fxhttp"
```

- Include `?cookie=<name>` only when the server endpoint sets a custom
  `cookie_name` other than `"sid"`.
- Never pass `?pad=` or `?padding=` in `owf://` URIs (rejected at config load).

### 3.3. Apply configuration and check telemetry

Apply via the control API (`POST /control/apply` hot-reloads `[[outline.uplinks]]`,
`[[uplink_group]]`, and `[[route]]`; restart `outline-client` if socket, TUN, or
global `[padding]` settings changed):

```bash
curl -fsS -X POST http://127.0.0.1:9191/control/apply \
  -H "Authorization: Bearer <control-token>"
```

Verify the telemetry checklist before moving to the next client node:

1. **Topology (`GET /control/topology`):**
   - Confirm `transport: "owf"` and `tcp_mode_effective: "xhttp_h3"` (or
     `"xhttp_h2"` if UDP 443 is blocked on that path).
2. **Memory (`GET /control/alloc`):**
   - Inspect `jemalloc` arena/resident figures and confirm no RSS growth across
     the first minutes of traffic.
3. **Logs & Prometheus metrics:**
   - No `WARN` lines about clock skew or `accept_tag` / `owf_secret` rejection.
   - Check client carrier loss (`outline_ws_uplink_carrier_loss_ratio` /
     `tcp_carrier_loss_ratio` in `/control/topology`).
   - Check server parked-UDP eviction metric
     (`outline_ss_orphan_udp_dropped_total` on the server Prometheus endpoint)
     stays at `0` or near `0` during normal migrations.

---

## 4. Stage 3 — Upgrading `outline-ui` (k3s) and client apps (`Android`, `macOS`, `Windows`)

### 4.1. Build and deploy `outline-ui`

1. Build the Svelte 5 frontend first:
   ```bash
   pnpm -C bins/outline-ui/frontend build
   ```
2. Cross-compile the `aarch64-unknown-linux-musl` binary with embedded frontend
   assets (`cargo ui-release-musl-aarch64` does **not** pass
   `--features embed-assets`; pass `AR="zig ar" RANLIB="zig ranlib"` when
   cross-compiling on macOS):
   ```bash
   cargo zigbuild --release -p outline-ui --features embed-assets \
     --target aarch64-unknown-linux-musl
   ```
3. Build and push the single-arch `linux/arm64` Docker image using
   `bins/outline-ui/Dockerfile` **strictly with `--provenance=false
   --sbom=false`** (otherwise OCI image indexes trigger weekly `registry-gc
   --delete-untagged` pruning):
   ```bash
   docker build --provenance=false --sbom=false --platform linux/arm64 \
     -f bins/outline-ui/Dockerfile \
     -t <registry>/outline-ui:<tag> .
   docker push <registry>/outline-ui:<tag>
   ```
4. Roll out in k3s and verify in `/ss` (`owf_secret` management, `owf`
   endpoints with `cookie_name`, `owf://` links/QR codes in **Access links &
   subscriptions**) and `/ws` (`owf/h3` wire chips in `WireChain` and `owf://`
   uplink editing).

### 4.2. Upgrade client apps (`Android`, `macOS`, `Windows`)

1. Publish/install the Phase 4 builds of the `Android`, `macOS`, and `Windows`
   clients.
2. Refresh `.toml` / `.txt` subscriptions on user devices (or import `owf://`
   share links directly from the clipboard / QR code).
3. On networks that block or throttle UDP 443, verify that **TCP only**
   (**Только TCP**) rewrites `owf_mode = "xhttp_h3"` → `"xhttp_h2"` (including
   structured OWF tables where `owf_mode` was omitted) and injects `alpn=h2`
   into `owf://` links while OWF's built-in frame padding stays active.

### 4.3. Per-device tracking (`device_id`, flag `0x20`)

1. **Rollout order:** upgrade `outline-server` across every fleet node one at
   a time first (older servers reject the unknown `0x20` flag in `OPEN`), and
   only then ship client updates (`outline-client`, `Android`, `macOS`,
   `Windows`).
2. **Wire format and client config:** when `device_id` (16 hex characters,
   top-level TOML or `[outline].device_id`) is configured, the client sets
   `HAS_DEVICE_ID` (`0x20`) in encrypted `OPEN` frames (`Fresh` and `Resume`)
   and appends the 8-byte `OwfDeviceId` to the frame body. Background probes
   (`DialSource::Probe`) always send `device_id: None`. Desktop and mobile apps
   derive the ID deterministically as
   `hex_lower(SHA-256("outline-owf-device-id-v1:" || raw_host_id)[0..8])`
   (`ANDROID_ID`, `IOPlatformUUID`, `MachineGuid`) with a local random fallback.
3. **Metrics and Control API:** `outline-server` maintains a bounded per-user
   LRU tracker (`MAX_DEVICES_PER_USER = 16`, `300 s` active window), exports
   manually rendered `outline_ss_device_payload_bytes_total{user,device,direction}`
   (`counter`) and `outline_ss_user_active_devices{user}` (`gauge`) Prometheus
   series, and exposes the live snapshot at `GET /control/devices`. Rows of
   `GET /control/topology` and the session table on `/ss/topology` in
   `outline-ui` also expose the OWF session `device_id` in its own column.

### 4.4. OWF DPI diagnostics & telemetry

For an uplink with a primary OWF wire, entering a fallback starts an independent random hold of 180–300 seconds per uplink and per TCP/UDP plane. New traffic can move among fallbacks while the hold and primary recovery checks run. Those moves preserve the hold deadline and the count of successful primary probes. The primary OWF wire returns to the dial order after the hold and two consecutive successful primary OWF probes on that plane. An unsuccessful probe resets the streak. Existing flows keep their carriers. The hold is separate from the H3/H2/H1 downgrade timer.

The `split_health` log reports `dns_failed` when a DNS probe sent a query and failed to receive a valid reply. Timeouts while waiting for a dial permit or opening the carrier leave the DNS check without a verdict.

Deploy CancelResume support on both mesh nodes before shipping clients with the new cancellation request. Older peers keep the regular park TTL. See [session resumption](../bins/outline-server/docs/SESSION-RESUMPTION.md#cancelresume-for-owf-tcp).

Each diagnostic delivery attempt has a 32-second deadline. The client tries the primary and configured fallbacks in order and divides the remaining time among the carriers it has yet to try. Each OWF attempt has a 12-second cap. Each Shadowsocks or VLESS attempt has an eight-second cap.

**Compatibility of OWF `OPEN` flags `0x40` and `0x80`.** Both flags are carried in the encrypted `OPEN` frame at `OWF_VERSION = 0x01` without bumping the version; older peers reject reserved bits and close that stream. Rollout order is therefore **servers (all mesh nodes) first, then clients**:

- `0x40` (`CancelResume`): a client sending it to an older server has its cancellation stream closed; the parked session is not cancelled immediately and remains until the regular orphan TTL expiry, while the client session itself is unaffected.
- `0x80` (`Diagnostics`): a client sending it to an older server sees the diagnostic carrier fail; the queued batch is retained and retried after connectivity returns, and user traffic is unaffected. A diagnostics-only failure must not trigger a carrier descent or mass reset.

After a rollback of servers while newer clients remain, expect delayed cancellations and diagnostic retries rather than user-visible tunnel failure.

When an OWF session closes with `protocol_error`, the server warning includes the carrier, account label, `stage`, and `reason`. For VLESS UDP send failures, the warning includes the transport, error chain, and numeric `errno` when the operating system supplies one. These warnings omit addresses, request paths, and frame payloads.

To diagnose DPI throttling/resets, active probing, and masking overhead, OWF
exports low-cardinality Prometheus metrics on both sides:

- **Client (`outline-client`):**
  - `outline_ws_owf_dial_total{carrier,fp,stage,uplink,source}` — dial outcomes by carrier
    (`h3`/`h2`/`h1`), browser fingerprint family (`chrome`/`firefox`/`safari`/`default`),
    stage (`ok`, `l4`, `tls`, `http_status`, `accept_tag`, `open_ok`,
    `h1_cap`, `timeout`, `other`), owning uplink (`<name>` or `unknown`), and dial
    source (`traffic` or `probe`).
  - `outline_ws_owf_fallback_total{from,to,reason,uplink,source}` — carrier-ladder fallbacks
    (`h3→h2`, `h2→h1`) by classified reason (`timeout`, `l4`, `tls`, `goaway`,
    `accept_tag`, `other`), owning uplink, and dial source.
  - `outline_ws_owf_config_rejected_total{carrier,reason,status_class,uplink,source}` —
    separates `http_status` (with `2xx`/`3xx`/`4xx`/`5xx` bucket) from
    `accept_tag_mismatch`/`accept_tag_eof`/`config` for the owning uplink and dial
    source; reflected in
    `outline_ws_uplink_runtime_failure_signatures_total` as distinct signatures
    `owf_http_rejected`, `owf_accept_tag_mismatch`, `owf_accept_tag_eof`, and
    `owf_config_rejected`.
  - `outline_ws_owf_stream_close_total{carrier,cause,transport,uplink}`
    (transport is `tcp` or `udp`, uplink is the owning uplink name or
    `unknown`), `outline_ws_owf_broken_stream_bytes{carrier,direction,uplink}`,
    and `outline_ws_owf_broken_stream_duration_seconds{carrier,uplink}` — stream close
    causes and byte/lifetime histograms for abnormally terminated streams
    (`carrier_broken`/`protocol_reset`) to expose DPI byte/time cutoffs.
  - `outline_ws_owf_h2_pool_carriers{state}`,
    `outline_ws_owf_h2_carriers_dialed_total{result}`,
    `outline_ws_owf_h2_redials_total{reason,uplink,source}` — `owf_h2` carrier-pool health.
  - `outline_ws_owf_h1_flow_cap_rejected_total{uplink,source}`,
    `outline_ws_owf_h1_flow_wait_seconds`, and
    `outline_ws_owf_h1_post_errors_total{reason,uplink,source}` — `owf_h1` (`packet-up`)
    diagnostics.
  - `outline_ws_h3_pool_carriers{kind,state}`,
    `outline_ws_h3_carriers_dialed_total{kind}`,
    `outline_ws_h3_carriers_reaped_total{kind}`,
    `outline_ws_h3_pool_active_streams{kind}`, and
    `outline_ws_h3_carrier_streams{kind,stat}` (`stat="opened"` total streams
    served per carrier lifetime, `stat="peak"` peak simultaneous streams) —
    pooled HTTP/3 carrier turnover and fan-out for `owf_h3` and `xhttp_h3`.
  - Probe dials (`source="probe"`) are kept separate from user traffic in every
    dial/fallback/config/redial/H1 metric; Guardian and vmalert DPI rules filter
    `source="traffic"`. OWF UDP DNS probes dial inside `dial_in_uplink_scope`,
    so their metrics carry the uplink name, and a timed-out or failed probe
    cancels the stream with `Reset(Abort)` (`client_cancel` / server
    `client_reset`) instead of dropping the reader. The same cancellation-safe
    teardown covers OWF `tls`/`http`/`tcp` probes and warm probe slots on
    timeout/clear; the carrier-only OWF probe sends `Reset(Abort)` before
    `OPEN`, avoiding a server-side `silent_eof`.
  - `outline_ws_owf_frame_bytes_total{carrier,direction,kind}` and
    `outline_ws_owf_record_size_bytes{carrier,direction}` — `payload`/`pad`/`cover`
    wire byte breakdown (including `EarlyShaper` and UDP frames) and wire record
    size distribution for masking tuning.
- **Server (`outline-server`):**
  - `outline_ss_active_websocket_sessions{transport,protocol,app_protocol="owf"}`
    (along with `outline_ss_websocket_upgrades_total`,
    `outline_ss_websocket_disconnects_total{reason}`, and
    `outline_ss_websocket_session_duration_seconds`) — live OWF TCP and UDP
    sessions by carrier (`xhttp_h3`, `xhttp_h2`, `xhttp_h1`), feeding the
    `outline-ui` **Cluster load → Active sessions** chart and Grafana panels.
  - `outline_ss_owf_auth_reject_total{carrier,reason}` — pre-session rejections
    routed to HTTP fallback (`method`, `version`, `authority`, `cookie`,
    `stream_id`, `capacity`, `h1_session`), exposing active probing or header
    tampering.
  - `outline_ss_owf_session_close_total{carrier,cause,transport}` (transport is
    `tcp` or `udp`), `outline_ss_owf_broken_session_bytes{carrier,direction,transport}`,
    and `outline_ss_owf_broken_session_duration_seconds{carrier,transport}` —
    session close causes and byte/lifetime histograms for abnormal closes
    (`silent_eof`, `protocol_error`, `carrier_broken`, etc.).
  - `outline_ss_owf_user_session_close_total{carrier,cause,user,transport}`
    counts `silent_eof`, `protocol_error`, and `carrier_broken` for
    authenticated sessions by account and transport.
  - `outline_ss_owf_frame_bytes_total{carrier,direction,kind}` and
    `outline_ss_owf_record_size_bytes{carrier,direction}` — `payload`, `pad`
    (including `accept_marker` and UDP), and `cover` byte counts and wire record
    size distribution. Query `kind="cover"` for TCP cover bytes, including
    records sent before `OPEN_OK` and through a mesh relay.

---

## 5. Instant rollback to `VLESS` (< 30 seconds)

Because servers keep serving `VLESS` and `SS` endpoints in parallel with `OWF`
throughout Phase 4, rolling back any misbehaving client node **does not require
touching any server**:

### Fleet `outline-client` node rollback

```bash
cp -a /etc/outline-client/config.toml.pre-owf /etc/outline-client/config.toml
curl -fsS -X POST http://127.0.0.1:9191/control/apply \
  -H "Authorization: Bearer <control-token>"
# Required if global [padding], socket, or TUN sections also changed:
systemctl restart outline-client
```

Verify `GET /control/topology` shows the restored `vless` / `ss` uplinks as
healthy and active.

### Mobile & desktop apps (`Android`, `macOS`, `Windows`)

- Switch the active profile back to the `vless://` link or previous profile
  without editing server configs.

---

## 6. Gate to Phase 5

Proceed to Phase 5 (removing legacy `SS2022`, `VLESS`, `ORSM`/`ORDR`, and
`x-outline-*` dial code from `outline-client`) **only after**:

- **100% of server and client nodes in the fleet** have run on `OWF`
  continuously for **at least 2–4 weeks**.
- Zero regressions observed in packet loss (`outline_ws_uplink_carrier_loss_ratio`),
  failover/migration rate (`outline_ss_orphan_udp_dropped_total`), CPU usage,
  and `jemalloc` RSS.
- The `< 30 s` `VLESS` rollback procedure has been verified on a live node.


## Runtime carrier failures

An interrupted OWF stream carries the actual HTTP carrier in its error context.
The uplink manager uses that carrier for the next downgrade. A late H3 failure
cannot advance an H2 cap to H1; an H2 failure can. Clean FIN, target resets
and configuration rejection do not trigger this carrier signal. The cap
applies to new connections and remains subject to the configured downgrade
window and recovery policy.
