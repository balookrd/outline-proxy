<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.png">
    <img src="docs/logo-light.png" alt="outline-proxy logo" width="100%">
  </picture>
</p>

# outline-proxy

`outline-proxy` is a Cargo workspace (monorepo) with an Outline-compatible proxy
built on Shadowsocks AEAD, VLESS, and OWF over WebSocket / XHTTP / HTTP/3. It
contains the server, the client, an aggregating dashboard UI, an Android VPN
client, a macOS menu-bar client, and a Windows system-tray client.

- [`outline-server`](bins/outline-server/) is the server data plane. It
  accepts Shadowsocks AEAD and VLESS traffic over WebSocket (HTTP/1.1,
  RFC 8441 H2, RFC 9220 H3) and XHTTP, as well as OWF over HTTP/XHTTP
  (`owf_h3`, `owf_h2`, `owf_h1`), and relays it to arbitrary TCP/UDP
  destinations.
  Users carry their own `method`, `fwmark`, `enabled` flag and IP `aliases`; the
  server exports Prometheus metrics and can run built-in TLS and QUIC/H3
  listeners and a mesh cluster across nodes.
- [`outline-client`](bins/outline-client/) is the client. It accepts local
  SOCKS5 (and, optionally, TUN) traffic and forwards it over the same carriers,
  with multi-uplink failover, load balancing, health probes and per-uplink /
  direct egress marking (`fwmark` and Unix `dscp` / `direct_dscp`, `0..=63`).
- [`outline-ui`](bins/outline-ui/) serves both the server and the client
  dashboards from one binary (`/ss` and `/ws`). It has no data plane and only
  queries each node's control API.
- [`android/`](android/) is an Android VPN client. It runs the
  `outline-client` uplink stack unchanged under a `VpnService` + Compose UI
  layer.
- [`macos/`](macos/) is a macOS menu-bar client. It switches between the SOCKS5
  system proxy mode (no root) and the TUN mode (L3 VPN over the kernel `utun`
  interface), manages server profiles and shows live logs; it does not need a
  paid Apple Developer account. `./macos/scripts/package-dmg.sh` and GitHub
  Actions build a Universal DMG.
- [`windows/`](windows/) is a Windows desktop client living in the system tray.
  Built with Tauri v2, Svelte 5 and the Wintun driver, it switches between
  SOCKS5 system proxy mode (no admin) and TUN mode (L3 VPN via the Wintun
  driver), manages server profiles, subscriptions and routing, and controls the
  child `outline-client.exe` process. `./scripts/package-windows.sh` and GitHub
  Actions build the installer and portable archive.

The client dials the server; both speak the same wire protocol and share a set
of common crates, which is why they live in one repository.

*Русская версия: [README.ru.md](README.ru.md)*

## Supported protocols and transports

There are two independent axes: the payload protocol (what rides inside) and
the carrier (how it is delivered). The client and the server agree on one pair
per uplink.

| Payload \ Carrier | WebSocket (h1/h2/h3) | XHTTP (h1/h2/h3) | OWF (h1/h2/h3) |
|---|:---:|:---:|:---:|
| Shadowsocks (AEAD / SS2022) | yes | yes | — |
| VLESS | yes | yes | — |
| OWF (TCP & multi-target UDP) | — | — | yes |

XHTTP is a `packet-up` / `stream-one` protocol. VLESS rides it for TCP + UDP on
one path; Shadowsocks rides it on the forward path (client→server) for both TCP
and UDP. By default TCP and UDP use separate server endpoints
(`[[endpoint]] kind = "xhttp_ss_tcp"` / `"xhttp_ss_udp"`, the same split as
`ws_ss_tcp` / `ws_ss_udp` for WebSocket). Optionally they share one combined
endpoint (server `kind = "xhttp_ss"`, client `ss_xhttp_url` + `ss_mode`); the
TCP/UDP split then rides a hidden discriminator in the session id, so a censor
sees one endpoint instead of two. WebSocket has the same combined option
(server `kind = "ws_ss"`, client `ss_ws_url`). Every other cell is supported in
both directions.

The client picks a `transport` + `mode` pair on each uplink:

| `transport` | style | accepted `*_mode` values | dial URL field |
|---|---|---|---|
| `ss` (alias `shadowsocks`; deprecated `ws` / `websocket`) | split | `ws_h1` · `ws_h2` · `ws_h3` · `xhttp_h1` · `xhttp_h2` · `xhttp_h3` | `tcp_ws_url` / `udp_ws_url` (ws) · `tcp_xhttp_url` / `udp_xhttp_url` (xhttp) |
| `ss` | combined | `ws_h1` · `ws_h2` · `ws_h3` · `xhttp_h1` · `xhttp_h2` · `xhttp_h3` | `ss_ws_url` or `ss_xhttp_url` + `ss_mode` |
| `vless` | — | `ws_h1` · `ws_h2` · `ws_h3` · `xhttp_h1` · `xhttp_h2` · `xhttp_h3` | `vless_ws_url` (ws) · `vless_xhttp_url` (xhttp) |
| `owf` | TCP & UDP | `xhttp_h3` · `xhttp_h2` · `xhttp_h1` (`owf_mode`) | `owf_url` + `owf_secret` (+ optional `owf_cookie_name`) |

Mode aliases: `h1` / `http1` → `ws_h1`, `h2` → `ws_h2`, `h3` → `ws_h3`.

### Carriers

- WebSocket h1 / h2 / h3: RFC 6455, RFC 8441 (H2 Extended CONNECT), RFC 9220
  (H3 Extended CONNECT). Carries both payloads. Note: the server's H2
  `SETTINGS` frame omits `SETTINGS_ENABLE_CONNECT_PROTOCOL` to match stock
  Caddy (no RFC 8441 on the built-in listener), so `ws_h3` descends directly
  to `ws_h1` when QUIC fails.
- XHTTP has two sub-modes: `packet-up` (each packet is its own request, works on
  h1 / h2 / h3) and `stream-one` (a single bidirectional POST; it needs
  multiplexing, so on h1 the client always selects `packet-up`, and a direct h1
  `stream-one` POST to the server is routed through `[http_fallback]` /
  `unmatched_route_response` without `505` or `x-padding`). H2 and H3 default
  to `stream-one` unless `?mode=packet-up` is specified. It carries VLESS
  (TCP + UDP) and Shadowsocks (forward-path TCP + UDP).
- OWF (Outline Wire Format): server `[[endpoint]] kind = "owf"`
  (`cookie_name`, default `"sid"`, authenticated with per-user `owf_secret`),
  with always-on `0..=256` B padding and `EarlyShaper` on H2/H3 `stream-one`,
  plus H1 `packet-up` (`GET` + `POST /<seq>`). Client `transport = "owf"`
  carries TCP and multi-target UDP (RFC 9297 `H3 DATAGRAM` with stream `0x06 UDP`
  fallback) across the full `owf_h3 ↔ owf_h2 ↔ owf_h1` ladder
  (`owf_mode = "xhttp_h3"` / `"xhttp_h2"` / `"xhttp_h1"`; H1 capped at 6
  concurrent flows per server). It supports end-to-end cross-transport TCP and
  UDP `Resume` natively inside `OPEN` / `OPEN_OK` frames (no `x-outline-*`
  headers or `ORSM`/`ORDR` frames, `DownlinkRing ≥ 64 KiB`, bounded `32`-packet
  / `64 KiB` parked UDP buffer, live-session preemption, and client
  `retire_for_migration`) as well as cluster `shared_resume` and
  `home_affinity` over `mesh_relay` (`MeshProtocol::Owf`,
  `FLAG_OWF = 0x40`). Canonical `owf://` share links are supported end-to-end
  in `outline-client`, `access-keys`, `outline-ui`, and the `Android`, `macOS`,
  and `Windows` apps; see the [OWF rollout runbook](docs/OWF-ROLLOUT.md).

Automatic fallback works per uplink, including mid-session: WebSocket descends
`ws_h3 → ws_h1` (and explicit `ws_h2 → ws_h1`), XHTTP descends
`xhttp_h3 → xhttp_h2 → xhttp_h1`, and OWF descends `owf_h3 → owf_h2 → owf_h1`.

### Outline compatibility

Shadowsocks over WebSocket is the path the Outline apps speak. The access-key
generator [`access-keys`](access-keys/) emits an Outline access key
(`$type: websocket`, TCP + UDP) for a user when the server has a split
`ws_ss_tcp` / `ws_ss_udp` endpoint pair. Shadowsocks over XHTTP works only with
the bundled `outline-client` client and has no Outline key; for each combined
endpoint (`ws_ss` / `xhttp_ss`) the generator emits an `ss://…` share link
(SIP002 userinfo) for that client instead. VLESS endpoints (`ws_vless` /
`xhttp_vless`) get a `vless://…` share link, and OWF endpoints (`kind = "owf"`)
get an `owf://…` share link (`owf://<base64url(owf_secret)>@host:port/path?sni=...&fp=chrome`)
for users with `owf_secret`.

## Layout

```
outline-proxy/
├── bins/
│   ├── outline-server/    # server binary  (+ its README, CHANGELOG, docs/)
│   ├── outline-client/    # client binary  (+ its README, CHANGELOG, docs/)
│   ├── outline-windows/   # Windows client GUI (Tauri v2 + Svelte 5 frontend & IPC)
│   └── outline-ui/        # aggregating dashboard UI (+ its README)
├── android/               # Android VPN client (separate workspace: Rust core + Gradle/Kotlin app)
├── macos/                 # macOS menu-bar client (Swift/AppKit)
├── windows/               # Windows desktop client documentation and architecture
├── crates/                # shared crates (wire protocol, transport, uplink, tun, crypto, routing, …)
├── vendor/                # patched h3, sockudo-ws, quinn-proto, rustls, hyper (single copy, workspace-level)
├── .cargo/config.toml     # cross-build aliases (server-* / client-* / ui-*)
├── .github/workflows/     # CI: lint/test gate, unified release / tag pipelines, per-component nightlies
├── AGENTS.md              # contributor guidelines + monorepo invariants
├── PATCHES.md             # what each vendored crate changes against upstream
└── Cargo.toml             # workspace root: members, version, profiles, [patch.crates-io]
```

Per-component documentation lives next to each component:
[server README](bins/outline-server/README.md) ·
[client README](bins/outline-client/README.md) ·
[dashboard UI README](bins/outline-ui/README.md) ·
[Android client README](android/README.md) ([initial setup](android/SETUP.md)) ·
[macOS client README](macos/README.md) ·
[Windows client README](windows/README.md). More detail is under each
`bins/*/docs/`: server architecture and session resumption, client uplink
configurations, TUN PMTUD and TUN GSO.

Cross-cutting topics under [`docs/`](docs/):
[carrier padding](docs/PADDING.md) ·
[SS-UDP record framing over XHTTP](docs/XHTTP-UDP-RECORDS.md) ·
[outbound IPv6 source selection](docs/OUTBOUND-IPV6.md) ·
[server mesh cluster](docs/CLUSTER.md) ·
[cluster deployment](docs/CLUSTER-DEPLOY.md) ·
[OWF rollout and rollback](docs/OWF-ROLLOUT.md).

[`scripts/code-index.py`](scripts/code-index.py) generates a local structural
map of the workspace (packages, files, top-level items); usage is in
[`docs/CODE-INDEX.md`](docs/CODE-INDEX.md).

## Build

Both binaries are Rust edition 2024.

```bash
# whole workspace
cargo build --release
cargo test --workspace --exclude sockudo-ws --exclude outline-windows

# a single binary
cargo build --release -p outline-server
cargo build --release -p outline-client

# musl cross-builds via cargo-zigbuild aliases (need cargo-zigbuild + zig)
cargo server-release-musl-x86_64
cargo client-release-musl-aarch64
cargo ui-release-musl-aarch64
```

`sockudo-ws` is an explicit workspace member, so a bare `--workspace` includes
it; CI excludes it, and so does the test command above.

`rustls` uses the `aws-lc-rs` provider across the workspace. The HTTP/3
WebSocket path depends on the patched `vendor/h3` and `vendor/sockudo-ws`; the
patches to all six vendored crates are described in [`PATCHES.md`](PATCHES.md).
See [`AGENTS.md`](AGENTS.md) for the monorepo invariants and the exact CI gate
commands.

The Android client lives under [`android/`](android/) as a separate Cargo
workspace (the root `cargo build --workspace` does not reach it) plus a
Gradle/Kotlin app; build it from there, see [its README](android/README.md).
The macOS app is built via `./macos/scripts/package-dmg.sh` (see [its README](macos/README.md)),
and the Windows installer is packaged with `./scripts/package-windows.sh` (see [its README](windows/README.md)).

## Releases

All six deliverables share a single CalVer version (`vYY.M.PATCH`, e.g. `v26.11.0`)
published under one unified GitHub Release (`Tag Release`):

- `outline-server` (server, `x86_64` and `aarch64` musl)
- `outline-client` (client, `x86_64` and `aarch64` musl)
- `outline-ui` (dashboard UI, `x86_64` and `aarch64` musl)
- Android app (`outline-proxy-<version>-arm64-v8a.apk`)
- macOS app (`OutlineProxy-v<version>-macOS-Universal.dmg`)
- Windows app (`OutlineProxy-v<version>-Windows-x86_64.zip`)

Pushes to `main` still publish per-component rolling prereleases (`server-nightly`,
`client-nightly`, `ui-nightly`, `android-nightly`, `macos-nightly`, `windows-nightly`).
Each nightly workflow has a path filter, so only affected components rebuild;
the Android, macOS and Windows filters also cover the client and the shared and
vendored crates their native code links. Release notes for each rolling prerelease
follow the same path scope and fall back to a `Maintenance` section
(`refactor`/`chore`/`build`/`ci`) when no `feat`/`fix`/`perf`/`style` commits
have landed since the last CalVer release.

The manual *Release* workflow takes an optional `YY.M` series (defaulting to the
current UTC month), computes the next patch version from existing `vYY.M.*`
tags, writes it to `[workspace.package]` in the root `Cargo.toml`, both
`Cargo.lock` files, `android/rust/Cargo.toml`, `bins/outline-windows/tauri.conf.json`,
and `macos/Resources/Info.plist`, pushes a `release: cut v<version>` commit to
`main`, and prints the `git tag -s v<version>` command to run locally. Pushing that
signed tag starts *Tag Release*, which builds all six platforms in parallel and
publishes the unified release as `latest`.

### Installing the Android app

The app is not in any store. Each release attaches a signed APK
(`outline-proxy-<version>-arm64-v8a.apk`, or
`outline-proxy-nightly-<sha>-arm64-v8a.apk` on the rolling tag) to its GitHub
release; download it and open it to install. An installed build can also fetch
its own updates: tapping the version label at the bottom of the home screen
checks the channel that build came from, downloads the APK into Downloads and
hands it to the system installer. The app never installs anything itself, so it
does not request the install permission. See
[`android/SETUP.md`](android/SETUP.md) for a step-by-step initial setup and
background-reliability guide.

## License

GPL-3.0, see [LICENSE](LICENSE).
