# Outline Proxy — macOS client

Russian version: [README.ru.md](README.ru.md).

Native macOS menu-bar client (Apple Silicon and Intel) for the `outline-client`
proxy engine (OWF, VLESS, Shadowsocks AEAD, XHTTP, HTTP/3, padding, failover).
The Swift app starts the engine as a child process and manages the system
proxy, the profiles and the subscriptions around it.

The interface is in Russian only; below, UI labels are quoted as they appear,
with an English gloss.

## Features

- Two operating modes:
  - SOCKS5 (system proxy). Runs without root. The engine listens on
    `127.0.0.1:1080`, and the app sets it as the SOCKS proxy of the active
    network services via `/usr/sbin/networksetup`. Only applications that honour
    the system proxy settings use it.
  - TUN (full L3 VPN). Traffic goes through a macOS `utun` interface
    (`com.apple.net.utun_control`). The helper `tun-runner.sh` runs the engine
    as root, adds host routes to the servers (so the tunnel does not route
    itself) and default sub-routes through the `utun` peer `10.0.85.1`.
    This captures traffic of every process, including CLI tools and DNS.
- Passwordless TUN start. The **Настроить...** ("Configure…") button in
  Settings asks for the administrator password once, installs both
  `tun-runner.sh` and `outline-client` to `/Library/Application Support/OutlineProxy/`
  with `root:wheel 0755` permissions, prepares `/var/run/outline-proxy` (`0755`),
  and writes a strictly scoped `NOPASSWD` rule for that runner path to
  `/etc/sudoers.d/outline-proxy`. The helper executes only the fixed system-installed
  binary, ignoring arbitrary CLI arguments, and stores TUN runtime state inside
  `/var/run/outline-proxy`. On app updates, SHA-256 digests of the system copies
  are checked against the app bundle and refreshed on the next privileged TUN
  connect (or via **Обновить...** in Settings), keeping 1-click `NOPASSWD` intact
  afterwards. The **Удалить** ("Remove") button removes the rule and the system
  binaries.
- IPv6 leak protection in TUN mode: while TUN is active, `tun-runner.sh` applies
  IPv6 `reject` routes via loopback (`::/1` and `8000::/1`), preventing IPv6
  traffic from bypassing the tunnel on dual-stack networks while letting sockets
  fall back to IPv4 immediately without blackhole timeouts.
- DNS management in TUN mode: after setting up the TUN routes, `tun-runner.sh` saves the
  active service DNS in `/var/run/outline-proxy/dns.backup` and switches it to
  `127.0.0.1`, where the built-in `outline-tun` DNS proxy (UDP and TCP) handles
  queries. For an uplink hostname, the proxy first queries the original system
  resolver through the physical interface when one is detected and its address
  differs from `1.1.1.1` and `8.8.8.8`. It gives the system resolver a 250 ms
  grace window, returns system `NOERROR` and `NXDOMAIN` replies to the client,
  and queries `1.0.0.1` and `8.8.4.4` in parallel over their `/32` bypass routes
  after another response code, transport error, or the grace expiration. A
  still-pending system query keeps racing and can win while fallback queries are
  unresolved. With no system resolver, it starts with the fallback pair. For
  other names, it queries `1.1.1.1` and `8.8.8.8` in parallel through the
  tunnel. A parallel lookup returns the first `NOERROR` immediately. It returns
  an error reply after all attempts finish if none returned `NOERROR`.
  The original DNS is restored on normal stop, by a watchdog if `outline-client`
  exits unexpectedly, and by `DnsBackupManager` on the next app start. Loopback
  is used because a resolver pinned to the Wi-Fi service goes out `en0`, and
  third-party DNS filters such as AdGuard intercept port 53 traffic to
  non-loopback addresses.
  The helper serializes TUN start, stop and DNS recovery with a kernel file
  lock on `/var/run/outline-proxy/lifecycle.flock`, acquired through macOS's
  `/usr/bin/perl`. A process waits up to 10 seconds for the lock. The kernel
  releases it when the last descriptor referring to it closes.
  The helper reads the original DNS before changing it and verifies that the
  service uses `127.0.0.1` before reporting a successful start. If either check
  fails, it stops the tunnel, clears its routes and attempts DNS recovery.
  If recovery fails, the helper reports an error and keeps the backup for a
  retry. Startup recovery checks for a live tunnel under the same lock.
- Menu-bar item: connect/disconnect, status, mode and server selection.
- "TCP only" mode (no HTTP/3), a switch in Settings and in the menu-bar menu.
  It rewrites `xhttp_h3` to `xhttp_h2` in `owf_mode`, `vless_mode`, `ss_mode`,
  `tcp_mode`, and `udp_mode`, and replaces `h3` with `h2` (or inserts `alpn=h2` for `owf://` links
  that omit `alpn=`). Use it on networks
  where UDP 443 is blocked or throttled: without it the engine waits for the
  H3 handshake to time out before falling back to H2. Toggling it while
  connected reconnects the tunnel.
- Profiles and subscriptions: import of `owf://`, `vless://`, and `ss://`
  share links (also wrapped in `outline://`), from the clipboard as well. VLESS
  and SS links require `type=xhttp`. Subscription URLs must use `https://` and serve `.toml` or `.txt` lists of
  of subscription URLs (strictly `https://` serving `.toml` or `.txt` lists of
  share links, with response size limits and format checks) that are re-fetched
  automatically. `owf://` profiles automatically enable `[padding] enabled = true`.
- Main menu (Файл, Правка, Вид, Окно, Справка — File, Edit, View, Window,
  Help) with shortcuts: `Cmd+Q` (quit, removing the system proxy and routes),
  `Cmd+W` (close window), `Cmd+,` (settings), `Cmd+O` (main window), `Cmd+L`
  (logs), `Cmd+Shift+C` (connect/disconnect), `Cmd+M` (minimise), `Cmd+H`
  (hide), plus `Cmd+Z`/`Cmd+Shift+Z`, `Cmd+X`, `Cmd+C`, `Cmd+V`, `Cmd+A` in text
  fields.
- Log window with the engine output and a **Копировать всё** ("Copy all")
  button.
- Cleanup on exit. On quit and on SIGINT/SIGTERM the app removes the system
  proxy and, in TUN mode, the routes. After a crash, the stale
  `127.0.0.1:1080` proxy is switched off at the next launch, and
  `tun-runner.sh` removes leftover routes before it starts a new tunnel.

## Requirements

- macOS 13.0 (Ventura) or later (`LSMinimumSystemVersion`, `Package.swift`).
- Swift 5.9+ (`swift-tools-version: 5.9`). Xcode Command Line Tools are
  enough; full Xcode is not required.
- Rust stable 1.88+: the workspace uses edition 2024 and let-chains.
  [verify: minimum Rust version, `rust-version` is not set in `Cargo.toml`]

## Building and running

Build the app bundle:

```bash
./macos/scripts/package-app.sh
```

The script:

1. Builds `outline-client` in release mode (`cargo build -p outline-client --release`).
2. Builds the Swift app (`swift build -c release`).
3. Assembles `macos/dist/Outline Proxy.app`: the Swift binary in
   `Contents/MacOS/OutlineProxy`; the engine, `tun-runner.sh` and image assets in
   `Contents/Resources/`; `Info.plist` with the version, commit, channel and
   build date written in by `PlistBuddy`.
4. Signs the bundle ad-hoc (`codesign --force --deep --sign -`).

To restore the standard artwork after the holidays, set `CFBundleIconFile`
back to `AppIcon` in [`Resources/Info.plist`](Resources/Info.plist) and
select `brand_logo_dark` and `brand_logo_light` in
[`ThemeManager.swift`](Sources/OutlineProxy/UI/ThemeManager.swift).
Rebuild the app and DMG. The DMG volume uses the icon selected by the app bundle.

Launch:

```bash
open "macos/dist/Outline Proxy.app"
```

The shield icon appears in the menu bar.

## Switching modes

- From the menu-bar menu: click the shield icon and pick a mode under
  **Режим работы:** ("Operating mode"): **SOCKS5 (Системный прокси)** or
  **TUN (Полный VPN)**.
- From Settings (`Cmd+,`): pick the mode in the drop-down at the top.

If the tunnel is up, the app disconnects and reconnects in the new mode
about 0.6 s later.

## Installing from a DMG

Download `OutlineProxy-*-macOS-Universal.dmg` from GitHub Releases
(`macos-nightly` or a `v*` release tag), open it and drag Outline Proxy into
Applications.

On the first launch macOS will most likely refuse to open the app and offer to
move it to the Trash. The browser marks downloaded files with the
`com.apple.quarantine` attribute, the mark carries over to the app copied out of
the DMG, and Gatekeeper checks every marked app. The build is signed ad-hoc,
without an Apple Developer ID or notarization, so the check fails. Allow it in
one of two ways:

- Through System Settings: close the dialog with **Done**, open **System
  Settings → Privacy & Security**, find the message about Outline Proxy at the
  bottom and click **Open Anyway**, then confirm with your password. Recent
  macOS versions no longer offer the right-click → **Open** shortcut, so
  Settings is the only way through the UI.
- From Terminal: remove the mark from the installed app:

  ```bash
  xattr -dr com.apple.quarantine "/Applications/Outline Proxy.app"
  ```

This is needed only once, for an app installed from a browser-downloaded DMG.
Updates installed by the app itself (see below) download the DMG without a
browser, carry no quarantine mark and open without the dialog.

## Updates

The app updates itself from GitHub Releases, following its own build channel:
a release build follows the repository's latest `v*` release (`/releases/latest`), a
nightly build follows the rolling `macos-nightly` tag and updates whenever the
published DMG was built from a different commit.

- Checking: click the version line at the bottom of the main window, or choose
  **Проверить обновления...** ("Check for updates") in the menu-bar menu. A
  silent background check also runs on every cold launch (after 10 seconds) and
  every 7 days while the app stays open; a found build only shows up in the
  footer and the menu, nothing is downloaded until you ask.
- Installing: the dialog shows the release notes and the **Установить и
  перезапустить** ("Install and relaunch") button. The app downloads the DMG
  bypassing the system proxy (so in SOCKS5 mode the download does not depend on
  the tunnel), verifies it against the release's `SHA256SUMS.txt`, unpacks it
  next to the installed bundle, checks the bundle signature and identifier,
  quits, swaps the bundles and relaunches. A tunnel that was up reconnects by
  itself (in TUN mode without a password prompt only if the sudoers rule is
  configured). If the swap fails, the old bundle is restored. The swap log is
  `~/Library/Logs/OutlineProxy/update.log`.
- Manual fallback (as on Android): when the bundle cannot be replaced in place
  (no write access to its folder, the app runs from an App Translocation copy, a
  development run outside an `.app`) or the in-place install fails, the
  verified DMG is saved to `~/Downloads` and opened in Finder; drag Outline
  Proxy into Applications, replacing the old copy.

Builds without this updater (nightly `4c7821c4` and older) have to be updated
manually once.

## Building a DMG

`package-dmg.sh` builds the app (unless told otherwise) and packs it into a
compressed (`UDZO`) DMG with an `/Applications` symlink for drag-and-drop
installation:

```bash
# Host architecture:
./macos/scripts/package-app.sh --dmg
# or directly:
./macos/scripts/package-dmg.sh

# Universal binary (arm64 + x86_64, joined with lipo):
./macos/scripts/package-dmg.sh --arch universal
```

`package-dmg.sh` options:

| Option | Default | What it does |
|---|---|---|
| `--arch <native\|universal\|aarch64\|x86_64>` | `native` | Target architecture of both binaries |
| `--version <version>` | `[workspace.package].version` from root `Cargo.toml` | Version in the DMG file name |
| `--output-dir <dir>` | `macos/dist` | Where the DMG is written; a relative path is taken from the repository root |
| `--dmg-name <name>` | see below | Exact DMG file name |
| `--app-path <path>` | — | Use an already built `.app`; implies `--skip-build` |
| `--skip-build` | — | Do not build; pack the existing `macos/dist/Outline Proxy.app` |

Default file names: `OutlineProxy-v<version>-macOS.dmg` for `native`,
`OutlineProxy-v<version>-macOS-Universal.dmg` for `universal`,
`OutlineProxy-v<version>-macOS-<arch>.dmg` otherwise. The checksum is written
next to it as `<dmg-name>.sha256`.

## CI and releases

| Workflow | Trigger | What it does |
|---|---|---|
| `.github/workflows/macos-nightly-release.yml` | Push to `main` touching `macos/**`, `bins/outline-client/**`, `crates/**`, `vendor/**`, `Cargo.toml`, `Cargo.lock`, `.cargo/**`; manual dispatch | Builds `OutlineProxy-nightly-<sha8>-macOS-Universal.dmg` and updates the rolling `macos-nightly` release |
| `.github/workflows/tag-release.yml` | Push of a unified `v*` tag | Builds `OutlineProxy-v<version>-macOS-Universal.dmg` alongside the other platforms, writes `SHA256SUMS.txt`, generates release notes with `git-cliff` and publishes a unified GitHub release |
| `.github/workflows/release.yml` | Manual (`workflow_dispatch`) | Bumps the unified CalVer version across workspace manifests and commits `release: cut v...` to `main` |

## Device ID (`device_id`)

`DeviceIdStore` derives a stable 16-character lowercase hex `device_id` (first 8 bytes of SHA-256 over the persistent host/platform UUID) and injects `device_id = "..."` into the top-level TOML passed to `outline-client` (unless the user config already defines `device_id`). OWF carriers send this value inside the `OPEN` frame so the server's `DeviceTracker` can report per-device active counts and payload metrics without leaking hardware identifiers.
