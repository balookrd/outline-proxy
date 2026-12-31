# Outline Proxy — Windows client

Russian version: [README.ru.md](README.ru.md).

Native Windows 10/11 (x86_64) client living in the system tray. Built with
Tauri v2, Svelte 5, Tailwind CSS and the `outline-client` network core (OWF,
VLESS, Shadowsocks AEAD, XHTTP, HTTP/3, padding, failover).

- **GUI shell (Frontend & IPC)**: Tauri v2 + Svelte 5 + Tailwind CSS (WebView2,
  compact window with light/dark themes).
- **Network core (Data Plane)**: `outline-client.exe`, the client binary of the
  `outline-proxy` monorepo.
- **L3 VPN adapter**: Wintun driver `0.14.1` (`wintun.dll`).
- **Privileged Windows service**: `outline-proxy-service.exe`
  (service `OutlineProxyTun`) runs the core in TUN mode as LocalSystem without
  UAC on every connect and streams core logs to the GUI.

The UI is in Russian; all labels and dialogs are tuned for a native Windows
experience.

## Architecture

The application is a modular system:

- **GUI frontend**: Svelte 5 (Runes), TypeScript, Tailwind CSS, Vite. Compact
  window with responsive light/dark themes, tunnel control cards, server profile
  list, live log viewer, and settings dialogs.
- **Application backend (Tauri v2 + Rust Edition 2024)**:
  - `commands.rs` — Tauri commands: connect/disconnect, profiles,
    subscriptions, settings, logs, updates. Before a TUN connect it checks and,
    if needed, installs/syncs the service.
  - `process_controller.rs` — network-core lifecycle: in SOCKS5 mode starts the
    child `outline-client.exe` as the regular user; in Windows TUN mode drives
    the `OutlineProxyTun` service and its background state/log monitor.
  - `tun_service/` — service IPC protocol, Windows named-pipe client, service
    engine (single child process, log ring buffer, config ACL, Job Object) and
    installer/synchronizer for `%ProgramFiles%\OutlineProxy`.
  - `profile_store.rs` — persistent storage for server profiles, settings and
    subscriptions in `%APPDATA%\OutlineProxy` (`profiles.json` and `device_id`).
    Supports `owf://`, `vless://`, and `ss://` share links (including
    `outline://` wrappers) and `https://` `.toml`/`.txt` subscriptions. VLESS and
    SS links require `type=xhttp`; `owf://` profiles keep `[padding] enabled = true`.
    An empty subscription
    cache is refreshed on connect before config generation.
  - `device_id.rs` — deterministic, non-portable 16-hex OWF `device_id`
    derivation (`SHA-256("outline-owf-device-id-v1:" || MachineGuid)[0..8]`,
    with `%APPDATA%\OutlineProxy\device_id` fallback) and TOML injection.
  - `config_generator.rs` — renders the core configuration and applies
    **TCP only** (global or per-profile): rewrites `xhttp_h3` to `xhttp_h2` in
    `owf_mode`, `vless_mode`, `ss_mode`, `tcp_mode`, and `udp_mode`, and
    rewrites/inserts `alpn=h2` on `owf://` links.
  - `traffic_monitor.rs` — traffic counters via `GetIfTable2`: in TUN mode sums
    only the Outline/Wintun adapter, in SOCKS5 all active non-loopback
    interfaces.
  - `tray.rs` — Windows notification area (System Tray) integration: tray icon
    and context menu for quick connect, profile/mode switching, and exit.
  - `updater.rs` / `version.rs` — update check and safe installation with
    checksum verification and auto-reconnect.
- **Dedicated `outline-proxy-service.exe` binary**: Windows service and its
  installer (see below).

## System requirements

- **OS**: Windows 10 (version 1809+, build 17763+) or Windows 11 (64-bit x86_64).
- **WebView2**: preinstalled on Windows 11 and modern Windows 10. If missing,
  the app offers to download Microsoft's Evergreen Bootstrapper.
- **Privileges**:
  - **SOCKS5 mode**: no administrator rights required. The system proxy is
    configured per-user via WinINet API.
  - **TUN mode**: the first TUN connect needs **one UAC** to install the
    `OutlineProxyTun` service and copy its files into
    `%ProgramFiles%\OutlineProxy\`. Subsequent connects need no UAC. After an
    app update one additional UAC may be needed to sync the TUN component.

## Operating modes

### 1. SOCKS5 (system proxy)

- The GUI starts `outline-client.exe` as the regular user with a local listener
  on `127.0.0.1:1080`.
- The app calls WinINet API (`InternetSetOptionW` with
  `INTERNET_OPTION_SETTINGS_CHANGED` / `INTERNET_OPTION_REFRESH`) and writes
  `ProxyEnable = 1`, `ProxyServer = 127.0.0.1:1080` to
  `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`.
- Does not touch network interfaces or drivers; disconnecting resets the system
  proxy.

### 2. TUN (full L3 VPN adapter)

- On Windows the GUI does not spawn the core via UAC directly: it sends the TOML
  to the `OutlineProxyTun` service over a named pipe. The service launches the
  fixed `%ProgramFiles%\OutlineProxy\outline-client.exe` as LocalSystem.
- The core creates the `OutlineProxy` Wintun adapter (static IPv4
  `10.0.85.2/24`), configures DNS `1.1.1.1`/`8.8.8.8` and routes:
  - per-server host routes via the physical gateway;
  - the `0.0.0.0/1` + `128.0.0.0/1` route pair via the Wintun interface.
- Captures all system IPv4 traffic (TCP, UDP, DNS, CLI tools, games, background
  services).
- On stop/service shutdown the adapter and routes are removed and the temporary
  config is deleted.

## Privileged TUN service (`OutlineProxyTun`)

Full service, IPC protocol and diagnostics reference:
[`docs/TUN-SERVICE.md`](docs/TUN-SERVICE.md).

### Layout

No separate installer is required: all files ship in the portable zip and are
copied into a protected directory on the first TUN connect:

- `%ProgramFiles%\OutlineProxy\outline-proxy-service.exe` — the service and its
  CLI installer;
- `%ProgramFiles%\OutlineProxy\outline-client.exe` — network core (same version
  as the GUI);
- `%ProgramFiles%\OutlineProxy\wintun.dll` — Wintun driver.

The service is registered as `OutlineProxyTun` (`SERVICE_WIN32_OWN_PROCESS`,
auto-start, LocalSystem account). Named pipe: `\\.\pipe\OutlineProxyTun-v1`
with SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;<user-sid>)` — access only to
SYSTEM, Administrators and the installer user SID stored in
`%ProgramData%\OutlineProxy\run\pipe_user.sid` (protected by an
Administrators/SYSTEM-only ACL).

### Install, update and uninstall

1. Before a TUN connect the GUI sends `Ping` to the service. If the service does
   not answer or its version/commit differs from the running GUI, the GUI
   launches `outline-proxy-service.exe --install-service` through UAC (one
   dialog).
2. The elevated installer stops the old service, copies
   `outline-proxy-service.exe`, `outline-client.exe` and `wintun.dll` to
   `%ProgramFiles%\OutlineProxy\`, creates/updates the service and starts it.
3. The in-app updater replaces files in the app folder as before; on the first
   TUN connect after an update the GUI detects the version mismatch and syncs
   Program Files with the same `--install-service` (one UAC per update, not per
   connect).
4. Uninstall: run `uninstall-tun-service.cmd` (or
   `uninstall-tun-service.ps1`) from the app folder — the script self-elevates
   through UAC, stops and removes the `OutlineProxyTun` service and the
   `%ProgramFiles%\OutlineProxy\` directory. Manual elevated command:
   `"%ProgramFiles%\OutlineProxy\outline-proxy-service.exe" --uninstall-service`.

### IPC protocol

One JSON line per request, one JSON line per response; line limit 2 MiB, TOML
limit 512 KiB, every request carries `protocol: 1`.

- `Ping { protocol }` → service version and commit.
- `Connect { protocol, config_toml }` → validates the config, writes it to
  `%ProgramData%\OutlineProxy\run\config-{stamp}-{pid}-{nonce}.toml` with an ACL granting only
  SYSTEM/Administrators, launches the core with `--config <path>` and
  `CREATE_NO_WINDOW`, pipes stdout/stderr. One active tunnel only; a second
  `Connect` is rejected.
- `Stop { protocol }` → terminates the child process and removes the config.
- `Status { protocol, after_log_seq }` → state (`Stopped`/`Starting`/`Running`/
  `Stopping`/`Error`), `pid`, `uptime_secs`, `exit_code`, new log lines with
  monotonic sequence numbers (1000-line ring buffer, up to 200 lines per
  response), `next_log_seq`.

The GUI polls `Status` once per second while the tunnel is active and forwards
logs to «Журнал (логи)» (the core's stdout/stderr is now visible in TUN mode
too). If the GUI stops polling for more than 5 seconds (closed or crashed), the
service stops the tunnel itself. The child process is attached to a Job Object
with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, so it cannot outlive the service.

### Security

- The service launches only the fixed path inside
  `%ProgramFiles%\OutlineProxy\`; no executable paths or arguments come from the
  client (only TOML data).
- The config contains secrets (keys/passwords), so the `run` directory and
  config file are created with a restricted ACL (`icacls`: SYSTEM and
  Administrators only).
- Privileged binaries live in Program Files (admin-only writes), never in the
  user-writable zip extraction folder.
- The build is not Authenticode-signed yet: UAC shows "Unknown publisher".

## Update check and auto-update

The client has a built-in update check and installation mechanism with no
external installer. The build channel is fixed at compile time via
`OUTLINE_BUILD_CHANNEL`:

- **`nightly`** (default): checks the `windows-nightly` release tag in GitHub
  API (`https://api.github.com/repos/balookrd/outline-proxy/releases/tags/windows-nightly`),
  comparing the asset commit hash with the running binary (prefix matching and
  `-dirty` suffix stripping supported).
- **`release`**: queries `/releases/latest`, validates the CalVer `v*` tag and
  downloads `OutlineProxy-v<ver>-Windows-x86_64.zip`.

### Interactive footer and background check

- The footer shows the version: `nightly · v26.12.1 (90cdc3b2)` or `v26.12.1`.
  Clicking runs a manual check (`проверка обновлений…` → `актуальная версия` for
  4 seconds or `доступно <label>` with the `UpdateModal` dialog).
- A silent background check runs 5 seconds after start and then weekly based on
  `lastUpdateCheck` in `profiles.json`. When an update is available the footer
  shows `доступно <label> — нажмите`.
- Clicking the footer version or the tray items **Check for Updates...** /
  **Install Update...** runs a manual check/install.

### Checksum verification and extraction

1. The app downloads `SHA256SUMS.txt` from the release assets.
2. The zip is streamed (`reqwest`), SHA-256 is computed on the fly via `sha2`,
   and progress is shown in `UpdateModal`.
3. On digest mismatch the temporary archive is deleted and installation aborts.
4. Extraction into a `%TEMP%` staging directory validates every path through
   `zip_file.enclosed_name()` (Zip-Slip protection).

### File replacement (`apply_update.cmd`) and auto-reconnect

1. If the tunnel is active, `settings.reconnect_after_update = true` is set and
   the service/core is stopped (`Stop`).
2. A detached `outline_update_<pid>.cmd` (`CREATE_NO_WINDOW | DETACHED_PROCESS`)
   waits for the app PID to exit, copies staging files into the app folder
   (`xcopy /Y /Q /E`, including the new `outline-proxy-service.exe`), starts the
   new `OutlineProxy.exe`, and deletes itself.
3. The new instance clears the reconnect flag, refreshes the subscription if
   needed, and brings the tunnel back up after 1 second. In TUN mode, if the
   service version differs, one UAC sync of `%ProgramFiles%\OutlineProxy\` is
   requested.

## Build and packaging

Windows client packaging is automated by `scripts/package-windows.sh`.

To restore the standard artwork after the holidays, remove `new-year/` from
the `bundle.icon` paths in [`tauri.conf.json`](tauri.conf.json). In
[`Header.svelte`](frontend/src/components/Header.svelte), select
`brand_logo_dark.png` and `brand_logo_light.png` again, then rebuild the package.

### Environment requirements

- **Rust**: `nightly` or `stable` toolchain with the
  `x86_64-pc-windows-msvc` target (`rustup target add x86_64-pc-windows-msvc`).
- **Node.js**: Node 20+, `pnpm` package manager.
- **Cross-compilation tools** (building on macOS/Linux): `cargo-xwin`
  (`cargo install cargo-xwin`), LLVM and LLD (`brew install llvm lld` on macOS).
  On Windows: Visual Studio 2022 Build Tools ("Desktop development with C++",
  Windows SDK, MSVC v143) and Rust with the default MSVC target.

### Build commands

Check the environment without compiling:

```bash
./scripts/package-windows.sh --check-only
```

Full release package build:

```bash
./scripts/package-windows.sh
```

Core-only build (`outline-client.exe`) with Wintun, no GUI:

```bash
./scripts/package-windows.sh --skip-ui
```

The script:

1. Downloads and SHA-256-verifies the official `wintun-0.14.1.zip` and extracts
   `wintun.dll`.
2. Builds `outline-client.exe` for `x86_64-pc-windows-msvc` (release).
3. Builds frontend assets via `pnpm build` (`windows/dist`).
4. Builds `OutlineProxy.exe` and `outline-proxy-service.exe`.
5. Packages `OutlineProxy.exe`, `outline-proxy-service.exe`, `outline-client.exe`,
   `wintun.dll`, `uninstall-tun-service.cmd`, `uninstall-tun-service.ps1` into
   `dist/windows/OutlineProxy-x86_64.zip` plus `SHA256SUMS.txt`.

Manual native build in Windows PowerShell:

```powershell
cd windows
pnpm install --frozen-lockfile
pnpm build
cd ..
cargo build -p outline-client --release --target x86_64-pc-windows-msvc
cargo build -p outline-windows --release --target x86_64-pc-windows-msvc
```

`target\x86_64-pc-windows-msvc\release\` will contain `outline-client.exe`,
`outline-proxy-service.exe` and `OutlineProxy.exe` (the GUI binary may be named
`outline-windows.exe`; the packaging script accepts both).

## Testing and debugging

### Data locations

- `%APPDATA%\OutlineProxy\profiles.json` — profiles, subscriptions, settings.
- `%APPDATA%\OutlineProxy\device_id` — fallback `device_id` file.
- `%TEMP%\outline_client_<hex>.toml` — temporary config for SOCKS5/local spawn;
  removed on normal stop.
- `%ProgramFiles%\OutlineProxy\` — privileged copies of the service, core and
  Wintun.
- `%ProgramData%\OutlineProxy\run\config-{stamp}-{pid}-{nonce}.toml` — temporary config of a TUN
  session (SYSTEM/Administrators ACL only); removed after stop/core exit.

### SOCKS5 check

1. Launch `OutlineProxy.exe` with a normal double-click.
2. Import a server or subscription URL, select **SOCKS5** mode.
3. Click **«Подключить»** — status becomes «Подключено»; in
   *Settings → Network & Internet → Proxy* the proxy `127.0.0.1:1080` must be
   enabled. Check `https://ipinfo.io` in a browser.
4. **«Отключить»** resets the system proxy.

### TUN check

1. Switch mode to **TUN (VPN)** and click **«Подключить»**.
2. On first install one UAC appears for `outline-proxy-service.exe` ("Allow
   this app to make changes..."). Click **Yes**. Verify the service:
   ```powershell
   Get-Service OutlineProxyTun
   ```
   State `Running`, start type `Automatic`.
3. Verify the adapter and routes:
   ```powershell
   Get-NetAdapter | Where-Object { $_.InterfaceDescription -like "*Wintun*" }
   Get-NetRoute -DestinationPrefix "0.0.0.0/1"
   ```
   The `OutlineProxy` adapter must be `Up` and the routes must point to it.
4. Check console traffic and DNS:
   ```powershell
   curl.exe -i https://ipinfo.io
   Resolve-DnsName google.com
   ```
5. Open **«Журнал (логи)»** — stdout/stderr lines from the service's
   `outline-client` (including startup/stop errors) must be visible.
6. Click **«Отключить»** — adapter and routes are removed, the service stops the
   child process, the temporary config is deleted. Reconnecting must not prompt
   for UAC again.

### Manual diagnostics

Run the core manually with maximum log level (from the binary folder; SOCKS5 as
the regular user, TUN as administrator). Pass the generated TOML path: a SOCKS5
launch leaves its temp file in `%TEMP%\outline_client_*.toml`, a TUN session
config lives in `%ProgramData%\OutlineProxy\run\` while the service process is
alive:

```powershell
$env:RUST_LOG="trace"
.\outline-client.exe --config "<path to config.toml>"
```

Check the TUN service:

```powershell
Get-Service OutlineProxyTun
& "$env:ProgramFiles\OutlineProxy\outline-proxy-service.exe" --install-service   # only to reinstall, run as administrator
```

Service Control Manager events are in Event Viewer → *Windows Logs → System*.
`outline-client` logs in TUN mode are delivered to the GUI over the named pipe.
