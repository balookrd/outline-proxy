# Privileged TUN service (`OutlineProxyTun`)

Russian version: [TUN-SERVICE.ru.md](TUN-SERVICE.ru.md).

This document describes the privileged component on Windows that replaces
launching `outline-client.exe` through UAC on every TUN connection.

## Purpose

Previously the GUI started `outline-client.exe` in TUN mode through
`ShellExecuteExW` with the `runas` verb:

- a UAC prompt appeared on every connect;
- the elevated child did not expose stdout/stderr to the GUI, so startup errors
  showed up only as "Отключено" plus an exit code;
- the executable was launched from the user-writable zip extraction folder.

The `OutlineProxyTun` service fixes all three: one UAC for installation, one
occasional UAC for updating privileged files, core logs in the GUI, and launching
only from the protected `%ProgramFiles%\OutlineProxy\` directory.

## Components

| Component | Location | Purpose |
|---|---|---|
| GUI `OutlineProxy.exe` | app folder (zip) | UI, profiles, subscriptions, SOCKS5, service control |
| `outline-proxy-service.exe` | next to GUI and a copy in `%ProgramFiles%\OutlineProxy\` | Windows service + CLI installer (`--install-service`, `--uninstall-service`) |
| `outline-client.exe` | next to GUI and a copy in Program Files | network core |
| `wintun.dll` | next to GUI and a copy in Program Files | Wintun 0.14.1 driver |
| Service `OutlineProxyTun` | Windows SCM | LocalSystem, `SERVICE_AUTO_START`, `SERVICE_WIN32_OWN_PROCESS` |
| Named pipe | `\\.\pipe\OutlineProxyTun-v1` | GUI ↔ service IPC |

Diagram:

```
GUI (regular user)
  │  Ping / Connect(config_toml) / Status / Stop
  ▼  \\.\pipe\OutlineProxyTun-v1 (JSON lines, ACL: SY, BA, IU)
outline-proxy-service.exe (LocalSystem)
  │  fixed path, --config %ProgramData%\OutlineProxy\run\config-<ms>.toml
  ▼
%ProgramFiles%\OutlineProxy\outline-client.exe
  ├─ Wintun adapter OutlineProxy
  ├─ routes 0.0.0.0/1, 128.0.0.0/1 + host routes to servers
  └─ stdout/stderr → service log ring → GUI "Журнал (логи)"
```

## Install and sync

1. Before a TUN connect, `commands::connect` (and the tray / auto-reconnect
   after an update) checks the service with `Ping`.
2. If the service does not answer or its `service_version`/`service_commit`
   differ from the running GUI (`service_needs_sync`), the GUI launches
   `outline-proxy-service.exe --install-service` through UAC and waits for the
   elevated process exit code.
3. `--install-service` (requires administrator):
   - stops the running `OutlineProxyTun` service if present;
   - creates `%ProgramFiles%\OutlineProxy\`;
   - copies `outline-proxy-service.exe`, `outline-client.exe` and `wintun.dll`
     from its own folder;
   - creates `OutlineProxyTun` or updates its `binPath` via
     `ChangeServiceConfigW` (LocalSystem, auto-start);
   - starts the service (`StartServiceW`) and waits for `Running`.
4. If UAC is cancelled, the connect fails with a clear error and
   `outline-client` is not started.
5. For a full removal run `uninstall-tun-service.cmd` (or
   `uninstall-tun-service.ps1`) from the app folder: the script requests UAC,
   runs `--uninstall-service` (stop and delete the service), and removes the
   `%ProgramFiles%\OutlineProxy\` directory. Manual elevated command:
   `outline-proxy-service.exe --uninstall-service`.

In-app update replaces files in the app folder (including the new
`outline-proxy-service.exe`). On the first TUN connect after the update `Ping`
returns the old service version → the GUI prompts one UAC and reruns
`--install-service` to sync Program Files.

## Named-pipe protocol

Transport: one JSON line per request and one JSON line per response, UTF-8,
`\n` delimiter. Message limit 2 MiB, `config_toml` limit 512 KiB. Every request
carries `protocol`; the current version is `1`.

### Requests

```json
{"op":"ping","protocol":1}
{"op":"connect","protocol":1,"config_toml":"device_id = \"...\"\n[socks5]\n..."}
{"op":"status","protocol":1,"after_log_seq":42}
{"op":"stop","protocol":1}
```

### Response

Optional fields `error`, `state`, `pid`, `uptime_secs`, `exit_code`, `logs`,
`next_log_seq`, `service_version`, `service_commit` are omitted when empty.
Example `status`:

```json
{
  "ok": true,
  "state": {"status":"running","data":{"pid":1234}},
  "pid": 1234,
  "uptime_secs": 12,
  "logs": [{"seq":43,"line":"INFO outline_client: proxy started"}],
  "next_log_seq": 44
}
```

Request error:

```json
{"ok":false,"error":"TUN tunnel is already running"}
```

### Behaviour

- `ping` returns the service version and commit (`AppVersion::current()`).
- `connect` validates `protocol`, non-empty TOML and the size limit, and rejects
  a second `connect` while `Running`/`Starting`/`Stopping`. The config is written
  to `%ProgramData%\OutlineProxy\run\config-<ms>.toml`; the directory and file
  receive an ACL granting only SYSTEM and Administrators via `icacls`. The core
  is started with `CREATE_NO_WINDOW`; stdout/stderr feed a 1000-line ring buffer.
- `status` returns state (`stopped`, `starting`, `running`, `stopping`,
  `error`), `pid`, `uptime_secs`, `exit_code`, new log lines with
  `seq > after_log_seq` (at most 200 per response) and `next_log_seq`. In the
  `error` state the message is also copied into `error`.
- `stop` terminates the child (`TerminateProcess` + wait up to 3 s), deletes the
  config and returns state `stopped`.

### Liveness

- The GUI starts a background monitor that polls `status` once per second while
  `Running`, updates `ProcessState`/`uptime`, and forwards new log lines to the
  GUI (`log-message`).
- The service records the last request time. If the GUI has not contacted it for
  more than 5 seconds while a tunnel is active, the service stops the child
  itself.
- The child is placed in a Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`:
  if the service exits/crashes, Windows kills the core, leaving no dangling TUN.
- On `SERVICE_CONTROL_STOP` or `SERVICE_CONTROL_SHUTDOWN` the service stops the
  child and exits.

## Security

- The service launches only `%ProgramFiles%\OutlineProxy\outline-client.exe`;
  no executable path or arguments come from the GUI. TOML is passed as data and
  written by the service itself.
- `%ProgramFiles%\OutlineProxy\` inherits the Program Files ACL: a regular user
  cannot swap binaries launched by LocalSystem.
- `%ProgramData%\OutlineProxy\run\` and the config file are created with
  `icacls /inheritance:r` granting only `S-1-5-18` (SYSTEM) and `S-1-5-32-544`
  (Administrators): TOML secrets are not readable by a regular user.
- The named pipe is created with SDDL
  `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;IU)`: access for SYSTEM, Administrators
  and interactive local users.
- Installation elevates a process from the user's app folder (zip), so trust
  comes only from the UAC prompt: the build has no Authenticode signature and
  shows "Unknown publisher". Code signing in CI would harden this.

## Diagnostics

- Service status:
  ```powershell
  Get-Service OutlineProxyTun
  sc.exe qc OutlineProxyTun
  ```
- Privileged copy files:
  ```powershell
  Get-ChildItem "$env:ProgramFiles\OutlineProxy"
  ```
- SCM events: Event Viewer → *Windows Logs → System*, source
  `Service Control Manager`.
- `outline-client` logs in TUN mode: the GUI **"Журнал (логи)"** window (they
  arrive over the pipe from the service; service failures are shown in the
  connect `alert` and the GUI log).
- Manual core run for debugging: run `outline-client.exe --config <TOML path>`
  from an administrator console with `$env:RUST_LOG="trace"`. For a live TUN
  session the config exists in `%ProgramData%\OutlineProxy\run\` only while the
  process runs.
- Reinstall the service from an elevated PowerShell:
  ```powershell
  & "$env:ProgramFiles\OutlineProxy\outline-proxy-service.exe" --install-service
  ```
- Uninstall:
  ```powershell
  & "$env:ProgramFiles\OutlineProxy\outline-proxy-service.exe" --uninstall-service
  ```

## Build

`outline-proxy-service.exe` is built as a second binary of the
`outline-windows` package:

```bash
cargo build -p outline-windows --release --target x86_64-pc-windows-msvc
```

`scripts/package-windows.sh` puts it into the zip alongside `OutlineProxy.exe`,
`outline-client.exe` and `wintun.dll`. Windows compile check from macOS:

```bash
PATH="/opt/homebrew/opt/llvm/bin:$PATH" \
AR_x86_64_pc_windows_msvc=llvm-lib \
CC_x86_64_pc_windows_msvc=clang-cl \
CXX_x86_64_pc_windows_msvc=clang-cl \
cargo xwin check --target x86_64-pc-windows-msvc -p outline-windows --bins
```
