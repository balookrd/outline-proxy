# Outline Proxy — Windows Client

Russian version: [README.ru.md](README.ru.md).

Native desktop client for Windows (x86_64 / amd64) living in the system tray.
The client implements a clean separation of concerns architecture:
- **GUI Shell (Frontend & IPC)**: Tauri v2 + Svelte 5 + Tailwind CSS (minimal memory footprint, native rendering via WebView2).
- **Network Core (Data Plane)**: High-performance `outline-client.exe` service (OWF, VLESS, Shadowsocks 2022 / AEAD, WebSocket, HTTP/3, padding, failover).
- **L3 VPN Adapter**: Battle-tested Wintun 0.14.1 network driver (`wintun.dll`), providing a lightweight virtual TUN interface without background service bloat.

---

## Architecture

```mermaid
flowchart TD
    subgraph UI ["User Interface (Tauri v2 + Svelte 5)"]
        Tray["System Tray Icon"]
        Window["App Window (WebView2: servers, settings, logs)"]
        Store["Profile Store (%APPDATA%\\OutlineProxy\\profiles.json)"]
    end

    subgraph Core ["Process & OS Management (Rust Backend)"]
        Controller["Process Controller (ProcessController)"]
        WinINet["WinINet Manager (system proxy)"]
        UAC["UAC Launcher (ShellExecuteExW runas)"]
    end

    subgraph DataPlane ["Data Plane (outline-client.exe)"]
        SocksMode["SOCKS5 Ingress (127.0.0.1:1080)"]
        TunMode["TUN Ingress (Wintun adapter: OutlineProxy)"]
        Uplink["Uplink Dialers (OWF / VLESS / Shadowsocks over H3 / WS / XHTTP)"]
    end

    Tray --> Window
    Window --> Controller
    Store --> Controller

    Controller -- "SOCKS5 mode (non-admin)" --> WinINet
    Controller -- "Spawn user-level process" --> SocksMode

    Controller -- "TUN mode (admin privileges)" --> UAC
    UAC -- "Privilege elevation" --> TunMode
    TunMode -.->|loads| Wintun["wintun.dll (L3 TUN driver)"]

    SocksMode --> Uplink
    TunMode --> Uplink
```

---

## System Requirements

- **Operating System**: Windows 10 (version 1809+, build 17763 or newer) or Windows 11 (64-bit x86_64 editions).
- **WebView2 Runtime**: Pre-installed on Windows 11 and modern versions of Windows 10. If missing, the application prompts to download Microsoft Evergreen Bootstrapper.
- **Privilege Requirements**:
  - **SOCKS5 mode**: Administrator rights are **not required**. The system proxy is configured per-user via WinINet API.
  - **TUN mode**: Requires **Administrator rights (UAC elevation)** to create the virtual Wintun network adapter and manipulate Windows routing tables. The standard User Account Control (UAC) dialog is shown when enabling TUN mode.

---

## Operating Modes

### 1. SOCKS5 (System Proxy)
- **Mechanism**: The GUI launches `outline-client.exe` in the current user context listening on `127.0.0.1:1080`.
- **OS Integration**: The application invokes Windows WinINet API functions (`InternetSetOptionW` with `INTERNET_OPTION_SETTINGS_CHANGED` and `INTERNET_OPTION_REFRESH`), configuring `127.0.0.1:1080` as the HTTP/HTTPS/SOCKS proxy for the current user session.
- **Characteristics**:
  - Leaves network adapters and routing tables untouched.
  - Seamlessly redirects web browsers (Edge, Chrome, Firefox) and proxy-aware applications.
  - Automatically reverted on application exit or manual disconnect.

### 2. TUN (Full L3 VPN Adapter)
- **Mechanism**: The `outline-client.exe` core is launched with elevated administrator privileges via `ShellExecuteExW` with the `runas` verb.
- **Network Driver**: The core loads `wintun.dll` located in the application directory and registers an L3 virtual network adapter named `OutlineProxy`.
- **Routing**:
  - Direct host routes to upstream proxy servers are established via the physical gateway to prevent routing loops.
  - Default routes (`0.0.0.0/0` and `::/0`) are directed through the `OutlineProxy` adapter with high priority.
  - Intercepts all traffic: TCP, UDP, DNS queries, terminal commands, and background services.
- **Teardown**: When disconnected, the virtual adapter is deleted and system routing tables are restored.

---

## Updates

The Windows client updates itself from GitHub Releases according to its build
channel: release builds follow the latest unified `v*` tag (`/releases/latest`),
while nightly builds track the rolling `windows-nightly` tag by commit hash.

- **Automatic checks**: a silent check runs in the Rust backend 5 seconds after
  startup (including when launched with `start_minimized = true`) and then every
  7 days based on the `lastUpdateCheck` timestamp in `profiles.json`.
- **Manual checks & tray integration**: click the version footer at the bottom
  of the main window or select **Check for Updates...** / **Install Update...**
  in the system tray menu.
- **Verified install & auto-reconnect**: before applying, the app verifies the
  downloaded archive against `SHA256SUMS.txt` and enforces Zip-Slip protection
  on extraction. If the tunnel is active, it sets `reconnectAfterUpdate`, stops
  the core, launches a detached `cmd` swapper script (`apply_update`), and
  automatically reconnects the tunnel after restarting.

---

## Building

The repository includes an automated build and packaging script: `scripts/package-windows.sh`.

### Option A: Cross-compilation from macOS or Linux

1. **Tooling Requirements**:
   - Rust stable (1.88+): `rustup target add x86_64-pc-windows-msvc`
   - MSVC cross-compilation tool: `cargo install cargo-xwin`
   - Node.js 20+ and `pnpm` package manager
2. **Validate Environment**:
   ```bash
   ./scripts/package-windows.sh --check-only
   ```
3. **Execute Full Build**:
   ```bash
   ./scripts/package-windows.sh
   ```
   The script performs:
   - Verification and download of the official `wintun-0.14.1.zip` archive with SHA256 verification (`07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`) and extracts `wintun.dll`.
   - Release build of `outline-client.exe` for target `x86_64-pc-windows-msvc`.
   - Production build of the Svelte 5 / Vite frontend (`pnpm build`).
   - Release build of `OutlineProxy.exe` for `x86_64-pc-windows-msvc`.
   - Packaging of all binaries into `dist/windows/OutlineProxy-x86_64.zip`.

4. **Build Core Only (without GUI)**:
   ```bash
   ./scripts/package-windows.sh --skip-ui
   ```

---

### Option B: Native Build on Windows

1. **Prerequisites**:
   - Visual Studio 2022 Community or Build Tools (Desktop development with C++, Windows 10/11 SDK, MSVC v143).
   - Rust toolchain: `rustup default stable-x86_64-pc-windows-msvc`.
   - Node.js (LTS 20+) and pnpm (`npm install -g pnpm`).
2. **Manual Step-by-Step Build**:
   ```powershell
   # 1. Build frontend
   cd bins\outline-windows
   pnpm install --frozen-lockfile
   pnpm build
   cd ..\..

   # 2. Build network core
   cargo build -p outline-client --release --target x86_64-pc-windows-msvc

   # 3. Build GUI shell
   cargo build -p outline-windows --release --target x86_64-pc-windows-msvc
   ```
3. **Or run the script via Git Bash**:
   ```bash
   ./scripts/package-windows.sh
   ```

---

## Testing & Debugging on Test VM (NAS `.105` over RDP)

A test Windows Virtual Machine is hosted on the NAS `.105` server (`198.51.100.105`).

### 1. Connection & Bundle Transfer
1. Connect to the test VM via your preferred Remote Desktop (RDP) client.
2. Build the release bundle on the development workstation:
   ```bash
   ./scripts/package-windows.sh
   ```
3. Copy the resulting `dist/windows/OutlineProxy-x86_64.zip` to the VM (via RDP clipboard, shared SMB folder, or SFTP).
4. Extract the archive into a dedicated directory, e.g., `C:\OutlineProxy\`. Verify the contents:
   - `OutlineProxy.exe`
   - `outline-client.exe`
   - `wintun.dll`

### 2. Testing SOCKS5 Mode
1. Launch `OutlineProxy.exe` via normal double click (do NOT use Run as Administrator).
2. Import an access key (`owf://`, `vless://`, or `ss://` share link from clipboard or `.toml`/`.txt` subscription URL). For `owf://` profiles, padding stays enabled automatically, and toggling **TCP only** downgrades `owf_mode` / `alpn` from H3 to H2.
3. Select **SOCKS5** mode in the toggle.
4. Click **"Connect"**:
   - The status badge will change to "Connected".
   - An active Outline Proxy icon will appear in the system tray.
5. Verify proxy settings:
   - Open *Windows Settings -> Network & Internet -> Proxy*. Verify that "Use a proxy server" is toggled ON with address `127.0.0.1` and port `1080`.
   - In Edge or Chrome, open `https://ipinfo.io` and verify the external IP corresponds to the target server.
6. Click **"Disconnect"**:
   - Windows proxy settings should immediately return to disabled.

### 3. Testing TUN Mode (L3 Wintun)
1. In the application interface, switch mode to **TUN (VPN)**.
2. Click **"Connect"**:
   - Windows will display the User Account Control (UAC) prompt: *"Do you want to allow this app to make changes to your device?"*.
   - Click **Yes** to grant administrator privileges.
3. Verify network adapter and routing:
   - Open PowerShell and inspect the adapter:
     ```powershell
     Get-NetAdapter | Where-Object { $_.InterfaceDescription -like "*Wintun*" }
     ```
     The `OutlineProxy` adapter should be present with status `Up`.
   - Inspect routing tables:
     ```powershell
     Get-NetRoute -DestinationPrefix "0.0.0.0/0"
     ```
     The default route via the OutlineProxy adapter must have the lowest metric (highest priority).
4. Verify non-browser traffic:
   - In PowerShell, run:
     ```powershell
     curl.exe -i https://ipinfo.io
     Resolve-DnsName google.com
     ```
     Traffic and DNS queries should resolve through the tunnel.
5. Click **"Disconnect"**:
   - The `OutlineProxy` adapter is unregistered and default routing falls back to the physical gateway.

---

## Diagnostics & Log Collection

### File Locations
User data and active configurations are stored in the user profile:
- Directory: `%APPDATA%\OutlineProxy\` (e.g., `C:\Users\<Username>\AppData\Roaming\OutlineProxy\`).
- `profiles.json`: Saved server profiles, subscription URLs, and preferences.
- `active_config.toml`: Dynamically generated configuration passed to `outline-client.exe`.

### Real-time Log Viewer
1. Click the **"Logs"** tab in the client window.
2. The log view displays stdout and stderr from the `outline-client.exe` process in real time.
3. Level filters (`ALL`, `ERROR`, `WARN`, `INFO`, `DEBUG`) and keyword search are available.
4. The **"Copy"** button exports all retained logs to the clipboard for troubleshooting.

### Manual Core Invocation for In-depth Debugging
To inspect low-level network events, run the core directly from PowerShell with verbose logging:
```powershell
$env:RUST_LOG="trace"
.\outline-client.exe --config "$env:APPDATA\OutlineProxy\active_config.toml"
```
