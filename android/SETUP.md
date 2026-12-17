<picture>
    <source media="(prefers-color-scheme: dark)" srcset="../docs/logo-dark.png">
    <img src="../docs/logo-light.png" alt="outline-proxy logo" width="100%">
</picture>

# Outline Proxy — Initial Android Setup

Russian version: [SETUP.ru.md](SETUP.ru.md). · Architecture and build guide: [README.md](README.md).

Step-by-step user guide for installing the APK, adding a server profile, and keeping the VPN tunnel reliable in the background.

---

## 1. Downloading and Installing the App

The app is not distributed through Google Play — install it from the signed `outline-proxy-<version>-arm64-v8a.apk` package (downloaded from GitHub Releases or shared with you directly).

**Keep three Android specifics in mind before installing:**

1. **Downloading via browser:** Google Chrome may stall at 100% when downloading an APK due to Safe Browsing deep scanning. If the download hangs at the end, open the link in another browser (such as Firefox) or save the `.apk` file straight to **Downloads** from your messenger.
2. **Samsung phones (One UI 6.1 and newer):** Samsung enables **Auto Blocker** by default, blocking all sideloaded APKs outside app stores. Turn it off temporarily before installing under **Settings → Security and privacy → Auto Blocker**.
3. **Google Play Protect warning:** because the APK is distributed directly and declares VPN and per-app split-tunneling capabilities, Play Protect may show an unknown or potentially harmful app prompt.
   - Tap **More details → Install anyway**.
   - If the install option is hidden (installation blocked): open **Google Play → profile icon (top right) → Play Protect → ⚙️ (gear icon) → Scan apps with Play Protect** and pause scanning while installing.

Open the downloaded `.apk` file, allow installation from that source (browser, file manager, or messenger) if prompted, and tap **Install**.

---

## 2. Adding a Server

1. Open **Outline Proxy**.
2. On the home screen, tap **Add Server** (if you already have a profile configured, tap the active server card → **Add server**).
3. Fill in the **Server** dialog depending on the credentials you received:

### Option A — Subscription URL (`https://…`) *(recommended)*

1. Enter any descriptive label in **Name** (for example, `Main`).
2. Paste your full `https://` link (pointing to a `.toml` client config or `.txt` share-link list) into **Config URL (subscription)**. The manual transport fields hide automatically.
3. Tap **Save** — the app fetches the configuration immediately and refreshes it automatically in the background every 12 hours.

### Option B — Share link (`owf://…`, `vless://…`, `ss://…`) or raw TOML

1. Enter a **Name** and leave **Config URL (subscription)** empty.
2. Select the transport (**OWF**, **VLESS**, or **Shadowsocks**) and paste your key into **owf:// share link**, **vless:// share link**, or **ss:// share link**.
   - If you were given a full `.toml` configuration file instead of a share link, paste its contents into **Raw TOML override (optional)** at the bottom of the dialog.
3. Tap **Save**.

---

## 3. First Connection

1. Tap **Connect** on the home screen.
2. Approve Android's standard **Connection request** dialog (permission to set up a VPN tunnel) by tapping **OK** or **Allow**.
3. If Android asks for notification permission, tap **Allow** (the foreground-service notification keeps the VPN tunnel alive in the background).
4. The home screen status changes to **Connected**, a VPN icon appears in the system status bar, and the card below begins showing the active network type, path latency, and session traffic.

---

## 4. Background Reliability Setup (Recommended Right After First Connect)

To prevent Android and phone OEM firmware from stopping the VPN after the screen turns off, open **Keeping Alive** from the home screen and complete the checklist at the bottom:

- **Ignore battery optimisation** → tap **Allow** and confirm removing battery restrictions.
- **Background wake-ups** → tap **Allow** and grant the permission (Android names this system screen **"Alarms & reminders"**). It lets the app wake up periodically to verify and restore the tunnel while the phone sleeps.
- **Notifications** → make sure the status shows **Allowed**.
- **Vendor background policies** *(shown on devices with custom OEM task killers)*:
  - **Samsung:** open the battery policy card, tap **+**, and add Outline Proxy to **Never auto sleeping apps** (**Battery → Background usage limits → Never auto sleeping apps**, or **Never sleeping apps** before One UI 6.1).
  - **Xiaomi (MIUI / HyperOS):** open the battery policy card and select **No restrictions** (under **App battery saver**), then open the autostart card and enable **Autostart**.
  - **Huawei / Honor:** turn **Manage automatically** off for Outline Proxy, then enable all three switches: **Auto-launch**, **Secondary launch**, and **Run in background**.
- **Always-on VPN** *(strongest resilience option)*: tap **Open VPN settings** → tap ⚙️ next to **Outline Proxy** → turn on **Always-on VPN**.
  > Leave **Block connections without VPN** turned off if you plan to use split-tunnel bypass lists or automatic Wi-Fi / per-app pause rules.
- **Quick Settings shortcut:** on the same screen, tap **Add tile** (or enable **Persistent notification**) to toggle the VPN in a single tap from Android's Quick Settings shade.

---

## 5. Everyday Settings

The home screen row provides quick shortcuts to day-to-day controls:

- **Split Tunneling** — controls which apps use the VPN and which go direct:
  - **Bypass** — checked apps (such as local banking, government, ride-hailing, or delivery apps) use your direct connection while everything else goes through the tunnel.
  - **Selected** — only the checked apps go through the VPN while everything else goes direct. *(When selecting Gemini, the Google app is automatically included as well because Gemini routes its network traffic through it).*
- **Network Rules** — automatic VPN switching:
  - **Automate by Wi-Fi network** — pause the VPN on trusted home or office Wi-Fi (**Pause on selected networks**), run it only on specific Wi-Fi networks (**Connect only on selected networks**), or pause on every Wi-Fi network while travelling so the VPN runs strictly on mobile data (**Pause on all Wi-Fi networks**, no location permission required).
  - **Auto-pause for selected apps** — built for apps (certain banks or airlines) that refuse to run whenever any VPN interface is active on the device, even when excluded via split tunneling. While a selected app is open on screen, Outline Proxy temporarily closes the VPN and restores it 5 seconds after you leave the app.
    > On Android 13+, the **Usage access** switch for sideloaded APKs may initially be greyed out ("Restricted setting"). Tap the disabled entry once, return to **Network Rules**, tap **App info** → **⋮** menu (or the button at the bottom) → **Allow restricted settings**, and then grant usage access.
- **TCP only mode:** on networks that block or throttle UDP / QUIC (causing long **Connecting** delays), open **Keeping Alive**, enable **TCP only**, and reconnect.
- **App updates:** the app checks for new releases automatically once a week. To check or download an update manually at any time, tap the version line at the very bottom of the home screen.
