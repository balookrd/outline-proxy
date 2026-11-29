use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use outline_routing::RoutingTableConfig;
use outline_uplink::UplinkGroupConfig;
use socks5_proto::Socks5AuthConfig;

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub listen: Option<SocketAddr>,
    pub socks5_auth: Option<Socks5AuthConfig>,
    /// Uplink groups — each is an isolated `UplinkManager` with its own
    /// probe loop, standby pools, sticky routes, and LB config.
    pub groups: Vec<UplinkGroupConfig>,
    /// Declarative policy routing config (parsed from `[[route]]`). `None`
    /// when no `[[route]]` is declared — traffic is then unconditionally
    /// routed through the first group.
    pub routing: Option<RoutingTableConfig>,
    pub metrics: Option<MetricsConfig>,
    /// Control plane for mutating endpoints (e.g. manual uplink switch).
    /// Intentionally separate from `metrics` so observability access does
    /// not imply authority to flip active uplinks.
    pub control: Option<ControlConfig>,
    #[cfg(feature = "tun")]
    pub tun: Option<outline_tun::TunConfig>,
    pub h2: H2Config,
    pub quic: QuicConfig,
    /// Override kernel UDP receive buffer size (SO_RCVBUF). None = kernel default.
    pub udp_recv_buf_bytes: Option<usize>,
    /// Override kernel UDP send buffer size (SO_SNDBUF). None = kernel default.
    pub udp_send_buf_bytes: Option<usize>,
    /// Prefer a stable public IPv6 source over rotating privacy-extension
    /// temporary addresses (RFC 5014 `IPV6_PREFER_SRC_PUBLIC`) for outbound
    /// sockets. `None` → default `true`; set `false` to keep privacy-extension
    /// rotation as the source. Linux only; best-effort. With the default,
    /// stops direct IPv6 connections from being torn down on address rotation.
    pub prefer_public_ipv6_src: Option<bool>,
    /// SO_MARK applied to sockets used by `via = "direct"` routes (both TCP
    /// connect and UDP bind). Prevents direct traffic from being routed
    /// back into the TUN device on hosts where all traffic is captured.
    /// Linux only; ignored on other platforms.
    pub direct_fwmark: Option<u32>,
    /// Optional 6-bit DSCP value (`0..=63`) applied to direct-route TCP/UDP
    /// sockets (`IP_TOS` / `IPV6_TCLASS`). Unix only (`apply_dscp`).
    pub direct_dscp: Option<u8>,
    /// Interface whose current global /64 seeds random source addresses for
    /// direct-route IPv6 dials. `None` → disabled (kernel default source).
    /// Linux only; requires the /64 routed back via NDP proxy (ndppd).
    pub direct_ipv6_prefix_interface: Option<String>,
    /// Path to the uplink state file used to persist active-uplink selection
    /// across restarts.  Derived from the config path at startup; `None`
    /// disables persistence (e.g. in tests).
    pub state_path: Option<PathBuf>,
    /// TCP session timeouts (SOCKS CONNECT and direct sessions).
    pub tcp_timeouts: TcpTimeouts,
    /// Carrier-dial budget from `[dial] timeout_secs`. `None` keeps
    /// the transport crate's default.
    pub dial_timeout: Option<std::time::Duration>,
    /// Browser fingerprint strategy for WS / XHTTP dials. A config that does
    /// not set `fingerprint_profile` gets
    /// [`outline_transport::FingerprintProfileStrategy::ProcessStable`]: one
    /// browser identity (headers, TLS, HTTP/2, QUIC) for the whole process.
    /// `"off"` turns the headers off. See `docs/UPLINK-CONFIGURATIONS.md`.
    pub fingerprint_profile: outline_transport::FingerprintProfileStrategy,
    /// Operator-pinned `process_stable` profile (`fingerprint_profile_pin`),
    /// already resolved against the host OS at load time.
    pub fingerprint_profile_pin: Option<&'static outline_transport::fingerprint_profile::Profile>,
    /// Adaptive carrier-padding knobs applied to WS / XHTTP dials. Default
    /// disabled (wire unchanged); opt in via the `[padding]` config block.
    /// Config-synchronised with the server.
    pub padding: PaddingConfig,
}

/// Resolved carrier-padding config (client side). POD mirror of the
/// server's `PaddingConfig`; copied cheaply into each dial's options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaddingConfig {
    pub enabled: bool,
    pub min_bytes: u16,
    pub max_bytes: u16,
    pub cover: bool,
    pub cover_jitter_min_ms: u64,
    pub cover_jitter_max_ms: u64,
    pub cover_window_secs: u64,
    pub cover_max_frames: u32,
    pub cover_backoff_percent: u32,
    /// React to a server-initiated downstream-throttle signal by penalising the
    /// current uplink and migrating away. Default `false`. Independent of
    /// `enabled`, but a signal only ever arrives on a carrier that has padding
    /// on (it rides a cover frame).
    pub react_to_throttle: bool,
}

impl Default for PaddingConfig {
    fn default() -> Self {
        // Disabled by default; light profile (0..256) once enabled.
        Self {
            enabled: false,
            min_bytes: 0,
            max_bytes: 256,
            cover: false,
            cover_jitter_min_ms: 250,
            cover_jitter_max_ms: 1500,
            cover_window_secs: outline_wire::padding_frames::DEFAULT_COVER_WINDOW_SECS,
            cover_max_frames: outline_wire::padding_frames::DEFAULT_COVER_MAX_FRAMES,
            cover_backoff_percent: outline_wire::padding_frames::DEFAULT_COVER_BACKOFF_PERCENT,
            react_to_throttle: false,
        }
    }
}

impl PaddingConfig {
    /// The wire-codec scheme this resolves to. Disabled → no padding framing
    /// on the carrier.
    pub fn scheme(&self) -> outline_wire::padding::PaddingScheme {
        if self.enabled {
            outline_wire::padding::PaddingScheme::new(self.min_bytes, self.max_bytes)
        } else {
            outline_wire::padding::PaddingScheme::disabled()
        }
    }

    /// The scheme parameters (range), built from `min_bytes..max_bytes`
    /// REGARDLESS of `enabled`. The on/off decision is resolved per dial in
    /// `carrier_padding` (global `enabled` default + per-uplink override), so
    /// the parameters must stay available even when the global default is off —
    /// otherwise a per-uplink `padding = true` would have no scheme to apply.
    /// `max_bytes = 0` still collapses to disabled (explicit "no framing").
    pub fn scheme_params(&self) -> outline_wire::padding::PaddingScheme {
        outline_wire::padding::PaddingScheme::new(self.min_bytes, self.max_bytes)
    }

    /// Whether to emit idle cover frames: padding on *and* cover requested.
    pub fn cover_enabled(&self) -> bool {
        self.enabled && self.cover
    }
}

/// HTTP/2 flow-control window overrides and keepalive for the HTTP/2 carriers
/// (`ws_h2`, `xhttp_h2`).
#[derive(Debug, Clone)]
pub struct H2Config {
    /// Per-stream initial window size in bytes. `None` (default): the
    /// carrier's default (`ws_h2` 8 MiB, `xhttp_h2` 2 MiB).
    pub initial_stream_window_size: Option<u32>,
    /// Per-connection initial window size in bytes. `None` (default): the
    /// carrier's default (`ws_h2` 32 MiB, `xhttp_h2` 5 MiB).
    pub initial_connection_window_size: Option<u32>,
    /// HTTP/2 PING keepalive interval in seconds (default: 10s).
    pub keepalive_interval_secs: Option<u64>,
    /// HTTP/2 PING keepalive timeout in seconds (default: 10s).
    pub keepalive_timeout_secs: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct QuicConfig {
    /// Per-stream QUIC receive window granted after the handshake, in bytes (default
    /// 8 MiB), never below the browser's advertised value (smaller settings are raised to
    /// it). The Initial always advertises the dial's browser value instead.
    pub stream_receive_window: Option<u32>,
    /// Per-connection QUIC receive window granted after the handshake, in bytes
    /// (default 64 MiB), never below the browser's advertised value (smaller settings are
    /// raised to it). The Initial always advertises the browser value instead.
    pub receive_window: Option<u32>,
    /// Outbound QUIC PING keepalive interval in seconds (default: jittered 8..=12s).
    pub keepalive_secs: Option<u64>,
    /// QUIC idle timeout in seconds (default: 30 s from the browser profile).
    pub idle_timeout_secs: Option<u64>,
    /// Offer client UDP over HTTP/3 DATAGRAM (RFC 9297) on h3 carriers (default true).
    pub udp_datagrams: bool,
}

#[derive(Debug, Clone)]
pub struct MetricsConfig {
    pub listen: SocketAddr,
}

/// Control-plane HTTP listener. Serves mutating endpoints gated by a
/// mandatory bearer token. Always bound on a separate socket from metrics.
#[derive(Clone)]
pub struct ControlConfig {
    pub listen: SocketAddr,
    pub token: String,
    /// Path to the TOML config file on disk. Used by `/control/uplinks` CRUD
    /// endpoints to edit canonical `[[outline.uplinks]]` entries in place.
    /// `None` when the binary was launched without a config file (e.g. pure
    /// CLI overrides), in which case CRUD endpoints return 409 Conflict.
    pub config_path: Option<PathBuf>,
}

// Hand-written so a `{:?}` of the config can never put the token in a log.
impl std::fmt::Debug for ControlConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlConfig")
            .field("listen", &self.listen)
            .field("token", &"<redacted>")
            .field("config_path", &self.config_path)
            .finish()
    }
}

/// TCP session timeouts (previously compile-time constants).
///
/// `post_client_eof_downstream` — bound for the downstream side to flush and
/// send FIN after the client half-closes; otherwise stuck half-open sessions
/// pin two socket FDs forever. Default 600 s (10 min): long enough to cover
/// modern AI inference patterns that upload a large request body, close the
/// request stream, and then wait minutes for the server to think (Codex
/// `compact`, Claude long-context jobs, etc.). Short values (the previous
/// 30 s default) aborted those sessions mid-response and surfaced to the
/// client as "error sending request" / "stream disconnected".
///
/// `upstream_response` — chunk-0 response deadline per uplink when no
/// failover is available (strict or exhausted candidates).
///
/// `socks_upstream_idle` — kills a SOCKS-through-uplink session when BOTH
/// directions have been silent (no real payload) for this long. Keepalive
/// frames do NOT reset the timer.
///
/// `direct_idle` — same semantics but for direct (bypass-routed) sessions.
///
/// Lives in the config domain (not `crate::proxy`) because `AppConfig` —
/// built by config loading regardless of the `socks5` feature — carries a
/// field of this type; `crate::proxy` re-exports it for its own internal use.
#[derive(Debug, Clone, Copy)]
pub struct TcpTimeouts {
    pub post_client_eof_downstream: Duration,
    pub upstream_response: Duration,
    pub socks_upstream_idle: Duration,
    pub direct_idle: Duration,
}

impl TcpTimeouts {
    pub const DEFAULT: Self = Self {
        post_client_eof_downstream: Duration::from_secs(600),
        upstream_response: Duration::from_secs(15),
        socks_upstream_idle: Duration::from_secs(300),
        direct_idle: Duration::from_secs(120),
    };
}

impl Default for TcpTimeouts {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[cfg(test)]
#[path = "tests/types.rs"]
mod tests;
