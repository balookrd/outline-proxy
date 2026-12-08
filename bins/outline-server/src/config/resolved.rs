use std::{
    collections::{HashMap, HashSet},
    fmt,
    net::SocketAddr,
    path::PathBuf,
    time::Duration,
};

use anyhow::Result;
use outline_wire::cluster::ShardId;

use super::{
    CipherKind, ConfigError, ControlConfig, EndpointConfig, HttpFallbackConfig, SniFallbackConfig,
    TlsCertEntry, TuningProfile, UserEntry,
    file::{PaddingSection, SessionResumptionSection},
};

/// ALPN protocols recognised on the HTTP/3 QUIC endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum H3Alpn {
    /// HTTP/3 (with Extended CONNECT WebSocket per RFC 9220).
    H3,
}

impl H3Alpn {
    /// All ALPN identifiers the server advertises for this protocol.
    pub const fn advertised_alpns(self) -> &'static [&'static [u8]] {
        match self {
            Self::H3 => &[b"h3"],
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "h3" => Some(Self::H3),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    /// Path of the config file this `Config` was loaded from, if any.
    /// Preserved so the control plane can persist runtime user mutations
    /// back to the same file that seeded them.
    #[cfg_attr(not(feature = "control"), allow(dead_code))]
    pub config_path: Option<PathBuf>,
    #[cfg_attr(not(feature = "control"), allow(dead_code))]
    pub control: Option<ControlConfig>,
    #[cfg_attr(not(feature = "control"), allow(dead_code))]
    pub listen: Option<SocketAddr>,
    /// Default TLS cert/key for the TCP listener, used when no entry in
    /// [`Self::tls_certs`] matches the inbound SNI (or the client did
    /// not send one). Either both are set or neither.
    pub tls_cert_path: Option<PathBuf>,
    pub tls_key_path: Option<PathBuf>,
    /// Additional cert/key pairs for the TCP listener, dispatched by
    /// SNI at handshake time. Empty means "single-cert mode".
    pub tls_certs: Vec<TlsCertEntry>,
    /// Optional limit on concurrent TCP connections per IP on the TLS listener.
    /// Default `None` (no per-IP cap).
    pub max_connections_per_ip: Option<usize>,
    pub h3_listen: Option<SocketAddr>,
    /// Default TLS cert/key for the QUIC listener; analogous to
    /// [`Self::tls_cert_path`]. When unset, the resolver inherits from
    /// the TCP listener's default cert (see config-loader fallback).
    pub h3_cert_path: Option<PathBuf>,
    pub h3_key_path: Option<PathBuf>,
    /// Additional cert/key pairs for the QUIC listener. Falls back to
    /// [`Self::tls_certs`] when no `[[server.h3.certs]]` table is given
    /// at all.
    pub h3_certs: Vec<TlsCertEntry>,
    /// ALPN protocols advertised on the HTTP/3 QUIC endpoint. Only
    /// `"h3"` (HTTP/3 + WebSocket-over-HTTP/3) is supported. Resolved
    /// from `[server.h3].alpn`; defaults to `["h3"]`.
    pub h3_alpn: Vec<H3Alpn>,
    /// Operator-pinned initial QUIC datagram size from
    /// `[server.h3].initial_mtu`, in bytes. `None` keeps the
    /// 1500-Ethernet defaults; `Some` also stops MTU discovery from
    /// probing above the pinned value, because a host is only pinned
    /// where the path is known to be smaller.
    pub h3_initial_mtu: Option<u16>,
    /// `[server.h3].mtu_first_probe`: first DPLPMTUD probe size; `None` keeps
    /// the regular search.
    pub h3_mtu_first_probe: Option<u16>,
    /// `[server.h3].udp_datagrams`: whether UDP may be carried over HTTP/3
    /// DATAGRAM when the client asks for it (default `true`).
    pub h3_udp_datagrams: bool,
    pub metrics_listen: Option<SocketAddr>,
    pub metrics_path: String,
    pub prefer_ipv4_upstream: bool,
    /// If set, upstream IPv6 TCP/UDP sockets bind to a random address drawn
    /// from this prefix (e.g. `2001:db8:dead::/64`) instead of using the
    /// kernel default. See [`crate::outbound`] for details.
    pub outbound_ipv6_prefix: Option<crate::outbound::Ipv6Prefix>,
    /// Alternative to [`Self::outbound_ipv6_prefix`]: a network interface
    /// name (e.g. `eth0`). At runtime the IPv6 addresses assigned to the
    /// interface are enumerated (refreshed periodically) and upstream IPv6
    /// sockets bind to a random one. Useful for DHCPv6/SLAAC deployments
    /// where the prefix/addresses are not known statically.
    pub outbound_ipv6_interface: Option<String>,
    /// Alternative to [`Self::outbound_ipv6_interface`]: derive the current
    /// global /64 from this interface and draw random sources across the whole
    /// prefix (not just configured addresses). Re-derived on refresh, so it
    /// follows a dynamic upstream prefix. Requires the prefix routed back to
    /// the host (NDP proxy / ndppd).
    pub outbound_ipv6_prefix_interface: Option<String>,
    /// How often to re-enumerate the outbound interface's IPv6 addresses
    /// (or re-derive the interface prefix).
    pub outbound_ipv6_refresh_secs: u64,
    /// Pin one outbound IPv6 source address per upstream destination IP for
    /// [`Self::outbound_ipv6_sticky_ttl_secs`] instead of drawing a fresh
    /// random source on every connect. Keeps a Cloudflare `cf_clearance`
    /// challenge (bound to the client source IP) valid across a client's
    /// successive requests. On by default; no effect unless an IPv6
    /// prefix/interface is set.
    pub outbound_ipv6_sticky: bool,
    /// TTL (seconds) for sticky source pins. Should exceed the origin's
    /// challenge-clearance lifetime (Cloudflare's is ~30 min). Default 1800.
    pub outbound_ipv6_sticky_ttl_secs: u64,
    /// Block private / local / loopback IPs in outbound connections.
    pub outbound_block_private_ips: bool,
    /// Explicitly allowed subnets/IPs when `outbound_block_private_ips` is active.
    pub outbound_allowed_subnets: Vec<String>,
    pub http_root_auth: bool,
    pub http_root_realm: String,
    pub users: Vec<UserEntry>,
    pub method: CipherKind,
    #[cfg_attr(not(feature = "control"), allow(dead_code))]
    /// Resolved tuning knobs (H2/H3 resource limits plus session/NAT timeouts
    /// and global UDP relay cap). Derived from the `tuning_profile` preset
    /// with any per-field overrides from `[tuning]` applied on top. Validated
    /// at config load time.
    pub tuning: TuningProfile,
    /// Resolved cross-transport session-resumption knobs. Defaults to
    /// disabled; opt in via `[session_resumption]` in the config file.
    /// See `docs/SESSION-RESUMPTION.md`.
    pub session_resumption: SessionResumptionConfig,
    /// Resolved carrier-padding knobs (WS/XHTTP record-size obfuscation +
    /// cover traffic, applied per-path). Defaults to disabled; opt in via
    /// `[padding]`. Config-synchronised — both ends must match.
    pub padding: PaddingConfig,
    /// Reverse-proxy unmatched HTTP requests to an upstream backend.
    /// `None` keeps the legacy 404 behaviour. Configure via
    /// `[http_fallback]` in the config file.
    pub http_fallback: Option<HttpFallbackConfig>,
    /// SNI-routed L4 fallback. When set and the inbound TCP listener
    /// terminates TLS, foreign SNIs are spliced as raw TCP to the
    /// configured backend. `None` keeps every TLS connection on the
    /// local terminator.
    pub sni_fallback: Option<SniFallbackConfig>,
    /// Mesh cluster membership. When `Some`, this server mints session ids
    /// carrying its shard, binds the mesh listener and relays foreign-shard
    /// sessions to their home. `None` keeps the standalone model. See
    /// `docs/CLUSTER.md`.
    pub cluster: Option<ClusterConfig>,
    /// Carrier endpoints (startup-only). The single source of truth for paths.
    pub endpoints: Vec<EndpointConfig>,
}

/// The shared cluster secret, wrapped so it never appears in `Debug` output.
#[derive(Clone, PartialEq, Eq)]
pub struct ClusterPsk(Vec<u8>);

impl ClusterPsk {
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for ClusterPsk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClusterPsk(..)")
    }
}

/// Resolved `[cluster]` config. The PSK stays raw here; the obfuscation key and
/// the mesh-auth keypair are derived from it at startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterConfig {
    pub shard: ShardId,
    pub psk: ClusterPsk,
    pub mesh_listen: SocketAddr,
    pub mesh_relay_budget: Duration,
    /// Peer homes by shard. Excludes this server's own shard.
    pub peers: HashMap<ShardId, SocketAddr>,
}

/// Public snapshot of the `[session_resumption]` config. Mirrors
/// `SessionResumptionSection` but with all fields resolved to concrete
/// values (defaults applied).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionResumptionConfig {
    pub enabled: bool,
    pub orphan_ttl_tcp_secs: u64,
    pub orphan_ttl_udp_secs: u64,
    pub orphan_per_user_cap: usize,
    pub orphan_global_cap: usize,
    /// Per-session downlink ring buffer capacity for the v2 Symmetric
    /// Downlink Replay protocol. `0` disables v2 server-side: the
    /// capability is never echoed and ring buffers are never
    /// allocated. See `docs/SESSION-RESUMPTION.md` § Symmetric
    /// Downlink Replay (v2).
    pub downlink_buffer_bytes: usize,
}

impl Default for SessionResumptionConfig {
    fn default() -> Self {
        // Mirrors `docs/SESSION-RESUMPTION.md`. Disabled by default.
        Self {
            enabled: false,
            orphan_ttl_tcp_secs: 30,
            orphan_ttl_udp_secs: 30,
            orphan_per_user_cap: 4,
            orphan_global_cap: 10_000,
            // v2 disabled by default — operators opt in by setting a
            // non-zero value once the wire-protocol partner (newer
            // outline-client) is rolled out.
            downlink_buffer_bytes: 0,
        }
    }
}

impl SessionResumptionConfig {
    pub(super) fn from_section(section: SessionResumptionSection) -> Self {
        let defaults = Self::default();
        Self {
            enabled: section.enabled.unwrap_or(defaults.enabled),
            orphan_ttl_tcp_secs: section
                .orphan_ttl_tcp_secs
                .unwrap_or(defaults.orphan_ttl_tcp_secs),
            orphan_ttl_udp_secs: section
                .orphan_ttl_udp_secs
                .unwrap_or(defaults.orphan_ttl_udp_secs),
            orphan_per_user_cap: section
                .orphan_per_user_cap
                .unwrap_or(defaults.orphan_per_user_cap),
            orphan_global_cap: section.orphan_global_cap.unwrap_or(defaults.orphan_global_cap),
            downlink_buffer_bytes: section
                .downlink_buffer_bytes
                .unwrap_or(defaults.downlink_buffer_bytes),
        }
    }
}

/// Public snapshot of the `[padding]` config, defaults applied. Mirrors
/// `PaddingSection`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaddingConfig {
    pub min_bytes: u16,
    pub max_bytes: u16,
    pub cover: bool,
    pub cover_jitter_min_ms: u64,
    pub cover_jitter_max_ms: u64,
    pub cover_window_secs: u64,
    pub cover_max_frames: u32,
    pub cover_backoff_percent: u32,
    /// Carrier paths padding applies to: the endpoints with `padded = true`
    /// (see `Config.endpoints`). A connection is padded only when its matched
    /// path is in this set, so third-party clients (Happ, Outline, xray,
    /// sing-box) on other paths stay on the plain SS-over-WS/XHTTP wire.
    /// Derived by the loader, not read directly from `[padding]`; empty when
    /// no endpoint opts in.
    pub padded_paths: Vec<String>,
    /// Downstream-throttle detection on padded VLESS-over-WS carriers. Default
    /// off. The remaining `throttle_*` fields are the detector tunables; see
    /// `throughput_monitor::ThrottleDetectParams`.
    pub throttle_detect_enabled: bool,
    /// Trigger ratio as a percentage (200 = 2×). Integer to keep `PaddingConfig`
    /// `Eq`; converted to a float when the detector is built.
    pub throttle_ratio_percent: u32,
    pub throttle_window_secs: u64,
    pub throttle_sustain_windows: u32,
    pub throttle_min_bytes_per_sec: u64,
    pub throttle_signal_cooldown_secs: u64,
}

impl Default for PaddingConfig {
    fn default() -> Self {
        // No padded endpoints by default; the light profile (0..256) applies
        // to whichever endpoints opt in. Cover off by default — opt in
        // alongside the rolled-out wire-protocol partner, like
        // session-resumption v2.
        Self {
            min_bytes: 0,
            max_bytes: 256,
            cover: false,
            cover_jitter_min_ms: 250,
            cover_jitter_max_ms: 1500,
            cover_window_secs: outline_wire::padding_frames::DEFAULT_COVER_WINDOW_SECS,
            cover_max_frames: outline_wire::padding_frames::DEFAULT_COVER_MAX_FRAMES,
            cover_backoff_percent: outline_wire::padding_frames::DEFAULT_COVER_BACKOFF_PERCENT,
            padded_paths: Vec::new(),
            throttle_detect_enabled: false,
            throttle_ratio_percent: 200,
            throttle_window_secs: 1,
            throttle_sustain_windows: 5,
            throttle_min_bytes_per_sec: 1_000_000,
            throttle_signal_cooldown_secs: 30,
        }
    }
}

impl PaddingConfig {
    pub(super) fn from_section(section: PaddingSection) -> Self {
        let d = Self::default();
        // Retired knob: the detector it floored went with the v4 mesh relay.
        // Accepted (the section is `deny_unknown_fields`, so refusing it would
        // fail a deployed config) but inert — say so instead of silently
        // pretending it still tunes anything.
        if section.throttle_edge_min_bytes_per_sec.is_some() {
            tracing::warn!(
                "ignoring retired padding.throttle_edge_min_bytes_per_sec; the cluster edge \
                 stall detector it floored is gone — remove the key"
            );
        }
        let min_bytes = section.min_bytes.unwrap_or(d.min_bytes);
        // A max below min is clamped up, so the range is always well-formed
        // (mirrors `PaddingScheme::new`).
        let max_bytes = section.max_bytes.unwrap_or(d.max_bytes).max(min_bytes);
        let cover_jitter_min_ms = section.cover_jitter_min_ms.unwrap_or(d.cover_jitter_min_ms);
        let cover_jitter_max_ms = section
            .cover_jitter_max_ms
            .unwrap_or(d.cover_jitter_max_ms)
            .max(cover_jitter_min_ms);
        let cover_backoff_percent = section
            .cover_backoff_percent
            .unwrap_or(d.cover_backoff_percent)
            .max(100);
        Self {
            min_bytes,
            max_bytes,
            cover: section.cover.unwrap_or(d.cover),
            cover_jitter_min_ms,
            cover_jitter_max_ms,
            cover_window_secs: section.cover_window_secs.unwrap_or(d.cover_window_secs),
            cover_max_frames: section.cover_max_frames.unwrap_or(d.cover_max_frames),
            cover_backoff_percent,
            // Filled in by the loader from `Config.endpoints` right after this
            // call returns — `[padding]` itself carries no path list anymore.
            padded_paths: Vec::new(),
            throttle_detect_enabled: section
                .throttle_detect_enabled
                .unwrap_or(d.throttle_detect_enabled),
            throttle_ratio_percent: section
                .throttle_ratio_percent
                .unwrap_or(d.throttle_ratio_percent),
            throttle_window_secs: section.throttle_window_secs.unwrap_or(d.throttle_window_secs),
            throttle_sustain_windows: section
                .throttle_sustain_windows
                .unwrap_or(d.throttle_sustain_windows),
            throttle_min_bytes_per_sec: section
                .throttle_min_bytes_per_sec
                .unwrap_or(d.throttle_min_bytes_per_sec),
            throttle_signal_cooldown_secs: section
                .throttle_signal_cooldown_secs
                .unwrap_or(d.throttle_signal_cooldown_secs),
        }
    }

    /// The wire-codec scheme this resolves to. Always the configured range now;
    /// per-path gating is `scheme_for_path`.
    pub fn scheme(&self) -> outline_wire::padding::PaddingScheme {
        outline_wire::padding::PaddingScheme::new(self.min_bytes, self.max_bytes)
    }

    /// Whether to emit idle cover frames on a path that pads.
    pub fn cover_enabled(&self) -> bool {
        self.cover
    }

    /// Whether the endpoint matched at `path` pads. Only listed paths are
    /// padded; everything else (third-party clients) stays on the plain wire.
    pub fn applies_to(&self, path: &str) -> bool {
        self.padded_paths.iter().any(|p| p == path)
    }

    /// The padding scheme a connection on `path` should use: the configured
    /// range when padding [`Self::applies_to`] this path, otherwise
    /// [`PaddingScheme::disabled`] (no framing — the plain wire). This is the
    /// per-path resolver the transport handlers call at handshake time.
    pub fn scheme_for_path(&self, path: &str) -> outline_wire::padding::PaddingScheme {
        if self.applies_to(path) {
            self.scheme()
        } else {
            outline_wire::padding::PaddingScheme::disabled()
        }
    }
}

impl Config {
    pub fn effective_users(&self) -> Result<Vec<UserEntry>, ConfigError> {
        let users = self.users.clone();
        if users.iter().all(|user| {
            user.password.is_none() && user.vless_id.is_none() && user.owf_secret.is_none()
        }) {
            return Err(ConfigError::MissingUsers);
        }

        let mut seen = HashSet::with_capacity(users.len());
        for user in &users {
            if !seen.insert(user.id.clone()) {
                return Err(ConfigError::DuplicateUserId(user.id.clone()));
            }
        }

        Ok(users.into_iter().filter(UserEntry::is_enabled).collect())
    }

    pub fn h3_enabled(&self) -> bool {
        self.h3_default_cert_pair_set() || !self.h3_certs.is_empty()
    }

    pub fn tcp_tls_enabled(&self) -> bool {
        self.tcp_default_cert_pair_set() || !self.tls_certs.is_empty()
    }

    pub(super) fn tcp_default_cert_pair_set(&self) -> bool {
        self.tls_cert_path.is_some() && self.tls_key_path.is_some()
    }

    pub(super) fn h3_default_cert_pair_set(&self) -> bool {
        self.h3_cert_path.is_some() && self.h3_key_path.is_some()
    }

    pub fn metrics_enabled(&self) -> bool {
        self.metrics_listen.is_some()
    }

    pub fn effective_h3_listen(&self) -> Option<SocketAddr> {
        self.h3_enabled().then_some(self.h3_listen).flatten()
    }

    pub fn data_plane_listener_enabled(&self) -> bool {
        self.listen.is_some() || self.h3_enabled()
    }

    /// Returns `true` if any data-plane / runtime-restarted field differs from
    /// `other` (ignoring `config_path`, `control`, and `users`, which are either
    /// live-reloaded or belong to `[access_keys]`/`[control]`).
    #[cfg_attr(not(feature = "control"), allow(dead_code))]
    pub(crate) fn runtime_settings_differ(&self, other: &Self) -> bool {
        self.listen != other.listen
            || self.tls_cert_path != other.tls_cert_path
            || self.tls_key_path != other.tls_key_path
            || self.tls_certs != other.tls_certs
            || self.max_connections_per_ip != other.max_connections_per_ip
            || self.h3_listen != other.h3_listen
            || self.h3_cert_path != other.h3_cert_path
            || self.h3_key_path != other.h3_key_path
            || self.h3_certs != other.h3_certs
            || self.h3_alpn != other.h3_alpn
            || self.h3_initial_mtu != other.h3_initial_mtu
            || self.h3_mtu_first_probe != other.h3_mtu_first_probe
            || self.h3_udp_datagrams != other.h3_udp_datagrams
            || self.metrics_listen != other.metrics_listen
            || self.metrics_path != other.metrics_path
            || self.prefer_ipv4_upstream != other.prefer_ipv4_upstream
            || self.outbound_ipv6_prefix != other.outbound_ipv6_prefix
            || self.outbound_ipv6_interface != other.outbound_ipv6_interface
            || self.outbound_ipv6_prefix_interface != other.outbound_ipv6_prefix_interface
            || self.outbound_ipv6_refresh_secs != other.outbound_ipv6_refresh_secs
            || self.outbound_ipv6_sticky != other.outbound_ipv6_sticky
            || self.outbound_ipv6_sticky_ttl_secs != other.outbound_ipv6_sticky_ttl_secs
            || self.outbound_block_private_ips != other.outbound_block_private_ips
            || self.outbound_allowed_subnets != other.outbound_allowed_subnets
            || self.http_root_auth != other.http_root_auth
            || self.http_root_realm != other.http_root_realm
            || self.method != other.method
            || self.tuning != other.tuning
            || self.session_resumption != other.session_resumption
            || self.padding != other.padding
            || self.http_fallback != other.http_fallback
            || self.sni_fallback != other.sni_fallback
            || self.cluster != other.cluster
            || self.endpoints != other.endpoints
    }
}
