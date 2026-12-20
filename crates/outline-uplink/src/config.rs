use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Result, anyhow};
use serde::Deserialize;
use url::Url;

pub use outline_transport::{ServerAddr, SsPathKind, TransportMode, VlessUdpMuxLimits};
pub use outline_wire::owf::{OwfDeviceId, OwfDeviceIdParseError, OwfSecret};
pub use shadowsocks_crypto::CipherKind;
pub use socks5_proto::TargetAddr;

#[cfg(test)]
#[path = "tests/config.rs"]
mod tests;

// ── UplinkTransport ──────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum UplinkTransport {
    /// Shadowsocks-over-WebSocket. Canonical config value is `"ss"`, with
    /// `"shadowsocks"` accepted as an equal alias. `"ws"` / `"websocket"`
    /// are accepted as **deprecated** aliases (this transport used to be
    /// spelled `ws` before the direct-socket Shadowsocks uplink was
    /// removed and the name freed up) and will be dropped in a future
    /// release.
    #[default]
    #[serde(rename = "ss", alias = "shadowsocks", alias = "ws", alias = "websocket")]
    Ss,
    /// VLESS over WebSocket (iteration 1: TCP + UDP, no Mux, no flow/xtls,
    /// TLS supplied by the WS URL scheme `wss://` going through rustls).
    Vless,
    /// OWF (Obfuscated Wire Framing) over HTTP/3 or HTTP/2.
    Owf,
}

impl std::str::FromStr for UplinkTransport {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            // `ws` / `websocket` are deprecated aliases for `ss`.
            "ss" | "shadowsocks" | "ws" | "websocket" => Ok(Self::Ss),
            "vless" => Ok(Self::Vless),
            "owf" => Ok(Self::Owf),
            _ => anyhow::bail!("unsupported uplink transport: {s}"),
        }
    }
}

impl std::fmt::Display for UplinkTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Ss => "ss",
            Self::Vless => "vless",
            Self::Owf => "owf",
        })
    }
}

// ── UplinkGroupConfig ────────────────────────────────────────────────────────

/// A named collection of uplinks sharing a single LB + probe configuration.
#[derive(Debug, Clone)]
pub struct UplinkGroupConfig {
    pub name: String,
    pub uplinks: Vec<UplinkConfig>,
    pub probe: ProbeConfig,
    pub load_balancing: LoadBalancingConfig,
    pub owf_device_id: Option<OwfDeviceId>,
}

// ── FallbackTransport ────────────────────────────────────────────────────────

/// Wire-level configuration for a single fallback transport on an uplink.
///
/// An [`UplinkConfig`] may list zero or more fallbacks via [`UplinkConfig::fallbacks`].
/// Each fallback represents an alternate `(transport, wire-fields)` shape that the
/// dial loop tries when the parent uplink's primary transport fails on this
/// session. Fallbacks share the parent's identity (`name`, `weight`, `group`)
/// and are not separate uplinks from the load-balancer's point of view.
///
/// `cipher` / `password` / `fwmark` / `dscp` / `ipv6_first` / `fingerprint_profile`
/// are inherited from the parent uplink when omitted; the loader fills them in
/// during validation. `vless_id` is mandatory for `transport = "vless"` and is
/// **not** inherited from the parent (different VLESS endpoints use different
/// uuids by definition).
///
/// Runtime-state tracking (RTT EWMA, penalty, cooldown, mode-downgrade) is
/// still attached to the parent uplink's primary transport — fallback wires
/// share the parent's scoring state. Probe-time validation of fallback wires
/// is wired through `UplinkConfig::wire_view` + the manager's per-wire probe
/// walk, so `last_any_wire_success` and `*_health_effective` reflect a
/// working fallback even on a passive uplink with no client traffic.
#[derive(Debug, Clone)]
pub struct FallbackTransport {
    pub transport: UplinkTransport,
    pub tcp_ws_url: Option<Url>,
    /// `transport = "ss"` only. Base URL for SS-over-XHTTP; selected
    /// instead of `tcp_ws_url` when `tcp_mode` is an XHTTP variant.
    pub tcp_xhttp_url: Option<Url>,
    pub tcp_mode: TransportMode,
    pub udp_ws_url: Option<Url>,
    /// `transport = "ss"` only. Base URL for SS-UDP-over-XHTTP; selected
    /// instead of `udp_ws_url` when `udp_mode` is an XHTTP variant.
    pub udp_xhttp_url: Option<Url>,
    pub udp_mode: TransportMode,
    pub vless_ws_url: Option<Url>,
    pub vless_xhttp_url: Option<Url>,
    pub vless_mode: TransportMode,
    /// `transport = "ss"` only. Combined-path mode: ONE URL carries both the
    /// TCP and UDP legs (instead of the split `tcp_*` / `udp_*` fields), with
    /// the server telling them apart by a hidden discriminator in the
    /// session-id / WS token. `ss_xhttp_url` selects the XHTTP carrier,
    /// `ss_ws_url` the WS carrier; `ss_mode` is the single carrier mode used
    /// for both legs. When set, these take precedence over the split fields.
    pub ss_ws_url: Option<Url>,
    pub ss_xhttp_url: Option<Url>,
    pub ss_mode: Option<TransportMode>,
    pub vless_id: Option<[u8; 16]>,
    pub owf_secret: Option<OwfSecret>,
    pub owf_url: Option<Url>,
    pub owf_mode: TransportMode,
    pub owf_cookie_name: String,
    pub cipher: CipherKind,
    pub password: String,
    pub fwmark: Option<u32>,
    pub dscp: Option<u8>,
    /// Keep this wire's QUIC (`ws_h3` / `xhttp_h3`) sockets off UDP GSO. For
    /// egress devices that reject segmented sends (no TX checksum offload,
    /// e.g. a VLAN on some NICs), typically paired with an `fwmark` route.
    pub disable_udp_gso: bool,
    pub ipv6_first: bool,
    pub ipv4_only: bool,
    pub fingerprint_profile: Option<outline_transport::FingerprintProfileStrategy>,
}

impl FallbackTransport {
    /// True when this fallback is configured for UDP-style sessions.
    /// Mirrors [`UplinkConfig::supports_udp`] but operates on the
    /// fallback's own wire fields.
    pub fn supports_udp(&self) -> bool {
        self.udp_dial_url().is_some()
    }

    pub fn tcp_dial_url(&self) -> Option<&Url> {
        match self.transport {
            UplinkTransport::Vless => self.vless_dial_url(),
            UplinkTransport::Owf => self.owf_url.as_ref(),
            UplinkTransport::Ss if self.is_combined_ss() => self.combined_ss_url(),
            UplinkTransport::Ss if self.tcp_mode.is_xhttp() => self.tcp_xhttp_url.as_ref(),
            UplinkTransport::Ss => self.tcp_ws_url.as_ref(),
        }
    }

    pub fn udp_dial_url(&self) -> Option<&Url> {
        match self.transport {
            UplinkTransport::Vless => self.vless_dial_url(),
            UplinkTransport::Owf => self.owf_url.as_ref(),
            UplinkTransport::Ss if self.is_combined_ss() => self.combined_ss_url(),
            UplinkTransport::Ss if self.udp_mode.is_xhttp() => self.udp_xhttp_url.as_ref(),
            UplinkTransport::Ss => self.udp_ws_url.as_ref(),
        }
    }

    /// True when this SS fallback shares one URL for its TCP and UDP legs
    /// (combined-path mode): both dial the same endpoint and the server
    /// tells them apart via the hidden discriminator in the session-id / WS
    /// token, instead of the default split across distinct paths. Always
    /// false for VLESS, which muxes TCP+UDP on one path natively.
    pub fn is_combined_ss(&self) -> bool {
        matches!(self.transport, UplinkTransport::Ss)
            && (self.ss_xhttp_url.is_some() || self.ss_ws_url.is_some())
    }

    /// The single combined-path URL — `ss_xhttp_url` (XHTTP carrier) or
    /// `ss_ws_url` (WS carrier); they are mutually exclusive, validated at
    /// config load. Both TCP and UDP legs dial this URL.
    fn combined_ss_url(&self) -> Option<&Url> {
        self.ss_xhttp_url.as_ref().or(self.ss_ws_url.as_ref())
    }

    /// The combined-path discriminator for the given leg, or `None` when
    /// this fallback uses the default split paths (keeping the historical
    /// wire shape for that dial).
    pub fn combined_ss_kind(&self, leg: SsPathKind) -> Option<SsPathKind> {
        self.is_combined_ss().then_some(leg)
    }

    fn vless_dial_url(&self) -> Option<&Url> {
        match self.vless_mode {
            TransportMode::XhttpH1 | TransportMode::XhttpH2 | TransportMode::XhttpH3 => {
                self.vless_xhttp_url.as_ref()
            },
            _ => self.vless_ws_url.as_ref(),
        }
    }

    pub fn tcp_dial_mode(&self) -> TransportMode {
        match self.transport {
            UplinkTransport::Vless => self.vless_mode,
            UplinkTransport::Owf => self.owf_mode,
            UplinkTransport::Ss if self.is_combined_ss() => self.ss_mode.unwrap_or(self.tcp_mode),
            _ => self.tcp_mode,
        }
    }

    pub fn udp_dial_mode(&self) -> TransportMode {
        match self.transport {
            UplinkTransport::Vless => self.vless_mode,
            UplinkTransport::Owf => self.owf_mode,
            UplinkTransport::Ss if self.is_combined_ss() => self.ss_mode.unwrap_or(self.udp_mode),
            _ => self.udp_mode,
        }
    }
}

// ── UplinkConfig ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct UplinkConfig {
    pub name: String,
    pub transport: UplinkTransport,
    /// `transport = "ss"` only. None for vless. Used when `tcp_mode` is
    /// a WS variant; for XHTTP variants `tcp_xhttp_url` is dialed instead.
    pub tcp_ws_url: Option<Url>,
    /// `transport = "ss"` only. Base URL for SS-over-XHTTP packet-up /
    /// stream-one; selected instead of `tcp_ws_url` when `tcp_mode` is
    /// `XhttpH1` / `XhttpH2` / `XhttpH3`. Session id is appended at dial
    /// time, exactly like `vless_xhttp_url`.
    pub tcp_xhttp_url: Option<Url>,
    /// `transport = "ss"` only. Meaningless for vless.
    pub tcp_mode: TransportMode,
    /// `transport = "ss"` only. None for vless. Used when `udp_mode` is
    /// a WS variant; for XHTTP variants `udp_xhttp_url` is dialed instead.
    pub udp_ws_url: Option<Url>,
    /// `transport = "ss"` only. Base URL for SS-UDP-over-XHTTP; selected
    /// instead of `udp_ws_url` when `udp_mode` is `XhttpH1` / `XhttpH2` /
    /// `XhttpH3`. Session id is appended at dial time.
    pub udp_xhttp_url: Option<Url>,
    /// `transport = "ss"` only. Meaningless for vless.
    pub udp_mode: TransportMode,
    /// `transport = "vless"` only. Single WS URL serving both TCP
    /// and UDP — required when `vless_mode` is one of the WS or QUIC
    /// variants.
    pub vless_ws_url: Option<Url>,
    /// `transport = "vless"` only. Base URL for XHTTP packet-up;
    /// session id is appended at dial time. Required when
    /// `vless_mode` is `XhttpH1` / `XhttpH2` / `XhttpH3`.
    pub vless_xhttp_url: Option<Url>,
    /// `transport = "vless"` only.
    pub vless_mode: TransportMode,
    /// `transport = "ss"` only. Combined-path mode: ONE URL carries both the
    /// TCP and UDP legs (instead of the split `tcp_*` / `udp_*` fields), with
    /// the server telling them apart by a hidden discriminator in the
    /// session-id / WS token. `ss_xhttp_url` selects the XHTTP carrier,
    /// `ss_ws_url` the WS carrier; `ss_mode` is the single carrier mode used
    /// for both legs. When set, these take precedence over the split fields.
    pub ss_ws_url: Option<Url>,
    pub ss_xhttp_url: Option<Url>,
    pub ss_mode: Option<TransportMode>,
    /// Present when `transport = "owf"`. 32-byte OWF shared secret.
    pub owf_secret: Option<OwfSecret>,
    /// Present when `transport = "owf"`. Endpoint URL (e.g. `https://host/api/v1/sync`).
    pub owf_url: Option<Url>,
    /// `transport = "owf"` only. Phase 1a supports `XhttpH3` (default) and `XhttpH2`.
    pub owf_mode: TransportMode,
    /// `transport = "owf"` only. Cookie name carrying the OWF session token (default `"sid"`).
    pub owf_cookie_name: String,
    pub cipher: CipherKind,
    pub password: String,
    pub weight: f64,
    pub fwmark: Option<u32>,
    pub dscp: Option<u8>,
    /// Keep this wire's QUIC (`ws_h3` / `xhttp_h3`) sockets off UDP GSO. For
    /// egress devices that reject segmented sends (no TX checksum offload,
    /// e.g. a VLAN on some NICs), typically paired with an `fwmark` route.
    pub disable_udp_gso: bool,
    pub ipv6_first: bool,
    pub ipv4_only: bool,
    /// Present when `transport = "vless"`. Raw 16-byte user id; parsed from
    /// the config string via `outline_transport::vless::parse_uuid`.
    pub vless_id: Option<[u8; 16]>,
    /// Per-uplink override for the browser fingerprint diversification
    /// strategy. `None` means inherit the process-wide value wired by
    /// [`outline_transport::init_fingerprint_profile_strategy`]; `Some`
    /// pins this uplink to a specific strategy (most usefully
    /// `Strategy::None` for an uplink that must keep a byte-identical
    /// xray-style wire shape, while siblings opt into `PerHostStable`).
    pub fingerprint_profile: Option<outline_transport::FingerprintProfileStrategy>,
    /// Optional list of fallback transports tried in order when the primary
    /// transport on this uplink fails to dial / chunk-0. Fallbacks share the
    /// parent's identity (`name`, `weight`, `group`) — they are not separate
    /// uplinks from the load-balancer's point of view. See
    /// [`FallbackTransport`] for the wire-shape fields each fallback carries.
    /// Empty by default; populated from `[[outline.uplinks.fallbacks]]` in
    /// the TOML config.
    pub fallbacks: Vec<FallbackTransport>,
    /// Random forward-only wire rotation. When `true`, the wire chain
    /// `[primary, fallbacks…]` is reshuffled once before this uplink is
    /// handed to the manager (so each process restart picks a different
    /// ordering) and the per-transport active-wire state machine
    /// surrenders to uplink-failover after one full pass through the
    /// chain without a single successful wire dial. See
    /// `UplinkSection::shuffle_wires` in the TOML schema for the full
    /// operator-facing description.
    pub shuffle_wires: bool,
    /// Per-uplink carrier-downgrade switch. `true` (default) keeps the
    /// legacy `h3 → h2 → h1` (and `xhttp_h3 → xhttp_h2 → xhttp_h1`)
    /// descent inside each WS / VLESS-XHTTP wire; `false` makes the
    /// proxy skip the vertical cascade entirely — failures roll over
    /// to the next wire (under `shuffle_wires = true`) or trigger the
    /// legacy wire-advance (without `shuffle_wires`) without spending
    /// `mode_downgrade_secs` per rank. See
    /// `UplinkSection::carrier_downgrade` in the TOML schema for the
    /// operator-facing description.
    pub carrier_downgrade: bool,
    /// Per-uplink carrier-padding override. `None` inherits the global
    /// `[padding] enabled` default; `Some(true)` pads every dial on this
    /// uplink (using the global `[padding]` scheme params) even when the
    /// global default is off; `Some(false)` keeps this uplink's wire plain
    /// even when the global default is on. Lets an operator pad their own
    /// servers while leaving a VLESS uplink to a third-party server (xray /
    /// sing-box) unpadded. Applies to the whole uplink — primary and every
    /// fallback wire — since they share one server identity, so the manager
    /// scopes each dial through [`crate::dial::dial_in_uplink_scope`]. See
    /// `UplinkSection::padding` in the TOML schema for the operator-facing
    /// description.
    pub padding: Option<bool>,
    /// Periodic active-wire reroll interval. `Some(d)` enables the
    /// background timer that rerolls `active_wire` for both TCP and
    /// UDP transports every `d`; `None` keeps the active wire sticky
    /// between failures. See `UplinkSection::shuffle_timer` in the
    /// TOML schema for the operator-facing description.
    pub shuffle_timer: Option<Duration>,
    /// Whether this uplink is eligible to be selected as the cluster exit
    /// node in `single_exit` mode (`active_active` + `shared_resume`).
    /// Defaults to `true`. When `false`, the uplink still carries ingress
    /// traffic and relays sessions to the chosen exit over the mesh, and is
    /// only used as an emergency fallback exit if every `allow_exit = true`
    /// uplink is unhealthy (automatically failing back once any preferred
    /// exit recovers).
    pub allow_exit: bool,
}

impl UplinkConfig {
    /// The socket-level knobs every dial of this uplink carries: egress mark,
    /// UDP GSO opt-out and address-family preference.
    pub fn dial_network(&self) -> outline_transport::DialNetworkOptions {
        outline_transport::DialNetworkOptions {
            fwmark: self.fwmark,
            dscp: self.dscp,
            ipv6_first: self.ipv6_first,
            ipv4_only: self.ipv4_only,
            disable_udp_gso: self.disable_udp_gso,
        }
    }

    /// True when the parent's primary transport supports UDP. To check
    /// whether *any* (primary or fallback) wire on this uplink supports UDP,
    /// use [`UplinkConfig::supports_udp_any`].
    pub fn supports_udp(&self) -> bool {
        self.udp_dial_url().is_some()
    }

    /// True when at least one configured wire (primary or any fallback) on
    /// this uplink can carry UDP traffic. Used by the candidate filter so an
    /// uplink whose primary is UDP-incapable but whose fallback is, still
    /// shows up for UDP dispatch.
    pub fn supports_udp_any(&self) -> bool {
        self.supports_udp() || self.fallbacks.iter().any(|fb| fb.supports_udp())
    }

    /// URL to dial for TCP-style sessions. For VLESS this is either
    /// `vless_ws_url` or `vless_xhttp_url` depending on `vless_mode`;
    /// for WS this is `tcp_ws_url`.
    pub fn tcp_dial_url(&self) -> Option<&Url> {
        match self.transport {
            UplinkTransport::Vless => self.vless_dial_url(),
            UplinkTransport::Owf => self.owf_url.as_ref(),
            UplinkTransport::Ss if self.is_combined_ss() => self.combined_ss_url(),
            UplinkTransport::Ss if self.tcp_mode.is_xhttp() => self.tcp_xhttp_url.as_ref(),
            UplinkTransport::Ss => self.tcp_ws_url.as_ref(),
        }
    }

    /// URL to dial for UDP-style sessions. VLESS UDP rides the same
    /// session as TCP (mux.cool / XUDP), so this collapses to the
    /// same URL as `tcp_dial_url`. WS uses the dedicated `udp_ws_url`.
    pub fn udp_dial_url(&self) -> Option<&Url> {
        match self.transport {
            UplinkTransport::Vless => self.vless_dial_url(),
            UplinkTransport::Owf => self.owf_url.as_ref(),
            UplinkTransport::Ss if self.is_combined_ss() => self.combined_ss_url(),
            UplinkTransport::Ss if self.udp_mode.is_xhttp() => self.udp_xhttp_url.as_ref(),
            UplinkTransport::Ss => self.udp_ws_url.as_ref(),
        }
    }

    /// True when this SS uplink shares one URL for its TCP and UDP legs
    /// (combined-path mode): both dial the same endpoint and the server
    /// tells them apart via the hidden discriminator in the session-id / WS
    /// token, instead of the default split across distinct paths. Always
    /// false for VLESS, which muxes TCP+UDP on one path natively.
    pub fn is_combined_ss(&self) -> bool {
        matches!(self.transport, UplinkTransport::Ss)
            && (self.ss_xhttp_url.is_some() || self.ss_ws_url.is_some())
    }

    /// The single combined-path URL — `ss_xhttp_url` (XHTTP carrier) or
    /// `ss_ws_url` (WS carrier); they are mutually exclusive, validated at
    /// config load. Both TCP and UDP legs dial this URL.
    fn combined_ss_url(&self) -> Option<&Url> {
        self.ss_xhttp_url.as_ref().or(self.ss_ws_url.as_ref())
    }

    /// The combined-path discriminator for the given leg, or `None` when
    /// this uplink uses the default split paths (keeping the historical
    /// wire shape for that dial).
    pub fn combined_ss_kind(&self, leg: SsPathKind) -> Option<SsPathKind> {
        self.is_combined_ss().then_some(leg)
    }

    /// Picks the right VLESS dial URL based on the configured mode.
    /// Centralised here so callers do not duplicate the WS-vs-XHTTP
    /// branch each time the dial target is needed.
    fn vless_dial_url(&self) -> Option<&Url> {
        match self.vless_mode {
            TransportMode::XhttpH1 | TransportMode::XhttpH2 | TransportMode::XhttpH3 => {
                self.vless_xhttp_url.as_ref()
            },
            _ => self.vless_ws_url.as_ref(),
        }
    }

    /// WS transport mode for TCP-style sessions, abstracting the
    /// per-transport mode field.
    pub fn tcp_dial_mode(&self) -> TransportMode {
        match self.transport {
            UplinkTransport::Vless => self.vless_mode,
            UplinkTransport::Owf => self.owf_mode,
            UplinkTransport::Ss if self.is_combined_ss() => self.ss_mode.unwrap_or(self.tcp_mode),
            _ => self.tcp_mode,
        }
    }

    /// WS transport mode for UDP-style sessions, abstracting the
    /// per-transport mode field.
    pub fn udp_dial_mode(&self) -> TransportMode {
        match self.transport {
            UplinkTransport::Vless => self.vless_mode,
            UplinkTransport::Owf => self.owf_mode,
            UplinkTransport::Ss if self.is_combined_ss() => self.ss_mode.unwrap_or(self.udp_mode),
            _ => self.udp_mode,
        }
    }

    /// Materialise a per-wire view of this uplink as a synthetic
    /// `UplinkConfig`. `wire_index = 0` returns the primary; `wire_index
    /// = N` returns the `N - 1`-th fallback rendered as a standalone
    /// uplink (its own `transport`, dial URLs, and credentials, with
    /// `fallbacks` cleared so probe code paths can treat it as a single
    /// wire). The synthetic uplink keeps the parent's `name` and
    /// `weight` for log/metric attribution.
    ///
    /// Used by the per-wire probe walks: when primary is failing, the
    /// scheduler probes the active fallback wire to validate it without
    /// re-implementing the per-protocol probe logic.
    ///
    /// Returns `None` for `wire_index` outside `0..=fallbacks.len()`.
    pub fn wire_view(&self, wire_index: usize) -> Option<UplinkConfig> {
        if wire_index == 0 {
            let mut view = self.clone();
            view.fallbacks = Vec::new();
            return Some(view);
        }
        let fb = self.fallbacks.get(wire_index - 1)?;
        Some(UplinkConfig {
            name: self.name.clone(),
            transport: fb.transport,
            tcp_ws_url: fb.tcp_ws_url.clone(),
            tcp_xhttp_url: fb.tcp_xhttp_url.clone(),
            tcp_mode: fb.tcp_mode,
            udp_ws_url: fb.udp_ws_url.clone(),
            udp_xhttp_url: fb.udp_xhttp_url.clone(),
            udp_mode: fb.udp_mode,
            vless_ws_url: fb.vless_ws_url.clone(),
            vless_xhttp_url: fb.vless_xhttp_url.clone(),
            vless_mode: fb.vless_mode,
            ss_ws_url: fb.ss_ws_url.clone(),
            ss_xhttp_url: fb.ss_xhttp_url.clone(),
            ss_mode: fb.ss_mode,
            owf_secret: fb.owf_secret.clone(),
            owf_url: fb.owf_url.clone(),
            owf_mode: fb.owf_mode,
            owf_cookie_name: fb.owf_cookie_name.clone(),
            cipher: fb.cipher,
            password: fb.password.clone(),
            weight: self.weight,
            fwmark: fb.fwmark,
            dscp: fb.dscp,
            disable_udp_gso: fb.disable_udp_gso,
            ipv6_first: fb.ipv6_first,
            ipv4_only: fb.ipv4_only,
            vless_id: fb.vless_id,
            fingerprint_profile: fb.fingerprint_profile,
            fallbacks: Vec::new(),
            // wire_view materialises a synthetic single-wire uplink for
            // probe walks — round-rotation semantics are meaningless on a
            // chain of one. Always false on the synthetic side regardless
            // of the parent's setting.
            shuffle_wires: false,
            // Carrier-downgrade is a per-WIRE behaviour, so we honour the
            // parent's setting on the synthetic wire view — a fallback
            // wire being probed should observe the same descent /
            // no-descent policy the parent uplink configured.
            carrier_downgrade: self.carrier_downgrade,
            // Padding is a per-UPLINK identity property (our server vs a
            // third-party one), so every wire of the uplink — primary and
            // fallbacks — pads or stays plain together. The synthetic
            // wire view inherits the parent's setting.
            padding: self.padding,
            // Timer-driven wire rotation acts on the *parent's*
            // active_wire state — the synthetic single-wire view
            // probes use is never the target of a rotation, so the
            // interval is dropped on the wire-view side.
            shuffle_timer: None,
            allow_exit: self.allow_exit,
        })
    }
}

// ── ProbeConfig ──────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct ProbeConfig {
    pub interval: Duration,
    pub timeout: Duration,
    pub max_concurrent: usize,
    pub max_dials: usize,
    pub min_failures: usize,
    /// Number of probe attempts per cycle. If any attempt succeeds the cycle is
    /// counted as a success. Retries are separated by a short pause (500 ms),
    /// so the total time per cycle can be up to
    /// `attempts × (per-transport probe timeout budget + 500 ms)`. Default: 2.
    pub attempts: usize,
    /// Endpoint-reachability short-circuit: on a cycle where the carrier and
    /// application probes failed on every plane, try a bare TCP connect
    /// against the `host:port` of every wire of the uplink. When *all* of them
    /// fail [`Self::min_failures`] cycles in a row the uplink is declared down
    /// at once — no carrier descent, no wire-by-wire walk.
    ///
    /// The check deliberately runs *after* the probe, not ahead of it: its
    /// verdict is only ever consulted when the probe failed too, so on a
    /// healthy cycle the connects would be paid for and thrown away. Failing
    /// cycles pay exactly the same two stages either way, so the ordering
    /// costs nothing in detection latency.
    ///
    /// This exists because a host that is switched off (or blackholed) makes
    /// every wire fail for the same reason, yet the normal escalation path
    /// still has to walk `h3 → h2 → h1` on each wire and rotate through the
    /// whole chain before it may flip health — minutes, most of it spent
    /// waiting out `probe.timeout` on connects that will never complete.
    ///
    /// Off by default: the check reads "TCP port closed" as "server gone",
    /// which is wrong for an endpoint that serves QUIC/H3 on UDP while
    /// keeping the matching TCP port closed. Enable it when every uplink
    /// endpoint answers TCP (the usual case — TLS/WS/XHTTP all need it).
    pub endpoint_check: bool,
    /// Per-endpoint deadline for the [`Self::endpoint_check`] connect. Kept
    /// well below [`Self::timeout`]: the check runs on top of a probe cycle
    /// that already failed, and a dead host costs the full deadline every
    /// time (a blackholed SYN never gets an RST back). Default: 2 s.
    pub endpoint_check_timeout: Duration,
    /// When true (default), probe cycles are skipped on uplinks that are
    /// already carrying real traffic, are probe-confirmed healthy, and have
    /// no active runtime cooldown — the uplink is proving itself by data
    /// transfer, so re-validating with extra handshakes is wasted load on
    /// the upstream rate limiter. Set to false to disable this optimisation
    /// and run probes on every interval regardless of traffic, e.g. when an
    /// operator wants always-on probe metric coverage on dashboards even
    /// for the active uplink. Note that an in-flight chunk-0 streak still
    /// overrides the skip independently of this flag — the chunk-0 signal
    /// is too important to silence even when probes are otherwise quiet.
    pub skip_when_active: bool,
    /// Liveness-probe override: even when [`Self::skip_when_active`] is
    /// true and the activity check would otherwise skip the cycle, run
    /// the probe at least once every `liveness_interval` so dashboard
    /// `probe_runs_total{probe=...}` rate stays non-zero on healthy
    /// always-active uplinks and operators get continuous coverage of
    /// "can this uplink still reach the configured probe target". Set
    /// to `Duration::ZERO` to disable the override (legacy behaviour:
    /// skip can hold forever as long as traffic flows). Default is 5
    /// minutes, picked to be comfortably above the typical
    /// `probe.interval` so the override does not trigger every cycle
    /// but still surfaces "probe target unreachable" within a few
    /// minutes of the underlying problem.
    pub liveness_interval: Duration,
    /// Standby-probe backoff interval: for an inactive, probe-confirmed healthy
    /// uplink without active cooldown or fresh chunk-0 failures (and while the
    /// group is not degraded), probe cycles are spaced out to `standby_interval`
    /// with per-uplink ±30% jitter instead of pulsing every `interval`. Set to
    /// `Duration::ZERO` to disable standby backoff. Default: 120 s.
    pub standby_interval: Duration,
    pub ws: WsProbeConfig,
    pub http: Option<HttpProbeConfig>,
    pub dns: Option<DnsProbeConfig>,
    pub tcp: Option<TcpProbeConfig>,
    pub tls: Option<TlsProbeConfig>,
}

impl ProbeConfig {
    pub fn enabled(&self) -> bool {
        self.ws.enabled
            || self.http.is_some()
            || self.dns.is_some()
            || self.tcp.is_some()
            || self.tls.is_some()
    }

    /// How stale the newest status stamp on an uplink may get before its
    /// `healthy` verdict should be treated as unproven rather than current.
    ///
    /// `healthy` is sticky — nothing ages it out — so a daemon whose probe
    /// loop has stopped keeps advertising its last verdict indefinitely. Any
    /// caller answering an external liveness question needs a bound on how
    /// old that verdict may be; this derives one from the probe schedule
    /// instead of asking the operator to keep a second number in sync.
    ///
    /// Sized off `liveness_interval`, not `interval`: the activity-based skip
    /// legitimately holds probe cycles back on a busy uplink until the
    /// liveness override forces one, so anything tighter would call a
    /// perfectly healthy uplink stale. The extra minute covers a cycle that
    /// is slow rather than absent.
    pub fn liveness_evidence_window(&self) -> Duration {
        let by_interval = self.interval.saturating_mul(3);
        let by_liveness = self.liveness_interval.saturating_add(Duration::from_secs(60));
        let by_standby = self.standby_interval.saturating_add(Duration::from_secs(60));
        by_interval
            .max(by_liveness)
            .max(by_standby)
            .max(Duration::from_secs(60))
    }
}

#[derive(Debug, Clone)]
pub struct WsProbeConfig {
    pub enabled: bool,
}

#[derive(Debug, Clone)]
pub struct HttpProbeConfig {
    pub urls: Vec<Url>,
    cursor: Arc<AtomicUsize>,
}

impl HttpProbeConfig {
    pub fn new(urls: Vec<Url>) -> Result<Self> {
        if urls.is_empty() {
            return Err(anyhow!("http probe requires at least one URL"));
        }
        Ok(Self {
            urls,
            cursor: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Atomically advance the rotation cursor and return the next URL. Each
    /// call yields the next entry in the configured list, wrapping at the
    /// end so probes spread their load across endpoints rather than hammering
    /// a single one — this also makes per-site outages visible instead of
    /// being masked by a single still-reachable URL.
    pub fn next_url(&self) -> &Url {
        let i = self.cursor.fetch_add(1, Ordering::Relaxed) % self.urls.len();
        &self.urls[i]
    }
}

#[derive(Debug, Clone)]
pub struct DnsProbeConfig {
    pub server: String,
    pub port: u16,
    pub name: String,
}

impl DnsProbeConfig {
    pub fn target_addr(&self) -> Result<TargetAddr> {
        if let Ok(ip) = self.server.parse::<IpAddr>() {
            Ok(match ip {
                IpAddr::V4(v4) => TargetAddr::IpV4(v4, self.port),
                IpAddr::V6(v6) => TargetAddr::IpV6(v6, self.port),
            })
        } else {
            Ok(TargetAddr::Domain(self.server.clone(), self.port))
        }
    }
}

#[derive(Debug, Clone)]
pub struct TcpProbeConfig {
    pub host: String,
    pub port: u16,
}

/// One target for the TLS handshake-only data-path probe. Carries the SNI to
/// advertise on `ClientHello` (`host`) and the upstream port to dial through
/// the tunnel (typically `443`). The probe loop rotates through the configured
/// list one entry per cycle, exactly like [`HttpProbeConfig`].
#[derive(Debug, Clone)]
pub struct TlsProbeTarget {
    pub host: String,
    pub port: u16,
}

/// TLS handshake-only probe configuration. Performs `ClientHello → ServerHello
/// / Certificate → Finished → close_notify` through the uplink tunnel against
/// a real product SNI (e.g. `www.youtube.com:443`) — without any HTTP exchange
/// after the handshake. Reproduces the user-flow `chunk0_timeout` pattern when
/// upstream filtering silently drops `ServerHello` bytes for specific SNIs;
/// the plain HTTP probe never exercises TLS at all and so is blind to that
/// failure mode.
#[derive(Debug, Clone)]
pub struct TlsProbeConfig {
    pub targets: Vec<TlsProbeTarget>,
    cursor: Arc<AtomicUsize>,
}

impl TlsProbeConfig {
    pub fn new(targets: Vec<TlsProbeTarget>) -> Result<Self> {
        if targets.is_empty() {
            return Err(anyhow!("tls probe requires at least one target"));
        }
        Ok(Self {
            targets,
            cursor: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Atomically advance the rotation cursor and return the next target.
    /// Each call yields the next entry in the configured list, wrapping at
    /// the end so cycles spread across SNIs and per-SNI filtering is
    /// surfaced instead of being masked by a single still-reachable target.
    pub fn next_target(&self) -> &TlsProbeTarget {
        let i = self.cursor.fetch_add(1, Ordering::Relaxed) % self.targets.len();
        &self.targets[i]
    }
}

// ── LoadBalancingConfig ──────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct LoadBalancingConfig {
    pub mode: LoadBalancingMode,
    pub routing_scope: RoutingScope,
    /// Share one session-resumption id across every uplink in this group,
    /// scoped to the group name instead of the per-uplink name. Set this when
    /// the group's uplinks are edges of one **mesh cluster** (the server-side
    /// `[cluster]` feature): whichever edge the client dials, it presents the
    /// same resume id, so the edge relays the session to its home and it
    /// survives an edge switch. Leave `false` (the default) for a group of
    /// independent servers — sharing a resume id across unrelated homes would
    /// only ever miss. See `docs/CLUSTER-DEPLOY.md`.
    pub shared_resume: bool,
    /// Pin all sessions in an `active_active` cluster group (`shared_resume = true`)
    /// to a single exit node via `X-Outline-Home-Affinity` while still spreading
    /// ingress flows across all healthy uplinks. Defaults to `true` when
    /// `mode = "active_active"` and `shared_resume = true` (explicitly
    /// configurable to `false`). Always `false` in `active_passive` or without
    /// `shared_resume`.
    pub single_exit: bool,
    pub sticky_ttl: Duration,
    pub hysteresis: Duration,
    pub failure_cooldown: Duration,
    /// Maximum silence window to wait for the first upstream response bytes
    /// before TCP chunk-0 failover is allowed.
    pub tcp_chunk0_failover_timeout: Duration,
    pub warm_standby_tcp: usize,
    pub warm_standby_udp: usize,
    pub rtt_ewma_alpha: f64,
    /// Half-life of an RTT measurement's influence on ranking. A per-wire RTT
    /// slot keeps weight `0.5^(age / halflife)` in
    /// `PerTransportStatus::base_latency_with`, fading toward whatever the
    /// chain falls back to behind it, and stops counting as measured at all
    /// after `crate::rtt::EXPIRY_HALFLIVES` half-lives.
    ///
    /// This exists because a slot nothing refreshes used to rank forever, and
    /// the per-fallback-wire slots have no routine refresher: the fallback-wire
    /// probe runs only when primary is failing or the slot has already gone
    /// stale, and a real dial only lands there once the balancer has chosen
    /// that wire. A sample taken while the carrier was broken therefore kept
    /// the uplink out of selection, which kept traffic away, which kept the
    /// sample from being replaced — an uplink could not recover without an
    /// operator recreating it.
    ///
    /// `0` disables decay entirely (every slot weighs `1.0`, ranking behaves
    /// exactly as it did before this knob existed). The default, 300 s, is the
    /// scale `probe.liveness_interval` already uses for "how long may an uplink
    /// go unobserved": with the companion staleness-triggered fallback-wire
    /// probe, a slot is normally re-measured long before it fades far.
    pub rtt_ewma_halflife: Duration,
    /// Strength of the carrier-loss latency inflation: the wire's smoothed
    /// loss ratio multiplies scoring latency by `1 + k · loss`. `0.0` (the
    /// default) observes without acting — the loss ratio is measured and
    /// published, but selection is unchanged. There is no principled value to
    /// derive `k` from a priori; it is meant to be set once the field spread
    /// between uplinks is visible in the metrics.
    pub loss_latency_penalty_k: f64,
    /// Ceiling on that multiplier. Bounds how far one bad measurement window
    /// can push an uplink down the ranking: a lossy path must lose rank, not
    /// drop out of ranking altogether — it may still be the only live one.
    pub loss_latency_inflation_max: f64,
    /// Sampling grid for carrier loss counters. Deliberately independent of
    /// the probe cycle, which runs far coarser and skips cycles for uplinks
    /// carrying traffic — differencing cumulative counters needs an even grid.
    ///
    /// 30 s rather than something tighter because the window has to collect
    /// `loss_sample_min_packets` *sent* packets, and a plane can be nearly
    /// idle while the node is busy: with video riding QUIC, the measured TCP
    /// plane sent ~30 packets per 10 s — right at the floor, so its verdict
    /// flickered in and out. Three times the window is three times the
    /// evidence at no cost to freshness, since the ratio is an EWMA anyway.
    /// A longer window used to be actively harmful, because a carrier had to
    /// survive two ticks to count at all; anchoring the baseline at
    /// registration removed that.
    pub loss_sample_interval: Duration,
    /// Minimum packets a wire must send within one window for that window to
    /// count. Below this the ratio is rounding noise: one lost packet out of
    /// ten is not "10% loss".
    ///
    /// The floor counts packets this side **sent**, which is what makes the
    /// default (50) far lower than a first guess suggests: a gateway whose
    /// users are downloading transmits little beyond acknowledgements, so a
    /// window that carries megabytes inbound can hold only tens of outbound
    /// packets. The original 200 was set from throughput intuition and left
    /// the busiest node in the fleet without a verdict for most of the day —
    /// 50 is what its measured quiet-hour rate actually clears.
    pub loss_sample_min_packets: u64,
    /// Smoothing factor for the per-wire loss EWMA.
    pub loss_ewma_alpha: f64,
    pub failure_penalty: Duration,
    pub failure_penalty_max: Duration,
    pub failure_penalty_halflife: Duration,
    /// How long to downgrade from H3 to H2 after an H3 runtime error.
    pub mode_downgrade_duration: Duration,
    /// Upper bound for exponential backoff of loss-driven H3→H2 downgrade
    /// windows (`base → 2× → 4× → … → max`). Defaults to `15 × mode_downgrade_duration`.
    pub mode_downgrade_max_duration: Duration,
    /// Loss-driven H3→H2 carrier downgrade: loss ratio (in `[0, 1]`) above
    /// which an active QUIC/H3 carrier counts as loss-degraded for downgrade.
    /// `0.0` (the default) disables the check independently of
    /// [`Self::loss_downgrade_duration`].
    pub loss_downgrade_ratio: f64,
    /// How long an active QUIC/H3 wire's loss ratio must stay **continuously**
    /// above [`Self::loss_downgrade_ratio`] before all H3 wires of that uplink
    /// (for the affected transport) are capped to H2 with exponential backoff.
    /// `None` (the default) disables the check independently of
    /// [`Self::loss_downgrade_ratio`].
    pub loss_downgrade_duration: Option<Duration>,
    /// Strict-mode (active/passive) carrier-quality failover: when the active
    /// uplink has been **continuously** carrier-degraded (running below its
    /// configured carrier under an unbroken descent window — e.g. every dial
    /// silently falling back `ws_h3 → ws_h2`) for at least this long, and the
    /// group has a probe-healthy candidate of equal-or-higher weight whose
    /// carrier is NOT degraded and whose probe-success streak has reached
    /// `probe.min_failures`, selection switches the active uplink to that
    /// candidate. `None` disables the check (an uplink that is healthy on its
    /// TCP fallback then keeps the leg forever, TCP-over-TCP included).
    ///
    /// The loader defaults this to `3 × mode_downgrade_duration`, so an
    /// isolated flap (one descent window with no re-trigger) can never move
    /// the leg — only a window that keeps being extended by ongoing failures
    /// crosses the threshold.
    pub carrier_degraded_failover: Option<Duration>,
    /// Strict-mode loss-driven failover: loss ratio (in `[0, 1]`) above
    /// which the active uplink's active-wire carrier counts as degraded for
    /// this check. `0.0` (the default) disables the check entirely,
    /// independently of [`Self::loss_failover_duration`] — this is the only
    /// part of the carrier-loss feature (see [`Self::loss_latency_penalty_k`])
    /// that moves production traffic without an operator asking, so both
    /// knobs ship inert.
    ///
    /// Where [`Self::loss_latency_penalty_k`] only *ranks* a lossy uplink
    /// lower, this is what makes a pinned strict active actually yield: in
    /// `active_passive` with `auto_failback = false` (the common fleet
    /// shape), `strict_transport_candidates` returns the active the moment
    /// probe calls it healthy — `score` is never consulted there, so no
    /// value of `k` alone can move a healthy-but-lossy pinned active. This
    /// knob is the mechanism that does.
    pub loss_failover_ratio: f64,
    /// How long the active uplink's gate-transport loss ratio must stay
    /// **continuously** above [`Self::loss_failover_ratio`] — see
    /// `UplinkManager::sample_carrier_loss_once`, which maintains the
    /// per-transport episode timestamp with the same continuous-episode
    /// discipline [`Self::carrier_degraded_failover`]'s descent window uses
    /// — before the strict active slot yields to a probe-healthy, clean,
    /// equal-or-higher-weight sibling. `None` (the default) disables the
    /// check independently of [`Self::loss_failover_ratio`].
    pub loss_failover_duration: Option<Duration>,
    /// Strict-mode latency-driven failover: minimum absolute RTT gap
    /// (`active_rtt >= best_rtt + delta`) required to start/keep a latency-elevated
    /// episode on the active uplink. `None` (default) disables latency failover.
    pub latency_failover_delta: Option<Duration>,
    /// Optional relative RTT multiplier (`active_rtt >= best_rtt * ratio`)
    /// required alongside [`Self::latency_failover_delta`]. `1.0` (default)
    /// disables the ratio check so only `delta` applies.
    pub latency_failover_ratio: f64,
    /// How long the active uplink's latency must continuously exceed the
    /// fastest healthy stable sibling before failing over. `None` (default)
    /// disables latency failover.
    pub latency_failover_duration: Option<Duration>,
    /// In `routing_scope = "global"`, controls whether UDP health gates the
    /// active uplink alongside TCP health. When `false` (default), UDP probe
    /// failures and UDP cooldown are informational only — used in score
    /// ranking and surfaced in metrics, but they do not kick the active
    /// uplink as long as TCP is healthy. When `true`, the legacy strict
    /// behaviour is preserved: any UDP-unhealthy state on the active uplink
    /// drops it from selection (as in pre-1.4.x builds).
    ///
    /// The lenient default matches the existing documented intent of global
    /// scope ("global routing should primarily follow TCP quality"; UDP is a
    /// "weak tie-breaker") and stops the cascade-flap mode where flaky UDP
    /// paths (e.g. XHTTP/H3 on a network that drops QUIC) repeatedly demoted
    /// the active uplink even though TCP and the bulk of traffic were fine.
    pub global_udp_strict_health: bool,
    /// Time window over which consecutive runtime (data-plane) failures are
    /// counted toward the `runtime_failure_threshold = probe.min_failures`
    /// health-flip escalation. A new runtime failure arriving more than
    /// `runtime_failure_window` after the previous one resets the streak to
    /// `1` instead of incrementing — so two transient errors spaced minutes
    /// apart on an idle uplink no longer escalate to a spurious health flip.
    /// Setting this to `Duration::ZERO` keeps the legacy behaviour (no decay,
    /// counter only resets on successful traffic or successful probe).
    pub runtime_failure_window: Duration,
    /// Time window over which consecutive **chunk-0 timeouts** on a single
    /// uplink/transport are counted toward the same
    /// `probe.min_failures`-based health-flip escalation. Chunk-0 timeouts
    /// indicate a silent upstream — the connection handshake succeeded,
    /// but no response bytes ever arrived within the deadline — which the
    /// handshake-only probe cannot detect. They occur sparsely (often a
    /// few minutes apart on a slowly-degrading server), so the generic
    /// `runtime_failure_window` (default 60 s) decays the streak before
    /// it ever reaches the threshold and the active uplink stays pinned
    /// to a broken upstream. This window is independent and typically
    /// much wider (default 5 min). A chunk-0 timeout arriving more than
    /// `chunk0_failure_window` after the previous one resets the
    /// chunk-0 streak to `1`. `Duration::ZERO` disables the dedicated
    /// counter (chunk-0 timeouts then only feed the generic
    /// `consecutive_runtime_failures` like any other failure).
    pub chunk0_failure_window: Duration,
    /// Interval at which WS ping frames are sent on idle UDP data-path connections
    /// to prevent NAT/firewall timeout disconnections. None disables keepalive.
    pub udp_ws_keepalive_interval: Option<Duration>,
    /// Interval at which WS ping frames are sent on idle TCP data-path connections.
    /// Currently wired only for VLESS-over-WS — Shadowsocks-over-WS upstreams
    /// reject mid-session WS Pings (they corrupt the SS framing state), so SS
    /// uses application-level `tcp_active_keepalive_interval` instead. None
    /// disables the WS-level keepalive on the active VLESS TCP session.
    pub tcp_ws_keepalive_interval: Option<Duration>,
    /// How often to ping warm-standby TCP pool connections to keep them alive through
    /// NAT/firewall idle timeouts. Runs in addition to the 15-second validation cycle.
    /// None disables the extra keepalive loop (validation every 15 s still runs).
    pub tcp_ws_standby_keepalive_interval: Option<Duration>,
    /// How often to send a Shadowsocks keepalive frame on an idle active SOCKS TCP
    /// session (SS2022 only — SS1 uplinks treat this as a no-op). Defeats upstream
    /// proxy or NAT idle-timeout disconnections for long-lived flows like SSH.
    /// These keepalives preserve the transport path but do NOT reset the
    /// session-level `socks_upstream_idle` watcher; only real payload bytes do.
    /// None disables per-session keepalive (relies solely on OS TCP keepalive).
    pub tcp_active_keepalive_interval: Option<Duration>,
    /// How often to ping the cached probe pipes (warm-UDP/TCP slots used to
    /// reuse a VLESS DNS/HTTP probe transport across cycles) so the
    /// upstream server-side NAT entry / HTTP keep-alive socket does not
    /// time out between probe cycles. The keepalive runs the same DNS
    /// query / HEAD request the regular probe would, but only against
    /// already-cached pipes — empty slots are left alone for the next
    /// regular probe to fill. None disables the keepalive (cached pipes
    /// then survive only if `probe.interval` is short enough on its own).
    pub warm_probe_keepalive_interval: Option<Duration>,
    /// When false (default), the active uplink is only replaced when it fails.
    /// When true, traffic returns to the highest-priority healthy uplink once it
    /// has been stable for `min_failures` consecutive probe cycles.
    pub auto_failback: bool,
    /// When `true` (default), the two *sub*-uplink choices — which wire
    /// (`[[outline.uplinks.fallbacks]]` leg) a session starts on / dials next,
    /// and which H3/H2/H1 carrier family the transport starts with — are ranked
    /// by liveness instead of a fixed order. A wire / family that disconnects
    /// often accumulates a decaying penalty (the shared `failure_penalty*`
    /// curve, so `0.5^(elapsed/failure_penalty_halflife)`) which lowers its
    /// selection weight, so it is dialed *less* often while still being retried
    /// occasionally (see `health_weight_floor`) and recovering fully once the
    /// penalty decays. Selection is probabilistic (weighted-random), so load is
    /// spread and the anti-DPI wire reroll keeps its randomness.
    ///
    /// When `false`, the legacy behaviour is restored exactly: a fixed cyclic
    /// `wire_dial_order` and a binary per-host carrier-family downgrade cap.
    pub health_weighted_selection: bool,
    /// Let the TUN ingress dial the uplink's fallback wires, instead of always
    /// dialing the primary carrier.
    ///
    /// Default `false`, and deliberately so. The wire chain has only ever been
    /// reachable from the SOCKS ingress, which the fleet does not use; turning
    /// it on for TUN makes `shuffle_wires` genuinely rotate carriers, so
    /// traffic starts flowing over wires that have never carried it. That is
    /// the point of the feature, but it is not a change to make silently on
    /// every node at once — the flag exists so the binary can be deployed
    /// inert and enabled one node at a time.
    ///
    /// With this off, the TUN dial order degenerates to `[0]` and the warm
    /// pool stays on the primary wire, which is exactly today's behaviour.
    pub tun_wire_dial: bool,
    /// Floor on the per-candidate selection weight, in `[0, 1]`, used when
    /// `health_weighted_selection` is enabled. Guarantees that even a
    /// persistently-failing wire / carrier family keeps a non-zero probability
    /// of being chosen — so real traffic keeps re-probing it and a recovered
    /// path is noticed. The anti-DPI wire reroll (`shuffle_timer`) reads it
    /// the other way round: a wire whose weight has decayed all the way down
    /// to the floor is treated as "not a live alternative" and *excluded*
    /// from the reroll draw — the floor is what lets the reroll skip such a
    /// wire, not what stops it from doing so. Default `0.05`.
    ///
    /// `1.0` is a degenerate but accepted edge of the range: every weight is
    /// clamped to exactly `1.0` (see [`crate::penalty::penalty_weight`]), so
    /// the "strictly above the floor" reroll filter can no longer tell
    /// wires apart by health. Rather than reject it at load time (an
    /// operator who set `1.0` gets a working binary, not a startup failure)
    /// or let it silently freeze the reroll (every wire tied at the floor
    /// would otherwise mean *no* candidate ever qualifies), the reroll
    /// treats `floor >= 1.0` as "the floor is not discriminating" and falls
    /// back to every non-active wire being a candidate — see
    /// `draw_reroll_wire` in `manager/active_wire.rs`.
    pub health_weight_floor: f64,
    /// Bounds on the per-uplink VLESS UDP session mux: max concurrent sessions
    /// (LRU-evicted beyond the cap), per-session idle timeout, and janitor
    /// scan interval. Ignored for non-VLESS uplinks.
    pub vless_udp_mux_limits: VlessUdpMuxLimits,
    /// Maximum bytes of recently-sent uplink payload kept buffered for
    /// the Ack-Prefix Protocol mid-session retry path. The pinned-relay
    /// uplink task pushes every chunk into a bounded ring before
    /// sending; on a mid-session transport reset the relay re-dials
    /// with `X-Outline-Resume-Ack-Prefix: 1`, parses the server-reported
    /// `up_acked` offset from the new stream's first SS-AEAD chunk,
    /// and replays the buffered tail so the upstream never sees a
    /// duplicate or missing byte.
    ///
    /// `0` disables retry entirely (and the buffer is never allocated).
    /// Default: 256 KiB — large enough to absorb most HTTP request
    /// bodies that benefit from retry, small enough that buffering N
    /// concurrent pinned sessions does not pressure RSS. Single-chunk
    /// pushes larger than the cap surface a hard error and burn the
    /// retry budget for that session, since a torn replay would be
    /// undetectable downstream.
    pub tcp_mid_session_retry_buffer_bytes: usize,
    /// Maximum number of mid-session redial attempts allowed per
    /// pinned SOCKS TCP session before the relay propagates the
    /// transport error. Each attempt costs one redial + one replay
    /// of the buffered uplink tail; the bound prevents pathological
    /// thrash on persistent server-side failure (e.g. an upstream
    /// the server can no longer reach, where every redial succeeds
    /// at the WS layer but the upstream relay errors immediately
    /// again).
    ///
    /// `0` disables mid-session retry entirely — equivalent to
    /// setting `tcp_mid_session_retry_buffer_bytes = 0`. Default:
    /// `1` (one retry per session, matching the original v1
    /// behaviour). Higher values are valid but provide diminishing
    /// returns: most retriable failures recover on the first
    /// attempt; persistent failures consume budget without
    /// resolving.
    pub tcp_mid_session_retry_budget: u8,
    /// Behaviour when an uplink chunk is larger than the mid-session
    /// retry buffer cap (`tcp_mid_session_retry_buffer_bytes`). The
    /// chunk on its own cannot be replayed, so the session's
    /// retry-correctness contract is irrecoverably broken from this
    /// point. The two policies trade liveness against replay
    /// guarantees:
    ///
    /// * `Soft` (default, matches v1.1 behaviour) — fire the
    ///   `outcome="buffer_overflow"` metric, send the oversized
    ///   chunk through anyway, and continue the session. Future
    ///   retries on this session will surface `failed_replay`
    ///   because the ring's `total_sent` advanced past what it can
    ///   reproduce. Optimises for active-session liveness: the
    ///   user does not see their session die mid-stream just
    ///   because one large chunk happened.
    /// * `Hard` — drop the session immediately. Guarantees that
    ///   any session the orchestrator considers retry-eligible
    ///   actually IS retry-eligible (no surprise `failed_replay`
    ///   later). Surfaces the `buffer_overflow` metric and a
    ///   transport-level error to the caller.
    ///
    /// Only relevant when `tcp_mid_session_retry_buffer_bytes > 0`
    /// AND `tcp_mid_session_retry_budget > 0`; with retry disabled
    /// the ring is never allocated and overflow cannot occur.
    pub tcp_mid_session_retry_overflow_policy: OverflowPolicy,
    /// Hard upper bound on how long the orchestrator waits for the
    /// server to emit the v1 Ack-Prefix control frame on a successful
    /// resume hit. The server's emit happens immediately on resume —
    /// the only way this fires is a broken network path or a
    /// misbehaving server, in which case we want to fail fast and
    /// drop the session rather than block the entire pinned relay.
    ///
    /// Default: 5 seconds — comfortably above any reasonable RTT
    /// (including high-latency satellite + cellular paths) but short
    /// enough that a stuck session does not pin its own state for an
    /// observable user-visible delay. Tighter values are valid on
    /// known-low-RTT deployments; significantly larger values
    /// indicate the deployment has retry behaviour problems the
    /// timeout is masking.
    pub tcp_mid_session_retry_consume_timeout: Duration,
    /// Whether the client opts into the v2 Symmetric Downlink Replay
    /// protocol on mid-session retry redials. Per spec v2 is gated on
    /// v1: the client only advertises
    /// `X-Outline-Resume-Symmetric-Replay: 1` when it is also
    /// advertising `X-Outline-Resume-Ack-Prefix: 1`, AND the v1.x
    /// retry stack is enabled (`tcp_mid_session_retry_buffer_bytes > 0`
    /// and `tcp_mid_session_retry_budget > 0`).
    ///
    /// Default: `true`. When the wire-protocol partner is known to
    /// only support v1.x (older `outline-server`) the operator can
    /// flip this to `false` to suppress the v2 advertise without
    /// disabling v1.x retry. See `docs/SESSION-RESUMPTION.md`
    /// § Symmetric Downlink Replay (v2).
    pub tcp_symmetric_replay_enabled: bool,
    /// Hard cap on the v2 `replay_len` the client will accept from
    /// the server. Replies above this drop the session per spec —
    /// guards against a malicious or misbehaving server inducing
    /// unbounded memory pressure on the client.
    ///
    /// Default: `1_048_576` bytes (1 MiB). Servers in a sane
    /// deployment configure `downlink_buffer_bytes` well below this
    /// cap (default 64 KiB), so the cap fires only on a genuinely
    /// hostile peer.
    pub tcp_symmetric_replay_max_bytes: usize,
    /// Stop answering TUN-side ICMP echo requests routed to this group
    /// while the group has no healthy uplink on either transport.
    ///
    /// The TUN engine normally synthesises a local echo reply for every
    /// ping whose destination routes into the tunnel — there is no remote
    /// side for raw ICMP, so the reply only proves the TUN device is up,
    /// not that the tunnel can carry traffic. With this flag the reply is
    /// suppressed while every uplink in the group is down, turning a plain
    /// `ping` through the TUN interface into a liveness signal external
    /// watchdogs (e.g. a router's failover script) can act on.
    ///
    /// Default: `false` — echo replies are unconditional, preserving the
    /// legacy behaviour.
    pub tun_suppress_icmp_reply_when_down: bool,
    /// How fresh the group's health verdict must be for the local ICMP echo
    /// reply (above) to still count as a liveness signal.
    ///
    /// Without this the reply only asks "is some uplink flagged healthy",
    /// and that flag is sticky: a daemon whose probe loop died — or whose
    /// runtime is wedged in a way that still services the TUN read loop —
    /// answers `ping` forever off a verdict nobody has revisited, so a
    /// router's ping-check keeps steering traffic into a process that is no
    /// longer working. With a window set, the reply additionally requires
    /// that some healthy uplink saw real traffic or completed a probe cycle
    /// within it.
    ///
    /// `None` derives the window from the probe schedule
    /// ([`ProbeConfig::liveness_evidence_window`]); `Some(ZERO)` disables the
    /// freshness requirement and restores the health-flag-only behaviour.
    /// Ignored entirely when the group has no probes configured — there
    /// would be no stamp to age.
    pub tun_icmp_liveness_window: Option<Duration>,
    /// Bypass the tunnel while this group has no healthy uplink: traffic
    /// whose route resolves to this group is dispatched `direct` (out the
    /// host's own networking stack, with `direct_fwmark` applied where
    /// configured) instead of being forwarded through a dead group.
    ///
    /// This is the group-level analogue of a `fallback_direct = true` route
    /// fallback and is evaluated live per flow / per datagram, so traffic
    /// returns to the tunnel as soon as any uplink in the group recovers.
    /// An explicit `fallback_via` / `fallback_direct` / `fallback_drop` on a
    /// `[[route]]` rule takes precedence; the bypass then still applies to
    /// the group the fallback lands on, if that group also opted in and is
    /// down.
    ///
    /// Default: `false` — a down group keeps the legacy behaviour (traffic
    /// stays parked on the group and fails until an uplink recovers).
    pub bypass_when_down: bool,
    /// Wall-clock re-selection slots (system local time) at which the strict
    /// active uplink is re-drawn weighted-randomly among healthy candidates,
    /// excluding the current active (forced rotation). Sorted, deduped
    /// `(hour, minute)`. Empty = disabled. Mutually exclusive with
    /// `reselect_interval`; only valid in `active_passive` mode. The switch is
    /// always requested soft and clamps to hard when `shared_resume` is off.
    pub reselect_at: Vec<(u8, u8)>,
    /// Fixed period between automatic weighted re-selections (monotonic timer
    /// from loop start). `None` = disabled. Mutually exclusive with
    /// `reselect_at`; only valid in `active_passive` mode.
    pub reselect_interval: Option<Duration>,
    /// Make scheduled re-selection agree across independent nodes: instead of
    /// an OS-seeded draw over locally-weighted candidates, every node derives
    /// the same per-slot order from `(group name, uplink names, local day,
    /// slot index)` and takes the first entry of it that is healthy locally.
    /// Two nodes carrying the same group config therefore land on the same
    /// uplink without exchanging anything, which is what keeps a shared client
    /// population on one egress address.
    ///
    /// Requires `reselect_at`: the `(day, slot)` key is what both sides agree
    /// on, and `reselect_interval` fires relative to each process's own start.
    /// Health, cooldown and admin state stay local, so a node whose leg dies
    /// still leaves on its own — at the cost of the pair staying split until
    /// the next slot when only one of them saw the failure.
    pub reselect_sync: bool,
}

impl LoadBalancingConfig {
    /// How long a qualifying carrier-loss measurement may go unconfirmed
    /// before it is treated as unmeasured rather than still-current
    /// evidence: `3 × loss_sample_interval`, mirroring
    /// [`crate::loss::MAX_IDLE_TICKS`] (the bound the carrier-loss registry
    /// itself uses before evicting an idle probe). Shared by
    /// `UplinkManager::sample_carrier_loss_once` (freshness for the
    /// *active* uplink's own episode,
    /// [`crate::manager::status::PerTransportStatus::update_loss_elevated_since`])
    /// and [`crate::manager::status::PerTransportStatus::selection_view`]
    /// (freshness for every *candidate's* ratio, consumed by
    /// `UplinkManager::loss_failover_switch_target`) — one definition, so
    /// the two sides of the freshness check can never drift apart.
    pub(crate) fn loss_max_staleness(&self) -> Duration {
        self.loss_sample_interval.saturating_mul(3)
    }

    pub(crate) fn latency_failover_armed(&self) -> bool {
        self.latency_failover_delta.is_some() && self.latency_failover_duration.is_some()
    }

    /// Returns `true` when single-exit mesh pinning is active for an
    /// `active_active` cluster group (`shared_resume = true`).
    pub fn single_exit_enabled(&self) -> bool {
        self.mode == LoadBalancingMode::ActiveActive && self.shared_resume && self.single_exit
    }
}

/// Policy for the `tcp_mid_session_retry_overflow_policy` knob.
/// See the field docs on [`LoadBalancingConfig`] for semantics.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum OverflowPolicy {
    /// Send the oversized chunk and keep the session alive; future
    /// retries will surface `failed_replay`. Default.
    #[default]
    Soft,
    /// Drop the session immediately on the first oversized chunk.
    Hard,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LoadBalancingMode {
    ActiveActive,
    ActivePassive,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RoutingScope {
    PerFlow,
    PerUplink,
    /// Active-active affinity keyed by the ingress client identity (source IP
    /// by default). Each distinct client sticks to one uplink instead of
    /// spreading its flows across all of them, while the balancer still picks
    /// *which* uplink and fails the client over when its pinned uplink dies.
    /// Only meaningful in `active_active` mode.
    PerClient,
    Global,
}
