//! Transport connectors for outline-client.
//!
//! Provides outbound connection primitives over WebSocket (HTTP/1 upgrade),
//! HTTP/2, HTTP/3 (QUIC), and direct TCP/UDP, plus shared DNS resolution with
//! an in-process cache.  All transports carry Shadowsocks-encrypted streams
//! to the configured uplink server.

use std::fmt;
use std::sync::Arc;

/// Callback invoked when the peer delivers an out-of-band carrier control
/// signal (recognised by the padding decoder) on a WS frame source. Kept as a
/// plain `Fn` so the lower transport crate stays free of any dependency on the
/// uplink manager: the dispatch layer constructs it with the manager + uplink
/// index captured, and it spawns the actual (async) reaction itself.
pub type ThrottleSignalHandle =
    Arc<dyn Fn(outline_wire::padding::ControlSignal) + Send + Sync + 'static>;

/// Typed marker placed in an `anyhow` error chain to represent a
/// server-initiated downstream-throttle signal (the server observed sustained
/// throttling on the carrier toward this client and asked it to move uplinks).
/// Deliberately distinct from [`TryAgain`]: unlike a per-target 1013, this DOES
/// warrant an uplink-level penalty + cooldown so the client migrates away. The
/// uplink classifier matches it via `downcast_ref::<DownstreamThrottle>()`.
#[derive(Debug)]
pub struct DownstreamThrottle;

impl fmt::Display for DownstreamThrottle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "server-initiated downstream throttle signal")
    }
}

impl std::error::Error for DownstreamThrottle {}

/// Typed marker placed in an `anyhow` error chain whenever a WebSocket
/// connection closes cleanly (Close frame or EOF from the peer). Classifiers
/// can match this via `error.chain().any(|e| e.downcast_ref::<WsClosed>().is_some())`
/// instead of pattern-matching on the formatted string.
#[derive(Debug)]
pub struct WsClosed;

impl fmt::Display for WsClosed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ws closed")
    }
}

impl std::error::Error for WsClosed {}

/// Typed marker placed in an `anyhow` error chain when the upstream closed the
/// stream with WebSocket code 1013 "Try Again Later" (RFC 6455 / RFC 9220).
/// This is the server telling the client it could not reach the *upstream
/// target* for this request — a per-destination signal, NOT evidence the
/// uplink/tunnel itself is unhealthy. Classifiers match it via
/// `error.chain().any(|e| e.downcast_ref::<TryAgain>().is_some())` so a routine
/// per-target retry does not stamp an uplink-level cooldown. Carried alongside
/// [`WsClosed`] on the tokio-tungstenite path; the vendored sockudo-ws (HTTP/3)
/// path surfaces 1013 only as the string "Invalid close code: 1013", which the
/// classifier matches separately.
#[derive(Debug)]
pub struct TryAgain;

impl fmt::Display for TryAgain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "upstream sent try-again (1013)")
    }
}

impl std::error::Error for TryAgain {}

/// Typed error marker attached when an L4 connection attempt (TCP `connect()`
/// or QUIC initial packet exchange before the peer sends a single UDP
/// datagram) times out or fails with an immediate OS reachability error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct L4ConnectError;

impl fmt::Display for L4ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("L4 transport connect failed or timed out before peer response")
    }
}

impl std::error::Error for L4ConnectError {}

/// Typed error marker attached when a target `host:port` is unreachable at L4
/// across transport families (e.g. QUIC initial received 0 datagrams and TCP
/// `connect()` also failed at L4, or the highest configured TCP mode failed at
/// L4). Signals `outline-uplink` to skip remaining wires sharing the same
/// `host:port` and immediately trigger uplink failover.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndpointUnreachable;

impl fmt::Display for EndpointUnreachable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("endpoint host:port is unreachable at L4")
    }
}

impl std::error::Error for EndpointUnreachable {}

/// Typed marker placed in an `anyhow` error chain when an OWF server answers
/// with a non-`200` status or an invalid `accept_tag` (e.g. a `[http_fallback]`
/// `200 OK` page due to clock skew or mismatched `owf_secret`).
///
/// Never marks a pooled H3 carrier dead, never calls `xhttp_mode_cache::record_failure`,
/// and never falls back from `XhttpH3` to `XhttpH2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwfConfigRejected;

impl fmt::Display for OwfConfigRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OWF server rejected config/accept_tag (check system clock and owf_secret)")
    }
}

impl std::error::Error for OwfConfigRejected {}

/// Detailed reason attached alongside [`OwfConfigRejected`] so telemetry and
/// diagnostics can separate DPI/middlebox HTTP responses from clock/secret
/// mismatches and local configuration errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwfConfigRejectKind {
    /// Server or middlebox returned a non-200 HTTP status code.
    HttpStatus(u16),
    /// Server returned `200 OK`, but the leading `PAD` accept-tag did not match.
    AcceptTagMismatch,
    /// Server returned `200 OK`, but the response body ended before the accept-tag.
    AcceptTagEof,
    /// Local OWF URL / `?fp=` / scheme configuration is invalid.
    InvalidConfig,
}

impl fmt::Display for OwfConfigRejectKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HttpStatus(code) => write!(f, "owf_http_status_{code}"),
            Self::AcceptTagMismatch => f.write_str("owf_accept_tag_mismatch"),
            Self::AcceptTagEof => f.write_str("owf_accept_tag_eof"),
            Self::InvalidConfig => f.write_str("owf_invalid_config"),
        }
    }
}

impl std::error::Error for OwfConfigRejectKind {}

/// Typed marker placed in an `anyhow` error chain when an OWF carrier stream
/// breaks mid-session without an explicit `OwfFrame::Fin` or `OwfFrame::Reset`.
///
/// Prevents legacy WebSocket close-string heuristics (such as
/// `"peer closed connection without sending tls close_notify"` or `"h3_no_error"`)
/// from misclassifying an interrupted OWF carrier as a graceful end-of-stream so
/// mid-session resume and carrier fallback engage cleanly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwfCarrierBroken;

impl fmt::Display for OwfCarrierBroken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OWF carrier stream interrupted before FIN")
    }
}

impl std::error::Error for OwfCarrierBroken {}

/// Actual carrier of an interrupted OWF session, attached to its error chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwfCarrierFailure {
    pub mode: TransportMode,
}

impl fmt::Display for OwfCarrierFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OWF carrier failed: {}", self.mode)
    }
}

impl std::error::Error for OwfCarrierFailure {}

/// Typed marker placed in an `anyhow` error chain when an OWF server sends
/// `OwfFrame::Reset(OwfResetCode::UpstreamReset)` — i.e. the *upstream target*
/// behind the proxy reset or closed the connection mid-stream.
///
/// Like [`TryAgain`] / [`TargetConnectRejected`], this is a per-target signal
/// and NOT evidence that the OWF carrier or uplink is unhealthy: it must not
/// trigger H3→H2 mode downgrade or uplink cooldown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwfUpstreamReset;

impl fmt::Display for OwfUpstreamReset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OWF upstream target reset the connection")
    }
}

impl std::error::Error for OwfUpstreamReset {}

/// Returns `true` if `err` carries [`OwfUpstreamReset`] in its chain.
pub fn is_owf_upstream_reset(err: &anyhow::Error) -> bool {
    find_typed::<OwfUpstreamReset>(err).is_some()
}

/// Returns `true` if `err` is an OWF carrier transport failure
/// ([`OwfCarrierBroken`] / [`OwfCarrierFailure`]) rather than a stream-level
/// reset or target rejection.
pub fn is_owf_carrier_failure(err: &anyhow::Error) -> bool {
    find_typed::<OwfCarrierBroken>(err).is_some() || find_typed::<OwfCarrierFailure>(err).is_some()
}

/// Typed marker placed in an `anyhow` error chain when an OWF server sends an
/// explicit `OwfFrame::Reset(OwfResetCode::Abort | ResourceLimit)` frame over a
/// live carrier.
///
/// The carrier itself delivered the OWF frame intact, so callers must not
/// downgrade `XhttpH3 -> XhttpH2` purely on this stream-level signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwfServerReset(pub outline_wire::owf::OwfResetCode);

impl fmt::Display for OwfServerReset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OWF server reset stream: {:?}", self.0)
    }
}

impl std::error::Error for OwfServerReset {}

/// Returns `true` if `err` carries [`OwfServerReset`] in its chain.
pub fn is_owf_server_reset(err: &anyhow::Error) -> bool {
    find_typed::<OwfServerReset>(err).is_some()
}

/// Typed marker placed in an `anyhow` error chain when the peer sends
/// `OwfFrame::Reset(OwfResetCode::ProtocolError)`.
///
/// Unlike [`OwfServerReset`], this remains an upstream runtime failure for
/// uplink health scoring, while telling TUN TCP to send `RST` instead of `FIN`
/// and skip a doomed carrier migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwfProtocolReset;

impl fmt::Display for OwfProtocolReset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OWF peer reset stream with ProtocolError")
    }
}

impl std::error::Error for OwfProtocolReset {}

/// Returns `true` if `err` carries [`OwfProtocolReset`] in its chain.
pub fn is_owf_protocol_reset(err: &anyhow::Error) -> bool {
    find_typed::<OwfProtocolReset>(err).is_some()
}

/// Typed marker placed in an `anyhow` error chain when an OWF server returns
/// `OPEN_OK` with `status != OwfOpenStatus::Ok`.
///
/// Classified in `outline-uplink` like [`TryAgain`] (per-target failure,
/// without penalizing uplink health).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TargetConnectRejected(pub outline_wire::owf::OwfOpenStatus);

impl fmt::Display for TargetConnectRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OWF target connect rejected: {:?}", self.0)
    }
}

impl std::error::Error for TargetConnectRejected {}

/// Returns `true` if `err` carries [`TargetConnectRejected`] in its chain.
pub fn is_target_connect_rejected(err: &anyhow::Error) -> bool {
    find_typed::<TargetConnectRejected>(err).is_some()
}

/// Returns `true` if `err` carries [`OwfConfigRejected`] in its chain.
pub fn is_owf_config_rejected(err: &anyhow::Error) -> bool {
    find_typed::<OwfConfigRejected>(err).is_some()
}

/// Typed marker placed in an `anyhow` error chain when an OWF HTTP/1.1 dial
/// could not acquire one of the `OWF_H1_MAX_CONCURRENT_FLOWS` (6) per-server
/// concurrent flow slots within the bounded wait window.
///
/// Represents local socket-cap saturation rather than uplink failure, so
/// `outline-uplink` ignores it for health streaks and cooldowns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwfH1FlowCapReached;

impl fmt::Display for OwfH1FlowCapReached {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OWF H1 concurrent flow cap reached")
    }
}

impl std::error::Error for OwfH1FlowCapReached {}

/// Returns `true` if `err` carries [`OwfH1FlowCapReached`] in its chain.
pub fn is_owf_h1_flow_cap_reached(err: &anyhow::Error) -> bool {
    find_typed::<OwfH1FlowCapReached>(err).is_some()
}

/// Typed marker placed in an `anyhow` error chain when an OWF UDP dial in
/// resume-only mode found no parked session to resume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwfResumeMiss;

impl fmt::Display for OwfResumeMiss {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OWF UDP resume missed")
    }
}

impl std::error::Error for OwfResumeMiss {}

/// Returns `true` if `err` carries [`OwfResumeMiss`] in its chain.
pub fn is_owf_resume_miss(err: &anyhow::Error) -> bool {
    find_typed::<OwfResumeMiss>(err).is_some()
}

/// Typed marker for the high-level operation that produced a transport error.
/// Placed as an `anyhow` context layer at the failure site so classifiers can
/// identify the operation via `downcast_ref` rather than grepping the
/// formatted error string.
#[derive(Debug)]
pub enum TransportOperation {
    WebSocketRead,
    WebSocketSend,
    SocketShutdown,
    Connect { target: String },
    DnsResolveNoAddresses { host: String },
}

impl fmt::Display for TransportOperation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransportOperation::WebSocketRead => write!(f, "websocket read failed"),
            TransportOperation::WebSocketSend => write!(f, "failed to send websocket frame"),
            TransportOperation::SocketShutdown => write!(f, "socket shutdown failed"),
            TransportOperation::Connect { target } => write!(f, "failed to connect {target}"),
            TransportOperation::DnsResolveNoAddresses { host } => {
                write!(f, "DNS resolution returned no addresses for {host}")
            },
        }
    }
}

impl std::error::Error for TransportOperation {}

/// Find a typed error of type `T` in an `anyhow::Error`.
///
/// `anyhow` exposes two distinct namespaces:
/// 1. Context layers added via `.context(T)` / `.with_context(|| T)` — these
///    are found by `anyhow::Error::downcast_ref::<T>()` but NOT by walking
///    `chain()` (the std `Error::source()` iterator does not expose
///    context values).
/// 2. Typed root/source errors (e.g. `bail!(outline_wire::ss2022::Ss2022Error::…)`, `Error::new(T)`)
///    — found by either `downcast_ref` or `chain().find_map()`.
///
/// Many call-sites use form 1 (`.with_context(|| TransportOperation::…)`), so
/// classifiers MUST call `downcast_ref` on the `Error` itself; the chain walk
/// is kept as a fallback for typed errors constructed deeper.
pub fn find_typed<T: std::error::Error + Send + Sync + 'static>(
    error: &anyhow::Error,
) -> Option<&T> {
    error
        .downcast_ref::<T>()
        .or_else(|| error.chain().find_map(|e| e.downcast_ref::<T>()))
}

use anyhow::Result;
use tokio::net::TcpStream;

// Re-export resumption surface so callers in outline-uplink (and any
// future user) can reach `SessionId`, `global_resume_cache`, and friends
// without taking a direct dependency on the inner module path.
pub use dial_timeouts::{DEFAULT_DIAL_TIMEOUT, init_dial_timeout, set_dial_timeout};
pub use dial_uplink::{current_dial_uplink, with_dial_uplink_scope};
pub use resumption::{
    OwfUdpResumeEntry, ResumeCache, SessionId, UdpResumeStore, global_owf_udp_resume_cache,
    global_resume_cache,
};

mod carrier_loss;
pub mod carrier_padding;
mod carrier_queue;
#[cfg(feature = "cert-check")]
pub mod cert_check;
pub mod collections;
mod config;
mod dial_plan;
mod dial_timeouts;
pub mod dial_uplink;
mod dns;
// The DNS cache core moved to `outline-net` (shared with the server's
// upstream-connect path); the module alias keeps the historical
// `crate::dns_cache::…` paths working for in-crate consumers.
pub(crate) use outline_net::dns_cache;
pub mod downlink_replay;
mod error_classify;
pub mod fingerprint_profile;
pub mod frame_io;
mod frame_io_ws;
mod guards;
mod h2;
mod h2_profile;
#[cfg(feature = "h3")]
pub(crate) mod h3;
#[cfg(feature = "h3")]
mod h3_session_pool;
mod hyper_vendored;
#[cfg(feature = "quic")]
pub mod quic;
pub mod resumption;
mod shared_cache;
mod shared_dial;
mod tcp_tls_profile;
mod tcp_transport;
mod tls;
mod tls_hello;
mod tls_vendored;
mod udp_transport;
/// Client-side uplink replay ring — the client→server half of session
/// resumption. Lives here, next to [`downlink_replay`], so every ingress
/// (SOCKS5 relay and the TUN engine, which is a separate crate) can replay
/// its unacked tail after a carrier dies.
pub mod uplink_replay;
pub mod vless;
// Note: protocol-agnostic socket helpers now live in the `outline-net` crate.
mod mode_health;
pub mod owf;
mod request_headers;
mod url_utils;
mod ws_h1;
mod ws_mode_cache;
mod ws_stream;
mod ws_writer;
mod ws_writer_diag;
mod xhttp;
mod xhttp_mode_cache;
mod xhttp_submode_cache;

#[cfg(any(feature = "h3", feature = "quic"))]
pub(crate) use outline_net::{bind_addr_for, bind_udp_socket};
use std::net::SocketAddr;

pub use guards::AbortOnDrop;
pub(crate) use guards::TransportConnectGuard;
pub(crate) use ws_stream::SharedConnectionHealth;

pub use outline_net::SocketMark;

fn is_l4_io_error(err: &std::io::Error) -> bool {
    if matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::NetworkUnreachable
            | std::io::ErrorKind::NetworkDown
            | std::io::ErrorKind::HostUnreachable
            | std::io::ErrorKind::AddrNotAvailable
            | std::io::ErrorKind::TimedOut
    ) {
        return true;
    }
    #[cfg(unix)]
    if matches!(err.raw_os_error(), Some(libc::EAFNOSUPPORT | libc::ENETDOWN)) {
        return true;
    }
    #[cfg(windows)]
    if matches!(err.raw_os_error(), Some(10047 | 10050)) {
        return true;
    }
    false
}

/// Local wrapper around `outline_net::connect_tcp_socket` that layers the
/// transport-level `TransportOperation::Connect` context onto the error so
/// classifiers in `outline-uplink` / `outline-tun` can recognise connect
/// failures via `find_typed::<TransportOperation>`. Kept as a thin wrapper
/// because `outline-net` is intentionally protocol-agnostic and does not
/// depend on the `TransportOperation` enum.
///
/// Public so the uplink probe's endpoint-reachability check can dial a bare
/// socket the same way a real carrier dial would (same fwmark/dscp handling,
/// same error attribution) without reaching around this crate into `outline-net`.
pub async fn connect_tcp_socket(addr: SocketAddr, mark: SocketMark) -> Result<TcpStream> {
    let budget = dial_timeouts::l4_connect_timeout();
    match tokio::time::timeout(budget, outline_net::connect_tcp_socket(addr, mark)).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(err)) => {
            let classify_l4 = err
                .chain()
                .find_map(|cause| cause.downcast_ref::<std::io::Error>())
                .is_some_and(is_l4_io_error);
            let err = if classify_l4 { err.context(L4ConnectError) } else { err };
            Err(err
                .context(TransportOperation::Connect { target: format!("TCP socket to {addr}") }))
        },
        Err(_elapsed) => Err(anyhow::anyhow!("TCP connect to {addr} timed out after {budget:?}")
            .context(L4ConnectError)
            .context(TransportOperation::Connect { target: format!("TCP socket to {addr}") })),
    }
}

// --- Public surface kept intentionally narrow. Group by concern so it's
// --- clear at a glance what the transport crate exposes. -------------------

// Config data types reused by callers that construct transport parameters
// (uplink config loader, CLI args, main-binary schema).
pub use config::{ServerAddr, TransportMode};
pub use xhttp::{SsPathKind, XhttpSubmode, submode_from_url, submode_from_url_for_mode};

// Test-only TLS knob: cross-repo integration tests in `outline-server`
// (which spin up an in-process self-signed server) call this before
// dialing so XHTTP h2/h3 trust their cert. Gated behind the `test-tls`
// feature so the symbol is absent from production builds; tests opt in
// via `outline-transport = { features = ["test-tls"] }`.
#[cfg(any(test, feature = "test-tls"))]
pub use tls::install_test_tls_root;

// HTTPS data-path probe: re-export the rustls types it needs so the probe
// crate can drive a TLS handshake over our chunk-based tunnel without
// taking a direct rustls dependency. `build_https_probe_client_config`
// shares root-store / test-override plumbing with every other dial in
// this crate (see [`tls::build_client_config`]).
pub use rustls::ClientConnection as TlsClientConnection;
pub use rustls::pki_types::ServerName as TlsServerName;
pub use tls::{
    build_https_probe_client_config, build_https_probe_client_config_for_target, https_url,
};

// DNS cache: shared by every resolve path in the main binary.
pub use dns::resolve_host_with_preference;
pub use dns_cache::{AddrPreference, DEFAULT_DNS_CACHE_CAPACITY, DEFAULT_DNS_CACHE_TTL, DnsCache};

// Entry points — connection constructors for TCP/UDP/HTTP-family transports.
pub use carrier_loss::{CarrierLossCounters, CarrierLossProbe, CarrierLossSample};
pub use dial_plan::{
    DialNetworkOptions, DialResumeOptions, TransportDialOptions, connect_transport,
};
pub use udp_transport::{
    OversizedUdpDatagram, UdpSessionTransport, UdpWsTransport, is_dropped_oversized_udp_error,
    udp_datagram_requested,
};
pub use vless::{
    VlessTcpReader, VlessTcpWriter, VlessUdpCarrierNotifier, VlessUdpDowngradeNotifier,
    VlessUdpMuxLimits, VlessUdpSessionMux, VlessUdpWsTransport,
};
// `TargetAddr` is the input type for VLESS / SS dialers — re-exporting it
// spares callers from depending on the `socks5-proto` workspace crate directly.
pub use socks5_proto::TargetAddr;

// `CipherKind` is the input type for `TcpShadowsocksReader/Writer`
// constructors — re-exporting it spares callers from depending on
// the `shadowsocks-crypto` workspace crate directly.
pub use shadowsocks_crypto::CipherKind;
pub use ws_stream::TransportStream;

// TCP transport primitives. `TcpReader` / `TcpWriter` are the unified enums
// TUN and the proxy plumb through; the `TcpShadowsocks*` helpers construct
// them. The half-specific variants (`WsTcpWriter`, `SocketTcpWriter`) are
// re-exported for TUN's state-machine pattern matching.
pub use tcp_transport::{
    SocketTcpWriter, TcpReader, TcpShadowsocksReader, TcpShadowsocksWriter, TcpWriter, WsReadDiag,
    WsTcpWriter,
};

// Error-chain inspection helpers shared across crates.
pub use error_classify::{
    contains_any, find_io_error_kind, is_transport_level_disconnect, lower_error,
    payload_integrity_cause,
};

// HTTP/2 tuning: called once during startup from the main binary.
pub use h2::init_h2_keepalive;
pub use h2_profile::init_h2_window_sizes;

// QUIC tuning: called once during startup from the main binary.
#[cfg(feature = "h3")]
pub use quic::init_pmtu_cache;
#[cfg(feature = "quic")]
pub use quic::{
    init_quic_idle_timeout, init_quic_keepalive_interval, init_quic_udp_datagrams,
    init_quic_window_sizes,
};

// Per-host downgrade cache TTL: called once during startup from the
// main binary, fed from the `mode_downgrade_secs` config knob. All
// three caches (WS h-version, XHTTP h-version, XHTTP submode) share
// the same knob — every axis decays on the same cadence, but the
// slots are independent so a `record_failure` on one axis cannot
// clobber the cap on another.
pub fn init_downgrade_ttl(ttl: std::time::Duration) {
    ws_mode_cache::init_downgrade_ttl(ttl);
    xhttp_mode_cache::init_downgrade_ttl(ttl);
    xhttp_submode_cache::init_downgrade_ttl(ttl);
}

/// Enable / configure liveness-weighted carrier-family selection — the
/// `WsH3 → H2 → H1` and `XhttpH3 → H2 → H1` *start-rank* choice. Called once at
/// startup from the client bootstrap, fed from the `health_weighted_selection`
/// and `health_weight_floor` config knobs plus the shared `failure_penalty`
/// half-life. When `enabled` is `false` the WS / XHTTP caches keep their legacy
/// binary-cap behaviour. Both caches read one shared config, so a single call
/// governs both families. First call wins.
pub fn init_health_weighting(
    enabled: bool,
    floor: f64,
    halflife: std::time::Duration,
    scale: std::time::Duration,
) {
    mode_health::init(enabled, floor, halflife, scale);
}

/// Time remaining on the per-host XHTTP stream-one block for this dial
/// URL, or `None` when no block is active. Wraps the internal submode
/// cache so the uplink-snapshot builder can surface the cache state on
/// dashboards without depending on the cache module directly. Returns
/// `None` for non-XHTTP URLs (the cache simply has no entry there).
pub async fn xhttp_stream_one_block_remaining(url: &url::Url) -> Option<std::time::Duration> {
    xhttp_submode_cache::stream_one_block_remaining(url).await
}

// Browser fingerprint profile strategy: called once at startup when a
// deployment wants WS / XHTTP dials to mix in browser-style headers
// (User-Agent, Accept-*, Sec-Fetch-*). Default (knob unset) leaves the
// wire shape byte-identical to pre-profile builds.
pub use fingerprint_profile::{
    Strategy as FingerprintProfileStrategy,
    current_strategy as current_fingerprint_profile_strategy,
    init_pinned_profile as init_fingerprint_profile_pin,
    init_strategy as init_fingerprint_profile_strategy,
    resolve_pin as resolve_fingerprint_profile_pin,
};

// Carrier padding: application-layer record-size obfuscation on the WS / XHTTP
// carriers (anti TLS-in-TLS). Wired once at startup; default disabled keeps
// padding frames off the wire. Config-synchronised with
// the server, which enables it per-path.
pub use carrier_padding::{
    CarrierPadding, carrier_padding_default_on, init_carrier_padding, init_react_to_throttle,
    react_to_throttle_enabled,
};

// Transport lifetime guards — published because the uplink crate pairs a
// `UpstreamTransportGuard` to every connection it hands out.
pub use guards::{UplinkConnectionBinding, UpstreamTransportGuard};

/// Cap on the size of a single inbound WebSocket message, applied on every
/// client carrier (HTTP/1, HTTP/2, HTTP/3).
///
/// Without it, tokio-tungstenite's default 64 MiB `max_message_size` (and
/// sockudo-ws's identical default on the H3 carrier) let a broken or hostile
/// upstream declare — and have the WS layer buffer — a single message far
/// larger than any legitimate frame; the datagram downlink then parks up to a
/// slot's worth of them. 1 MiB sits comfortably above the Shadowsocks / VLESS
/// frame ceiling: the writers coalesce at most `FRAME_SOFT_CAP` (256 KiB) per
/// message and a datagram is at most 65 KiB, so the cap never clips a real
/// frame while cutting the ceiling 64×. Mirrors the server's
/// `WS_MAX_MESSAGE_SIZE`, which already clamps every upgrade it accepts, and
/// the peer is our own upstream, so no legitimate frame ever approaches it.
pub(crate) const WS_MAX_MESSAGE_SIZE: usize = 1024 * 1024;

/// tokio-tungstenite `WebSocketConfig` for the client WS dials that ride
/// tungstenite directly (HTTP/1 and HTTP/2), capping inbound message and frame
/// size to [`WS_MAX_MESSAGE_SIZE`]. The H3 carrier applies the equivalent cap
/// on the sockudo-ws `Config` in `h3::vendored::client_ws_stream`. tungstenite
/// rejects a frame whose declared length exceeds the cap at header-parse time,
/// before its payload is read into a buffer, so an oversized message is refused
/// rather than allocated whole.
///
/// The buffer sizes are set here for the same reason: every tunnelled flow
/// dials its own carrier, so tungstenite's defaults are paid once per flow, not
/// once per process.
pub(crate) fn ws_client_config() -> tokio_tungstenite::tungstenite::protocol::WebSocketConfig {
    tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
        .max_message_size(Some(WS_MAX_MESSAGE_SIZE))
        .max_frame_size(Some(WS_MAX_MESSAGE_SIZE))
        // tungstenite reserves `read_buffer_size` eagerly per session (128 KiB
        // by default) and grows the write buffer to another 128 KiB on top.
        // 32 KiB still takes a typical frame in one read, and the size is a
        // starting capacity rather than a ceiling, so a larger message grows
        // the buffer on demand — only the eager reserve shrinks.
        .read_buffer_size(32 * 1024)
        // Mirrors the server's `write_buffer_size(0)` in
        // `bins/outline-server/src/server/transport/mod.rs`: the SS/VLESS
        // writers already coalesce up to `FRAME_SOFT_CAP` before handing a
        // frame over, so buffering the coalesced frame a second time buys
        // nothing and costs residency. `max_write_buffer_size` stays at the
        // tungstenite default: capping it would turn a congested carrier from
        // "buffer grows" into `WriteBufferFull` and a torn session, and
        // `carrier_queue` already applies backpressure upstream.
        .write_buffer_size(0)
}

/// Sweep H2 (and H3 when enabled) shared-connection caches, removing entries
/// whose underlying connection is no longer open.  Should be called
/// periodically (e.g. every 15 s from the warm-standby maintenance loop) to
/// prevent dead entries from accumulating when a cache key is never looked up
/// again (DNS rotation, server IP change, etc.).
pub async fn gc_shared_connections() {
    h2::gc_shared_h2_connections().await;
    owf::h2_pool::gc().await;
    owf::h1::gc_semaphores();
    #[cfg(feature = "h3")]
    crate::h3::gc_shared_h3_connections().await;
    #[cfg(feature = "h3")]
    crate::xhttp::h3_pool::gc().await;
    #[cfg(feature = "h3")]
    crate::owf::h3_pool::gc().await;
    ws_mode_cache::gc().await;
    xhttp_mode_cache::gc().await;
    xhttp_submode_cache::gc().await;
}

/// Evict all pooled H2/H3 connections and reset per-host mode caches.
///
/// Called when the underlying network changes (e.g. cellular ⇄ Wi-Fi handover on
/// Android) so subsequent dials immediately establish fresh sockets over the new
/// network instead of waiting for stale pooled QUIC/H2 connections to time out,
/// and so an H3 downgrade learned on a UDP-blocking Wi-Fi does not stick after
/// returning to a network that allows UDP.
pub async fn handle_network_change() {
    h2::clear_shared_h2_connections().await;
    owf::h2_pool::clear().await;
    #[cfg(feature = "h3")]
    crate::h3::clear_shared_h3_connections().await;
    #[cfg(feature = "h3")]
    crate::xhttp::h3_pool::clear().await;
    #[cfg(feature = "h3")]
    crate::owf::h3_pool::clear().await;
    ws_mode_cache::clear().await;
    xhttp_mode_cache::clear().await;
    xhttp_submode_cache::clear().await;
}

/// Evict all process-wide transport pools and caches (connections, mode caches,
/// session-resumption caches, OWF cookie cache).
///
/// Must be called before shutting down an embedded Tokio runtime (such as
/// `outline-android::stop()`) so a subsequent `start()` in the same OS process
/// never inherits zombie connections bound to the dead runtime.
pub async fn clear_transport_pools_and_caches() {
    handle_network_change().await;
    resumption::global_resume_cache().clear();
    resumption::global_vless_udp_resume_cache().clear();
    resumption::global_owf_udp_resume_cache().clear();
    owf::global_cookie_cache().clear();
}

#[cfg(test)]
mod tests;

/// `interval` shortened by a fresh random share of up to 30 % (see
/// [`outline_wire::jitter::jitter_down`]). Every loop that puts something on
/// the wire on a timer — keepalive pings, probes — sleeps for this instead of
/// the bare interval, so the gaps between its packets are not constant.
pub fn jittered(interval: std::time::Duration) -> std::time::Duration {
    outline_net::time::jittered_period(interval)
}
