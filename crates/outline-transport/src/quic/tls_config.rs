//! QUIC client config for the H3 carrier (`h3` ALPN, used by WS-over-H3 and
//! XHTTP-over-H3).
//!
//! Everything a passive observer can read in the Initial follows the dial's browser
//! profile: the TLS ClientHello (`super::tls_profile`, built by
//! `crate::tls::build_quic_client_config`), the transport parameters
//! (`super::tp_profile`) and the endpoint's source-CID length
//! ([`h3_endpoint_config`]). Configs are cached per dial fingerprint; each dial owns its
//! endpoint. Runtime receive windows, keep-alive and BBR are applied here too.

use std::sync::{Arc, Once, OnceLock};
use std::time::Duration;

use hashbrown::HashMap;
use parking_lot::Mutex;

use crate::fingerprint_profile::TlsFingerprint;

// ── Keep-alive jitter ───────────────────────────────────────────────────────
//
// `max_idle_timeout` (wire id 0x0001) is sent in the Initial and now follows
// the browser profile in `tp_profile` (a browser does not jitter it). The
// keep-alive PING cadence is behaviour, observable only as timing, so it keeps
// a per-process random jitter (derived once at startup and held for the
// lifetime of the process) to avoid a trivially stable timing fingerprint.

static QUIC_PARAM_SEED: OnceLock<u16> = OnceLock::new();

/// Returns a per-process u16 drawn once at startup and stable afterwards.
fn quic_param_seed() -> u16 {
    *QUIC_PARAM_SEED.get_or_init(rand::random::<u16>)
}

// Tests in this crate must not set these: the first-writer-wins `OnceLock`s are
// process-global, so the wire-level transport-parameter tests in
// `quic/tests/tls_config.rs` would see overrides instead of profile values.
static QUIC_CUSTOM_KEEPALIVE: OnceLock<Duration> = OnceLock::new();
static QUIC_CUSTOM_IDLE_TIMEOUT: OnceLock<Duration> = OnceLock::new();
static QUIC_UDP_DATAGRAMS: OnceLock<bool> = OnceLock::new();

/// Local QUIC datagram send-buffer budget (bytes). Not a transport parameter, so
/// it never reaches the Initial.
pub(crate) const H3_DATAGRAM_BUFFER_BYTES: usize = 1 << 20;

/// Initialise whether client UDP may be offered over HTTP/3 DATAGRAM
/// (`[quic] udp_datagrams`, default on).
pub fn init_quic_udp_datagrams(enabled: bool) {
    QUIC_UDP_DATAGRAMS.get_or_init(|| enabled);
}

/// Whether client UDP may be offered over HTTP/3 DATAGRAM. Defaults to `true`.
pub(crate) fn quic_udp_datagrams_enabled() -> bool {
    QUIC_UDP_DATAGRAMS.get().copied().unwrap_or(true)
}

/// Whether a QUIC connection dialed in the current dial scope may carry client
/// UDP as HTTP/3 datagrams on our side: `[quic] udp_datagrams` is on and the
/// dial's browser profile advertises a datagram frame size. A profile that
/// does not (Safari) never receives datagrams, so it never offers them either.
#[cfg(feature = "h3")]
pub(crate) fn h3_dial_offers_udp_datagrams() -> bool {
    offers_udp_datagrams_with(quic_udp_datagrams_enabled())
}

/// [`h3_dial_offers_udp_datagrams`] with the `[quic] udp_datagrams` switch
/// passed in, so the profile rule is testable without the process-global.
#[cfg(feature = "h3")]
pub(crate) fn offers_udp_datagrams_with(enabled: bool) -> bool {
    enabled
        && super::tp_profile::for_fingerprint(crate::fingerprint_profile::current_dial_fingerprint())
            .options
            .datagram_frame_size
            .is_some()
}

/// Initialise the QUIC keep-alive PING interval from config. Independent of
/// the idle timeout: setting only this leaves `max_idle_timeout` on the
/// browser profile.
pub fn init_quic_keepalive_interval(keepalive: Duration) {
    QUIC_CUSTOM_KEEPALIVE.get_or_init(|| keepalive);
}

/// Initialise the QUIC idle timeout override from config. Setting it makes
/// the Initial's `max_idle_timeout` differ from the dial's browser profile.
pub fn init_quic_idle_timeout(idle_timeout: Duration) {
    QUIC_CUSTOM_IDLE_TIMEOUT.get_or_init(|| idle_timeout);
}

static KEEPALIVE_IDLE_WARNED: Once = Once::new();

/// Warn (once per process) when the configured keep-alive interval is not
/// shorter than the effective idle timeout: the connection would then time
/// out between PINGs. The jittered default (8..=12 s) always fits under the
/// profile's idle, so only operator-set values can trip this.
fn warn_if_keepalive_not_below_idle(keepalive: Duration, idle: Duration) {
    if keepalive >= idle {
        KEEPALIVE_IDLE_WARNED.call_once(|| {
            tracing::warn!(?keepalive, ?idle, "QUIC keepalive is not shorter than idle timeout");
        });
    }
}

/// Keep-alive PING cadence: per-process jitter (8..=12 s) unless configured.
/// PING timing is behaviour, not a transport parameter, so it keeps its
/// jitter even though `max_idle_timeout` now follows the browser profile.
pub(crate) fn apply_quic_keepalive(transport: &mut quinn::TransportConfig) {
    let keepalive = QUIC_CUSTOM_KEEPALIVE
        .get()
        .copied()
        .unwrap_or_else(|| Duration::from_secs(8 + (quic_param_seed() as u64 % 5)));
    transport.keep_alive_interval(Some(keepalive));
}

// ── QUIC flow-control windows ───────────────────────────────────────────────

// Operator overrides (`[quic]`) for the per-stream / per-connection QUIC
// runtime receive windows (granted after the handshake; the Initial advertises the
// browser profile's windows regardless).
static QUIC_STREAM_RECEIVE_WINDOW: OnceLock<u32> = OnceLock::new();
static QUIC_RECEIVE_WINDOW: OnceLock<u32> = OnceLock::new();

/// Initialise the QUIC receive-window overrides from config; `None` keeps the
/// default runtime window. Must be called before the first QUIC/H3 dial. Idempotent with equal
/// values; later differing values are ignored (first-writer-wins), mirroring
/// [`crate::init_h2_window_sizes`].
pub fn init_quic_window_sizes(stream: Option<u32>, connection: Option<u32>) {
    if let Some(v) = stream {
        QUIC_STREAM_RECEIVE_WINDOW.get_or_init(|| v);
    }
    if let Some(v) = connection {
        QUIC_RECEIVE_WINDOW.get_or_init(|| v);
    }
}

// Windows granted once streams are first polled (stream) / right after the handshake (connection). The Initial advertises the browser's values
// (see `tp_profile`); these keep a long-RTT carrier stream throughput-bound by the link,
// not the window: at ~1 s tunnel RTT a 2 MiB window caps one flow near 16 Mbit.
// `[quic] stream_receive_window` / `receive_window` override them.
const DEFAULT_RUNTIME_STREAM_WINDOW: u32 = 8 * 1024 * 1024;
const DEFAULT_RUNTIME_CONNECTION_WINDOW: u32 = 64 * 1024 * 1024;

/// Receive windows the client grants after the handshake; never below what the
/// Initial advertised.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RuntimeWindows {
    pub(crate) stream: u32,
    pub(crate) connection: u32,
}

impl RuntimeWindows {
    pub(crate) fn current(tp: &super::tp_profile::QuicTpProfile) -> Self {
        Self {
            stream: QUIC_STREAM_RECEIVE_WINDOW
                .get()
                .copied()
                .unwrap_or(DEFAULT_RUNTIME_STREAM_WINDOW)
                .max(tp.stream_receive_windows.largest()),
            connection: QUIC_RECEIVE_WINDOW
                .get()
                .copied()
                .unwrap_or(DEFAULT_RUNTIME_CONNECTION_WINDOW)
                .max(tp.receive_window),
        }
    }
}

/// Full H3 client transport: browser-shaped transport parameters, runtime windows
/// granted after the handshake, keep-alive PING jitter and BBR.
pub(crate) fn build_h3_transport(
    tp: &super::tp_profile::QuicTpProfile,
    runtime: RuntimeWindows,
) -> quinn::TransportConfig {
    build_h3_transport_with_first_probe(tp, runtime, None)
}

/// [`build_h3_transport`] whose path MTU discovery probes `first_probe` before
/// anything else (a path MTU cached for this path), see `pmtu_cache`.
pub(crate) fn build_h3_transport_with_first_probe(
    tp: &super::tp_profile::QuicTpProfile,
    runtime: RuntimeWindows,
    first_probe: Option<super::vendored::FirstProbe>,
) -> quinn::TransportConfig {
    build_h3_transport_inner(tp, runtime, first_probe, true)
}

fn build_h3_transport_inner(
    tp: &super::tp_profile::QuicTpProfile,
    runtime: RuntimeWindows,
    first_probe: Option<super::vendored::FirstProbe>,
    is_ipv4: bool,
) -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    apply_quic_keepalive(&mut transport);
    let idle = QUIC_CUSTOM_IDLE_TIMEOUT.get().copied().unwrap_or(tp.idle_timeout);
    transport.max_idle_timeout(Some(idle.try_into().expect("valid client idle timeout")));
    // The connection window is advertised as the browser's and raised to `runtime` right
    // after the handshake (`raise_h3_receive_window`); the stream window is split by the
    // vendored quinn-proto patch.
    transport.receive_window(quinn::VarInt::from_u32(tp.receive_window));
    transport.stream_receive_window(quinn::VarInt::from_u32(runtime.stream));
    let w = tp.stream_receive_windows;
    super::vendored::set_advertised_stream_receive_windows(
        &mut transport,
        w.bidi_local,
        w.bidi_remote,
        w.uni,
    );
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(tp.max_bidi_streams));
    transport.max_concurrent_uni_streams(quinn::VarInt::from_u32(tp.max_uni_streams));
    apply_quic_carrier_tuning(&mut transport, first_probe);
    if is_ipv4 {
        super::vendored::set_initial_datagram_size(&mut transport, tp.initial_datagram_size_v4);
    }
    super::vendored::set_spin_bit(&mut transport, tp.spin_bit);
    super::vendored::apply_browser_tp_options(&mut transport, &tp.options);
    transport
}

/// Raise the connection receive window from the browser's advertised value to the
/// runtime one. Sends `MAX_DATA` inside 1-RTT packets, invisible to a passive observer.
pub(crate) fn raise_receive_window(connection: &quinn::Connection, runtime: RuntimeWindows) {
    connection.set_receive_window(quinn::VarInt::from_u32(runtime.connection));
}

/// [`raise_receive_window`] for the active dial fingerprint; call right after the H3
/// handshake, inside the same fingerprint scope as [`h3_quic_client_config`].
pub(crate) fn raise_h3_receive_window(connection: &quinn::Connection) {
    let fp = crate::fingerprint_profile::current_dial_fingerprint();
    raise_receive_window(
        connection,
        RuntimeWindows::current(super::tp_profile::for_fingerprint(fp)),
    );
}

/// Smallest step DPLPMTUD keeps searching with (quinn's default is 20). With 20
/// the binary search stops up to ~20 bytes short of the path: on a 1448-byte
/// uplink it settles at 1420, where an SS2022 record of a 1350-byte packet no
/// longer fits a datagram. The upper bound stays quinn's 1452 and the Initial
/// stays 1200, as Chrome's; only the search gets finer (at the cost of a few
/// extra probes per connection).
const QUIC_MTU_DISCOVERY_MINIMUM_CHANGE: u16 = 4;

/// Apply carrier congestion control and path MTU discovery to a QUIC transport
/// config (windows come from [`build_h3_transport`]) so the H3 carrier survives
/// a lossy / throttled WAN path.
fn apply_quic_carrier_tuning(
    transport: &mut quinn::TransportConfig,
    first_probe: Option<super::vendored::FirstProbe>,
) {
    // BBR instead of quinn's default (Cubic): on a lossy / DPI-throttled
    // international path Cubic reads loss as congestion and collapses the
    // congestion window, capping a single flow far below the link — the bound
    // that a larger receive window alone cannot lift. BBR is model-based and
    // does not treat loss as a backoff signal, so it keeps the pipe full.
    transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    let mut mtu = quinn::MtuDiscoveryConfig::default();
    mtu.minimum_change(QUIC_MTU_DISCOVERY_MINIMUM_CHANGE);
    super::vendored::set_mtu_first_probe(&mut mtu, first_probe);
    transport.mtu_discovery_config(Some(mtu));
}

/// Cache of the H3 QUIC client config, keyed by dial fingerprint — shared by
/// the WS-over-H3 and XHTTP-over-H3 carriers (both dial `h3` under
/// `dial_plan`'s fingerprint scope). Keyed on the fingerprint so the browser
/// family reaches the H3 ClientHello and the first dial's choice does not
/// stick. An entry lives for the whole process, like the TLS configs it wraps
/// (see `CLIENT_CONFIG_CACHE` in `crate::tls`): rebuilding it would drop the
/// session tickets and the address-validation tokens (`NEW_TOKEN`) quinn keeps
/// in the config.
static H3_QUIC_CLIENT_CONFIGS: OnceLock<
    Mutex<HashMap<Option<TlsFingerprint>, quinn::ClientConfig>>,
> = OnceLock::new();

/// QUIC client config for the H3 carrier (`h3` ALPN). Transport parameters
/// follow the dial fingerprint's browser profile ([`build_h3_transport`]); that
/// includes `max_datagram_frame_size`: the Chromium profile advertises exactly
/// 65536 and enables datagram receive, the Safari profile leaves datagrams off.
/// The TLS ClientHello follows the same browser
/// ([`crate::tls::build_quic_client_config`]); it reads the test-root override, so a
/// fresh process that installs the override before the first dial still captures it.
pub(crate) fn h3_quic_client_config() -> quinn::ClientConfig {
    let fp = crate::fingerprint_profile::current_dial_fingerprint();
    let cache = H3_QUIC_CLIENT_CONFIGS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = cache.lock();
    if let Some(existing) = guard.get(&fp) {
        return existing.clone();
    }
    let tls = crate::tls::build_quic_client_config(fp, &[super::ALPN_H3]);
    let quic_tls = quinn::crypto::rustls::QuicClientConfig::try_from((*tls).clone())
        .expect("h3 rustls config is always QUIC-compatible");
    let mut config = quinn::ClientConfig::new(Arc::new(quic_tls));
    let tp = super::tp_profile::for_fingerprint(fp);
    config.initial_dst_cid_provider(tp.initial_dst_cid_provider());
    let transport = build_h3_transport(tp, RuntimeWindows::current(tp));
    if let Some(keepalive) = QUIC_CUSTOM_KEEPALIVE.get().copied() {
        let idle = QUIC_CUSTOM_IDLE_TIMEOUT.get().copied().unwrap_or(tp.idle_timeout);
        warn_if_keepalive_not_below_idle(keepalive, idle);
    }
    config.transport_config(Arc::new(transport));
    guard.insert(fp, config.clone());
    config
}

#[cfg(any(test, feature = "test-tls"))]
pub(crate) fn clear_h3_quic_client_config_cache() {
    if let Some(cache) = H3_QUIC_CLIENT_CONFIGS.get() {
        cache.lock().clear();
    }
}

/// [`h3_quic_client_config`] with path MTU discovery probing `first_probe`
/// first (capped or as a seed). `None` returns the cached config as is; `Some` clones it (TLS,
/// session tickets) and swaps in a transport built for this one dial, since
/// `quinn::TransportConfig` is not `Clone`.
pub(crate) fn h3_quic_client_config_with_first_probe(
    first_probe: Option<super::vendored::FirstProbe>,
) -> quinn::ClientConfig {
    let mut config = h3_quic_client_config();
    if first_probe.is_some() {
        let fp = crate::fingerprint_profile::current_dial_fingerprint();
        let tp = super::tp_profile::for_fingerprint(fp);
        config.transport_config(Arc::new(build_h3_transport_with_first_probe(
            tp,
            RuntimeWindows::current(tp),
            first_probe,
        )));
    }
    config
}

/// [`h3_quic_client_config_with_first_probe`] tailored to the target socket
/// address family (IPv4 uses the browser's Initial datagram size; IPv6 stays at
/// 1200 bytes).
pub(crate) fn h3_quic_client_config_for_addr(
    addr: std::net::SocketAddr,
    first_probe: Option<super::vendored::FirstProbe>,
) -> quinn::ClientConfig {
    if addr.is_ipv4() {
        return h3_quic_client_config_with_first_probe(first_probe);
    }
    let mut config = h3_quic_client_config();
    let fp = crate::fingerprint_profile::current_dial_fingerprint();
    let tp = super::tp_profile::for_fingerprint(fp);
    config.transport_config(Arc::new(build_h3_transport_inner(
        tp,
        RuntimeWindows::current(tp),
        first_probe,
        false,
    )));
    config
}

/// Endpoint config for one H3 dial, matched to the active dial fingerprint
/// like [`h3_quic_client_config`]: the browser's source CID length and no
/// `grease_quic_bit`, as browsers send.
pub(crate) fn h3_endpoint_config() -> quinn::EndpointConfig {
    let fp = crate::fingerprint_profile::current_dial_fingerprint();
    super::tp_profile::for_fingerprint(fp).endpoint_config()
}

#[cfg(test)]
#[path = "tests/tls_config.rs"]
mod tests;
