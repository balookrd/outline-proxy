//! Carrier pool for XHTTP-over-H3 sessions.
//!
//! Until this module existed, every XHTTP session dialed its own QUIC
//! connection, and a QUIC connection is not cheap the way a stream is: quinn
//! gives each `Endpoint` a private UDP socket plus a receive buffer of
//! `max_udp_payload_size * gro_segments * BATCH_SIZE` — 2.87 MiB on Linux with
//! GRO. Measured on the fleet on 2026-08-22, 34 sessions meant 34 sockets and
//! 98 MiB of receive buffers against 102 MiB of RSS: the process was, to a
//! first approximation, made of those buffers.
//!
//! h3 exists to multiplex, so sessions now share connections: each session is
//! a request on a pooled connection, and the connections are spread across
//! slots the same way [`crate::h3`] spreads its WebSocket carriers. Slots are
//! what keeps a connection-level collapse (`H3_INTERNAL_ERROR`, a qpack fault,
//! an idle timeout) from taking every session on the uplink down together.
//!
//! What is deliberately *not* pooled is the dial itself: a fresh connection
//! still binds a fresh UDP socket, so the property per-dial ports were
//! introduced for — a NAT translation stuck on a dead path cannot pin future
//! dials — survives. Reuse applies to connections that already work.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, Weak};

use anyhow::{Context, Result, anyhow};
use bytes::Bytes;
use h3::client::SendRequest;
use rustls::pki_types::ServerName;
use tokio::time::timeout;
use tracing::debug;

use outline_metrics as metrics;

use outline_wire::h3_datagram::{DatagramDemux, PathSample};

use crate::AbortOnDrop;
use crate::fingerprint_profile::TlsFingerprint;
use crate::h3::{
    H3ConnectionGuard, TrackedEndpoint, choose_slot, classify_h3_close, is_expected_h3_close,
    record_datagram_drop,
};
use crate::shared_cache::{
    CachedEntry, CarrierIdleState, ConnLife, ConnLifeGuard, ConnLifeLevel, ConnectionKey,
    SharedConnectionRegistry, carriers_to_reap,
};

/// Same bound the rest of the H3 paths use for a fresh handshake.
use crate::dial_timeouts::fresh_connect_timeout;

// Pool policy. The shape is [`choose_slot`]'s, the numbers are XHTTP's, because
// the unit of load here is a session rather than a WebSocket stream.
//
//  * MIN — carriers kept open once there is traffic. Lower than the WS pool's
//    floor of 4: there is no long-lived SSE stream to isolate here, only blast
//    radius to bound, and every extra carrier costs 2.87 MiB.
//  * CAP — soft ceiling on sessions per carrier; past it the picker opens
//    another one.
//  * MAX — hard ceiling on carriers per host, so a burst cannot reintroduce
//    the unbounded-connections behaviour this module exists to remove.
const XHTTP_H3_CARRIER_MIN: u8 = 2;
const XHTTP_H3_CARRIER_CAP: u64 = 32;
const XHTTP_H3_CARRIER_MAX: u8 = 8;

// Twenty-four sweeps at 15 s each: six minutes of carrying nothing before a
// carrier is closed. Two minutes was too eager — measured on 2026-08-23, both a
// loaded and an idle node closed and re-dialed carriers at the same rate (3-9
// reaped against 4-10 dialed per five minutes, ~70 QUIC+HTTP/3 handshakes an
// hour), meaning the pool kept discarding carriers it wanted back within
// minutes. Six minutes outlasts that gap while still releasing genuinely
// abandoned carriers, and since the move to jemalloc a carrier held a few
// minutes longer costs almost nothing.
//
// One warm carrier per server is kept, not `MIN`: the floor in `choose_slot`
// exists to spread *active* sessions, which is moot when there are none, while
// the floor here only has to save the next session a QUIC and an HTTP/3
// handshake. Traffic returning lifts the pool back to `MIN` on its own.
const REAP_AFTER_SWEEPS: u32 = 24;
const REAP_KEEP_WARM: u8 = 1;

// The floor has to fit under the ceiling and be worth having: a floor of 1
// would put every session of an uplink on one connection, which is the blast
// radius the slots exist to bound. Checked here rather than in a test so a
// future edit to the numbers cannot compile past it.
const _: () = assert!(XHTTP_H3_CARRIER_MIN >= 2);
const _: () = assert!(XHTTP_H3_CARRIER_MIN < XHTTP_H3_CARRIER_MAX);
const _: () = assert!(XHTTP_H3_CARRIER_CAP > 0);

/// Cache key: the logical server plus which carrier slot this dial targets.
///
/// Keyed on hostname rather than resolved address for the reason spelled out in
/// [`crate::h3`]: keying on the IP makes every DNS rotation orphan a live
/// connection in the map.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct XhttpH3Key {
    base: ConnectionKey,
    slot: u8,
    /// Browser TLS family (no profile = Chromium): it fixes the QUIC
    /// ClientHello and transport parameters, so each family owns its own slots.
    tls: TlsFingerprint,
}

impl XhttpH3Key {
    fn new(
        server_name: &str,
        server_port: u16,
        mark: crate::SocketMark,
        disable_udp_gso: bool,
        slot: u8,
        tls: TlsFingerprint,
    ) -> Self {
        Self {
            base: ConnectionKey::new(server_name, server_port, mark, disable_udp_gso),
            slot,
            tls,
        }
    }
}

impl XhttpH3Key {
    /// The carrier pool this key's connection belongs to: one logical server
    /// under one browser family. Slot picking and idle reaping operate per pool.
    fn pool(&self) -> (ConnectionKey, TlsFingerprint) {
        (self.base.clone(), self.tls)
    }
}

/// One pooled QUIC connection carrying any number of XHTTP sessions.
pub(super) struct SharedXhttpH3Connection {
    id: u64,
    /// Never read, and load-bearing: the endpoint owns this connection's UDP
    /// socket and its receive buffer, both of which must outlive every session
    /// riding the connection. Dropping it is what frees the 2.87 MiB.
    #[allow(dead_code)]
    endpoint: TrackedEndpoint,
    connection: quinn::Connection,
    /// Routes inbound HTTP/3 datagrams to the session streams that negotiated
    /// them. `Some` only when this connection may carry client UDP as
    /// datagrams (see `dial`); a session offers datagrams only on such a
    /// connection.
    datagrams: Option<Arc<DatagramDemux>>,
    /// The pool's own handle. Never handed out — sessions get clones — but kept
    /// so the h3 driver never sees the last `SendRequest` go away, which it
    /// would read as "no more requests" and answer with a graceful shutdown.
    send_request: SendRequest<h3_quinn::OpenStreams, Bytes>,
    /// Sessions currently riding this carrier. Rises and falls with real usage
    /// through [`PooledSession`], and is what [`choose_slot`] balances on.
    active_sessions: Arc<AtomicU64>,
    /// Total sessions opened on this carrier over its lifetime. Feeds `ConnLife`.
    sessions_opened: Arc<AtomicU64>,
    /// Consecutive maintenance sweeps that found this carrier empty. Reset the
    /// moment a session lands on it.
    idle_sweeps: AtomicU32,
    /// Soft close: stops new sessions landing here without disturbing the ones
    /// already running. Closing the QUIC connection outright would kill them
    /// all — the mistake [`crate::h3`] documents.
    closed: AtomicBool,
    /// Soft-retirement deadline for source-port rotation: once reached,
    /// `is_open()` turns `false` so new sessions dial a fresh QUIC endpoint
    /// (new ephemeral UDP source port) while existing sessions keep draining
    /// undisturbed on this `Arc<SharedXhttpH3Connection>`.
    retire_at: tokio::time::Instant,
    _connection_guard: H3ConnectionGuard,
    _driver_task: AbortOnDrop,
    /// Path MTU cache recorder; it holds a strong connection handle, so the
    /// carrier owns it and aborts it on drop (see `pmtu_cache::spawn_recorder`).
    _pmtu_recorder: AbortOnDrop,
    // Declared last so it drops after the driver task: the driver is aborted
    // first, then this guard writes the close line the aborted task no longer
    // can.
    _conn_life: ConnLifeGuard,
}

impl SharedXhttpH3Connection {
    fn is_open(&self) -> bool {
        self.is_open_at(tokio::time::Instant::now())
    }

    fn is_open_at(&self, now: tokio::time::Instant) -> bool {
        !self.closed.load(Ordering::Relaxed)
            && self.connection.close_reason().is_none()
            && now < self.retire_at
    }

    fn active(&self) -> u64 {
        self.active_sessions.load(Ordering::Relaxed)
    }
}

impl CachedEntry for SharedXhttpH3Connection {
    fn conn_id(&self) -> u64 {
        self.id
    }

    fn is_open(&self) -> bool {
        self.is_open()
    }
}

/// One session's hold on a pooled carrier.
///
/// Doubles as the session's [`crate::CarrierLossCounters`], which is what lets
/// the pool slot into the existing call path unchanged: `XhttpStream` already
/// keeps that `Arc` for exactly its own lifetime, so counting sessions and
/// keeping the carrier alive come out of the same object.
struct PooledSession {
    carrier: Arc<SharedXhttpH3Connection>,
}

impl PooledSession {
    fn new(carrier: Arc<SharedXhttpH3Connection>) -> Self {
        carrier.sessions_opened.fetch_add(1, Ordering::Relaxed);
        carrier.active_sessions.fetch_add(1, Ordering::Relaxed);
        Self { carrier }
    }
}

impl Drop for PooledSession {
    fn drop(&mut self) {
        self.carrier.active_sessions.fetch_sub(1, Ordering::Relaxed);
    }
}

impl crate::CarrierLossCounters for PooledSession {
    fn loss_counters(&self) -> Option<crate::CarrierLossSample> {
        let path = self.carrier.connection.stats().path;
        Some(crate::CarrierLossSample {
            sent: path.sent_packets,
            lost: path.lost_packets,
            data_progress: path.sent_packets,
            alive: self.carrier.connection.close_reason().is_none(),
            // See `SharedH3Connection::loss_counters`: zero means quinn has no
            // estimate yet, not a zero-length path.
            rtt: (!path.rtt.is_zero()).then_some(path.rtt),
        })
    }
}

static REGISTRY: OnceLock<SharedConnectionRegistry<XhttpH3Key, SharedXhttpH3Connection>> =
    OnceLock::new();

fn registry() -> &'static SharedConnectionRegistry<XhttpH3Key, SharedXhttpH3Connection> {
    REGISTRY.get_or_init(SharedConnectionRegistry::new)
}

/// Read-only pass over the slots for one logical server, picking where a new
/// session should land. Uses `peek`, so probing never evicts.
async fn pick_slot(
    server_name: &str,
    server_port: u16,
    mark: crate::SocketMark,
    disable_udp_gso: bool,
    tls: TlsFingerprint,
) -> u8 {
    let mut loads: Vec<Option<u64>> = Vec::with_capacity(XHTTP_H3_CARRIER_MAX as usize);
    for slot in 0..XHTTP_H3_CARRIER_MAX {
        let key = XhttpH3Key::new(server_name, server_port, mark, disable_udp_gso, slot, tls);
        let load = match registry().peek(&key).await {
            Some(conn) if conn.is_open() => Some(conn.active()),
            _ => None,
        };
        loads.push(load);
    }
    choose_slot(&loads, XHTTP_H3_CARRIER_MIN, XHTTP_H3_CARRIER_CAP)
}

/// What one session needs from the carrier it rides.
pub(super) struct PooledCarrier {
    pub(super) send_request: SendRequest<h3_quinn::OpenStreams, Bytes>,
    pub(super) loss_probe: Option<crate::CarrierLossProbe>,
    pub(super) carrier: Option<Arc<dyn crate::CarrierLossCounters>>,
    /// The QUIC connection under the session: where its HTTP/3 datagrams go.
    pub(super) connection: quinn::Connection,
    /// The connection's datagram demux; `None` when it cannot carry them.
    pub(super) datagrams: Option<Arc<DatagramDemux>>,
}

/// Hand a session onto `carrier`: a private `SendRequest` clone, a loss probe
/// that observes without pinning, and the hold that keeps the carrier alive for
/// as long as the session runs.
fn session_on(carrier: Arc<SharedXhttpH3Connection>) -> PooledCarrier {
    let send_request = carrier.send_request.clone();
    let connection = carrier.connection.clone();
    let datagrams = carrier.datagrams.clone();
    let identity = carrier.connection.stable_id() as u64;
    let session: Arc<dyn crate::CarrierLossCounters> = Arc::new(PooledSession::new(carrier));
    // `Weak`, so the probe reports itself dead once the session lets go rather
    // than holding the carrier open for its own sake.
    let counters: Weak<dyn crate::CarrierLossCounters> = Arc::downgrade(&session);
    PooledCarrier {
        send_request,
        loss_probe: Some(crate::CarrierLossProbe::Quic { counters, identity }),
        carrier: Some(session),
        connection,
        datagrams,
    }
}

/// A carrier [`acquire`] took from the pool rather than dialing: the session
/// opening on it gets [`crate::dial_timeouts::reused_h3_open_budget`], and on
/// failure goes to [`redial`].
pub(super) struct ReusedCarrier {
    key: XhttpH3Key,
    carrier: Arc<SharedXhttpH3Connection>,
}

impl ReusedCarrier {
    pub(super) fn id(&self) -> u64 {
        self.carrier.id
    }

    /// The connection's smoothed round-trip estimate.
    pub(super) fn rtt(&self) -> std::time::Duration {
        self.carrier.connection.rtt()
    }

    /// QUIC still holds the connection open. An error from a session open on
    /// such a carrier came from the server, and redialing would not change it.
    pub(super) fn connection_alive(&self) -> bool {
        self.carrier.connection.close_reason().is_none()
    }
}

/// What [`acquire`] hands a session: its carrier, and whether that carrier came
/// from the pool.
pub(super) struct Acquired {
    pub(super) carrier: PooledCarrier,
    pub(super) reused: Option<ReusedCarrier>,
}

fn reused(key: XhttpH3Key, carrier: Arc<SharedXhttpH3Connection>) -> Acquired {
    Acquired {
        carrier: session_on(Arc::clone(&carrier)),
        reused: Some(ReusedCarrier { key, carrier }),
    }
}

/// Reuse a pooled carrier for this session, dialing a new one when no open
/// carrier holds the chosen slot.
pub(super) async fn acquire(
    server_addr: SocketAddr,
    host: &str,
    port: u16,
    mark: crate::SocketMark,
    disable_udp_gso: bool,
) -> Result<Acquired> {
    let tls = crate::fingerprint_profile::dial_tls_family();
    let slot = pick_slot(host, port, mark, disable_udp_gso, tls).await;
    let key = XhttpH3Key::new(host, port, mark, disable_udp_gso, slot, tls);

    if let Some(carrier) = registry().cached(&key).await {
        return Ok(reused(key, carrier));
    }

    // Serialise dials per key so a burst of sessions opens one connection
    // between them instead of one each — which is the whole point.
    let lock = registry().connect_lock(&key);
    let _guard = lock.lock().await;
    if let Some(carrier) = registry().cached(&key).await {
        return Ok(reused(key, carrier));
    }

    let carrier = dial_into(&key, server_addr, host, mark, disable_udp_gso).await?;
    Ok(Acquired {
        carrier: session_on(carrier),
        reused: None,
    })
}

/// Retire a pooled carrier that failed to open a session, and hand the session
/// a fresh one in the same slot.
///
/// The carrier is soft-closed, not closed: sessions already on it keep running
/// (if its peer really is gone they fail on their own), but no new session lands
/// there. Under the slot's dial lock a carrier another session has already
/// redialed into the slot is taken as is: a burst that hit the same dead carrier
/// opens one connection between them, not one each.
pub(super) async fn redial(
    stale: ReusedCarrier,
    server_addr: SocketAddr,
    host: &str,
    mark: crate::SocketMark,
    disable_udp_gso: bool,
) -> Result<PooledCarrier> {
    let ReusedCarrier { key, carrier } = stale;
    carrier.closed.store(true, Ordering::Relaxed);
    registry().invalidate_if_current(&key, carrier.id).await;
    drop(carrier);

    let lock = registry().connect_lock(&key);
    let _guard = lock.lock().await;
    if let Some(carrier) = registry().cached(&key).await {
        return Ok(session_on(carrier));
    }
    let carrier = dial_into(&key, server_addr, host, mark, disable_udp_gso).await?;
    Ok(session_on(carrier))
}

/// Dial a carrier and register it under `key`. The caller holds the key's dial
/// lock.
async fn dial_into(
    key: &XhttpH3Key,
    server_addr: SocketAddr,
    host: &str,
    mark: crate::SocketMark,
    disable_udp_gso: bool,
) -> Result<Arc<SharedXhttpH3Connection>> {
    let carrier = Arc::new(dial(server_addr, host, mark, disable_udp_gso, key.clone()).await?);
    metrics::record_h3_carrier_dialed(metrics::H3_ENDPOINT_KIND_XHTTP);
    registry().insert(key.clone(), Arc::clone(&carrier)).await;
    Ok(carrier)
}

async fn dial(
    server_addr: SocketAddr,
    host: &str,
    mark: crate::SocketMark,
    disable_udp_gso: bool,
    cache_key: XhttpH3Key,
) -> Result<SharedXhttpH3Connection> {
    let server_name = if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        ServerName::IpAddress(ip.into())
    } else {
        ServerName::try_from(host.to_string())
            .map_err(|_| anyhow!("invalid TLS server name for xhttp/h3: {host}"))?
    };
    let server_name_str = match &server_name {
        ServerName::DnsName(name) => name.as_ref().to_owned(),
        _ => host.to_string(),
    };

    let pmtu_key = crate::quic::pmtu_cache::PmtuKey::for_dial(host, server_addr, mark);
    let first_probe = crate::quic::pmtu_cache::first_probe_for(&pmtu_key);
    // Read inside the dial scope, like the client config of each attempt: the
    // dial's browser profile decides whether this connection can receive
    // datagrams.
    let offers_datagrams = crate::quic::h3_dial_offers_udp_datagrams();
    let (endpoint, connection, mut driver, send_request) =
        timeout(fresh_connect_timeout(), async {
            // A silent handshake is raced from fresh source ports; see `quic::dial_race`.
            let (endpoint, connection) = crate::quic::dial_race::connect_hedged(
                metrics::H3_ENDPOINT_KIND_XHTTP,
                "xhttp/h3 QUIC",
                server_addr,
                &server_name_str,
                mark,
                disable_udp_gso,
                first_probe,
                true,
            )
            .await?;
            crate::quic::raise_h3_receive_window(&connection);
            let (driver, send_request) = crate::h3::vendored::h3_client_builder(offers_datagrams)
                .build(h3_quinn::Connection::new(connection.clone()))
                .await
                .context("xhttp/h3 HTTP/3 handshake failed")?;
            Ok::<_, anyhow::Error>((endpoint, connection, driver, send_request))
        })
        .await
        .map_err(|_| {
            anyhow!(
                "xhttp/h3 fresh connect timed out after {}s to {server_addr}",
                fresh_connect_timeout().as_secs()
            )
        })??;

    // One demultiplexer per connection, and only where datagrams can flow both
    // ways: we receive them (`offers_datagrams`) and the peer announced a
    // datagram frame size (`max_datagram_size`). Same rule as the ws_h3 pool.
    let datagrams = (offers_datagrams && connection.max_datagram_size().is_some()).then(|| {
        DatagramDemux::spawn_watched(
            connection.clone(),
            Arc::new(record_datagram_drop),
            Arc::new(|s: PathSample| {
                metrics::record_quic_path_sample(
                    "xhttp_h3",
                    s.current_mtu,
                    s.black_holes,
                    s.lost_probes,
                )
            }),
        )
    });
    let pmtu_recorder =
        crate::quic::pmtu_cache::spawn_recorder(connection.clone(), pmtu_key, first_probe);

    let id = registry().next_id();
    // Sessions, not streams: the counter feeds the same `conn_life` diagnostics
    // the WS carriers use, where it answers "how much did this connection carry
    // before it died".
    let sessions_opened = Arc::new(AtomicU64::new(0));
    let conn_life = ConnLife::open(
        id,
        server_addr.to_string(),
        "xhttp_h3",
        ConnLifeLevel::Shared,
        Arc::clone(&sessions_opened),
    );
    let conn_life_driver = Arc::clone(&conn_life);
    let driver_task = AbortOnDrop::new(tokio::spawn(async move {
        let err = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        // Drop the entry as soon as the connection dies, so the next session
        // dials instead of waiting for the 15 s sweep to notice.
        registry().invalidate_if_current(&cache_key, id).await;
        let err_text = err.to_string();
        debug!(close = %err_text, "xhttp/h3 pooled carrier closed");
        conn_life_driver.close(
            Some(&err_text),
            classify_h3_close(&err_text),
            is_expected_h3_close(&err_text),
        );
    }));

    Ok(SharedXhttpH3Connection {
        id,
        endpoint,
        connection: connection.clone(),
        datagrams,
        send_request,
        active_sessions: Arc::new(AtomicU64::new(0)),
        sessions_opened,
        idle_sweeps: AtomicU32::new(0),
        closed: AtomicBool::new(false),
        retire_at: tokio::time::Instant::now()
            + crate::shared_cache::sample_pooled_carrier_max_age(),
        _connection_guard: H3ConnectionGuard(connection),
        _driver_task: driver_task,
        _pmtu_recorder: pmtu_recorder,
        _conn_life: ConnLifeGuard::new(conn_life),
    })
}

/// Drop carriers whose connection is gone, close the ones carrying nothing,
/// and publish the census. Called from the maintenance sweep that tends both
/// pools.
pub(crate) async fn gc() {
    registry().gc().await;

    // Group by logical server and browser family: the floor of warm carriers is per server, not
    // per process — a node with twenty uplinks would otherwise keep one carrier
    // in total and dial on every uplink switch.
    let mut by_server: HashMap<
        (ConnectionKey, TlsFingerprint),
        Vec<(XhttpH3Key, Arc<SharedXhttpH3Connection>)>,
    > = HashMap::new();
    let (mut idle, mut busy) = (0usize, 0usize);
    for (key, carrier) in registry().entries().await {
        if carrier.active() == 0 {
            carrier.idle_sweeps.fetch_add(1, Ordering::Relaxed);
            idle += 1;
        } else {
            carrier.idle_sweeps.store(0, Ordering::Relaxed);
            busy += 1;
        }
        by_server.entry(key.pool()).or_default().push((key, carrier));
    }
    metrics::set_h3_pool_carriers(metrics::H3_ENDPOINT_KIND_XHTTP, idle, busy);

    for (_, carriers) in by_server {
        let census: Vec<CarrierIdleState> = carriers
            .iter()
            .map(|(key, carrier)| CarrierIdleState {
                slot: key.slot,
                active: carrier.active(),
                idle_sweeps: carrier.idle_sweeps.load(Ordering::Relaxed),
            })
            .collect();
        for slot in carriers_to_reap(&census, REAP_KEEP_WARM, REAP_AFTER_SWEEPS) {
            let Some((key, _)) = carriers.iter().find(|(key, _)| key.slot == slot) else {
                continue;
            };
            // Re-checked under the write lock: a session may have landed on
            // this carrier since the census was taken.
            if registry().remove_if(key, |carrier| carrier.active() == 0).await {
                metrics::record_h3_carrier_reaped(metrics::H3_ENDPOINT_KIND_XHTTP);
            }
        }
    }
}

#[cfg(test)]
#[path = "tests/h3_pool.rs"]
mod tests;
