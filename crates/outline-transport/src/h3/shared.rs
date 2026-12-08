// Connection infrastructure for the HTTP/3 WebSocket transport.
//
// Owns the QUIC/TLS configs, per-dial endpoints, per-key connect locks,
// shared-connection cache, and all connect / gc logic.  The stream adapter
// types (`H3WsStream`, `H3ConnectionGuard`) and the message-conversion helpers
// live in the parent module (`mod.rs`) because they are the public API
// consumed by `ws_stream.rs`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use anyhow::{Context, Result, anyhow, bail};
use http::{Method, Request};
use tokio::sync::Mutex;
use tokio::time::timeout;
use url::Url;

use outline_metrics as metrics;

use crate::fingerprint_profile::TlsFingerprint;
use crate::shared_cache::{
    CarrierIdleState, ConnLife, ConnLifeGuard, ConnLifeLevel, SharedConnectionRegistry,
    carriers_to_reap, classify_by_substrings,
};
use crate::{AbortOnDrop, DnsCache, TransportStream, bind_udp_socket};

use crate::resumption::NegotiatedResume;

use outline_wire::h3_datagram::{DatagramDemux, DropReason, PathSample};

use super::vendored::{self, H3RequestStreamHandle, H3SendRequestHandle};
use super::{
    H3ConnectionGuard, H3DatagramBinding, H3WsStream, websocket_h3_target_uri, websocket_path,
};

// Upper bound for opening a new H3 WebSocket stream on top of an already
// established QUIC connection.  Without this bound, a silently-broken shared
// QUIC connection (network dropped but quinn has not yet hit its 120s idle
// timeout) makes every new SOCKS TCP session hang indefinitely on the CONNECT
// request instead of producing an error that would invalidate the shared
// connection and trigger failover through `report_runtime_failure`.  The
// handshake itself is already complete at this point; a generous budget of a
// few seconds is plenty for a healthy path and keeps the worst-case recovery
// latency bounded.
use crate::dial_timeouts::h3_open_stream_timeout;

// Upper bound for establishing a fresh HTTP/3 connection (QUIC handshake +
// HTTP/3 handshake).  Without this bound, a server black hole would let the
// QUIC handshake stall for up to `max_idle_timeout` (120s), which masks
// failover in exactly the same way as the shared-connection stalls do.
// 10 seconds matches the bound used for fresh H2 and H1 handshakes.
use crate::dial_timeouts::fresh_connect_timeout;

// ── Connection key ────────────────────────────────────────────────────────────

// The cache key is intentionally based on the *hostname* and port rather than
// the resolved IP address.  Using the IP address would create a new cache entry
// on every DNS rotation (round-robin CDN, failover, etc.), leaving the old
// QUIC connection alive in the map forever because `is_open()` stays `true`
// until the server eventually drops the idle connection.  A hostname-based key
// means the DNS answer changing keeps the old connection until it fails
// naturally, at which point a fresh connection is made to the (now re-resolved)
// new address.
//
// The key additionally carries a `slot` (0..`H3_CARRIER_MAX`) so a logical
// server is served by several *independent* shared QUIC connections rather than
// a single one. New dials are placed by `choose_slot` on the least-loaded
// carrier under a per-carrier cap, keeping at least `H3_CARRIER_MIN` carriers
// alive for isolation. Multiplexing the whole host onto one shared connection
// means any connection-level close (server-side `H3_INTERNAL_ERROR`, a
// qpack/protocol fault, an idle timeout) tears down *every* flow to that server
// at once — including long-lived SSE streams. Spreading flows across carriers
// bounds that blast radius to the flows that happen to sit on the collapsing
// carrier, and the reduced per-carrier stream concurrency also shrinks the race
// window that triggers the collapse in the first place.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct H3ConnectionKey {
    base: crate::shared_cache::ConnectionKey,
    slot: u8,
    // The browser TLS family fixes the QUIC ClientHello and transport
    // parameters of the connection, so a connection opened as one family must
    // not carry a dial pinned to another. Each family therefore owns its own
    // set of slots. `None` (no profile) is normalised to Chromium by the caller.
    tls: TlsFingerprint,
}

impl H3ConnectionKey {
    pub(super) fn with_slot(
        server_name: &str,
        server_port: u16,
        mark: crate::SocketMark,
        disable_udp_gso: bool,
        slot: u8,
        tls: TlsFingerprint,
    ) -> Self {
        Self {
            base: crate::shared_cache::ConnectionKey::new(
                server_name,
                server_port,
                mark,
                disable_udp_gso,
            ),
            slot,
            tls,
        }
    }
}

impl H3ConnectionKey {
    /// The carrier pool this key's connection belongs to: one logical server
    /// under one browser family. Slot picking and idle reaping operate per pool,
    /// so carriers of different families neither count nor evict each other.
    pub(super) fn pool(&self) -> (crate::shared_cache::ConnectionKey, TlsFingerprint) {
        (self.base.clone(), self.tls)
    }
}

// Carrier-pool policy. Flows to a logical server are spread across several
// independent shared QUIC connections ("carriers"), each a distinct `slot` in
// the cache key, so a single connection-level collapse only takes down the
// streams on one carrier instead of every flow at once.
//
//  * MIN — always keep at least this many carriers once there is traffic, so
//    even a lightly-loaded host (a handful of flows) isolates a long-lived SSE
//    stream from the bulk of the traffic. Without a floor, a low flow count
//    would pack everything back onto one carrier and re-expose the SSE.
//  * CAP — soft ceiling on live streams per carrier. Past it the picker opens
//    another carrier, bounding the absolute blast radius under heavy load and
//    keeping per-carrier stream concurrency (hence the collapse race window)
//    small.
//  * MAX — hard ceiling on carriers per host. Once every slot is populated and
//    full, streams pack beyond CAP (soft) rather than opening an unbounded
//    number of QUIC connections / keep-alive PINGs.
const H3_CARRIER_MIN: u8 = 4;
const H3_CARRIER_CAP: u64 = 32;
const H3_CARRIER_MAX: u8 = 16;

// Twenty-four sweeps at 15 s each: six minutes of carrying nothing before a
// carrier is closed. Two minutes was too eager — measured on 2026-08-23, both a
// loaded and an idle node closed and re-dialed carriers at the same rate (3-9
// reaped against 4-10 dialed per five minutes, ~70 QUIC+HTTP/3 handshakes an
// hour), meaning the pool kept discarding carriers it wanted back within
// minutes. Six minutes outlasts that gap while still releasing genuinely
// abandoned carriers, and since the move to jemalloc a carrier held a few
// minutes longer costs almost nothing.
//
// One warm carrier per server is kept, not `MIN`: the floor above spreads
// *active* streams, which is moot when there are none, while this floor only
// saves the next stream a handshake. Traffic returning lifts the pool back to
// `MIN` by itself.
const REAP_AFTER_SWEEPS: u32 = 24;
const REAP_KEEP_WARM: u8 = 1;

/// Pure carrier-selection policy, factored out of `pick_h3_carrier_slot` so it
/// can be unit-tested without a live registry.
///
/// `loads[i]` is `Some(active_streams)` for the carrier in slot `i` when it is
/// open, or `None` when that slot is empty (or holds a dead carrier the caller
/// will re-dial). The returned slot index is always `< loads.len()`.
///
/// Policy, in order:
///   1. Below the MIN carrier floor → open the first empty slot for isolation.
///   2. Otherwise pack onto the least-loaded open carrier under CAP.
///   3. If every open carrier is at CAP → open the first empty slot (grow).
///   4. If none is empty either (MAX carriers, all full) → soft-overflow onto
///      the least-loaded carrier overall.
///
/// Ties resolve to the lowest slot index, which makes selection deterministic
/// and self-balancing: successive dials fill slot 0, then 1, … up to the floor,
/// then keep the pool evenly loaded.
pub(crate) fn choose_slot(loads: &[Option<u64>], min: u8, cap: u64) -> u8 {
    let mut populated: u8 = 0;
    let mut first_empty: Option<u8> = None;
    let mut best_under_cap: Option<(u8, u64)> = None;
    let mut least_overall: Option<(u8, u64)> = None;

    for (slot, load) in loads.iter().enumerate() {
        let slot = slot as u8;
        match *load {
            Some(active) => {
                populated += 1;
                if least_overall.is_none_or(|(_, a)| active < a) {
                    least_overall = Some((slot, active));
                }
                if active < cap && best_under_cap.is_none_or(|(_, a)| active < a) {
                    best_under_cap = Some((slot, active));
                }
            },
            None if first_empty.is_none() => first_empty = Some(slot),
            None => {},
        }
    }

    if populated < min
        && let Some(empty) = first_empty
    {
        return empty;
    }
    if let Some((slot, _)) = best_under_cap {
        return slot;
    }
    if let Some(empty) = first_empty {
        return empty;
    }
    least_overall.map_or(0, |(slot, _)| slot)
}

/// Inspect every carrier slot for `(server_name, server_port, mark,
/// disable_udp_gso, tls)` and pick
/// the one a fresh dial should target, per [`choose_slot`]. Read-only: uses
/// `peek` so probing the pool never evicts a stale entry.
async fn pick_h3_carrier_slot(
    server_name: &str,
    server_port: u16,
    mark: crate::SocketMark,
    disable_udp_gso: bool,
    tls: TlsFingerprint,
) -> u8 {
    let mut loads: Vec<Option<u64>> = Vec::with_capacity(H3_CARRIER_MAX as usize);
    for slot in 0..H3_CARRIER_MAX {
        let key =
            H3ConnectionKey::with_slot(server_name, server_port, mark, disable_udp_gso, slot, tls);
        let load = match h3_registry().peek(&key).await {
            Some(conn) if conn.is_open() => Some(conn.active()),
            _ => None,
        };
        loads.push(load);
    }
    choose_slot(&loads, H3_CARRIER_MIN, H3_CARRIER_CAP)
}

// ── Shared connection ─────────────────────────────────────────────────────────

pub(super) struct SharedH3Connection {
    pub(super) id: u64,
    // Never read, but load-bearing: this connection's private UDP socket
    // (per-dial source port) lives exactly as long as the endpoint handle.
    // Dropping it with the connection is what closes the socket.
    #[allow(dead_code)]
    endpoint: TrackedEndpoint,
    connection: quinn::Connection,
    /// Routes inbound HTTP/3 datagrams to the request streams that negotiated
    /// them. `Some` only when this connection may carry client UDP as
    /// datagrams (see `connect_h3_connection`); a stream offers datagrams only
    /// on such a connection.
    datagrams: Option<Arc<DatagramDemux>>,
    // Kept alive to prevent the h3 driver from initiating graceful shutdown
    // (H3_NO_ERROR) prematurely. The h3 layer treats the last SendRequest
    // being dropped as a signal that no more requests will be made.
    send_request: Mutex<H3SendRequestHandle>,
    /// Consecutive maintenance sweeps that found this carrier empty. Reset the
    /// moment a stream lands on it.
    idle_sweeps: AtomicU32,
    /// Soft-close flag: set to `true` by `open_websocket` on timeout so no
    /// new streams are opened, but existing streams continue to work
    /// undisturbed.  Using `connection.close()` was too aggressive — it kills
    /// ALL active H3 streams on the shared connection, causing a cascade of
    /// reconnects and rapid FD growth.
    closed: AtomicBool,
    /// Soft-retirement deadline for source-port rotation: once reached,
    /// `is_open()` turns `false` so new streams dial a fresh QUIC endpoint
    /// (new ephemeral UDP source port) while existing streams keep draining on
    /// this `Arc<SharedH3Connection>` undisturbed.
    retire_at: tokio::time::Instant,
    // conn_life diagnostics: counts every WS stream opened on this connection
    // (observed at close by the driver task) to correlate session_death bursts
    // with a single underlying connection's death.
    streams_opened: Arc<AtomicU64>,
    // Live (not-yet-dropped) WS streams currently multiplexed on this carrier.
    // Unlike `streams_opened` (monotonic, diagnostic) this rises and falls with
    // real usage: `CarrierActiveGuard` increments it when a stream is handed out
    // and decrements it on drop. The slot-picker reads it to keep each carrier
    // under `H3_CARRIER_CAP`, which both bounds the reconnect blast radius and
    // caps the per-carrier stream concurrency that opens the collapse race.
    active_streams: Arc<AtomicU64>,
    _connection_guard: H3ConnectionGuard,
    _driver_task: AbortOnDrop,
    /// Path MTU cache recorder; it holds a strong connection handle, so the
    /// carrier owns it and aborts it on drop (see `pmtu_cache::spawn_recorder`).
    _pmtu_recorder: AbortOnDrop,
    // Declared last so it drops *after* `_driver_task`: the driver is aborted
    // first, then this guard writes the `conn_life` close line the aborted task
    // can no longer produce. Keeps every `connection opened` paired.
    _conn_life: ConnLifeGuard,
}

/// RAII counter for the live streams on a single carrier. Cloned off the
/// carrier's `active_streams` when a `H3WsStream` is created and dropped with
/// it, so the count always reflects the streams actually alive on that carrier.
pub(super) struct CarrierActiveGuard(Arc<AtomicU64>);

impl CarrierActiveGuard {
    fn new(active_streams: Arc<AtomicU64>) -> Self {
        active_streams.fetch_add(1, Ordering::Relaxed);
        Self(active_streams)
    }
}

impl Drop for CarrierActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl SharedH3Connection {
    pub(super) fn is_open(&self) -> bool {
        self.is_open_at(tokio::time::Instant::now())
    }

    pub(super) fn is_open_at(&self, now: tokio::time::Instant) -> bool {
        !self.closed.load(Ordering::Relaxed)
            && self.connection.close_reason().is_none()
            && now < self.retire_at
    }

    /// Number of live WS streams currently multiplexed on this carrier.
    pub(super) fn active(&self) -> u64 {
        self.active_streams.load(Ordering::Relaxed)
    }

    /// A `Weak` observer onto this connection's loss counters (see
    /// `crate::CarrierLossCounters`). Cheap — downgrading an `Arc` only
    /// touches the reference count — and, unlike a `quinn::Connection` clone,
    /// adds no strong reference: once every real consumer of this shared
    /// connection drops it, `SharedH3Connection` (and the `quinn::Connection`
    /// inside it) is freed and this probe starts reporting itself dead
    /// instead of pinning the carrier open.
    pub(crate) fn loss_probe(self: &Arc<Self>) -> crate::CarrierLossProbe {
        // `Arc::downgrade` is generic in `T`; handing it `self` (`&Arc<Self>`,
        // concrete) directly would infer `T = dyn CarrierLossCounters` from
        // the target type below and then fail to unify with the concrete
        // input. Unsizing to `Arc<dyn CarrierLossCounters>` first (a plain
        // coercion, not a generic call) sidesteps that; downgrading the
        // already-unsized `Arc` needs no further annotation.
        let dyn_self: Arc<dyn crate::CarrierLossCounters> = self.clone();
        let counters = Arc::downgrade(&dyn_self);
        crate::CarrierLossProbe::Quic {
            counters,
            identity: self.connection.stable_id() as u64,
        }
    }

    pub(super) async fn open_websocket(
        self: &Arc<Self>,
        server_name: &str,
        server_port: u16,
        path: &str,
        resume: &crate::dial_plan::DialResumeOptions,
        profile: Option<&'static crate::fingerprint_profile::Profile>,
    ) -> Result<(H3WsStream, NegotiatedResume, Option<H3DatagramBinding>)> {
        match self
            .open_websocket_inner(server_name, server_port, path, resume, profile)
            .await
        {
            Ok(ws) => Ok(ws),
            Err(error) => {
                // Any failure opening a new CONNECT stream on an already-cached
                // shared QUIC connection is a strong signal the connection is
                // sick (send timeout, response timeout, non-2xx status, etc.).
                // Soft-close so concurrent callers racing to open another
                // stream skip this entry in `is_open()` and fall through to
                // the cache-invalidation path.
                self.closed.store(true, Ordering::Relaxed);
                Err(error)
            },
        }
    }

    async fn open_websocket_inner(
        self: &Arc<Self>,
        server_name: &str,
        server_port: u16,
        path: &str,
        resume: &crate::dial_plan::DialResumeOptions,
        profile: Option<&'static crate::fingerprint_profile::Profile>,
    ) -> Result<(H3WsStream, NegotiatedResume, Option<H3DatagramBinding>)> {
        if !self.is_open() {
            bail!("shared h3 connection is already closed");
        }

        let target_uri = websocket_h3_target_uri(server_name, server_port, path)?;
        let origin = crate::request_headers::web_origin_of_uri(&target_uri)
            .context("HTTP/3 websocket CONNECT target has no authority")?;
        let mut request: Request<()> = Request::builder()
            .method(Method::CONNECT)
            .uri(target_uri)
            .extension(vendored::websocket_protocol())
            .body(())
            .expect("request builder never fails");
        // The h2 table (h3 header order was not measured; Chromium and Gecko
        // build both lists with the same code), then `X-Outline-Resume*`.
        crate::request_headers::browser_headers(
            profile,
            crate::request_headers::RequestKind::WebSocket,
            crate::request_headers::HttpVersion::H3,
            &origin,
            &crate::request_headers::CarrierSlots::default(),
            request.headers_mut(),
        );
        crate::resumption::apply_resume_request_headers(resume, request.headers_mut());
        // The datagram offer goes out only where datagrams can flow: the caller
        // asked for it AND this connection has a demultiplexer. Narrowing the
        // options here (not in the shared header writer) keeps the h1 / h2
        // carriers, including this dial's own fallbacks, byte-for-byte as before;
        // the narrowed copy also gates the echo parse below.
        let resume = &crate::dial_plan::DialResumeOptions {
            udp_datagram_requested: resume.udp_datagram_requested && self.datagrams.is_some(),
            ..*resume
        };
        crate::resumption::apply_udp_datagram_request_header(resume, request.headers_mut());

        // A connection that has already carried a stream is a pooled one, and
        // its peer may have gone quiet without QUIC noticing yet: a few round
        // trips are enough to tell, after which `open_websocket` soft-closes it
        // and the caller redials (see `reused_h3_open_budget`). A fresh
        // connection keeps the full stream-open bound.
        let open_budget = if self.streams_opened.load(Ordering::Relaxed) > 0 {
            crate::dial_timeouts::reused_h3_open_budget(self.connection.rtt())
        } else {
            h3_open_stream_timeout()
        };
        let mut send_request = {
            let guard = self.send_request.lock().await;
            guard.clone()
        };
        let mut stream: H3RequestStreamHandle = timeout(open_budget, async {
            send_request
                .send_request(request)
                .await
                .context("failed to send HTTP/3 websocket CONNECT request")
        })
        .await
        .map_err(|_| {
            anyhow!(
                "HTTP/3 websocket CONNECT request timed out after {open_budget:?} on shared connection"
            )
        })??;

        // Registered before the response is read: the server may send its first
        // datagram right after accepting, and one arriving before the stream is
        // registered would be dropped as unknown. Dropped again below unless
        // the server accepts.
        let quarter_stream_id = vendored::request_quarter_stream_id(&stream);
        let registration = self
            .datagrams
            .as_ref()
            .filter(|_| resume.udp_datagram_requested)
            .map(|demux| demux.register(quarter_stream_id));

        let response = timeout(open_budget, stream.recv_response())
            .await
            .map_err(|_| {
                anyhow!(
                    "HTTP/3 websocket CONNECT response timed out after {open_budget:?} on shared connection"
                )
            })?
            .context("failed to receive HTTP/3 websocket response")?;
        if !response.status().is_success() {
            bail!("HTTP/3 websocket CONNECT failed with status {}", response.status());
        }
        // The request offers `permessage-deflate` like a browser; this client
        // does not implement it (see `crate::request_headers`).
        if response
            .headers()
            .contains_key(http::header::SEC_WEBSOCKET_EXTENSIONS)
        {
            bail!("server negotiated a websocket extension this client does not implement");
        }
        let negotiated = crate::resumption::parse_resume_response_echo(resume, response.headers());
        if resume.udp_datagram_requested {
            let state = if negotiated.udp_datagram_accepted {
                "negotiated"
            } else {
                "declined"
            };
            metrics::record_udp_h3_datagram_session("ws_h3", state);
        }
        let datagram =
            registration
                .filter(|_| negotiated.udp_datagram_accepted)
                .map(|registration| H3DatagramBinding {
                    connection: self.connection.clone(),
                    quarter_stream_id,
                    registration,
                });

        self.streams_opened.fetch_add(1, Ordering::Relaxed);
        Ok((
            H3WsStream {
                inner: vendored::client_ws_stream(stream, 90_000),
                _active: CarrierActiveGuard::new(Arc::clone(&self.active_streams)),
                _shared_connection: Arc::clone(self),
            },
            negotiated,
            datagram,
        ))
    }
}

impl crate::SharedConnectionHealth for SharedH3Connection {
    fn is_open(&self) -> bool {
        self.is_open()
    }

    fn conn_id(&self) -> u64 {
        self.id
    }

    fn mode(&self) -> &'static str {
        "h3"
    }

    // No override of `loss_probe` here (default: `None`): the trait's `&self`
    // receiver can't produce the `Weak` that `SharedH3Connection::loss_probe`
    // needs (it requires `self: &Arc<Self>` to downgrade). Nothing calls this
    // impl through a `dyn SharedConnectionHealth` for H3 today — `H3WsStream`
    // holds a concrete `Arc<SharedH3Connection>` and calls the inherent
    // `loss_probe` above directly; only H2 stores its shared connection
    // behind `Arc<dyn SharedConnectionHealth>`. This impl exists solely to
    // satisfy the `is_open`/`conn_id`/`mode` bound `WsDialer::Conn` requires.
}

/// Loss counters read directly off this connection's `PathStats` and close
/// state — the same fields `is_open`/`loss_probe` above already read. Exists
/// so a probe can observe them through a `Weak<dyn CarrierLossCounters>`
/// (see that trait) instead of holding a `quinn::Connection` clone of its
/// own.
impl crate::CarrierLossCounters for SharedH3Connection {
    fn loss_counters(&self) -> Option<crate::CarrierLossSample> {
        let path = self.connection.stats().path;
        Some(crate::CarrierLossSample {
            sent: path.sent_packets,
            lost: path.lost_packets,
            data_progress: path.sent_packets,
            alive: self.connection.close_reason().is_none(),
            // quinn keeps its own smoothed RTT for the path; a connection that
            // has not completed a round trip yet reports zero, which is an
            // absent reading rather than an instant path.
            rtt: (!path.rtt.is_zero()).then_some(path.rtt),
        })
    }
}

impl crate::shared_cache::CachedEntry for SharedH3Connection {
    fn conn_id(&self) -> u64 {
        self.id
    }

    fn is_open(&self) -> bool {
        self.is_open()
    }
}

// The H3 QUIC/TLS client config lives in `crate::quic` (`h3_quic_client_config`),
// shared with the XHTTP-over-H3 carrier and keyed by dial fingerprint so the H3
// ClientHello mimics the same browser family as the WS / XHTTP carriers, with
// the same per-process keep-alive jitter (8–12 s). Idle is a fixed 30 s taken
// from the browser profile (no jitter); it tears a silently-dropped QUIC path
// off consumer-router conntrack, while QUIC PING (8–12 s) keeps NAT mappings fresh.

// ── Dial endpoints ────────────────────────────────────────────────────────────

/// Endpoint for one H3 dial, shared by the WS-over-H3 carrier and the
/// XHTTP-over-H3 one.
///
/// Every fresh dial binds its own UDP socket, so every new QUIC connection
/// leaves from a fresh local port. A NAT device on the path keeps a UDP
/// translation alive as long as packets keep flowing through it; with a
/// process-wide shared socket a translation stuck on a dead destination
/// (e.g. a re-pointed port-forward) pinned every future dial to that dead
/// path — the constant dial retries themselves kept refreshing the stale
/// entry, so only a process restart changed the source port. A per-dial
/// port makes each retry negotiate a fresh translation instead.
///
/// The endpoint stays alive for exactly the lifetime of its connection:
/// [`SharedH3Connection`] holds it, and the XHTTP driver task moves it in.
/// Socket count therefore tracks the number of live H3 connections, which
/// the carrier pool already bounds.
///
/// `disable_udp_gso` wraps the socket in [`super::no_gso::NoGsoUdpSocket`] so
/// quinn never issues a segmented (`UDP_SEGMENT`) send on it — see that module
/// for the egress devices that need it.
#[derive(Debug)]
struct RxCountingUdpSocket {
    inner: Arc<dyn quinn::AsyncUdpSocket>,
    rx_datagrams: Arc<std::sync::atomic::AtomicU64>,
}

impl quinn::AsyncUdpSocket for RxCountingUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut std::task::Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let poll = self.inner.poll_recv(cx, bufs, meta);
        if let std::task::Poll::Ready(Ok(n)) = poll
            && n > 0
        {
            self.rx_datagrams
                .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        }
        poll
    }

    fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

pub(crate) fn client_endpoint(
    bind_addr: std::net::SocketAddr,
    mark: crate::SocketMark,
    disable_udp_gso: bool,
    kind: &'static str,
) -> Result<TrackedEndpoint> {
    let socket = bind_udp_socket(bind_addr, mark)?;
    let runtime: Arc<dyn quinn::Runtime> = Arc::new(quinn::TokioRuntime);
    let mut udp: Arc<dyn quinn::AsyncUdpSocket> = runtime
        .wrap_udp_socket(socket)
        .with_context(|| format!("failed to wrap QUIC client socket on {bind_addr}"))?;
    if disable_udp_gso {
        udp = Arc::new(super::no_gso::NoGsoUdpSocket::new(udp));
    }
    let rx_datagrams = Arc::new(std::sync::atomic::AtomicU64::new(0));
    udp = Arc::new(RxCountingUdpSocket {
        inner: udp,
        rx_datagrams: Arc::clone(&rx_datagrams),
    });
    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        crate::quic::h3_endpoint_config(),
        None,
        udp,
        runtime,
    )
    .with_context(|| format!("failed to bind QUIC client endpoint on {bind_addr}"))?;
    Ok(TrackedEndpoint::new(endpoint, kind, rx_datagrams))
}

/// A [`quinn::Endpoint`] counted while it lives.
///
/// An endpoint is far from free: besides the UDP socket it allocates a receive
/// buffer of `max_udp_payload_size * gro_segments * BATCH_SIZE` — 2.87 MiB on
/// Linux once GRO is available. With one endpoint per dial, the endpoint count
/// sizes this process's memory more than the flow count does, and nothing
/// reported it. The gauge splits by dialer because the two paths have very
/// different lifetimes: pooled `ws_h3` carriers outlive their traffic, whereas
/// an `xhttp_h3` endpoint dies with its session.
///
/// Dereferences to the endpoint, so callers dial through it as before.
pub(crate) struct TrackedEndpoint {
    endpoint: quinn::Endpoint,
    kind: &'static str,
    rx_datagrams: Arc<std::sync::atomic::AtomicU64>,
}

impl TrackedEndpoint {
    fn new(
        endpoint: quinn::Endpoint,
        kind: &'static str,
        rx_datagrams: Arc<std::sync::atomic::AtomicU64>,
    ) -> Self {
        metrics::record_h3_endpoint_opened(kind);
        Self { endpoint, kind, rx_datagrams }
    }

    pub(crate) fn rx_datagrams_counter(&self) -> Arc<std::sync::atomic::AtomicU64> {
        Arc::clone(&self.rx_datagrams)
    }
}

impl std::ops::Deref for TrackedEndpoint {
    type Target = quinn::Endpoint;

    fn deref(&self) -> &quinn::Endpoint {
        &self.endpoint
    }
}

impl Drop for TrackedEndpoint {
    fn drop(&mut self) {
        metrics::record_h3_endpoint_closed(self.kind);
    }
}

// ── Shared-connection cache ───────────────────────────────────────────────────

// Global registry holding the shared-connection map, the per-key reconnect
// locks, and the connection-id counter. Mirrors the flow-table pattern in
// `tun_tcp` / `tun_udp`: hot-path lookups take only a brief read-lock on the
// inner map. The registry abstraction lives in `shared_cache` and is shared
// with H2.
static H3_REGISTRY: OnceLock<SharedConnectionRegistry<H3ConnectionKey, SharedH3Connection>> =
    OnceLock::new();

fn h3_registry() -> &'static SharedConnectionRegistry<H3ConnectionKey, SharedH3Connection> {
    H3_REGISTRY.get_or_init(SharedConnectionRegistry::new)
}

// ── H3Dialer ──────────────────────────────────────────────────────────────────

struct H3Dialer {
    /// Resume negotiation the caller wants on this open. Captured at
    /// dialer construction so the trait `open_on` method can stay
    /// signature-stable while threading the request through.
    resume: crate::dial_plan::DialResumeOptions,
    /// Browser identity to mix into the CONNECT request headers, or
    /// `None` when fingerprint diversification is disabled. Threaded
    /// alongside `resume` for the same reason — the trait signature
    /// stays unchanged.
    profile: Option<&'static crate::fingerprint_profile::Profile>,
    /// Carrier slot (0..`H3_CARRIER_MAX`) this dial targets so its flows land on
    /// one of the independent shared QUIC connections rather than all sharing a
    /// single carrier. Chosen once per `connect_websocket_h3` call by
    /// `pick_h3_carrier_slot` and folded into every key this dialer makes.
    slot: u8,
    /// Browser TLS family of this dial (no profile = Chromium), read once inside
    /// the dial scope and folded into every key this dialer makes.
    tls: TlsFingerprint,
}

impl crate::shared_dial::WsDialer for H3Dialer {
    type Key = H3ConnectionKey;
    type Conn = SharedH3Connection;

    fn registry(&self) -> &'static SharedConnectionRegistry<H3ConnectionKey, SharedH3Connection> {
        h3_registry()
    }

    fn metric_label(&self) -> &'static str {
        "h3"
    }

    fn multi_address_failover_enabled(&self) -> bool {
        true
    }

    fn make_key(
        &self,
        server_name: &str,
        server_port: u16,
        network: crate::dial_plan::DialNetworkOptions,
    ) -> H3ConnectionKey {
        H3ConnectionKey::with_slot(
            server_name,
            server_port,
            network.socket_mark(),
            network.disable_udp_gso,
            self.slot,
            self.tls,
        )
    }

    async fn establish(
        &self,
        addr: SocketAddr,
        server_name: &str,
        network: crate::dial_plan::DialNetworkOptions,
        cache_key: Option<H3ConnectionKey>,
    ) -> Result<Arc<SharedH3Connection>> {
        Ok(Arc::new(
            connect_h3_connection(
                addr,
                server_name,
                network.socket_mark(),
                network.disable_udp_gso,
                cache_key,
            )
            .await?,
        ))
    }

    async fn open_on(
        &self,
        conn: &Arc<SharedH3Connection>,
        server_name: &str,
        server_port: u16,
        path: &str,
    ) -> Result<TransportStream> {
        let (ws, negotiated, datagram) = conn
            .open_websocket(server_name, server_port, path, &self.resume, self.profile)
            .await?;
        Ok(TransportStream::H3 {
            inner: ws,
            issued_session_id: negotiated.issued_session_id,
            downgraded_from: None,
            ack_prefix_advertised_by_server: negotiated.ack_prefix_advertised_by_server,
            symmetric_replay_advertised_by_server: negotiated.symmetric_replay_advertised_by_server,
            datagram,
        })
    }
}

// ── Connect ───────────────────────────────────────────────────────────────────

pub(crate) async fn connect_websocket_h3(
    cache: &DnsCache,
    url: &Url,
    network: crate::dial_plan::DialNetworkOptions,
    source: &'static str,
    resume: crate::dial_plan::DialResumeOptions,
) -> Result<TransportStream> {
    if url.scheme() != "wss" {
        bail!("h3 websocket transport currently requires wss:// URLs");
    }

    let host = url.host_str().ok_or_else(|| anyhow!("URL is missing host: {url}"))?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| anyhow!("URL is missing port"))?;
    let path = websocket_path(url);
    let profile = crate::fingerprint_profile::select(url);
    let tls = crate::fingerprint_profile::dial_tls_family();
    let slot =
        pick_h3_carrier_slot(host, port, network.socket_mark(), network.disable_udp_gso, tls).await;
    let dialer = H3Dialer { resume, profile, slot, tls };

    if crate::shared_cache::should_reuse_connection(source) {
        // DNS resolution is deferred to the slow path inside connect_ws_reused
        // so the cache key stays hostname-based and is not affected by DNS rotation.
        crate::shared_dial::connect_ws_reused(&dialer, cache, host, port, &path, network, source)
            .await
    } else {
        // Probes never share connections; resolve DNS upfront and try each address.
        crate::shared_dial::connect_ws_probe(&dialer, cache, host, port, &path, network, source)
            .await
    }
}

async fn connect_h3_connection(
    server_addr: SocketAddr,
    server_name: &str,
    mark: crate::SocketMark,
    disable_udp_gso: bool,
    cache_key: Option<H3ConnectionKey>,
) -> Result<SharedH3Connection> {
    let pmtu_key = crate::quic::pmtu_cache::PmtuKey::for_dial(server_name, server_addr, mark);
    let first_probe = crate::quic::pmtu_cache::first_probe_for(&pmtu_key);

    // Read inside the dial scope, like the client config of each attempt: the
    // dial's browser profile decides whether this connection can receive
    // datagrams.
    let offers_datagrams = crate::quic::h3_dial_offers_udp_datagrams();
    let (endpoint, connection_handle, mut driver, send_request) =
        timeout(fresh_connect_timeout(), async {
            // Each attempt binds a fresh per-dial endpoint — see
            // [`client_endpoint`] for why the source port must change between
            // dials, and `quic::dial_race` for why a silent one is raced.
            let (endpoint, connection) = crate::quic::dial_race::connect_hedged(
                metrics::H3_ENDPOINT_KIND_WS,
                "QUIC",
                server_addr,
                server_name,
                mark,
                disable_udp_gso,
                first_probe,
                cache_key.is_some(),
            )
            .await?;
            crate::quic::raise_h3_receive_window(&connection);
            let connection_handle = connection.clone();
            let (driver, send_request) = vendored::h3_client_builder(offers_datagrams)
                .build(h3_quinn::Connection::new(connection))
                .await
                .context("HTTP/3 handshake failed")?;
            Ok::<_, anyhow::Error>((endpoint, connection_handle, driver, send_request))
        })
        .await
        .map_err(|_| {
            anyhow!(
                "HTTP/3 fresh connect timed out after {}s to {server_addr}",
                fresh_connect_timeout().as_secs()
            )
        })??;

    // One demultiplexer per connection, and only where datagrams can flow both
    // ways: we receive them (`offers_datagrams`) and the peer announced a
    // datagram frame size (`max_datagram_size`).
    let datagrams =
        (offers_datagrams && connection_handle.max_datagram_size().is_some()).then(|| {
            DatagramDemux::spawn_watched(
                connection_handle.clone(),
                Arc::new(record_datagram_drop),
                Arc::new(|s: PathSample| {
                    metrics::record_quic_path_sample(
                        "ws_h3",
                        s.current_mtu,
                        s.black_holes,
                        s.lost_probes,
                    )
                }),
            )
        });
    let pmtu_recorder =
        crate::quic::pmtu_cache::spawn_recorder(connection_handle.clone(), pmtu_key, first_probe);

    let id = h3_registry().next_id();
    // Counted only for pooled dials: a probe has no cache key, never enters the
    // registry, and would drown the pool's own turnover in this counter.
    if cache_key.is_some() {
        metrics::record_h3_carrier_dialed(metrics::H3_ENDPOINT_KIND_WS);
    }
    let streams_opened = Arc::new(AtomicU64::new(0));
    // A dial with no cache key is a probe: one-shot, never shared, and by far
    // the most frequent kind — it keeps its lifecycle pair at debug.
    let conn_life = ConnLife::open(
        id,
        server_addr.to_string(),
        "h3",
        ConnLifeLevel::for_cached(cache_key.is_some()),
        Arc::clone(&streams_opened),
    );
    let conn_life_driver = Arc::clone(&conn_life);
    let driver_task = AbortOnDrop::new(tokio::spawn(async move {
        let err = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        if let Some(cache_key) = cache_key {
            h3_registry().invalidate_if_current(&cache_key, id).await;
        }
        let err_text = err.to_string();
        let class = classify_h3_close(&err_text);
        let expected = is_expected_h3_close(&err_text);
        conn_life_driver.close(Some(&err_text), class, expected);
    }));

    Ok(SharedH3Connection {
        id,
        endpoint,
        connection: connection_handle.clone(),
        datagrams,
        send_request: Mutex::new(send_request),
        idle_sweeps: AtomicU32::new(0),
        closed: AtomicBool::new(false),
        retire_at: tokio::time::Instant::now()
            + crate::shared_cache::sample_pooled_carrier_max_age(),
        streams_opened,
        active_streams: Arc::new(AtomicU64::new(0)),
        _connection_guard: H3ConnectionGuard(connection_handle),
        _driver_task: driver_task,
        _pmtu_recorder: pmtu_recorder,
        _conn_life: ConnLifeGuard::new(conn_life),
    })
}

/// `on_drop` of every client datagram demux (ws_h3 and xhttp_h3 carriers).
pub(crate) fn record_datagram_drop(reason: DropReason) {
    metrics::record_udp_h3_datagram_dropped(match reason {
        DropReason::UnknownStream => "unknown_stream",
        DropReason::ClosedStream => "closed_stream",
        DropReason::Malformed => "malformed",
        DropReason::QueueFull => "queue_full",
        DropReason::QueueStalled => "queue_stalled",
    });
}

pub(crate) fn classify_h3_close(err: &str) -> &'static str {
    // H3 close strings are produced by h3/quinn and retain mixed case; match
    // as-is rather than normalizing so categories remain precise (e.g.
    // `Timeout` is quinn's idle-timeout enum variant).
    classify_by_substrings(
        err,
        &[
            (&["H3_NO_ERROR"], "h3_no_error"),
            (&["H3_INTERNAL_ERROR"], "h3_internal"),
            (&["H3_REQUEST_REJECTED"], "h3_rejected"),
            (&["H3_CONNECT_ERROR"], "h3_connect_error"),
            (&["ApplicationClose"], "app_close"),
            (&["Timeout", "timed out"], "timeout"),
            (&["closed by client", "Connection closed by client"], "local_close"),
            (&["reset", "Reset"], "rst"),
            (&["tls", "TLS", "certificate"], "tls"),
        ],
        "other",
    )
}

// ── Cache helpers ─────────────────────────────────────────────────────────────

/// Remove all cache entries whose shared connection is no longer open.
/// Called periodically from the warm-standby maintenance loop so dead entries
/// do not linger indefinitely when no new request re-checks their key (e.g.
/// after DNS rotation changes the resolved address for a server name).
pub(crate) async fn gc_shared_h3_connections() {
    h3_registry().gc().await;

    // Census after the sweep, so dead entries are already gone, and group by
    // logical server: the warm floor is per server, not per process.
    // The pool is per (server, family): carriers of different families never
    // share slots, so neither count nor evict each other.
    let mut by_server: HashMap<
        (crate::shared_cache::ConnectionKey, TlsFingerprint),
        Vec<(H3ConnectionKey, Arc<SharedH3Connection>)>,
    > = HashMap::new();
    let (mut idle, mut busy) = (0usize, 0usize);
    for (key, conn) in h3_registry().entries().await {
        if conn.active() == 0 {
            conn.idle_sweeps.fetch_add(1, Ordering::Relaxed);
            idle += 1;
        } else {
            conn.idle_sweeps.store(0, Ordering::Relaxed);
            busy += 1;
        }
        by_server.entry(key.pool()).or_default().push((key, conn));
    }
    metrics::set_h3_pool_carriers(metrics::H3_ENDPOINT_KIND_WS, idle, busy);

    // Nothing else ever closes these. Keep-alive PINGs (8–12 s) outrun QUIC's
    // idle timeout (30 s, from the browser profile), so a carrier opened during a burst holds its UDP
    // socket and 2.87 MiB receive buffer until the process exits — measured on
    // two lightly-loaded nodes as 24 live endpoints against 3 carrier flows.
    for (_, carriers) in by_server {
        let census: Vec<CarrierIdleState> = carriers
            .iter()
            .map(|(key, conn)| CarrierIdleState {
                slot: key.slot,
                active: conn.active(),
                idle_sweeps: conn.idle_sweeps.load(Ordering::Relaxed),
            })
            .collect();
        for slot in carriers_to_reap(&census, REAP_KEEP_WARM, REAP_AFTER_SWEEPS) {
            let Some((key, _)) = carriers.iter().find(|(key, _)| key.slot == slot) else {
                continue;
            };
            // Re-checked under the write lock: a stream may have landed here
            // since the census was taken.
            if h3_registry().remove_if(key, |conn| conn.active() == 0).await {
                metrics::record_h3_carrier_reaped(metrics::H3_ENDPOINT_KIND_WS);
            }
        }
    }
}

pub(crate) fn is_expected_h3_close(err: &str) -> bool {
    err.contains("H3_NO_ERROR")
        || err.contains("Connection closed by client")
        || err.contains("connection closed by client")
        // H3 application-level closes from the server (e.g. H3_INTERNAL_ERROR
        // when the backend crashes under load). These are already reported as
        // runtime uplink failures via closed_cleanly=false in the flow reader;
        // logging them as ERROR here would just add noise.
        || err.contains("H3_INTERNAL_ERROR")
        || err.contains("H3_REQUEST_REJECTED")
        || err.contains("H3_CONNECT_ERROR")
        || err.contains("ApplicationClose")
        // QUIC idle timeout: Quinn surfaces this as the plain string "Timeout".
        // The session side already records a runtime failure; the driver task
        // logging it again at ERROR is redundant noise.
        || err.contains("Timeout")
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
#[path = "tests/shared.rs"]
mod tests;
