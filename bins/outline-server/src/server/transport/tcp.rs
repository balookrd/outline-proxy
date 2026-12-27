use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, anyhow};
use axum::extract::ws::WebSocket;
use bytes::Bytes;
use std::time::Duration;

use tokio::sync::{Notify, mpsc};
use tracing::{debug, warn};

/// Failure modes returned by [`handle_tcp_binary_frame`]. [`run_tcp_relay`]
/// matches on this to decide whether to send the client a "try again" close
/// frame (RFC 6455 code 1013) — so the client can retry on the same or a
/// different uplink — or a plain close for terminal errors (auth, protocol).
enum FrameError {
    UpstreamConnectFailed(anyhow::Error),
    Fatal(anyhow::Error),
}

impl FrameError {
    fn into_inner(self) -> anyhow::Error {
        match self {
            Self::UpstreamConnectFailed(e) | Self::Fatal(e) => e,
        }
    }
}

impl From<anyhow::Error> for FrameError {
    fn from(e: anyhow::Error) -> Self {
        Self::Fatal(e)
    }
}

use crate::server::h3::vendored::{H3Stream, H3Transport, H3WebSocketStream};
use crate::{
    crypto::{
        AeadStreamDecryptor, AeadStreamEncryptor, CryptoError, UserKey, diagnose_stream_handshake,
    },
    metrics::{AppProtocol, Metrics, PerUserCounters, Protocol, TcpUpstreamGuard, Transport},
    outbound::OutboundIpv6,
    protocol::parse_target_addr,
};

use outline_net::{task::AbortOnDrop, time::JitteredTicker};

use super::super::connect::connect_tcp_target;
use super::super::constants::{
    WS_CTRL_CHANNEL_CAPACITY, WS_PONG_DEADLINE_MULTIPLIER, ws_keepalive_interval,
};
use super::super::dns_cache::DnsCache;
use super::super::relay::UpstreamRelayOutcome;
use super::super::salt_replay::{SaltReplayCheck, SaltReplayStore};
use outline_wire::resume::build_v1_payload;

use super::super::resumption::{
    OrphanRegistry, PARK_HARVEST_WAIT, Parked, ParkedProtocol, ParkedTcp, ResumeOutcome, SessionId,
};
use super::super::scratch::ScratchBuf;
use super::carrier_padding;
use super::resume_headers::ResumeContext;
use super::sink;
use super::tcp_linger::linger_until_delivered;
use super::upstream_source::{
    HarvestedUpstream, MeshUpstreamHalves, MeshUpstreamSetup, UpstreamSource, UpstreamWriter,
};
use super::ws_socket::{AxumWs, H3Ws, WsFrame, WsSocket};
use super::ws_writer;
use outline_wire::padding::{PaddingDecoder, PaddingScheme};
use outline_wire::padding_frames::OutboundFramer;

/// Process-wide services shared by every TCP relay session.
pub(in crate::server) struct WsTcpServerCtx {
    pub(in crate::server) metrics: Arc<Metrics>,
    pub(in crate::server) dns_cache: Arc<DnsCache>,
    pub(in crate::server) prefer_ipv4_upstream: bool,
    pub(in crate::server) outbound_ipv6: Option<Arc<OutboundIpv6>>,
    /// Cross-transport session-resumption registry. Always present;
    /// when resumption is disabled in config the registry is a no-op
    /// and adds no overhead to the TCP path.
    pub(in crate::server) orphan_registry: Arc<OrphanRegistry>,
    /// Per-session bounded mpsc capacity for the upstream-reader →
    /// WS-writer fan-in. Resolved from `tuning.ws_data_channel_capacity`
    /// so deployments can trade memory for video throughput headroom
    /// without code changes.
    pub(in crate::server) ws_data_channel_capacity: usize,
    /// Outbound SSRF filter.
    pub(in crate::server) outbound_filter: Arc<super::super::outbound_filter::OutboundFilter>,
    /// Process-wide anti-replay filter for Shadowsocks TCP handshakes. Shared
    /// across every carrier (WS / H3 / XHTTP) so a handshake captured on one is
    /// rejected when replayed on any of them.
    pub(in crate::server) salt_replay_store: Arc<SaltReplayStore>,
}

/// Per-path state for a single TCP WebSocket session.
pub(in crate::server) struct WsTcpRouteCtx {
    pub(in crate::server) users: Arc<[UserKey]>,
    pub(in crate::server) protocol: Protocol,
    pub(in crate::server) path: Arc<str>,
    pub(in crate::server) candidate_users: Arc<[Arc<str>]>,
    /// Per-route LRU consulted at handshake time to skip linear AEAD probing
    /// when the same `peer_addr` previously authenticated against a known
    /// user. Cloned from [`crate::server::state::TransportRoute`] so all
    /// connections on the path share one cache.
    pub(in crate::server) peer_user_cache: Arc<crate::server::peer_user_cache::PeerUserCache>,
    /// Carrier-padding scheme resolved for this path at handshake time
    /// ([`carrier_padding::scheme_for_path`]). Disabled (the default for
    /// unlisted paths / disabled config) keeps padding frames off the
    /// wire; enabled makes the relay frame the downlink and decode the
    /// uplink. Config-synchronised — the client on this path must match.
    pub(in crate::server) padding: PaddingScheme,
}

/// Relay-task return type used by the TCP-WS path. Carries either a
/// closed outcome (no parking possible) or the harvested reader half so
/// that [`run_tcp_relay`] can park it after the client disconnects. A
/// relayed (mesh) upstream harvests nothing — it is never parked here.
type RelayTaskOutput = Result<UpstreamRelayOutcome<HarvestedUpstream>>;

struct WsTcpRelayState {
    upstream_writer: Option<UpstreamWriter>,
    /// `AbortOnDrop` ensures the upstream→client task is cancelled on every
    /// exit path of the owning `run_tcp_relay` future — including the `?`
    /// returns that skip teardown entirely, as when a client vanishes
    /// without a closing handshake. A bare `JoinHandle` would only detach,
    /// leaving the task blocked on a read from a silent-but-open upstream
    /// while it pins that socket and its `outbound_data_tx` clone (which in
    /// turn pins the writer task) for as long as the upstream lives.
    upstream_to_client: Option<AbortOnDrop<RelayTaskOutput>>,
    /// Notify used to ask the spawned relay task to stop and return its
    /// reader half. Set in tandem with `upstream_to_client`.
    relay_cancel: Option<Arc<Notify>>,
    authenticated_user: Option<UserKey>,
    /// Effective accounting label of [`Self::authenticated_user`]: the
    /// per-source-IP alias when the peer matches a configured subnet, else the
    /// base config id (`UserKey::effective_label`). Recorded at authentication
    /// time because the park path has no `peer_addr` to recompute it from, and
    /// parking under the base id while the resume path authenticates as the
    /// alias would make every resume an owner mismatch for aliased users.
    authenticated_user_id: Option<Arc<str>>,
    user_counters: Option<Arc<PerUserCounters>>,
    upstream_guard: Option<TcpUpstreamGuard>,
    /// Human-readable target host:port for the active upstream. Only used
    /// for park-time logging and to populate `ParkedTcp::target_display`.
    upstream_target_display: Option<Arc<str>>,
    /// Mirror of [`ResumeContext::issued_session_id`] kept on the relay
    /// state so the park-on-drop branch can find it without re-threading
    /// `ResumeContext` through every helper.
    issued_session_id: Option<SessionId>,
    /// Session ID the client asked us to resume. Consumed (`take()`) at
    /// the first authenticated frame; on resume hit it points at parked
    /// state, on miss it is dropped and a fresh upstream is established.
    pending_resume_request: Option<SessionId>,
    /// Becomes true after the first successful AEAD decrypt has populated
    /// `route.peer_user_cache` for this `peer_addr`. Subsequent frames skip
    /// the cache write to avoid hammering the LRU mutex on every binary
    /// frame of an established session.
    peer_user_cache_recorded: bool,
    /// Becomes true after the first authenticated frame has run the request
    /// salt through the anti-replay filter. The salt is fixed for the whole
    /// connection, so the check runs exactly once per session.
    salt_replay_checked: bool,
    /// Whether the client advertised the Ack-Prefix Protocol capability
    /// in its upgrade request. Mirrored from
    /// [`ResumeContext::ack_prefix_requested`] so the relay loop can
    /// decide whether to emit the control frame on a resume hit without
    /// re-threading `ResumeContext` through every helper.
    ack_prefix_requested: bool,
    /// Whether the client advertised the v2 Symmetric Downlink Replay
    /// capability AND the server has v2 enabled. When true on a
    /// resume hit the relay loop emits the v2 `"ORDR"` frame
    /// immediately after the v1 `"ORSM"` frame. Implies
    /// `ack_prefix_requested == true` (gate enforced at parse time).
    symmetric_replay_requested: bool,
    /// Client-reported `X-Outline-Resume-Down-Acked` offset from the
    /// request side. Used by the resume-emit path to compute
    /// `replay_from(offset)` against the parked downlink ring. `0`
    /// when no v2 negotiation occurred or the request did not carry
    /// the header.
    client_acked_offset_request: u64,
    /// Cumulative bytes the relay has successfully written upstream over
    /// the lifetime of this session. Monotonic; survives parks (the
    /// `Arc<AtomicU64>` is moved into `ParkedTcp` and back on resume).
    /// Read by the Ack-Prefix control frame on resume hit so the client
    /// can replay only the bytes the upstream `TcpStream` has not yet
    /// acked. Counts plaintext payload bytes (post-AEAD-decrypt for
    /// SS-WS; raw VLESS payload for VLESS-WS) — same units the client
    /// tracks on its sent counter.
    upstream_bytes_acked: Arc<AtomicU64>,
    /// Per-session bounded ring buffer for the v2 Symmetric Downlink
    /// Replay protocol. Allocated lazily at upstream-handshake time
    /// when [`Self::symmetric_replay_requested`] is `true` (v2
    /// negotiated and server-side enabled). The relay loop pushes
    /// every plaintext chunk into the ring before encryption; on
    /// park the same `Arc` is moved into [`ParkedTcp::downlink_ring`]
    /// and back on resume hit. `None` means v2 is not engaged on
    /// this session and the ring is never allocated.
    downlink_ring:
        Option<Arc<parking_lot::Mutex<crate::server::resumption::downlink_ring::DownlinkRing>>>,
    /// `Some` when carrier padding is on for this path: each inbound binary
    /// frame is run through the streaming decoder (stripping pad, recovering
    /// the SS ciphertext) before it reaches the AEAD decryptor. `None` keeps
    /// the plain path. State is held across frames because padding-frame
    /// boundaries are unrelated to WS / h2 / h3 DATA boundaries.
    padding_decoder: Option<PaddingDecoder>,
    /// Per-carrier downstream-throttle monitor, `Some` only on a padded path
    /// with detection enabled. Cloned into each relay-task spawn (fed inbound
    /// bytes) and the `ChannelSink` (fed send backlog). The writer half is fed
    /// by `run_ws_writer`.
    throttle_monitor: Option<Arc<super::throughput_monitor::ThroughputMonitor>>,
    /// Cluster edge: the mesh relay this session's upstream lives behind, taken
    /// once the client authenticates (which is when the home can finally be told
    /// *who* it is resuming). `None` on a direct carrier — this node connects
    /// out itself and owns the socket.
    mesh_upstream: Option<MeshUpstreamSetup>,
}

struct WsTcpFrameOutput<'a, Msg> {
    data_tx: &'a mpsc::Sender<Msg>,
    make_binary: fn(Bytes) -> Msg,
    make_close: fn() -> Msg,
}

impl WsTcpRelayState {
    fn new(
        resume: ResumeContext,
        padding: PaddingScheme,
        throttle_monitor: Option<Arc<super::throughput_monitor::ThroughputMonitor>>,
        upstream: UpstreamSource,
    ) -> Self {
        Self {
            upstream_writer: None,
            upstream_to_client: None,
            relay_cancel: None,
            authenticated_user: None,
            authenticated_user_id: None,
            user_counters: None,
            upstream_guard: None,
            upstream_target_display: None,
            issued_session_id: resume.issued_session_id,
            pending_resume_request: resume.requested_resume,
            peer_user_cache_recorded: false,
            salt_replay_checked: false,
            ack_prefix_requested: resume.ack_prefix_requested,
            symmetric_replay_requested: resume.symmetric_replay_requested,
            client_acked_offset_request: resume.client_acked_offset,
            // Counter starts at 0 on every fresh session. On resume hit
            // the parked state's Arc replaces this one — see the resume
            // branch in `attach_resumed_state_or_dial`.
            upstream_bytes_acked: Arc::new(AtomicU64::new(0)),
            // v2 ring is allocated lazily at upstream-handshake time
            // (when v2 negotiation is confirmed and the registry has
            // capacity > 0). On resume hit it is restored from
            // `ParkedTcp::downlink_ring`.
            downlink_ring: None,
            // One decoder per connection direction, allocated only when the
            // path pads. Disabled scheme → no decoder → plain path.
            padding_decoder: padding.is_enabled().then(PaddingDecoder::new),
            throttle_monitor,
            mesh_upstream: match upstream {
                UpstreamSource::Direct => None,
                UpstreamSource::Mesh(setup) => Some(setup),
            },
        }
    }
}

struct ChannelSink<Msg: Send + 'static> {
    tx: mpsc::Sender<Msg>,
    make_binary: fn(Bytes) -> Msg,
    make_close: fn() -> Msg,
    metrics: Arc<Metrics>,
    /// Downlink carrier-padding and early-shape framer for this session.
    /// Disabled scheme + `None` shaper forwards ciphertext verbatim; enabled
    /// padding wraps each ciphertext buffer in padding frames, and an active
    /// `EarlyShaper` cuts the first downlink buffers into several messages.
    framer: OutboundFramer,
    /// Per-carrier downstream-throttle monitor; `Some` only on a padded path
    /// with detection on. Fed the send backlog (data channel past half-full).
    monitor: Option<Arc<super::throughput_monitor::ThroughputMonitor>>,
    /// Plaintext bytes per SS chunk on an h2 carrier, so each downlink message
    /// fits one h2 DATA frame of one TLS record (see
    /// [`carrier_padding::h2_plaintext_cap`]); `None` elsewhere. On a mesh edge
    /// this is the client-facing carrier, so the cap applies at the edge.
    plaintext_cap: Option<usize>,
}

/// Per-chunk SS AEAD framing on the downlink, both SS-2022 and legacy: sealed
/// length (2 + 16-byte tag) plus the payload tag (16). The first chunk's salt /
/// response header is budgeted by the relay itself.
const SS_CHUNK_OVERHEAD: usize = 2 + 16 + 16;

/// Encrypts one downlink plaintext that bypasses the relay (the v2 replay
/// frame) into the messages it goes out as, each framed for `padding`. With no
/// `cap` it is one AEAD chunk in one message, as before; with `Some(cap)` (an h2
/// carrier) it is cut into even pieces of at most `cap` bytes — less the
/// encryptor's pending salt / response header — one AEAD chunk and one message
/// each, so every message fits one h2 DATA frame of one TLS record.
fn encrypt_downlink_messages(
    encryptor: &mut AeadStreamEncryptor,
    plaintext: &[u8],
    cap: Option<usize>,
    padding: PaddingScheme,
) -> Result<Vec<Bytes>, crate::crypto::CryptoError> {
    let piece_cap =
        cap.map_or(usize::MAX, |cap| cap.saturating_sub(encryptor.pending_prefix_len()).max(1));
    let mut out = bytes::BytesMut::new();
    let mut messages = Vec::new();
    let mut offset = 0;
    for len in carrier_padding::even_piece_lens(plaintext.len(), piece_cap) {
        encryptor.encrypt_chunk(&plaintext[offset..offset + len], &mut out)?;
        offset += len;
        messages.push(carrier_padding::frame_message(
            padding,
            out.split().freeze(),
            &mut rand::rng(),
        ));
    }
    Ok(messages)
}

impl<Msg: Send + 'static> super::super::relay::UpstreamSink for ChannelSink<Msg> {
    fn plaintext_cap(&self) -> Option<usize> {
        self.plaintext_cap
    }

    async fn send_ciphertext(&mut self, ciphertext: Bytes) -> Result<()> {
        // Sample mpsc fill before push: `capacity()` returns the number
        // of free slots, so `max - capacity` is the live depth. Done
        // here rather than in the writer task because the writer holds
        // the receiver, and the sender side is the one that actually
        // back-pressures upstream reads.
        let used = self.tx.max_capacity().saturating_sub(self.tx.capacity());
        self.metrics
            .observe_ws_data_channel_fill(Transport::Tcp, AppProtocol::Shadowsocks, used);
        // Throttle detection: note a send backlog (data channel past its
        // half-full high-water mark) so a low out-rate reads as genuine
        // downstream backpressure, not just an idle client.
        if let Some(m) = self.monitor.as_ref()
            && used.saturating_mul(2) >= self.tx.max_capacity()
        {
            m.note_backlog();
        }
        let frames = self.framer.frame(ciphertext, &mut rand::rng());
        for frame in frames {
            self.tx
                .send((self.make_binary)(frame))
                .await
                .map_err(|error| anyhow!("failed to queue encrypted websocket frame: {error}"))?;
        }
        Ok(())
    }

    async fn close(&mut self) {
        let _ = self.tx.send((self.make_close)()).await;
    }
}

/// How long a closing direct upstream may sit without its send queue shrinking
/// before the request-body tail is given up on. Renewed by every acknowledged
/// byte, so it bounds a stalled target, not a slow one; same default as
/// `mesh_relay_budget`, which bounds the home's own linger.
const DIRECT_LINGER_BUDGET: Duration = Duration::from_secs(4);

/// Serves one SS-over-WS/XHTTP TCP session: authenticate the client, take an
/// upstream, and pump both directions until either end goes away.
///
/// `upstream` decides where that upstream comes from. [`UpstreamSource::Direct`]
/// is a node serving the session itself: it resumes a local park or connects out
/// to the target. [`UpstreamSource::Mesh`] is a cluster **edge** — the socket
/// lives on the home, so this node authenticates the client, attests the user
/// over the mesh and exchanges plaintext with the home instead of dialling. A
/// mesh session is never parked here (see [`try_park_on_drop`]).
pub(in crate::server::transport) async fn run_tcp_relay<T: WsSocket>(
    socket: T,
    server: &WsTcpServerCtx,
    route: &WsTcpRouteCtx,
    resume: ResumeContext,
    peer_addr: Option<SocketAddr>,
    upstream: UpstreamSource,
) -> Result<()> {
    let (mut reader, writer) = socket.split_io();
    let (outbound_data_tx, outbound_data_rx) =
        mpsc::channel::<T::Msg>(server.ws_data_channel_capacity);
    let (outbound_ctrl_tx, outbound_ctrl_rx) = mpsc::channel::<T::Msg>(WS_CTRL_CHANNEL_CAPACITY);
    // Per-carrier downstream-throttle monitor, built from the route: `Some` only
    // on a padded path with detection enabled (the notice rides a cover frame, so
    // only a padded SS carrier — our own clients — can receive it), else `None`
    // keeps the wire byte-for-byte identical.
    let throttle_monitor = carrier_padding::throttle_params_for_path(&route.path)
        .map(super::throughput_monitor::ThroughputMonitor::new);
    let writer_task = tokio::spawn(ws_writer::run_ws_writer::<T>(
        writer,
        outbound_ctrl_rx,
        outbound_data_rx,
        server.metrics.clone(),
        Transport::Tcp,
        route.protocol,
        AppProtocol::Shadowsocks,
        // Idle cover traffic on the downlink when this path opts into it.
        // Covers SS-over-WS and SS-over-XHTTP alike (both ride this writer).
        carrier_padding::cover_for_path(&route.path),
        throttle_monitor.clone(),
        None,
    ));
    // Detection tick. Bounded: aborted when this handle drops at carrier
    // teardown, so it never outlives the carrier.
    let _throttle_tick = throttle_monitor
        .clone()
        .map(|m| AbortOnDrop::new(tokio::spawn(super::throughput_monitor::run_throttle_tick(m))));

    let mut decryptor = AeadStreamDecryptor::new(route.users.clone());
    // Try last-seen user first when this peer reconnects: cache hit avoids
    // O(N) HKDF + AEAD probes at handshake. The decryptor self-heals on a
    // stale hint by falling through to the full scan.
    if let Some(addr) = peer_addr
        && let Some(hint) = route.peer_user_cache.lookup(addr)
    {
        decryptor.set_user_hint(Some(hint));
    }
    let mut plaintext_buffer = ScratchBuf::take();
    let mut state = WsTcpRelayState::new(resume, route.padding, throttle_monitor, upstream);
    let mut topology_session = None;
    let mut client_closed = false;
    // A carrier that *died* rather than closed. Held instead of returned on the
    // spot, because the teardown below is what parks the upstream — and a dirty
    // death is the only reason the client will ever come back asking to resume
    // it. Returning here would skip the park and leave the session's own resume
    // request guaranteed to miss. Mirrors `loop_result` on the SS-UDP path.
    let mut carrier_error: Option<anyhow::Error> = None;

    // Periodic WebSocket Ping sent from server to client.
    //
    // The client's WsReadTransport has a WS_READ_IDLE_TIMEOUT (currently 300 s)
    // that fires when no WS frame has been received.  On a healthy session where
    // the remote target is slow to respond (e.g. a long model-inference step),
    // that timer would fire and abort an otherwise live connection.
    //
    // Sending a Ping every WS_TCP_KEEPALIVE_PING_INTERVAL_SECS seconds keeps
    // the client's timer reset for as long as the session is alive, regardless
    // of how long the remote target takes.  The client's WsReadTransport already
    // handles incoming Pings: it queues a Pong response and loops — every Ping
    // frame also resets the idle timeout.
    let ping_interval = ws_keepalive_interval();
    let pong_deadline = ping_interval * WS_PONG_DEADLINE_MULTIPLIER;
    let mut keepalive = JitteredTicker::new(ping_interval);
    let mut last_inbound = std::time::Instant::now();

    loop {
        tokio::select! {
            biased;
            result = T::recv(&mut reader) => {
                let msg = match result {
                    Ok(Some(m)) => m,
                    Ok(None) => break,
                    Err(error) => {
                        carrier_error = Some(error);
                        break;
                    },
                };
                last_inbound = std::time::Instant::now();
                let frame = T::classify(msg);
                if matches!(frame, WsFrame::Ping(_) | WsFrame::Pong)
                    && let Some(user) = state.authenticated_user.as_ref()
                {
                    server.metrics.record_client_keepalive(
                        user.effective_label(peer_addr.map(|addr| addr.ip())),
                    );
                }
                match frame {
                    WsFrame::Binary(data) => {
                        if let Err(frame_err) = handle_tcp_binary_frame(
                            &mut state,
                            &mut decryptor,
                            &mut plaintext_buffer,
                            data,
                            server,
                            route,
                            peer_addr,
                            WsTcpFrameOutput {
                                data_tx: &outbound_data_tx,
                                make_binary: T::binary_msg,
                                make_close: T::close_msg,
                            },
                        )
                        .await
                        {
                            // Pick the appropriate WS close code.  When the upstream
                            // TCP connect failed the client has a reasonable chance of
                            // succeeding if it retries (same or different uplink), so
                            // send code 1013 "Try Again Later".  Any other error
                            // (auth failure, protocol error) is terminal — send a
                            // generic close so the client can fail fast.
                            //
                            // For Fatal failures we also drain inbound traffic to
                            // /dev/null until the handshake-equivalent timeout (or
                            // the byte cap) before closing.  Without the sink an
                            // active probe could fingerprint SS by timing the close
                            // against the AEAD-block boundary; sinking matches the
                            // VLESS path and a stalled-handshake response shape.
                            let (close_msg, sinked) = match &frame_err {
                                FrameError::UpstreamConnectFailed(_) => {
                                    (T::close_try_again_msg(), false)
                                },
                                FrameError::Fatal(_) => {
                                    sink::sink_ws::<T>(&mut reader).await;
                                    (T::close_msg(), true)
                                },
                            };
                            let _ = outbound_ctrl_tx.send(close_msg).await;
                            drop(outbound_ctrl_tx);
                            drop(outbound_data_tx);
                            let _ = writer_task.await;
                            let mut error = frame_err.into_inner();
                            if sinked {
                                error = error.context(sink::HandshakeRejectedMarker);
                            }
                            return Err(error);
                        }
                        if topology_session.is_none()
                            && server.metrics.topology.is_some()
                            && let Some(user) = state.authenticated_user.as_ref()
                        {
                            topology_session = server.metrics.track_session(
                                user.id_arc(), AppProtocol::Shadowsocks, route.protocol, Transport::Tcp,
                                None,
                            );
                        }
                    },
                    WsFrame::Close => {
                        debug!("client closed tcp websocket");
                        client_closed = true;
                        break;
                    },
                    WsFrame::Ping(payload) if !T::is_h3() => {
                        outbound_ctrl_tx
                            .send(T::pong_msg(payload))
                            .await
                            .map_err(|_| anyhow!("failed to queue websocket pong"))?;
                    },
                    WsFrame::Ping(_) | WsFrame::Pong => {},
                    WsFrame::Text => return Err(anyhow!("text websocket frames are not supported")),
                }
            },
            // Disabled on the H3 carrier (see `WsSocket::is_h3`): a server
            // Ping would risk a connection-level `H3_INTERNAL_ERROR`, and the
            // WS frames alone do not measure liveness on a QUIC connection.
            // QUIC keep-alive detects a dead peer; the writer task's periodic
            // flush delivers the reactive Pong queued by the H3 reader.
            _ = keepalive.tick(), if !T::is_h3() => {
                // Tear down silently-dead sessions: if no inbound frame has
                // been seen for `pong_deadline`, the peer is gone (mobile in
                // tunnel, NAT rebind, ISP black-hole). Without this check we
                // wait on the underlying TCP/QUIC keepalive, which can be
                // minutes — long enough to pin upstream sockets and buffers.
                if last_inbound.elapsed() > pong_deadline {
                    debug!(
                        elapsed_secs = last_inbound.elapsed().as_secs(),
                        "tcp websocket pong deadline exceeded; closing session"
                    );
                    server
                        .metrics
                        .record_pong_deadline_disconnect(Transport::Tcp, AppProtocol::Shadowsocks);
                    break;
                }
                // Don't fail the session on a Ping send error — the writer task
                // may have already exited if the WS connection closed cleanly on
                // the write side while we were reading.  The next T::recv() call
                // will then return None and we exit normally.
                let _ = outbound_ctrl_tx.send(T::ping_msg()).await;
            }
        }
    }

    // Try to park the upstream into the orphan registry before any
    // teardown. `try_park_on_drop` consumes the relevant fields of `state`
    // on success; on failure it leaves them intact for the legacy cleanup
    // below.
    let parked = try_park_on_drop(&mut state, server, route).await;

    // A direct upstream that was shut down but not parked, kept open until the
    // request body it already took has reached the target (see
    // `linger_until_delivered`). The relay task below drops the read half;
    // this write half keeps the socket itself alive meanwhile.
    let mut lingering = None;
    if !parked {
        if let Some(mut upstream) = state.upstream_writer.take() {
            upstream.shutdown().await.ok();
            lingering = upstream.into_tcp();
        }
        if client_closed {
            // Nothing left to harvest; taking the handle here (rather than
            // leaving it to the state's drop at function exit) aborts the
            // task before the `writer_task.await` below, which would
            // otherwise wait on the data channel the task still holds open.
            drop(state.upstream_to_client.take());
        } else if let Some(task) = state.upstream_to_client.take()
            && let Some(cancel) = state.relay_cancel.take()
        {
            // Ask the relay to stop before joining it: against a
            // silent-but-open upstream (idle database, SSH, long-poll) the
            // read never completes, so a bare join would hang this teardown —
            // and with it the carrier and writer tasks. Should the cancel
            // handle be missing (it is set in tandem with the task), the
            // taken handle just drops here, which aborts.
            cancel.notify_one();
            // Surface relay-task errors but ignore the resumption outcome
            // (we already decided not to park).
            let mut join_handle = task.into_inner();
            let join_res = match tokio::time::timeout(PARK_HARVEST_WAIT, &mut join_handle).await {
                Ok(res) => res,
                Err(_) => {
                    join_handle.abort();
                    let _ = join_handle.await;
                    warn!("tcp upstream relay task did not stop in time; aborted");
                    Ok(Ok(UpstreamRelayOutcome::Closed))
                },
            };
            match join_res.context("tcp upstream relay task join failed")? {
                Ok(_) => {},
                Err(error) => return Err(error),
            }
        }
    }

    drop(outbound_ctrl_tx);
    drop(outbound_data_tx);
    // A dead carrier takes the writer down with it, so its failure is a
    // consequence of `carrier_error`, not news — reporting it would bury the
    // cause under its own symptom.
    let writer_result = if client_closed || parked || carrier_error.is_some() {
        let _ = writer_task.await;
        Ok(())
    } else {
        writer_task
            .await
            .context("websocket writer task join failed")
            .and_then(|r| r)
    };
    // The carrier is fully torn down by now, and the client's side of the
    // close must not wait for a slow target either: delivering the request-body
    // tail is left to a detached task (bounded by `linger_until_delivered`),
    // which keeps the upstream accounting guard until the socket really closes.
    let upstream_guard = state.upstream_guard.take();
    match lingering {
        Some(upstream) => {
            tokio::spawn(async move {
                linger_until_delivered(upstream.as_ref(), DIRECT_LINGER_BUDGET).await;
                drop(upstream);
                if let Some(guard) = upstream_guard {
                    guard.finish();
                }
            });
        },
        None => {
            if let Some(guard) = upstream_guard {
                guard.finish();
            }
        },
    }
    writer_result?;
    match carrier_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

/// Attempts to move the still-live upstream socket into the orphan
/// registry. Returns `true` iff the upstream was parked; on `false` the
/// caller falls back to legacy shutdown.
///
/// All early-exit paths leave `state.upstream_writer` (and friends)
/// intact so the legacy cleanup branch can take over without surprise.
async fn try_park_on_drop(
    state: &mut WsTcpRelayState,
    server: &WsTcpServerCtx,
    route: &WsTcpRouteCtx,
) -> bool {
    if !server.orphan_registry.enabled() {
        return false;
    }
    // A relayed (cluster-edge) session is never parked here: the upstream socket
    // lives on the home, which parks it under the id the client already holds.
    // Parking on the edge would register a session whose upstream this node does
    // not own, and would compete with the home's own park for the same id.
    if state.upstream_writer.as_ref().is_some_and(UpstreamWriter::is_mesh) {
        return false;
    }
    let Some(session_id) = state.issued_session_id else {
        return false;
    };
    if state.upstream_writer.is_none() {
        // Authentication never completed (or upstream connect failed).
        return false;
    }
    // Harvest the spawned relay task's reader half via cancel-notify.
    let Some(cancel) = state.relay_cancel.take() else {
        return false;
    };
    let Some(task) = state.upstream_to_client.take() else {
        return false;
    };
    // Reserve the id before harvesting the reader (which awaits): a client
    // redial that races this teardown then waits for the park to land instead
    // of missing it. The guard clears the reservation on every exit below,
    // committed park or not.
    let _reservation = server.orphan_registry.reserve_park(session_id);
    cancel.notify_one();
    // `into_inner` suppresses the on-drop abort: this is the one path that
    // wants the task to run to completion so its reader half can be
    // harvested for parking. Mirrors the VLESS park (`try_park_vless_tcp`).
    let mut join_handle = task.into_inner();
    let harvested = match tokio::time::timeout(PARK_HARVEST_WAIT, &mut join_handle).await {
        Ok(res) => res,
        Err(_) => {
            join_handle.abort();
            let _ = join_handle.await;
            warn!("relay task did not stop for park in time; not parking");
            return false;
        },
    };
    let reader = match harvested {
        Ok(Ok(UpstreamRelayOutcome::Cancelled(HarvestedUpstream::Tcp(reader)))) => reader,
        // Unreachable: the mesh guard above returns before the harvest. Kept as
        // a refusal rather than a panic — nothing here can park a relayed
        // upstream, whichever way this state were reached.
        Ok(Ok(UpstreamRelayOutcome::Cancelled(HarvestedUpstream::Mesh))) => return false,
        Ok(Ok(UpstreamRelayOutcome::Closed)) => {
            // Upstream EOF'd before our cancel was observed; nothing
            // worth parking.
            return false;
        },
        Ok(Err(error)) => {
            debug!(?error, "relay task errored before park; not parking");
            return false;
        },
        Err(join_error) => {
            warn!(?join_error, "relay task panicked while harvesting reader for park");
            return false;
        },
    };
    // `into_tcp` cannot fail here: the mesh guard at the top already returned.
    let Some(writer) = state.upstream_writer.take().and_then(UpstreamWriter::into_tcp) else {
        return false;
    };
    let user = match state.authenticated_user.take() {
        Some(user) => user,
        None => {
            // Should not happen if `upstream_writer` was set, but keep
            // the cleanup honest.
            return false;
        },
    };
    let user_counters = match state.user_counters.take() {
        Some(c) => c,
        None => return false,
    };
    let upstream_guard = match state.upstream_guard.take() {
        Some(g) => g,
        None => return false,
    };
    let target_display = state.upstream_target_display.take().unwrap_or_else(|| Arc::from("?"));
    // Park under the *effective* label, the one the resume path authenticates
    // as (`UserKey::effective_label` at the first authenticated frame). Using
    // the base config id here would refuse every resume of a user with
    // `[users.aliases]` as an owner mismatch. Same invariant VLESS keeps with
    // its pre-substituted `label_arc()` and SS-UDP with
    // `session.authenticated_user_id`. The fallback is unreachable — the label
    // is recorded in the very frame that sets `upstream_writer` (checked at the
    // top) — and kept only so this late in teardown no path can bail out with
    // the harvested upstream already taken out of `state`.
    let owner = state.authenticated_user_id.take().unwrap_or_else(|| user.id_arc());
    let parked = ParkedTcp {
        upstream_writer: writer,
        upstream_reader: reader,
        target_display,
        owner: Arc::clone(&owner),
        protocol: ParkedProtocol::Ss,
        user_counters,
        upstream_guard,
        // Move the Arc — the relay will get a fresh `Arc<AtomicU64>`
        // when (and if) it next runs without a resume hit. On a resume
        // hit the existing Arc is moved back into the new
        // WsTcpRelayState so the counter stays monotonic across parks.
        upstream_bytes_acked: Arc::clone(&state.upstream_bytes_acked),
        // v2 Symmetric Downlink Replay ring: move the per-session ring
        // into the parked entry so a subsequent resume hit can replay
        // the contiguous suffix `[client_acked_offset, total_sent)`.
        // `None` means v2 was never engaged on this session.
        downlink_ring: state.downlink_ring.take(),
    };
    let ring_diag = parked.downlink_ring.as_ref().map(|ring| {
        let g = ring.lock();
        (g.oldest_offset(), g.total_sent(), g.buffered_bytes())
    });
    let (ring_oldest, ring_total, ring_buffered) = ring_diag.unwrap_or((0, 0, 0));
    debug!(
        user = %owner,
        path = %route.path,
        ring_present = ring_diag.is_some(),
        ring_oldest_offset = ring_oldest,
        ring_total_sent = ring_total,
        ring_buffered_bytes = ring_buffered,
        "parking tcp upstream into orphan registry",
    );
    server.orphan_registry.park(session_id, Parked::Tcp(parked));
    true
}

/// Tags a direct relay task's outcome with the upstream kind, so the park path
/// can tell a harvestable TCP reader from a mesh one it must never park.
fn harvest_tcp(
    outcome: Result<UpstreamRelayOutcome<tokio::net::tcp::OwnedReadHalf>>,
) -> RelayTaskOutput {
    outcome.map(|outcome| match outcome {
        UpstreamRelayOutcome::Closed => UpstreamRelayOutcome::Closed,
        UpstreamRelayOutcome::Cancelled(reader) => {
            UpstreamRelayOutcome::Cancelled(HarvestedUpstream::Tcp(reader))
        },
    })
}

/// Cluster edge: completes the v5 mesh hand-off for a session whose upstream
/// lives on the home, and wires the mesh stream in where a TCP socket would be.
///
/// Runs the second phase of the two-phase OPEN. The home acked phase 1 ("a park
/// exists under this id") before the client carrier was upgraded; only now, with
/// the client authenticated under **this node's** credentials, can the edge name
/// the user — so the USER frame goes out here, and the home answers the owner
/// check by either splicing the park onto the stream or resetting it.
///
/// The home's [`crate::server::cluster::mesh::UpstreamAckFrame`] is translated
/// straight into the Ack-Prefix v1 control frame the client already understands.
/// A fresh edge holds none of the previous carrier's uplink and could not replay
/// from that offset itself — but it does not have to: the offset belongs to the
/// *client*, which keeps the replay buffer, and the direct path hands it over
/// the same way on a local resume hit. Passing it on is what keeps the request
/// body whole across a node switch; dropping it would leave the client either
/// resending bytes the target already took or skipping bytes it never did.
#[allow(clippy::too_many_arguments)]
async fn attach_mesh_upstream<Msg>(
    state: &mut WsTcpRelayState,
    setup: MeshUpstreamSetup,
    user: UserKey,
    user_id: Arc<str>,
    decryptor: &AeadStreamDecryptor,
    server: &WsTcpServerCtx,
    route: &WsTcpRouteCtx,
    outbound: &WsTcpFrameOutput<'_, Msg>,
    target: outline_wire::TargetAddr,
    target_display: Arc<str>,
) -> Result<(), FrameError>
where
    Msg: Send + 'static,
{
    // A hand-off that fails here — the home refused the owner check, or the mesh
    // broke — is retryable, not a protocol fault: the client is authenticated,
    // so it gets a "try again" close and reconnects, and the next attempt finds
    // no park and is served locally. `Fatal` would instead run the
    // anti-fingerprinting inbound sink, which exists for unauthenticated probes.
    let attach_res = if setup.is_home_affinity() {
        let kind = crate::server::cluster::mesh::FreshSessionKind::Tcp(target);
        setup.attach_fresh(&user_id, &kind).await
    } else {
        setup.attach(&user_id).await
    };
    let MeshUpstreamHalves { writer, reader, upstream_acked } = attach_res.map_err(|error| {
        FrameError::UpstreamConnectFailed(error.context("mesh relay hand-off failed"))
    })?;
    let mut encryptor = AeadStreamEncryptor::new(&user, decryptor.response_context())
        .map_err(|e| FrameError::Fatal(anyhow!(e)))?;

    // Ack-Prefix Protocol v1, sealed under this edge's own key. Ordering is the
    // same as the direct path's: ahead of any relayed byte, on the same FIFO
    // channel, so it lands before whatever the spawned relay task produces.
    //
    // Carrier-padded like every other downlink message on this path. The relay's
    // own chunks get their framing from `ChannelSink`, which this send bypasses —
    // and on a padded path bypassing it is not "sent unwrapped" but *corrupting*:
    // padding carries no capability bit, so the client feeds every message to its
    // padding decoder, eats these 14 bytes as framing and desynchronises the AEAD
    // stream behind them. See `cluster_relayed_ss_ack_prefix_is_carrier_padded`.
    if state.ack_prefix_requested {
        let payload = build_v1_payload(upstream_acked);
        let mut out = bytes::BytesMut::new();
        encryptor
            .encrypt_chunk(&payload, &mut out)
            .map_err(|e| FrameError::Fatal(anyhow!(e)))?;
        let ciphertext =
            carrier_padding::frame_message(route.padding, out.split().freeze(), &mut rand::rng());
        let make_binary = outbound.make_binary;
        outbound.data_tx.send(make_binary(ciphertext)).await.map_err(|_| {
            FrameError::Fatal(anyhow!(
                "ack-prefix control frame send failed: WS data channel closed"
            ))
        })?;
        debug!(
            user = user.id(),
            path = %route.path,
            up_acked = upstream_acked,
            "emitted ack-prefix control frame for a relayed session",
        );
    }

    let tx = outbound.data_tx.clone();
    let make_binary = outbound.make_binary;
    let make_close = outbound.make_close;
    let relay_metrics = Arc::clone(&server.metrics);
    let sink_metrics = Arc::clone(&server.metrics);
    let relay_user_id = Arc::clone(&user_id);
    let protocol = route.protocol;
    let sink_padding = route.padding;
    let monitor_for_sink = state.throttle_monitor.clone();
    let monitor_for_relay = state.throttle_monitor.clone();
    // Registered as on the direct path, though nothing here ever parks: the
    // notify is what lets teardown stop the reader cooperatively instead of
    // aborting it mid-write to the client.
    let cancel = Arc::new(Notify::new());
    let cancel_for_task = Arc::clone(&cancel);
    state.upstream_to_client = Some(AbortOnDrop::new(tokio::spawn(async move {
        super::super::relay::relay_upstream_to_client(
            reader,
            ChannelSink {
                tx,
                make_binary,
                make_close,
                metrics: sink_metrics,
                framer: OutboundFramer::new(
                    sink_padding,
                    carrier_padding::new_server_shaper(protocol),
                    None,
                ),
                monitor: monitor_for_sink,
                plaintext_cap: carrier_padding::h2_plaintext_cap(
                    protocol,
                    sink_padding,
                    SS_CHUNK_OVERHEAD,
                ),
            },
            &mut encryptor,
            relay_metrics,
            protocol,
            AppProtocol::Shadowsocks,
            relay_user_id,
            Some(cancel_for_task),
            // No v2 ring: the ring belongs to the node that owns the park, and
            // this session's park lives on the home, which captures into its own.
            None,
            monitor_for_relay,
        )
        .await
        .map(|outcome| match outcome {
            UpstreamRelayOutcome::Closed => UpstreamRelayOutcome::Closed,
            UpstreamRelayOutcome::Cancelled(_) => {
                UpstreamRelayOutcome::Cancelled(HarvestedUpstream::Mesh)
            },
        })
    })));
    state.relay_cancel = Some(cancel);
    server.metrics.record_tcp_authenticated_session(
        Arc::clone(&user_id),
        route.protocol,
        AppProtocol::Shadowsocks,
    );
    state.user_counters = Some(server.metrics.user_counters(&user_id));
    // No `upstream_guard`: that gauge counts real upstream sockets, and this
    // node holds none — the home opened the socket and still counts it. Leaving
    // it `None` also keeps the park path refusing this session for a third,
    // independent reason.
    state.authenticated_user = Some(user);
    state.upstream_writer = Some(writer);
    state.upstream_target_display = Some(target_display);
    Ok(())
}

/// Anti-replay for the Shadowsocks handshake, run once per session as soon as
/// the request salt is known. See the comment inside for why authentication
/// alone does not cover it.
fn check_salt_replay(
    state: &mut WsTcpRelayState,
    decryptor: &AeadStreamDecryptor,
    server: &WsTcpServerCtx,
    route: &WsTcpRouteCtx,
) -> Result<(), FrameError> {
    // Anti-replay: a captured Shadowsocks handshake re-sent verbatim derives the
    // same session key and re-opens under AEAD, so authentication alone does not
    // stop it. Reject a request salt we have already seen before any upstream is
    // dialled, so the replayed request is never re-executed. Runs once per
    // session — the salt is fixed for the connection's lifetime.
    if !state.salt_replay_checked
        && let Some(salt) = decryptor.request_salt()
    {
        state.salt_replay_checked = true;
        let user_id = decryptor
            .user()
            .map(UserKey::id_arc)
            .unwrap_or_else(|| Arc::from("unknown"));
        match server.salt_replay_store.check_and_mark(&user_id, Arc::clone(salt)) {
            SaltReplayCheck::Fresh => {},
            SaltReplayCheck::Replay => {
                server
                    .metrics
                    .record_tcp_handshake_replay_dropped(user_id, route.protocol);
                warn!(path = %route.path, "rejecting replayed shadowsocks tcp handshake");
                return Err(FrameError::Fatal(anyhow!(
                    "replayed shadowsocks tcp handshake on path {}",
                    route.path,
                )));
            },
            SaltReplayCheck::StoreFull => {
                // Fail-open: allow the handshake through but surface the capacity
                // pressure the decision hides.
                let user_id = decryptor
                    .user()
                    .map(UserKey::id_arc)
                    .unwrap_or_else(|| Arc::from("unknown"));
                server
                    .metrics
                    .record_tcp_handshake_replay_store_full(user_id, route.protocol);
                warn!(
                    path = %route.path,
                    "shadowsocks tcp handshake salt not recorded: replay store at capacity"
                );
            },
        }
    }
    Ok(())
}

/// Re-attaches a parked upstream to this carrier on a resume hit: emits the
/// resume control frames, restores the session's downlink ring and counters,
/// and restarts the upstream→client relay on the parked socket.
#[allow(clippy::too_many_arguments)]
async fn resume_parked_upstream<Msg>(
    state: &mut WsTcpRelayState,
    parked: ParkedTcp,
    user: UserKey,
    user_id: &Arc<str>,
    decryptor: &AeadStreamDecryptor,
    server: &WsTcpServerCtx,
    route: &WsTcpRouteCtx,
    outbound: &WsTcpFrameOutput<'_, Msg>,
) -> Result<(), FrameError>
where
    Msg: Send + 'static,
{
    // A park minted under VLESS is served here unchanged: nothing in a
    // byte-stream park belongs to the protocol that made it, and the
    // owner check inside `take_for_resume` has already bound the id to
    // this account. See `docs/SESSION-RESUMPTION.md` § Cross-protocol
    // resume.
    if parked.protocol != ParkedProtocol::Ss {
        server
            .metrics
            .record_orphan_resume_cross_protocol(parked.protocol.label(), "ss");
    }
    debug!(
        user = user.id(),
        path = %route.path,
        target = %parked.target_display,
        parked_protocol = parked.protocol.label(),
        "tcp upstream resumed from orphan registry"
    );
    // Sealed under the key *this* stream authenticated with, not one
    // carried over from the park. The two are the same account — one
    // `[[users]]` entry, one owner label — but only this one is the key
    // the client just dialled with, so it stays right across a protocol
    // reroll and across a password rotation mid-park alike. Same call
    // the fresh-connect path below makes.
    let mut encryptor = AeadStreamEncryptor::new(&user, decryptor.response_context())
        .map_err(|e| FrameError::Fatal(anyhow!(e)))?;

    if state.ack_prefix_requested {
        send_ack_prefix_frame(
            &mut encryptor,
            parked.upstream_bytes_acked.load(Ordering::Relaxed),
            &user,
            route,
            outbound,
        )
        .await?;
    }
    if state.symmetric_replay_requested {
        send_downlink_replay_frame(
            &mut encryptor,
            parked.downlink_ring.as_ref(),
            state.client_acked_offset_request,
            &user,
            server,
            route,
            outbound,
        )
        .await?;
    }

    // Restore the parked downlink ring onto the new relay
    // state so subsequent upstream→client bytes continue
    // accumulating into the same buffer; survives any
    // future park.
    //
    // Taken back **unconditionally**, not only when this carrier
    // negotiated v2: the ring belongs to the session, not to the carrier
    // currently attached to it. Not every redial asks for replay — the
    // wire-handover redial deliberately does not — and dropping the ring
    // on such a hop loses it silently and for good, so the next carrier
    // that *does* ask is answered `no_ring` for a session that had one
    // all along.
    state.downlink_ring = parked.downlink_ring.clone().or_else(|| {
        // Parked ring was absent (mid-deployment v2 enable, or a session
        // whose first carrier never asked). Allocate a fresh empty one
        // when this carrier engages v2, so subsequent captures are
        // retained for the next resume hit.
        let cap = server.orphan_registry.downlink_buffer_bytes();
        if state.symmetric_replay_requested && cap > 0 {
            Some(Arc::new(parking_lot::Mutex::new(
                crate::server::resumption::downlink_ring::DownlinkRing::new(cap),
            )))
        } else {
            None
        }
    });
    spawn_downlink_relay(
        state,
        parked.upstream_reader,
        encryptor,
        user_id,
        server,
        route,
        outbound,
    );
    state.user_counters = Some(parked.user_counters);
    // This stream's own key, for the same reason the encryptor above
    // uses it: if this session parks again it must park under the
    // credential its current carrier authenticated with.
    state.authenticated_user = Some(user);
    state.upstream_writer = Some(UpstreamWriter::Tcp(parked.upstream_writer));
    state.upstream_guard = Some(parked.upstream_guard);
    state.upstream_target_display = Some(parked.target_display);
    // Move the parked counter back into the relay state so the
    // monotonic upstream-acked count survives this reattach.
    // Subsequent `forward_plaintext_to_writer` increments will
    // continue from the value the previous incarnation left
    // off at — exactly what the Ack-Prefix Protocol contract
    // requires of `up_acked`.
    state.upstream_bytes_acked = parked.upstream_bytes_acked;
    Ok(())
}

/// Ack-Prefix Protocol v1: when the client advertised the
/// capability we emit a 14-byte plaintext control frame here,
/// ahead of any upstream relay bytes, so the client can
/// replay only the bytes the upstream `TcpStream` has not
/// yet acked. The frame goes through the same AEAD
/// encryptor and the same carrier padding as a normal data
/// chunk — the relay's chunks are padded by `ChannelSink`,
/// which this send bypasses, and on a padded path an unpadded
/// message desynchronises the client's padding decoder rather
/// than merely arriving unwrapped. Its FIFO ordering on
/// `outbound.data_tx` guarantees it lands at the client before
/// whatever the spawned relay task produces. See
/// `docs/SESSION-RESUMPTION.md` § Ack-Prefix Protocol (v1).
async fn send_ack_prefix_frame<Msg>(
    encryptor: &mut AeadStreamEncryptor,
    up_acked: u64,
    user: &UserKey,
    route: &WsTcpRouteCtx,
    outbound: &WsTcpFrameOutput<'_, Msg>,
) -> Result<(), FrameError>
where
    Msg: Send + 'static,
{
    let payload = build_v1_payload(up_acked);
    let mut out = bytes::BytesMut::new();
    encryptor
        .encrypt_chunk(&payload, &mut out)
        .map_err(|e| FrameError::Fatal(anyhow!(e)))?;
    let ciphertext =
        carrier_padding::frame_message(route.padding, out.split().freeze(), &mut rand::rng());
    let make_binary = outbound.make_binary;
    outbound.data_tx.send(make_binary(ciphertext)).await.map_err(|_| {
        FrameError::Fatal(anyhow!("ack-prefix control frame send failed: WS data channel closed"))
    })?;
    debug!(
        user = user.id(),
        path = %route.path,
        up_acked = up_acked,
        "emitted ack-prefix control frame on resume hit",
    );
    Ok(())
}

/// v2 Symmetric Downlink Replay: emit the "ORDR" frame
/// immediately after the v1 frame when the protocol is
/// engaged. Replay payload is the contiguous suffix
/// `[client_acked_offset_request, total_sent_downlink)` from
/// the parked ring; missing-ring or eviction-rolled-past
/// surfaces as REPLAY_TRUNCATED + replay_len = 0. The frame
/// goes through the same AEAD encryptor + WS sink, in serial
/// order with the v1 frame.
/// See `docs/SESSION-RESUMPTION.md` § Symmetric Downlink Replay (v2).
async fn send_downlink_replay_frame<Msg>(
    encryptor: &mut AeadStreamEncryptor,
    ring: Option<&Arc<parking_lot::Mutex<crate::server::resumption::downlink_ring::DownlinkRing>>>,
    client_offset: u64,
    user: &UserKey,
    server: &WsTcpServerCtx,
    route: &WsTcpRouteCtx,
    outbound: &WsTcpFrameOutput<'_, Msg>,
) -> Result<(), FrameError>
where
    Msg: Send + 'static,
{
    use crate::server::resumption::downlink_ring::ReplayOutcome;
    use outline_wire::resume::downlink_replay;
    let (flags, payload, ring_diag, truncate_reason) = match ring {
        None => {
            // The session was parked from a path that did
            // not run the v2 ring (e.g. operator enabled
            // v2 mid-session or the prior carrier did not
            // capture). Honest answer is TRUNCATED.
            (downlink_replay::FLAG_REPLAY_TRUNCATED, Vec::new(), None, "no_ring")
        },
        Some(ring) => {
            let guard = ring.lock();
            let diag = (guard.oldest_offset(), guard.total_sent());
            let outcome = guard.replay_from(client_offset);
            drop(guard);
            match outcome {
                ReplayOutcome::Available(bytes) => {
                    (downlink_replay::FLAGS_NONE, bytes, Some(diag), "")
                },
                ReplayOutcome::Truncated => {
                    (downlink_replay::FLAG_REPLAY_TRUNCATED, Vec::new(), Some(diag), "evicted")
                },
                ReplayOutcome::OffsetAhead => {
                    warn!(
                        user = user.id(),
                        path = %route.path,
                        client_offset = client_offset,
                        "v2 client claims more downstream bytes than server emitted; \
                         treating as truncated"
                    );
                    (downlink_replay::FLAG_REPLAY_TRUNCATED, Vec::new(), Some(diag), "client_ahead")
                },
            }
        },
    };
    let payload_len = payload.len() as u64;
    let truncated = (flags & downlink_replay::FLAG_REPLAY_TRUNCATED) != 0;
    server.metrics.record_orphan_downlink_replay_bytes("tcp", payload_len);
    if truncated {
        server
            .metrics
            .record_orphan_downlink_replay_truncated("tcp", truncate_reason, "direct");
    }
    let mut frame = Vec::with_capacity(downlink_replay::FRAME_HEADER_LEN_V1 + payload.len());
    frame.extend_from_slice(&downlink_replay::build_v1_header(flags, payload_len));
    frame.extend_from_slice(&payload);
    // Padded for the same reason as the v1 frame above: this send
    // bypasses `ChannelSink`, and an unpadded message on a padded
    // path corrupts the stream rather than arriving unwrapped. On
    // h2 the frame is cut like the relay's reads (the client
    // accumulates AEAD chunks until the whole frame is in).
    let messages = encrypt_downlink_messages(
        encryptor,
        &frame,
        carrier_padding::h2_plaintext_cap(route.protocol, route.padding, SS_CHUNK_OVERHEAD),
        route.padding,
    )
    .map_err(|e| FrameError::Fatal(anyhow!(e)))?;
    let make_binary = outbound.make_binary;
    for ciphertext in messages {
        outbound.data_tx.send(make_binary(ciphertext)).await.map_err(|_| {
            FrameError::Fatal(anyhow!(
                "v2 downlink replay frame send failed: WS data channel closed"
            ))
        })?;
    }
    let (ring_oldest, ring_total) = ring_diag.unwrap_or((0, 0));
    debug!(
        user = user.id(),
        path = %route.path,
        client_offset = client_offset,
        replay_len = payload_len,
        truncated,
        ring_oldest_offset = ring_oldest,
        ring_total_sent = ring_total,
        "emitted v2 downlink replay frame on resume hit",
    );
    Ok(())
}

/// Starts the upstream→client relay of a session on `upstream_reader` and
/// records its cancel handle on `state`. The same for a resumed socket and a
/// freshly dialled one: only where the reader and the encryptor came from
/// differs.
fn spawn_downlink_relay<Msg>(
    state: &mut WsTcpRelayState,
    upstream_reader: tokio::net::tcp::OwnedReadHalf,
    mut encryptor: AeadStreamEncryptor,
    user_id: &Arc<str>,
    server: &WsTcpServerCtx,
    route: &WsTcpRouteCtx,
    outbound: &WsTcpFrameOutput<'_, Msg>,
) where
    Msg: Send + 'static,
{
    let ring_for_task = state.downlink_ring.clone();
    let monitor_for_sink = state.throttle_monitor.clone();
    let monitor_for_relay = state.throttle_monitor.clone();
    let tx = outbound.data_tx.clone();
    let make_binary = outbound.make_binary;
    let make_close = outbound.make_close;
    let relay_metrics = Arc::clone(&server.metrics);
    let sink_metrics = Arc::clone(&server.metrics);
    let relay_user_id = Arc::clone(user_id);
    let protocol = route.protocol;
    let sink_padding = route.padding;
    // Cancel-notify is registered unconditionally so park-on-drop
    // can harvest the reader. When resumption is disabled the
    // notify is simply never fired and the relay loop runs in its
    // legacy single-arm mode.
    let cancel = Arc::new(Notify::new());
    let cancel_for_task = Arc::clone(&cancel);
    state.upstream_to_client = Some(AbortOnDrop::new(tokio::spawn(async move {
        harvest_tcp(
            super::super::relay::relay_upstream_to_client(
                upstream_reader,
                ChannelSink {
                    tx,
                    make_binary,
                    make_close,
                    metrics: sink_metrics,
                    framer: OutboundFramer::new(
                        sink_padding,
                        carrier_padding::new_server_shaper(protocol),
                        None,
                    ),
                    monitor: monitor_for_sink,
                    plaintext_cap: carrier_padding::h2_plaintext_cap(
                        protocol,
                        sink_padding,
                        SS_CHUNK_OVERHEAD,
                    ),
                },
                &mut encryptor,
                relay_metrics,
                protocol,
                AppProtocol::Shadowsocks,
                relay_user_id,
                Some(cancel_for_task),
                ring_for_task,
                monitor_for_relay,
            )
            .await,
        )
    })));
    state.relay_cancel = Some(cancel);
}

/// Dials the target for a session that resumes nothing, and starts the
/// upstream→client relay on the fresh socket.
#[allow(clippy::too_many_arguments)]
async fn connect_fresh_upstream<Msg>(
    state: &mut WsTcpRelayState,
    target: &crate::protocol::TargetAddr,
    target_display: Arc<str>,
    user: UserKey,
    user_id: &Arc<str>,
    decryptor: &AeadStreamDecryptor,
    server: &WsTcpServerCtx,
    route: &WsTcpRouteCtx,
    outbound: &WsTcpFrameOutput<'_, Msg>,
) -> Result<(), FrameError>
where
    Msg: Send + 'static,
{
    let connect_started = std::time::Instant::now();
    let stream = match if super::diagnostic_control::is_target(target) {
        super::diagnostic_control::connect(Arc::clone(user_id), Arc::clone(&server.metrics)).await
    } else {
        connect_tcp_target(
            server.dns_cache.as_ref(),
            target,
            user.fwmark(),
            server.prefer_ipv4_upstream,
            server.outbound_ipv6.as_deref(),
            &server.outbound_filter,
        )
        .await
    } {
        Ok(stream) => {
            server.metrics.record_tcp_connect(
                Arc::clone(user_id),
                route.protocol,
                AppProtocol::Shadowsocks,
                "success",
                connect_started.elapsed().as_secs_f64(),
            );
            stream
        },
        Err(error) => {
            server.metrics.record_tcp_connect(
                Arc::clone(user_id),
                route.protocol,
                AppProtocol::Shadowsocks,
                "error",
                connect_started.elapsed().as_secs_f64(),
            );
            warn!(
                user = user.id(),
                protocol = ?route.protocol,
                path = %route.path,
                target = %target_display,
                error = %error,
                "websocket tcp upstream connect failed; sending try-again close to client"
            );
            let connect_err = anyhow::Error::msg(format!("{error:#}"))
                .context(format!("failed to connect to {target_display}"))
                .context("upstream tcp connect failed");
            return Err(FrameError::UpstreamConnectFailed(connect_err));
        },
    };
    debug!(
        user = user.id(),
        fwmark = ?user.fwmark(),
        path = %route.path,
        target = %target_display,
        "tcp upstream connected"
    );

    let (upstream_reader, writer) = stream.into_split();
    let encryptor = AeadStreamEncryptor::new(&user, decryptor.response_context())
        .map_err(|e| FrameError::Fatal(anyhow!(e)))?;
    // v2 ring allocation at fresh-dial time. The capability bit on
    // `state.symmetric_replay_requested` is already gated at parse
    // time on (a) v1 also requested and (b) registry has v2
    // capacity > 0, so a `true` flag here is safe to honour.
    if state.symmetric_replay_requested && state.downlink_ring.is_none() {
        let cap = server.orphan_registry.downlink_buffer_bytes();
        if cap > 0 {
            state.downlink_ring = Some(Arc::new(parking_lot::Mutex::new(
                crate::server::resumption::downlink_ring::DownlinkRing::new(cap),
            )));
        }
    }
    spawn_downlink_relay(state, upstream_reader, encryptor, user_id, server, route, outbound);
    server.metrics.record_tcp_authenticated_session(
        Arc::clone(user_id),
        route.protocol,
        AppProtocol::Shadowsocks,
    );
    state.upstream_guard = Some(server.metrics.open_tcp_upstream_connection(
        Arc::clone(user_id),
        route.protocol,
        AppProtocol::Shadowsocks,
    ));
    state.user_counters = Some(server.metrics.user_counters(user_id));
    state.authenticated_user = Some(user);
    state.upstream_writer = Some(UpstreamWriter::Tcp(writer));
    state.upstream_target_display = Some(target_display);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_tcp_binary_frame<Msg>(
    state: &mut WsTcpRelayState,
    decryptor: &mut AeadStreamDecryptor,
    plaintext_buffer: &mut Vec<u8>,
    data: Bytes,
    server: &WsTcpServerCtx,
    route: &WsTcpRouteCtx,
    peer_addr: Option<SocketAddr>,
    outbound: WsTcpFrameOutput<'_, Msg>,
) -> Result<(), FrameError>
where
    Msg: Send + 'static,
{
    server.metrics.record_websocket_binary_frame(
        Transport::Tcp,
        route.protocol,
        AppProtocol::Shadowsocks,
        "up",
        data.len(),
    );
    // Strip carrier padding before the AEAD layer when this path pads. The
    // decoder is fragmentation-tolerant, so a WS frame may carry any slice of
    // the padded stream; a cover frame (real_len = 0) recovers no bytes and is
    // dropped transparently here.
    match state.padding_decoder.as_mut() {
        Some(decoder) => {
            // Recover the payload straight into the decryptor's ciphertext
            // buffer: no throwaway per-frame Vec, and no second copy that
            // feeding an intermediate buffer back through feed_ciphertext costs.
            let buffer = decryptor.ciphertext_buffer_mut();
            buffer.reserve(data.len());
            decoder.push(&data, buffer);
        },
        None => decryptor.feed_ciphertext(&data),
    }
    match decryptor.drain_plaintext(plaintext_buffer) {
        Ok(()) => {},
        Err(CryptoError::UnknownUser) => {
            debug!(
                path = %route.path,
                candidates = ?route.candidate_users,
                buffered = decryptor.buffered_data().len(),
                attempts = ?diagnose_stream_handshake(route.users.as_ref(), decryptor.buffered_data()),
                "tcp authentication failed for all path candidates"
            );
            return Err(FrameError::Fatal(anyhow!(
                "no configured key matched the incoming data on tcp path {} candidates={:?}",
                route.path,
                route.candidate_users,
            )));
        },
        Err(error) => return Err(FrameError::Fatal(anyhow!(error))),
    }

    // Back-fill the per-route hint as soon as authentication succeeds, so
    // the *next* connection from this peer skips the candidate scan. The
    // flag avoids re-locking the LRU shard on every subsequent binary
    // frame of an established session.
    if !state.peer_user_cache_recorded
        && let Some(addr) = peer_addr
        && let Some(idx) = decryptor.user_index()
    {
        route.peer_user_cache.record(addr, idx);
        state.peer_user_cache_recorded = true;
    }

    check_salt_replay(state, decryptor, server, route)?;
    if decryptor.take_keepalive()
        && let Some(user) = decryptor.user()
    {
        server
            .metrics
            .record_client_keepalive(user.effective_label(peer_addr.map(|addr| addr.ip())));
    }

    if state.upstream_writer.is_none() {
        let Some((target, consumed)) =
            parse_target_addr(plaintext_buffer).map_err(|e| FrameError::Fatal(anyhow!(e)))?
        else {
            return Ok(());
        };
        let Some(user) = decryptor.user().cloned() else {
            return Ok(());
        };
        debug!(
            user = user.id(),
            cipher = user.cipher().as_str(),
            path = %route.path,
            "tcp shadowsocks user authenticated"
        );
        // Accounting label = the per-source-IP alias when the peer matches a
        // configured subnet, else the base id. Drives metrics, NAT keying,
        // and logging. Authentication and resume ownership are strictly keyed
        // on the canonical base user id (`user.id_arc()`) so that roaming
        // (e.g. Wi-Fi <-> LTE IP change) never triggers an owner mismatch.
        let user_id = user.effective_label(peer_addr.map(|a| a.ip()));
        let base_user_id = user.id_arc();
        state.authenticated_user_id = Some(Arc::clone(&base_user_id));
        let target_display: Arc<str> = Arc::from(target.to_string());

        // Cluster edge: the upstream lives on the home, which is still waiting
        // to be told *who* this session belongs to. Neither the local registry
        // nor an outbound connect is consulted — the home owns both, and the
        // target parsed above is deliberately ignored for the same reason a
        // local resume hit ignores it: the parked target is authoritative.
        if let Some(setup) = state.mesh_upstream.take() {
            let home_affinity = setup.is_home_affinity();
            match attach_mesh_upstream(
                state,
                setup,
                user.clone(),
                Arc::clone(&user_id),
                decryptor,
                server,
                route,
                &outbound,
                target.clone(),
                Arc::clone(&target_display),
            )
            .await
            {
                Ok(()) => {
                    plaintext_buffer.drain(..consumed);
                    return forward_plaintext_to_writer(state, plaintext_buffer, route.protocol)
                        .await;
                },
                Err(error) if home_affinity => {
                    debug!(
                        user = user.id(),
                        path = %route.path,
                        target = %target_display,
                        error = %format!("{:#}", error.into_inner()),
                        "home-affinity tcp mesh relay failed at attach; falling back to local outbound"
                    );
                },
                Err(error) => return Err(error),
            }
        }

        // Resume attempt: if the client offered a Session ID and the
        // registry has a parked TCP entry for this authenticated user,
        // re-attach to that upstream instead of connecting afresh. The
        // target sent in this handshake is intentionally ignored on a
        // hit — by spec the parked target is authoritative.
        if let Some(resume_id) = state.pending_resume_request.take()
            && let ResumeOutcome::Hit(Parked::Tcp(parked)) =
                server.orphan_registry.take_for_resume(resume_id, &base_user_id).await
        {
            resume_parked_upstream(
                state, parked, user, &user_id, decryptor, server, route, &outbound,
            )
            .await?;
            plaintext_buffer.drain(..consumed);
            // Subsequent payload bytes (if any) are forwarded by the
            // generic write branch below.
            return forward_plaintext_to_writer(state, plaintext_buffer, route.protocol).await;
        }
        // Fall through: either no resume requested or the registry
        // missed (unknown / owner-mismatch / disabled). The miss is
        // already counted by `take_for_resume`.

        connect_fresh_upstream(
            state,
            &target,
            target_display,
            user,
            &user_id,
            decryptor,
            server,
            route,
            &outbound,
        )
        .await?;
        plaintext_buffer.drain(..consumed);
    }

    forward_plaintext_to_writer(state, plaintext_buffer, route.protocol).await
}

/// Forwards any decrypted payload waiting in `plaintext_buffer` to the
/// active upstream writer. Returns `Ok(())` if there is nothing to write
/// or the write succeeded; otherwise wraps the error in a [`FrameError`].
async fn forward_plaintext_to_writer(
    state: &mut WsTcpRelayState,
    plaintext_buffer: &mut Vec<u8>,
    protocol: Protocol,
) -> Result<(), FrameError> {
    if let Some(writer) = &mut state.upstream_writer
        && !plaintext_buffer.is_empty()
    {
        if let Some(counters) = &state.user_counters {
            counters
                .tcp_in(AppProtocol::Shadowsocks, protocol)
                .increment(plaintext_buffer.len() as u64);
        }
        let payload_len = plaintext_buffer.len() as u64;
        // A relayed upstream that fails — most often a mesh write stalling past
        // the health budget — is a retryable condition, not a protocol fault:
        // the client is already authenticated, so it gets a "try again" close
        // and reconnects (to this node or another), while the home's park
        // TTL-expires. Routing it through `Fatal` instead would first run the
        // anti-fingerprinting inbound sink, which exists for *unauthenticated*
        // probes and would hold a wedged carrier open for its whole duration.
        let is_mesh = writer.is_mesh();
        writer
            .write_all(plaintext_buffer)
            .await
            .context("failed to write decrypted data upstream")
            .map_err(|error| {
                if is_mesh {
                    FrameError::UpstreamConnectFailed(error)
                } else {
                    FrameError::Fatal(error)
                }
            })?;
        // Bump the per-session upstream-acked counter only on successful
        // `write_all`. The kernel TCP send buffer accepts the bytes
        // here — past this point they belong to the upstream socket's
        // queue, even if the network later drops them. The Ack-Prefix
        // Protocol contract is "server forwarded N bytes to upstream",
        // and `write_all` succeeding is exactly that handoff.
        state.upstream_bytes_acked.fetch_add(payload_len, Ordering::Relaxed);
        plaintext_buffer.clear();
    }
    Ok(())
}

pub(super) async fn handle_tcp_connection(
    socket: WebSocket,
    server: Arc<WsTcpServerCtx>,
    route: WsTcpRouteCtx,
    resume: ResumeContext,
    peer_addr: Option<SocketAddr>,
    upstream: UpstreamSource,
) -> Result<()> {
    // Client-terminating carrier either way, so local throttle detection is the
    // right one — including for a relayed session, where this node still owns
    // the last mile to the client.
    run_tcp_relay::<AxumWs>(AxumWs(socket), &server, &route, resume, peer_addr, upstream).await
}

pub(in crate::server) async fn handle_tcp_h3_connection(
    socket: H3WebSocketStream<H3Stream<H3Transport>>,
    server: Arc<WsTcpServerCtx>,
    route: WsTcpRouteCtx,
    resume: ResumeContext,
    peer_addr: Option<SocketAddr>,
    upstream: UpstreamSource,
) -> Result<()> {
    run_tcp_relay::<H3Ws>(H3Ws(socket), &server, &route, resume, peer_addr, upstream).await
}

#[cfg(test)]
#[path = "tests/tcp.rs"]
mod tests;
