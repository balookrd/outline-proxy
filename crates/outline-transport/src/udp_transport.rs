use crate::TransportOperation;
use anyhow::{Context, Result, bail};
use bytes::Bytes;
use outline_net::RelayReadBuf;
use outline_wire::padding::PaddingDecoder;
use outline_wire::ss2022::Ss2022Error;
use parking_lot::Mutex as SyncMutex;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, watch};
use tracing::warn;
use url::Url;
use zeroize::Zeroizing;

use crate::carrier_padding::{self, CarrierPadding};
use crate::config::TransportMode;
use crate::frame_io::DatagramChannel;
use crate::frame_io_ws::{carrier_liveness, from_ws_datagrams};
use shadowsocks_crypto::CipherKind;
use shadowsocks_crypto::{
    SHADOWSOCKS_MAX_PAYLOAD, decrypt_udp_packet, decrypt_udp_packet_2022, encrypt_udp_packet,
    encrypt_udp_packet_2022,
};

use super::{
    DialNetworkOptions, DialResumeOptions, DnsCache, SsPathKind, TransportDialOptions,
    TransportStream, UplinkConnectionBinding, UpstreamTransportGuard, connect_transport,
};
use crate::resumption::SessionId;

const MAX_UDP_SOCKET_PACKET_SIZE: usize = 65_507;
/// Receive window for the raw-socket SS path: the largest SS payload plus room
/// for the AEAD framing that rides in front of it.
const UDP_SOCKET_RECV_CAPACITY: usize = SHADOWSOCKS_MAX_PAYLOAD + 128;

#[derive(Debug, Default)]
struct ReplayFilter {
    max_packet_id: Option<u64>,
    window: u128,
}

impl ReplayFilter {
    const WINDOW_SIZE: u64 = 128;

    fn check_and_update(&mut self, packet_id: u64) -> bool {
        match self.max_packet_id {
            None => {
                self.max_packet_id = Some(packet_id);
                self.window = 1;
                true
            },
            Some(max) => {
                if packet_id > max {
                    let diff = packet_id - max;
                    if diff >= Self::WINDOW_SIZE {
                        self.window = 0;
                    } else {
                        self.window <<= diff;
                    }
                    self.window |= 1;
                    self.max_packet_id = Some(packet_id);
                    true
                } else {
                    let diff = max - packet_id;
                    if diff >= Self::WINDOW_SIZE {
                        false
                    } else {
                        let mask = 1u128 << diff;
                        if (self.window & mask) != 0 {
                            false
                        } else {
                            self.window |= mask;
                            true
                        }
                    }
                }
            },
        }
    }
}

struct Ss2022UdpRxState {
    server_session_id: Option<u64>,
    replay_filter: ReplayFilter,
}

struct Ss2022UdpState {
    client_session_id: u64,
    next_client_packet_id: AtomicU64,
    // Separate from TX so sending uplink ACKs never blocks or contends with
    // downlink decryption / replay checks.
    rx: SyncMutex<Ss2022UdpRxState>,
}

enum UdpTransport {
    /// Datagram-oriented transport (WebSocket today; QUIC datagrams in
    /// future). All control (Ping/Pong, Close) is hidden inside the impl.
    Channel(Arc<dyn DatagramChannel>),
    Socket {
        socket: UdpSocket,
        /// Receive buffer reused across datagrams. `read_packet` is the only
        /// reader, so the lock is uncontended — it exists solely to reach the
        /// buffer through `&self`. Sized for the largest datagram the socket
        /// can deliver: a short window would truncate it. Boxed to keep
        /// `UdpWsTransport` (and every enum that carries it by value) the same
        /// size as before — the raw-socket path allocates it exactly once.
        recv_buf: Box<Mutex<RelayReadBuf>>,
    },
}

pub struct UdpWsTransport {
    transport: UdpTransport,
    cipher: CipherKind,
    /// Session master key, wiped on drop: it lives as long as the transport
    /// and every datagram derives a subkey from it.
    master_key: Zeroizing<Vec<u8>>,
    ss2022: Option<Ss2022UdpState>,
    /// Carrier padding for the datagram channel, read at construction. When
    /// enabled, each already-encrypted SS-AEAD packet is wrapped in one padding
    /// frame (`real` = the ciphertext, plus a random pad tail) before
    /// `send_datagram`, and inbound datagrams are decoded before SS decrypt.
    /// Only set on the WS / XHTTP datagram carrier (`from_websocket`); the raw
    /// socket stays plain (padding is a WS-carrier fingerprint feature,
    /// mirroring VLESS-UDP). Per-datagram, no cover frames
    /// on the uplink: one frame wraps one packet. On a WS carrier the frame
    /// boundary is the datagram boundary; on an XHTTP carrier (an HTTP byte
    /// stream) the boundary is re-established one layer down by the negotiated
    /// record framing in `outline_wire::udp_records`, which wraps whatever this
    /// layer produced — padded or bare.
    padding: CarrierPadding,
    /// `Some` iff [`Self::padding`] is enabled: inbound datagrams run through
    /// this decoder before SS decryption. `read_packet` is the only reader; the
    /// `SyncMutex` keeps the type `Send` without holding the guard across the
    /// decrypt await. One inbound datagram carries exactly one padding frame
    /// (the sender emits one per `send_packet`, and the XHTTP record layer
    /// hands this one back whole), so the decoder always lands on a frame
    /// boundary — a `real_len = 0` cover frame decodes to nothing and is
    /// skipped.
    recv_decoder: Option<SyncMutex<PaddingDecoder>>,
    /// Reaction for a recognised carrier control signal (server-initiated
    /// downstream throttle), set by the dispatch layer. `None` keeps the
    /// transport inert. Only meaningful when `recv_decoder` is `Some`, since
    /// the signal rides a padding cover datagram.
    throttle: Option<crate::ThrottleSignalHandle>,
    /// Fires the throttle handler at most once per carrier. `read_packet` is
    /// `&self`, so this is interior-mutable.
    throttle_fired: AtomicBool,
    /// The carrier's loss probe, captured at dial time. `None` for the raw
    /// socket path (no WS-family `TransportStream` to
    /// capture from) and for a WS-family carrier whose family cannot
    /// surrender one (see [`crate::CarrierLossProbe::from_tcp_stream`]).
    /// Captured rather than read live off a stored `TransportStream` because
    /// `from_websocket` consumes the stream while building the datagram
    /// channel — unlike the TCP side, there is no live stream left to read
    /// `.loss_probe()` from after construction.
    loss_probe: Option<crate::CarrierLossProbe>,
    close_signal: watch::Sender<bool>,
    _lifetime: Arc<UpstreamTransportGuard>,
}

/// Marker error for "the upstream UDP transport rejected this datagram
/// because it exceeds a hard size limit it cannot fragment around"
/// (e.g. QUIC `max_datagram_size`, the 64 KiB VLESS UDP frame ceiling).
/// Surfaced via `bail!(OversizedUdpDatagram { ... })` so callers can
/// distinguish "too big to send, drop the packet" from a real transport
/// failure that should mark the uplink unhealthy.
#[derive(Debug, thiserror::Error)]
#[error("oversized UDP datagram: {payload_len} > {limit} ({transport})")]
pub struct OversizedUdpDatagram {
    pub transport: &'static str,
    pub payload_len: usize,
    pub limit: usize,
}

pub fn is_dropped_oversized_udp_error(error: &anyhow::Error) -> bool {
    error.chain().any(|e| {
        matches!(e.downcast_ref::<Ss2022Error>(), Some(Ss2022Error::OversizedUdpUplink))
            || e.downcast_ref::<OversizedUdpDatagram>().is_some()
    })
}

/// Whether an SS-UDP dial of `mode` offers UDP over HTTP/3 datagrams. Only the
/// HTTP/3 carriers (`ws_h3`, `xhttp_h3`) do; the carrier itself still drops the
/// offer when its connection cannot carry datagrams, and every h2 / h1
/// fallback ignores it.
pub fn udp_datagram_requested(mode: TransportMode) -> bool {
    matches!(mode, TransportMode::WsH3 | TransportMode::XhttpH3)
}

impl UdpWsTransport {
    pub fn from_websocket(
        #[cfg_attr(not(feature = "h3"), allow(unused_mut))] mut ws_stream: TransportStream,
        cipher: CipherKind,
        password: &str,
        source: &'static str,
        keepalive_interval: Option<Duration>,
    ) -> Result<Self> {
        // Captured before `ws_stream` is moved into `from_ws_datagrams` below —
        // this is the only point in this transport's lifetime where the raw
        // `TransportStream` is still addressable.
        let loss_probe = ws_stream.loss_probe();
        // On H3 the QUIC layer owns liveness, so the WS read-idle watchdog
        // and client keepalive Ping are both disabled (the latter is unsafe
        // on H3) — see `carrier_liveness`.
        let (idle_timeout, keepalive) = carrier_liveness(ws_stream.is_h3(), keepalive_interval);
        // Taken before the stream is consumed: a `ws_h3` stream or an
        // `xhttp_h3` session on which the server accepted UDP over HTTP/3
        // datagrams carries its datagram slot. The datagram then carries the
        // same (padded) frame a Binary would — on xhttp without the UDP record
        // framing the stream channel adds below it — and the stream channel
        // stays underneath as the per-packet fallback.
        #[cfg(feature = "h3")]
        let datagram = ws_stream.take_h3_datagram();
        #[cfg(feature = "h3")]
        let datagram_transport = if ws_stream.xhttp_active_submode().is_some() {
            "xhttp_h3"
        } else {
            "ws_h3"
        };
        let channel: Arc<dyn DatagramChannel> =
            Arc::new(from_ws_datagrams(ws_stream, idle_timeout, keepalive));
        #[cfg(feature = "h3")]
        let channel: Arc<dyn DatagramChannel> = match datagram {
            Some(binding) => Arc::new(crate::h3::H3DatagramChannel::new(
                binding,
                channel,
                datagram_transport,
                "ss",
            )),
            None => channel,
        };
        // Padding is a WS / XHTTP-carrier feature, read here (after the dial,
        // inside the manager's `with_uplink_padding_scope`).
        let padding = carrier_padding::effective_carrier_padding();
        Self::from_channel(channel, cipher, password, source, padding)
            .map(|transport| transport.with_loss_probe(loss_probe))
    }

    /// Build an SS UDP transport over an arbitrary [`DatagramChannel`]. The
    /// channel is opaque — the SS layer cares only about send/recv of
    /// already-encrypted datagrams. `padding` is resolved by the caller:
    /// [`Self::from_websocket`] reads the per-dial carrier padding; a channel that
    /// is not a WS carrier passes [`CarrierPadding::disabled`] (never framed —
    /// same scope as VLESS-UDP).
    pub fn from_channel(
        channel: Arc<dyn DatagramChannel>,
        cipher: CipherKind,
        password: &str,
        source: &'static str,
        padding: CarrierPadding,
    ) -> Result<Self> {
        let master_key = cipher.derive_master_key(password)?;
        let (close_signal, _close_rx) = watch::channel(false);
        Ok(Self {
            transport: UdpTransport::Channel(channel),
            cipher,
            master_key,
            ss2022: cipher.is_ss2022().then(|| Ss2022UdpState {
                client_session_id: rand::random::<u64>(),
                next_client_packet_id: AtomicU64::new(0),
                rx: SyncMutex::new(Ss2022UdpRxState {
                    server_session_id: None,
                    replay_filter: ReplayFilter::default(),
                }),
            }),
            recv_decoder: padding
                .scheme
                .is_enabled()
                .then(|| SyncMutex::new(PaddingDecoder::new())),
            throttle: None,
            throttle_fired: AtomicBool::new(false),
            padding,
            loss_probe: None,
            close_signal,
            _lifetime: UpstreamTransportGuard::new(source, "udp"),
        })
    }

    /// Installs a carrier control-signal handler (server-initiated downstream
    /// throttle). Builder form, called before the transport is shared. No-op at
    /// runtime unless padding is on (the signal rides a cover datagram).
    pub fn with_throttle_handle(mut self, handle: crate::ThrottleSignalHandle) -> Self {
        self.throttle = Some(handle);
        self
    }

    /// Attach the loss probe captured from the `TransportStream` this
    /// transport was built from. Builder form, called by [`Self::from_websocket`]
    /// right after construction — the raw stream no longer exists by then, so
    /// this is the only point the probe can be handed in. `None` is a normal
    /// value here (other callers of [`Self::from_channel`]
    /// never call this at all, leaving the field at its `None` default).
    fn with_loss_probe(mut self, probe: Option<crate::CarrierLossProbe>) -> Self {
        self.loss_probe = probe;
        self
    }

    /// A handle to this transport's carrier loss counters, when the carrier
    /// family surrendered one at dial time. Mirrors
    /// `TransportStream::loss_probe` on the TCP side; unlike TCP, the raw
    /// `TransportStream` here is consumed while building the datagram channel,
    /// so the probe is captured once at construction and cloned out on demand
    /// rather than read live off a stored stream.
    pub fn loss_probe(&self) -> Option<crate::CarrierLossProbe> {
        self.loss_probe.as_ref().and_then(|probe| probe.try_clone())
    }

    /// Invokes the throttle handler for `signal`, once per carrier.
    fn fire_throttle(&self, signal: outline_wire::padding::ControlSignal) {
        if let Some(handle) = &self.throttle
            && !self.throttle_fired.swap(true, Ordering::Relaxed)
        {
            handle(signal);
        }
    }

    pub fn from_socket(
        socket: UdpSocket,
        cipher: CipherKind,
        password: &str,
        source: &'static str,
    ) -> Result<Self> {
        let (close_signal, _close_rx) = watch::channel(false);
        let master_key = cipher.derive_master_key(password)?;
        Ok(Self {
            transport: UdpTransport::Socket {
                socket,
                recv_buf: Box::new(Mutex::new(RelayReadBuf::fixed(UDP_SOCKET_RECV_CAPACITY))),
            },
            cipher,
            master_key,
            ss2022: cipher.is_ss2022().then(|| Ss2022UdpState {
                client_session_id: rand::random::<u64>(),
                next_client_packet_id: AtomicU64::new(0),
                rx: SyncMutex::new(Ss2022UdpRxState {
                    server_session_id: None,
                    replay_filter: ReplayFilter::default(),
                }),
            }),
            // Raw socket is not a WS carrier — never framed.
            padding: CarrierPadding::disabled(),
            recv_decoder: None,
            throttle: None,
            throttle_fired: AtomicBool::new(false),
            // Raw socket has no `TransportStream` to capture a probe from.
            loss_probe: None,
            close_signal,
            _lifetime: UpstreamTransportGuard::new(source, "udp"),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn connect(
        cache: &DnsCache,
        url: &Url,
        mode: TransportMode,
        cipher: CipherKind,
        password: &str,
        network: DialNetworkOptions,
        source: &'static str,
        keepalive_interval: Option<Duration>,
        combined_ss_kind: Option<SsPathKind>,
    ) -> Result<Self> {
        let ws_stream = connect_transport(
            TransportDialOptions::new(cache, url, mode, source)
                .with_network(network)
                .with_combined_ss_kind(combined_ss_kind)
                // Datagram session: ask an XHTTP carrier to frame packets as
                // length-prefixed records so the byte stream underneath cannot
                // coalesce or split them (WS carriers ignore the flag).
                .with_datagram_records(true)
                .with_resume(DialResumeOptions {
                    udp_datagram_requested: udp_datagram_requested(mode),
                    ..DialResumeOptions::default()
                }),
        )
        .await
        .with_context(|| TransportOperation::Connect { target: format!("to {}", url) })?;
        Self::from_websocket(ws_stream, cipher, password, source, keepalive_interval)
    }

    /// Same as [`Self::connect`] but participates in cross-transport
    /// session resumption: presents `resume_request` (if any) on the
    /// upgrade as `X-Outline-Resume`, and returns the Session ID the
    /// server assigned via `X-Outline-Session` so the caller can stash
    /// it for the next reconnect.
    ///
    /// Returns `(transport, issued_session_id, downgraded_from)`:
    /// - `issued_session_id` is `Some` iff the server's WS Upgrade response
    ///   carried `X-Outline-Session`.
    /// - `downgraded_from` is `Some(requested_mode)` iff the underlying
    ///   `connect_transport` produced a stream at a lower mode
    ///   than requested (clamp via `ws_mode_cache` or inline H3→H2/H1
    ///   fallback). The uplink-manager caller mirrors this into its
    ///   per-uplink `mode_downgrade_until` window so routing/metrics see a
    ///   consistent state.
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_with_resume(
        cache: &DnsCache,
        url: &Url,
        mode: TransportMode,
        cipher: CipherKind,
        password: &str,
        network: DialNetworkOptions,
        source: &'static str,
        keepalive_interval: Option<Duration>,
        resume_request: Option<SessionId>,
        combined_ss_kind: Option<SsPathKind>,
    ) -> Result<(Self, Option<SessionId>, Option<TransportMode>)> {
        Self::connect_with_resume_and_affinity(
            cache,
            url,
            mode,
            cipher,
            password,
            network,
            source,
            keepalive_interval,
            resume_request,
            None,
            combined_ss_kind,
        )
        .await
    }

    /// Same as [`Self::connect_with_resume`] with an optional `home_affinity`
    /// template [`SessionId`] sent as `X-Outline-Home-Affinity` when
    /// `resume_request` is `None`.
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_with_resume_and_affinity(
        cache: &DnsCache,
        url: &Url,
        mode: TransportMode,
        cipher: CipherKind,
        password: &str,
        network: DialNetworkOptions,
        source: &'static str,
        keepalive_interval: Option<Duration>,
        resume_request: Option<SessionId>,
        home_affinity: Option<SessionId>,
        combined_ss_kind: Option<SsPathKind>,
    ) -> Result<(Self, Option<SessionId>, Option<TransportMode>)> {
        let ws_stream = connect_transport(
            TransportDialOptions::new(cache, url, mode, source)
                .with_network(network)
                .with_combined_ss_kind(combined_ss_kind)
                // See `connect`: SS-UDP over XHTTP needs explicit record
                // framing to keep datagram boundaries.
                .with_datagram_records(true)
                .with_resume(DialResumeOptions {
                    resume_request,
                    // Ack-Prefix Protocol is a TCP-side mid-session retry feature;
                    // SS-UDP transports do not need it and the server only emits
                    // the control frame on the SS-WS path. Always opt out here.
                    ack_prefix_requested: false,
                    // v2 Symmetric Downlink Replay is gated on v1 and likewise
                    // does not apply to UDP; opt out.
                    symmetric_replay_requested: false,
                    // No prior downstream offset to claim on UDP transports.
                    client_acked_offset: 0,
                    udp_datagram_requested: udp_datagram_requested(mode),
                    home_affinity,
                }),
        )
        .await
        .with_context(|| TransportOperation::Connect { target: format!("to {}", url) })?;
        // Snapshot the Session ID and downgrade marker before consuming
        // the stream — the SS-encryption layer doesn't need either, but
        // the caller does.
        let issued = ws_stream.issued_session_id();
        let downgraded_from = ws_stream.downgraded_from();
        let transport =
            Self::from_websocket(ws_stream, cipher, password, source, keepalive_interval)?;
        Ok((transport, issued, downgraded_from))
    }

    pub async fn send_packet(&self, payload: &[u8]) -> Result<()> {
        let packet = if let Some(state) = &self.ss2022 {
            let packet_id = state.next_client_packet_id.fetch_add(1, Ordering::Relaxed);
            encrypt_udp_packet_2022(
                self.cipher,
                &self.master_key,
                state.client_session_id,
                packet_id,
                payload,
            )?
        } else {
            encrypt_udp_packet(self.cipher, &self.master_key, payload)?
        };
        match &self.transport {
            UdpTransport::Channel(chan) => {
                // When padding is on, wrap the encrypted SS packet in one
                // padding frame so the datagram size no longer tracks the SS
                // payload; the server decodes it back before SS-UDP decrypt.
                // One frame per packet (a datagram never exceeds the u16
                // segment ceiling), mirroring VLESS-UDP. Otherwise hand it
                // through unchanged (plain wire).
                let datagram = if self.padding.scheme.is_enabled() {
                    let mut out = Vec::with_capacity(packet.len() + 8);
                    carrier_padding::frame_datagram_into(
                        self.padding.scheme,
                        &packet,
                        chan.datagram_room(),
                        &mut rand::rng(),
                        &mut out,
                    );
                    Bytes::from(out)
                } else {
                    Bytes::from(packet)
                };
                chan.send_datagram(datagram).await
            },
            UdpTransport::Socket { socket, .. } => {
                if packet.len() > MAX_UDP_SOCKET_PACKET_SIZE {
                    warn!(
                        packet_len = packet.len(),
                        limit = MAX_UDP_SOCKET_PACKET_SIZE,
                        cipher = %self.cipher,
                        "dropping oversized UDP packet before shadowsocks uplink send"
                    );
                    outline_metrics::record_dropped_oversized_udp_packet("down", "ss_socket");
                    bail!(Ss2022Error::OversizedUdpUplink);
                }
                socket
                    .send(&packet)
                    .await
                    .context("failed to send UDP shadowsocks packet")
                    .map(|_| ())
            },
        }
    }

    /// Attribute this UDP transport to a concrete uplink so its lifetime
    /// participates in `outline_ws_uplink_open_connections` and the
    /// matching close-classification counter. Must be called before the
    /// transport is wrapped in any further `Arc<>` or shared state — the
    /// inner guard is mutated through `Arc::get_mut`, which only succeeds
    /// while the constructor is the sole owner.
    pub fn with_uplink_binding(mut self, binding: UplinkConnectionBinding) -> Self {
        UpstreamTransportGuard::attach_uplink_binding(&mut self._lifetime, binding);
        self
    }

    pub async fn read_packet(&self) -> Result<Bytes> {
        match &self.transport {
            UdpTransport::Socket { socket, recv_buf } => {
                let mut close_rx = self.close_signal.subscribe();
                if *close_rx.borrow() {
                    bail!("udp transport closed");
                }
                let mut recv_buf = recv_buf.lock().await;
                loop {
                    let ready = async {
                        tokio::select! {
                            _ = close_rx.changed() => {
                                if *close_rx.borrow() {
                                    bail!("udp transport closed");
                                }
                                bail!("udp transport close state changed unexpectedly");
                            }
                            ready = socket.readable() => {
                                ready.context("failed to await UDP shadowsocks socket")
                            }
                        }
                    };
                    // The buffer is reused across datagrams while the flow is
                    // busy and handed back once the park outlives the idle
                    // grace, so an idle UDP flow still holds no receive buffer.
                    recv_buf.park(ready).await?;
                    match socket.try_recv_buf(recv_buf.ready()) {
                        Ok(_) => return self.decrypt_udp_bytes(recv_buf.filled()).map(Bytes::from),
                        Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            continue;
                        },
                        Err(error) => {
                            return Err(error).context("failed to read UDP shadowsocks packet");
                        },
                    }
                }
            },
            UdpTransport::Channel(chan) => loop {
                let bytes = chan
                    .recv_datagram()
                    .await?
                    .ok_or_else(|| anyhow::Error::from(crate::WsClosed))?;
                if let Some(packet) = self.decode_channel_datagram(bytes)? {
                    return Ok(packet);
                }
            },
        }
    }

    /// Non-blocking dequeue of an already-queued datagram without awaiting.
    /// Returns `Ok(None)` if no packet is immediately ready, so callers can
    /// coalesce queued bursts without cancelling a multi-step async future.
    pub fn try_read_packet(&self) -> Result<Option<Bytes>> {
        match &self.transport {
            UdpTransport::Socket { socket, recv_buf } => {
                if *self.close_signal.borrow() {
                    return Ok(None);
                }
                let Ok(mut recv_buf) = recv_buf.try_lock() else {
                    return Ok(None);
                };
                match socket.try_recv_buf(recv_buf.ready()) {
                    Ok(_) => self
                        .decrypt_udp_bytes(recv_buf.filled())
                        .map(|p| Some(Bytes::from(p))),
                    Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
                    Err(error) => Err(error).context("failed to read UDP shadowsocks packet"),
                }
            },
            UdpTransport::Channel(chan) => loop {
                let Some(bytes) = chan.try_recv_datagram()? else {
                    return Ok(None);
                };
                if let Some(packet) = self.decode_channel_datagram(bytes)? {
                    return Ok(Some(packet));
                }
            },
        }
    }

    fn decode_channel_datagram(&self, bytes: Bytes) -> Result<Option<Bytes>> {
        match &self.recv_decoder {
            // Padding off: the datagram is a bare SS packet.
            None => self.decrypt_udp_bytes(&bytes).map(|p| Some(Bytes::from(p))),
            // Padding on: strip the frame before SS decrypt. A cover frame
            // (`real_len = 0`) decodes to nothing and the caller skips it.
            Some(decoder) => {
                let mut decoded = Vec::with_capacity(bytes.len());
                let signal = {
                    let mut guard = decoder.lock();
                    guard.push(&bytes, &mut decoded);
                    guard.take_control()
                };
                if let Some(sig) = signal {
                    self.fire_throttle(sig);
                }
                if decoded.is_empty() {
                    return Ok(None);
                }
                self.decrypt_udp_bytes(&decoded).map(|p| Some(Bytes::from(p)))
            },
        }
    }

    pub async fn close(&self) -> Result<()> {
        self.close_signal.send_replace(true);
        if let UdpTransport::Channel(chan) = &self.transport {
            chan.close().await;
        }
        Ok(())
    }

    /// Wrap this SS transport as the protocol-agnostic `UdpSessionTransport`.
    pub fn into_session(self) -> UdpSessionTransport {
        UdpSessionTransport::Ss(self)
    }

    fn decrypt_udp_bytes(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        if let Some(state) = &self.ss2022 {
            // Decrypt before taking the RX replay lock so the lock only guards
            // the O(1) session/window check, never the AEAD work or TX.
            let (session_id, packet_id, payload) = decrypt_udp_packet_2022(
                self.cipher,
                &self.master_key,
                state.client_session_id,
                bytes,
            )?;
            let mut rx = state.rx.lock();
            if let Some(expected_session) = rx.server_session_id {
                if session_id != expected_session {
                    bail!(Ss2022Error::DuplicateOrOutOfOrderUdpPacket);
                }
            } else {
                rx.server_session_id = Some(session_id);
            }
            if !rx.replay_filter.check_and_update(packet_id) {
                bail!(Ss2022Error::DuplicateOrOutOfOrderUdpPacket);
            }
            return Ok(payload);
        }
        Ok(decrypt_udp_packet(self.cipher, &self.master_key, bytes)?)
    }
}

#[cfg(test)]
#[path = "tests/udp_transport.rs"]
pub(crate) mod tests;

/// Protocol-agnostic UDP session transport. Present as a single public type
/// across the proxy, TUN, and uplink layers so callers don't need to branch
/// on Shadowsocks vs. VLESS at every send/read site. Each variant accepts
/// payloads pre-framed as `SOCKS5 UDP header || data` and returns downlink
/// datagrams in the same shape — VLESS absorbs the framing delta internally
/// (strip on send, prepend on receive) so the rest of the stack stays
/// protocol-unaware.
pub enum UdpSessionTransport {
    Ss(UdpWsTransport),
    Vless(crate::vless::VlessUdpSessionMux),
    Owf(crate::owf::OwfUdpTransport),
}

impl UdpSessionTransport {
    /// Actual OWF carrier mode when this transport is OWF; `None` otherwise.
    pub fn owf_carrier_mode(&self) -> Option<crate::TransportMode> {
        match self {
            Self::Owf(t) => t.carrier_mode(),
            _ => None,
        }
    }

    /// Installs a carrier control-signal handler (server-initiated downstream
    /// throttle) on the underlying datagram transport. `None` leaves it inert.
    /// Acts on the padded WS/XHTTP carriers — SS-UDP and VLESS-UDP — whose
    /// decoders surface the control cover datagram.
    pub fn with_throttle_handle(self, handle: Option<crate::ThrottleSignalHandle>) -> Self {
        match self {
            Self::Ss(t) => match handle {
                Some(h) => Self::Ss(t.with_throttle_handle(h)),
                None => Self::Ss(t),
            },
            Self::Vless(t) => Self::Vless(t.with_throttle_handle(handle)),
            Self::Owf(t) => Self::Owf(t),
        }
    }

    pub async fn send_packet(&self, socks5_payload: &[u8]) -> Result<()> {
        match self {
            Self::Ss(t) => t.send_packet(socks5_payload).await,
            Self::Vless(t) => t.send_packet(socks5_payload).await,
            Self::Owf(t) => t.send_packet(socks5_payload).await,
        }
    }

    pub async fn read_packet(&self) -> Result<Bytes> {
        match self {
            Self::Ss(t) => t.read_packet().await,
            Self::Vless(t) => t.read_packet().await,
            Self::Owf(t) => t.read_packet().await,
        }
    }

    pub fn try_read_packet(&self) -> Result<Option<Bytes>> {
        match self {
            Self::Ss(t) => t.try_read_packet(),
            Self::Vless(t) => t.try_read_packet(),
            Self::Owf(t) => t.try_read_packet(),
        }
    }

    pub async fn close(&self) -> Result<()> {
        match self {
            Self::Ss(t) => t.close().await,
            Self::Vless(t) => t.close().await,
            Self::Owf(t) => t.close().await,
        }
    }

    /// Local teardown of an OWF UDP stream (TUN idle/eviction/error).
    ///
    /// Sends `OwfFrame::Reset(Abort)` and records `client_cancel` so the
    /// server classifies the close as `client_reset` instead of
    /// `carrier_broken`. Non-OWF UDP teardown stays drop-driven.
    pub async fn cancel_local_close(&self) -> Result<()> {
        match self {
            Self::Owf(t) => t.cancel_local_close().await,
            Self::Ss(_) | Self::Vless(_) => Ok(()),
        }
    }

    pub async fn retire_for_migration(&self) -> Result<()> {
        match self {
            Self::Owf(t) => t.retire_for_migration().await,
            Self::Ss(_) | Self::Vless(_) => self.close().await,
        }
    }
}
