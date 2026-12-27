use futures_util::{Sink, Stream};
use pin_project_lite::pin_project;

use crate::carrier_frame::{CarrierError, CarrierFrame};
use crate::config::TransportMode;
use crate::resumption::SessionId;
use crate::xhttp::XhttpStream;

pin_project! {
    /// A byte-stream carrier stream. After the WebSocket carriers were removed
    /// this has a single variant: the XHTTP packet-up / stream-one carrier. It
    /// exposes a unified `Stream` + `Sink<CarrierFrame>` interface so
    /// higher-level protocol code (the SOCKS proxy, the TCP/UDP Shadowsocks
    /// transports, the uplink standby pool) does not have to care which
    /// transport a given session is using.
    ///
    /// The `issued_session_id` slot carries the Session ID minted by the
    /// server in the `X-Outline-Session` response header on a successful
    /// session open — `None` if the server did not send one. Callers that
    /// participate in resumption stash this value before the stream is used
    /// and present it back via `X-Outline-Resume` on the next reconnect.
    ///
    /// The `ack_prefix_advertised_by_server` slot records whether the
    /// server echoed `X-Outline-Resume-Ack-Prefix: 1` on the response. When
    /// `true`, the first decoded SS-AEAD chunk on this stream is the v1
    /// control frame defined in
    /// `bins/outline-server/docs/SESSION-RESUMPTION.md` § Ack-Prefix Protocol —
    /// callers participating in mid-session retry must consume and parse it
    /// via [`crate::ack_prefix::parse_v1`] before treating any bytes as
    /// upstream payload.
    #[project = TransportStreamProj]
    pub enum TransportStream {
        /// VLESS-over-XHTTP packet-up / stream-one. The inner stream
        /// multiplexes a long-lived GET (downlink) and POSTs (uplink) onto a
        /// single h2 connection, or an h3/h1 carrier — see `crate::xhttp`.
        Xhttp {
            #[pin]
            inner: XhttpStream,
            issued_session_id: Option<SessionId>,
            downgraded_from: Option<TransportMode>,
            downgraded_by_udp_block: bool,
            ack_prefix_advertised_by_server: bool,
            // `true` when the server also echoed
            // `X-Outline-Resume-Symmetric-Replay: 1` on the response,
            // opting into the v2 Symmetric Downlink Replay protocol. Spec
            // gates v2 on v1, so this is `true` only when
            // `ack_prefix_advertised_by_server` is also `true`.
            // See `bins/outline-server/docs/SESSION-RESUMPTION.md`
            // § Symmetric Downlink Replay (v2).
            symmetric_replay_advertised_by_server: bool,
        },
    }
}

impl TransportStream {
    /// A handle to this carrier's loss counters, when the carrier family can
    /// surrender one. Read once at dial time and held by the uplink manager;
    /// the stream itself neither samples nor stores anything.
    ///
    /// `None` means "no signal from this carrier", never "no loss": a
    /// non-Linux build, or a carrier family whose socket is not reachable from
    /// here, both land on `None`.
    pub fn loss_probe(&self) -> Option<crate::CarrierLossProbe> {
        match self {
            TransportStream::Xhttp { inner, .. } => {
                inner.loss_probe().and_then(|probe| probe.try_clone())
            },
        }
    }

    /// Takes the HTTP/3 datagram binding the server negotiated on this
    /// session (`xhttp_h3`), if any. `None` on every other carrier, on an
    /// HTTP/3 stream without one, and on every call after the first.
    #[cfg(feature = "h3")]
    pub(crate) fn take_h3_datagram(&mut self) -> Option<crate::h3::H3DatagramBinding> {
        match self {
            TransportStream::Xhttp { inner, .. } => inner.take_h3_datagram(),
        }
    }

    /// Returns the Session ID issued by the server in the response, or `None`
    /// when the server did not send one. Stable across the lifetime of the
    /// stream; reads are cheap (`Copy`).
    pub fn issued_session_id(&self) -> Option<SessionId> {
        match self {
            TransportStream::Xhttp { issued_session_id, .. } => *issued_session_id,
        }
    }

    /// Whether the server echoed `X-Outline-Resume-Ack-Prefix: 1` on the
    /// response, confirming both peers will speak the Ack-Prefix Protocol v1
    /// on this stream. When `true`, the first SS-AEAD chunk decoded from this
    /// stream is the 14-byte control frame — see [`crate::ack_prefix::parse_v1`].
    pub fn ack_prefix_advertised_by_server(&self) -> bool {
        match self {
            TransportStream::Xhttp { ack_prefix_advertised_by_server, .. } => {
                *ack_prefix_advertised_by_server
            },
        }
    }

    /// Stamp whether the server echoed the Ack-Prefix capability on the
    /// response. Chainable; intended to be called inside `connect_transport`
    /// immediately after decoding the response, alongside
    /// `with_downgraded_from`.
    pub fn with_ack_prefix_advertised(mut self, advertised: bool) -> Self {
        match &mut self {
            TransportStream::Xhttp { ack_prefix_advertised_by_server, .. } => {
                *ack_prefix_advertised_by_server = advertised;
            },
        }
        self
    }

    /// Whether the server echoed `X-Outline-Resume-Symmetric-Replay: 1`
    /// on the response, confirming both peers will speak the v2 Symmetric
    /// Downlink Replay protocol. When `true`, after the v1 control frame is
    /// consumed the orchestrator must drive
    /// `consume_downlink_replay_with_timeout` on the reader before the relay
    /// loop resumes — the server has emitted (or will emit) the v2 `"ORDR"`
    /// frame as the next bytes on the wire.
    pub fn symmetric_replay_advertised_by_server(&self) -> bool {
        match self {
            TransportStream::Xhttp {
                symmetric_replay_advertised_by_server, ..
            } => *symmetric_replay_advertised_by_server,
        }
    }

    /// Stamp whether the server echoed the v2 capability on the response.
    /// Mirror of [`Self::with_ack_prefix_advertised`]; chainable.
    pub fn with_symmetric_replay_advertised(mut self, advertised: bool) -> Self {
        match &mut self {
            TransportStream::Xhttp {
                symmetric_replay_advertised_by_server, ..
            } => {
                *symmetric_replay_advertised_by_server = advertised;
            },
        }
        self
    }

    /// Wraps an [`XhttpStream`] freshly returned from `connect_xhttp`,
    /// tagging it with the resume token the server returned in
    /// `X-Outline-Session` (if any). The downgrade slot is filled later via
    /// `with_downgraded_from`.
    pub(crate) fn new_xhttp(inner: XhttpStream, issued_session_id: Option<SessionId>) -> Self {
        TransportStream::Xhttp {
            inner,
            issued_session_id,
            downgraded_from: None,
            downgraded_by_udp_block: false,
            ack_prefix_advertised_by_server: false,
            symmetric_replay_advertised_by_server: false,
        }
    }

    /// Test-only constructor: an inert, never-closed XHTTP carrier stream.
    /// Used by `outline-uplink`'s warm-standby pool tests to seed a pool
    /// without standing up an HTTP carrier.
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn for_test() -> Self {
        Self::for_test_with_loss_probe(None)
    }

    /// Test-only constructor: like [`Self::for_test`] but carrying the given
    /// loss probe, so the warm-standby pool's take path registers it exactly
    /// as it would a real dialed carrier. Used by the Linux-gated
    /// `taking_a_carrier_from_the_warm_pool_registers_its_loss_probe` test.
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn for_test_with_loss_probe(loss_probe: Option<crate::CarrierLossProbe>) -> Self {
        TransportStream::Xhttp {
            inner: XhttpStream::for_test_with_loss_probe(loss_probe),
            issued_session_id: None,
            downgraded_from: None,
            downgraded_by_udp_block: false,
            ack_prefix_advertised_by_server: false,
            symmetric_replay_advertised_by_server: false,
        }
    }

    /// Builds a test-only pair of in-memory XHTTP streams whose frames reach
    /// the opposite endpoint. This lets protocol tests use the real reader and
    /// writer without introducing a mock WebSocket carrier.
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn test_pair() -> (Self, Self) {
        let (left, right) = crate::xhttp::test_stream_pair();
        (Self::new_xhttp(left, None), Self::new_xhttp(right, None))
    }

    /// Returns the originally-requested `TransportMode` when this stream
    /// was produced by a transport-level fallback (clamp or inline retry),
    /// or `None` when the dial succeeded at the requested mode. Used by
    /// uplink-manager callsites to surface the downgrade in the per-uplink
    /// `mode_downgrade_until` window so routing/metrics see a consistent state.
    pub fn downgraded_from(&self) -> Option<TransportMode> {
        match self {
            TransportStream::Xhttp { downgraded_from, .. } => *downgraded_from,
        }
    }

    /// `true` when this stream resulted from an H3→TCP fallback whose H3 leg
    /// failed at L4 (0 UDP datagrams received / timeout), proving UDP is
    /// blocked on the current path while TCP is reachable.
    pub fn downgraded_by_udp_block(&self) -> bool {
        match self {
            TransportStream::Xhttp { downgraded_by_udp_block, .. } => *downgraded_by_udp_block,
        }
    }

    pub fn with_downgraded_by_udp_block(mut self, blocked: bool) -> Self {
        match &mut self {
            TransportStream::Xhttp { downgraded_by_udp_block, .. } => {
                *downgraded_by_udp_block = blocked;
            },
        }
        self
    }

    /// Whether the carrier rides a QUIC stream — `xhttp_h3`. The QUIC
    /// connection underneath runs its own keep-alive and `max_idle_timeout`
    /// liveness check, so a channel on this carrier can skip the read-idle
    /// watchdog and the client keepalive Ping. Driven by the XHTTP stream's
    /// actual carrier, not by the enum variant.
    pub fn is_h3(&self) -> bool {
        match self {
            TransportStream::Xhttp { inner, .. } => inner.carrier_is_h3(),
        }
    }

    /// Whether the carrier underneath is HTTP/2 (`xhttp_h2`). Mirror of
    /// [`Self::is_h3`], exposed so callers (the uplink warm-standby pool)
    /// can tell an h2 carrier — which shares one multiplexed connection
    /// per server — apart from an h1 carrier, which owns its own sockets
    /// and should not be pooled.
    pub fn is_h2(&self) -> bool {
        match self {
            TransportStream::Xhttp { inner, .. } => inner.carrier_is_h2(),
        }
    }

    /// Whether the client may shape (split) the start of a TCP session on
    /// this carrier. Excluded: h3 (never shaped), and XHTTP packet-up, where
    /// every uplink message is its own POST, so splitting would turn the
    /// session start into a run of tiny POSTs, an unnatural pattern.
    pub fn shapes_client_start(&self) -> bool {
        shapes_client_start_for(self.is_h3(), self.xhttp_active_submode())
    }

    /// Whether uplink messages are cut so each fits one h2 DATA frame of one
    /// TLS record (`carrier_padding::h2_uplink_cap`): XHTTP stream-one over
    /// h2, where every message is one DATA frame of the POST body. Not h1 (no
    /// DATA framing), h3 (QUIC keeps its own packetization) or XHTTP
    /// packet-up, where each message is its own POST.
    pub fn caps_h2_uplink(&self) -> bool {
        let carrier_is_h2 = match self {
            TransportStream::Xhttp { inner, .. } => inner.carrier_is_h2(),
        };
        caps_h2_uplink_for(carrier_is_h2, self.xhttp_active_submode())
    }

    /// Whether the SS2022 request header may wait (up to 50 ms) for the first
    /// data so both leave in one message: h1 / h2 carriers, XHTTP packet-up
    /// included (one POST instead of a lone 130-141 B one). Not h3, where no
    /// TLS record shape is at stake and the hold would only delay
    /// server-speaks-first protocols. Uplink probes pass `false` themselves.
    pub fn holds_client_header(&self) -> bool {
        holds_client_header_for(self.is_h3())
    }

    /// XHTTP submode the dialer actually landed on (after any inline
    /// `stream-one → packet-up` retry). Used by the uplink layer to surface
    /// the effective carrier shape on the dashboard, distinct from the
    /// `TransportMode`'s h-version axis.
    pub fn xhttp_active_submode(&self) -> Option<crate::xhttp::XhttpSubmode> {
        match self {
            TransportStream::Xhttp { inner, .. } => Some(inner.active_submode()),
        }
    }

    /// Whether an XHTTP carrier negotiated SS-UDP record framing with the
    /// server (`X-Outline-Udp-Records`). `false` for any session that did not
    /// ask (TCP, VLESS) or whose server did not echo.
    pub fn xhttp_udp_records(&self) -> bool {
        match self {
            TransportStream::Xhttp { inner, .. } => inner.udp_records(),
        }
    }

    /// Stamp the originally-requested mode so the caller can detect that
    /// this stream is the result of a fallback. Chainable; intended to be
    /// called inside `connect_transport` immediately before returning the
    /// stream.
    pub fn with_downgraded_from(mut self, requested: Option<TransportMode>) -> Self {
        match &mut self {
            TransportStream::Xhttp { downgraded_from, .. } => *downgraded_from = requested,
        }
        self
    }

    /// Returns `true` when the underlying carrier is still usable.
    pub fn is_connection_alive(&self) -> bool {
        match self {
            TransportStream::Xhttp { inner, .. } => inner.is_healthy(),
        }
    }
}

impl Stream for TransportStream {
    type Item = Result<CarrierFrame, CarrierError>;

    fn poll_next(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        match self.project() {
            TransportStreamProj::Xhttp { inner, .. } => inner.poll_next(cx),
        }
    }
}

impl Sink<CarrierFrame> for TransportStream {
    type Error = CarrierError;

    fn poll_ready(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        match self.project() {
            TransportStreamProj::Xhttp { inner, .. } => inner.poll_ready(cx),
        }
    }

    fn start_send(self: std::pin::Pin<&mut Self>, item: CarrierFrame) -> Result<(), Self::Error> {
        match self.project() {
            TransportStreamProj::Xhttp { inner, .. } => inner.start_send(item),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        match self.project() {
            TransportStreamProj::Xhttp { inner, .. } => inner.poll_flush(cx),
        }
    }

    fn poll_close(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        match self.project() {
            TransportStreamProj::Xhttp { inner, .. } => inner.poll_close(cx),
        }
    }
}

/// Pure decision behind [`TransportStream::shapes_client_start`].
fn shapes_client_start_for(is_h3: bool, submode: Option<crate::xhttp::XhttpSubmode>) -> bool {
    !is_h3 && submode != Some(crate::xhttp::XhttpSubmode::PacketUp)
}

/// Pure decision behind [`TransportStream::caps_h2_uplink`].
fn caps_h2_uplink_for(carrier_is_h2: bool, submode: Option<crate::xhttp::XhttpSubmode>) -> bool {
    carrier_is_h2 && submode != Some(crate::xhttp::XhttpSubmode::PacketUp)
}

/// Pure decision behind [`TransportStream::holds_client_header`].
fn holds_client_header_for(is_h3: bool) -> bool {
    !is_h3
}
