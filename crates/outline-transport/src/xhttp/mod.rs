//! Client-side XHTTP packet-up transport.
//!
//! Mirror image of the server's `outline-server` module of the same
//! name. Multiplexes a long-lived GET (downlink) and a sequence of
//! short POSTs (uplink) over a single shared HTTP/2 connection. The
//! GET and POST share the same URL `<base>/<session-id>`, where
//! `session-id` is a random per-connection token chosen by us.
//!
//! Why h2 only in this MVP:
//! * h2 mux'es every request into the same TCP+TLS connection, so a
//!   long-lived GET and a stream of POSTs cost one TCP socket and
//!   one TLS handshake.
//! * h3 needs a separate dial path through `quinn` and manual h3
//!   client setup; we add it once h2 is proven.
//!
//! Why pipelined POSTs (not strictly serial):
//! * Forcing one-at-a-time uplink would halve effective TX bandwidth
//!   and make every `Sink::start_send` await an HTTP round-trip.
//! * The server's reorder buffer already absorbs out-of-order seqs,
//!   so we can fire the next POST before the previous one returns.
//!
//! Failure modes:
//! * GET drop: driver completes the `incoming` channel; the stream
//!   surfaces as `None`. Callers retry by dialing a new session.
//! * POST 4xx/5xx: driver records it on a flag; the next outbound
//!   send sees a closed channel and `Sink::poll_ready` returns the
//!   recorded error. We do not attempt cross-session retry — that
//!   belongs at the uplink-manager layer.

use crate::carrier_frame::{CarrierError, CarrierFrame as Message};
use anyhow::Result;
use bytes::Bytes;
use futures_util::future::BoxFuture;
use http::{HeaderMap, HeaderValue};
use http_body_util::{BodyExt, Empty, Full, combinators::BoxBody};
use rand::Rng;
use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::runtime::Handle;
use tokio::sync::mpsc;
use url::Url;

use crate::carrier_queue::{self, BudgetedSender, BudgetedSink, Queued};
use crate::config::TransportMode;
use crate::dns_cache::DnsCache;
use crate::resumption::SessionId;

mod h1;
pub(crate) mod h2;
#[cfg(feature = "h3")]
pub(crate) mod h3;
#[cfg(feature = "h3")]
pub(crate) mod h3_pool;
mod post_status;
pub(crate) mod stream;
mod window;

#[cfg(test)]
#[path = "tests/packet_up.rs"]
mod tests_packet_up;

#[cfg(test)]
#[path = "tests/packet_up_h1.rs"]
mod tests_packet_up_h1;

#[cfg(test)]
#[path = "tests/sink_backpressure.rs"]
mod tests_sink_backpressure;

#[cfg(test)]
#[path = "tests/carrier_h3.rs"]
mod tests_carrier_h3;

#[cfg(test)]
#[path = "tests/post_headers.rs"]
mod tests_post_headers;

#[cfg(test)]
#[path = "tests/udp_records.rs"]
mod tests_udp_records;

#[cfg(test)]
#[path = "tests/boxed_io.rs"]
mod tests_boxed_io;

// Re-exports kept at the previous `super::*` paths so sibling carrier
// modules (`h1`, `h2`, `h3`) and the rest of the crate keep working
// after the file split — h1 still does `use super::{XhttpStream, …}`.
pub(crate) use stream::XhttpStream;

// Resume negotiation and XHTTP submode literals are wire vocabulary
// shared with the server; the single definition lives in
// `outline_wire::{resume, xhttp}`.
pub(super) use outline_wire::resume::{ACK_PREFIX_HEADER, SESSION_RESPONSE_HEADER};
pub(super) use outline_wire::xhttp::{
    FIN_HEADER, UDP_RECORDS_ENABLED, UDP_RECORDS_HEADER, offers_udp_datagrams,
};
pub use outline_wire::xhttp::{SsPathKind, XhttpSubmode};

/// Deadline for the closing FIN POST (see [`fin_post_headers`]). Much shorter
/// than a data POST's `POST_TIMEOUT`: the session is already closing, the FIN
/// only spares the server an idle-eviction wait, and the carrier's connection
/// is held open until this returns. If it cannot be delivered quickly the
/// server falls back to the idle sweep, which is where it was before the FIN
/// existed.
pub(super) const FIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Sends the session's closing FIN POST when the driver's POST loop ends —
/// *including* when the driver task is aborted, which is how most callers tear a
/// carrier down. Dropping the transport aborts the driver (`XhttpStream`'s
/// `AbortOnDrop`), and the TUN data plane's flow teardown is drop-only: it never
/// calls `Sink::close` first. So `Drop` is the one hook that sees every close,
/// and the POST it starts has to be detached — the task that would otherwise
/// await it is the one going away.
///
/// The detached POST holds a clone of the carrier's request handle, which keeps
/// the connection under it alive until the POST finishes or [`FIN_TIMEOUT`]
/// expires. That is a deliberate, bounded stay of execution for a connection
/// that would otherwise close immediately.
pub(super) struct FinOnDrop {
    /// Shared with the driver's POST loop: the seq the next data POST would
    /// take, which is exactly the seq the FIN takes.
    next_seq: Arc<AtomicU64>,
    /// Builds the FIN POST future for a given seq. `None` once fired or
    /// disarmed.
    emit: Option<Box<dyn FnOnce(u64) -> BoxFuture<'static, ()> + Send>>,
    /// Send the FIN even when nothing was POSTed (see [`Self::even_unposted`]).
    even_unposted: bool,
}

impl FinOnDrop {
    pub(super) fn new(
        next_seq: Arc<AtomicU64>,
        emit: impl FnOnce(u64) -> BoxFuture<'static, ()> + Send + 'static,
    ) -> Self {
        Self {
            next_seq,
            emit: Some(Box::new(emit)),
            even_unposted: false,
        }
    }

    /// Sends the FIN even if the session never POSTed. Set when the session
    /// agreed UDP over HTTP/3 datagrams: its uplink may then have gone out
    /// entirely as datagrams, so a session the server holds can still have seq
    /// 0 to spend, and without the FIN it would outlive the client by the
    /// whole idle-eviction window. The anchor GET already created the session,
    /// so the seq-0 FIN closes it rather than conjuring a new one.
    #[cfg_attr(
        all(not(feature = "h3"), not(test)),
        expect(dead_code, reason = "only the h3 carrier offers UDP over HTTP/3 datagrams")
    )]
    pub(super) fn even_unposted(mut self, even_unposted: bool) -> Self {
        self.even_unposted = even_unposted;
        self
    }

    /// Cancels the FIN. Used when the loop ends on a broken carrier: there is
    /// nothing to tell a server we can no longer reach, and the POST would only
    /// hold a dead connection open for its own timeout.
    pub(super) fn disarm(&mut self) {
        self.emit = None;
    }
}

impl Drop for FinOnDrop {
    fn drop(&mut self) {
        let Some(emit) = self.emit.take() else {
            return;
        };
        let seq = self.next_seq.load(Ordering::Relaxed);
        // Nothing was ever POSTed on this session, so there is no server-side
        // state to collapse — and seq 0 is the session-*creating* shape, so a
        // FIN there could conjure the very session it means to end. Unless the
        // uplink rode datagrams (`even_unposted`).
        if seq == 0 && !self.even_unposted {
            return;
        }
        // Drop can run outside a runtime (a caller tearing the transport down
        // from a blocking context); with no handle there is nowhere to spawn,
        // and the server falls back to its idle sweep.
        if let Ok(handle) = Handle::try_current() {
            handle.spawn(emit(seq));
        }
    }
}

/// Headers for the session's closing FIN POST: the per-session POST template
/// plus the `X-Xhttp-Fin` hint.
///
/// Packet-up has no transport-level end-of-stream — every request is its own,
/// and a client that simply stops POSTing is indistinguishable from one that
/// went quiet — so this header is the only way to tell the server the carrier is
/// finished. Without it the server holds the session (and, on an SS-UDP path,
/// its NAT entries and the park a cross-transport resume would take over) until
/// the 180 s idle sweep. The WS carriers get the same signal for free from the
/// Close frame.
pub(super) fn fin_post_headers(base: &HeaderMap) -> HeaderMap {
    let mut headers = base.clone();
    headers.insert(http::HeaderName::from_static(FIN_HEADER), HeaderValue::from_static("1"));
    headers
}

/// Extracts the submode from a `?mode=...` query parameter on the
/// dial URL. The mode is not threaded through the dial-dispatcher
/// signature — instead `connect_xhttp` reads it off the URL each
/// call, which keeps the caller config minimal: you write the URL
/// you want and the carrier follows.
pub fn submode_from_url(url: &Url) -> XhttpSubmode {
    XhttpSubmode::parse_query(url.query())
}

/// Extracts the default submode from a dial URL for a specific [`TransportMode`].
/// `XhttpH1` always clamps to `PacketUp` (HTTP/1.1 cannot full-duplex), while
/// `XhttpH2` and `XhttpH3` default to `StreamOne` unless `?mode=packet-up`
/// (or `packet_up`) is explicitly requested.
pub fn submode_from_url_for_mode(url: &Url, mode: TransportMode) -> XhttpSubmode {
    if matches!(mode, TransportMode::XhttpH1) {
        return XhttpSubmode::PacketUp;
    }
    if let Some(q) = url.query() {
        for pair in q.split('&') {
            if let Some(val) = pair.strip_prefix("mode=") {
                return match val {
                    "packet-up" | "packet_up" => XhttpSubmode::PacketUp,
                    "stream-one" | "stream_one" => XhttpSubmode::StreamOne,
                    _ => XhttpSubmode::StreamOne,
                };
            }
        }
    }
    XhttpSubmode::StreamOne
}

/// Appends the `mode=` selector for the non-default carrier to a
/// request URI. Packet-up stays bare (the server defaults to it when
/// the query is absent or unrecognised).
fn append_submode_to_query(submode: XhttpSubmode, base: &str) -> String {
    match submode {
        XhttpSubmode::PacketUp => base.to_owned(),
        XhttpSubmode::StreamOne => {
            if base.contains('?') {
                format!("{base}&mode={}", submode.as_wire_str())
            } else {
                format!("{base}?mode={}", submode.as_wire_str())
            }
        },
    }
}

/// Pick the submode the dialer will actually use for a given carrier.
/// Two clamps stack on top of the URL-derived value:
///   1. The h1 carrier supports packet-up only (it cannot multiplex a
///      streaming GET against a streaming POST on a single keep-alive
///      socket), so callers asking for stream-one over h1 are silently
///      coerced. Without the clamp the inner `connect_xhttp_h1` bails,
///      which would propagate as a hard dial failure even though
///      packet-up is a safe substitute.
///   2. The per-host stream-one block — see [`crate::xhttp_submode_cache`] —
///      clamps stream-one to packet-up for `DOWNGRADE_TTL` after a
///      recent stream-one failure on this `host:port`. This avoids
///      re-paying the doomed handshake on every dial when the network
///      path between the client and server cannot carry stream-one
///      (CDN buffering, middlebox idle-timeout, etc.).
pub(super) async fn resolve_effective_submode(url: &Url, mode: TransportMode) -> XhttpSubmode {
    let submode = submode_from_url_for_mode(url, mode);
    crate::xhttp_submode_cache::effective_submode(url, submode).await
}

/// Boxed body type used by every XHTTP request the client issues.
/// Hyper's `SendRequest<B>` is monomorphic in `B`, so we pick a
/// single `BoxBody` shape that fits the empty-GET / Full-POST /
/// streaming-POST cases all at once.
pub(crate) type RequestBody = BoxBody<Bytes, Infallible>;

pub(super) fn empty_request_body() -> RequestBody {
    Empty::<Bytes>::new().boxed()
}

pub(super) fn full_request_body(payload: Bytes) -> RequestBody {
    Full::new(payload).boxed()
}

/// Upper bound on a single packet-up POST body, matching the server's
/// `MAX_POST_BYTES` cap across HTTP/1.1, HTTP/2, and HTTP/3.
pub(super) const MAX_POST_BYTES: usize = 256 * 1024;

/// Splits the next bounded packet-up POST slice from `bytes` without copying.
pub(super) fn take_post_chunk(bytes: &mut Bytes) -> Bytes {
    bytes.split_to(bytes.len().min(MAX_POST_BYTES))
}

/// Bounds for the random session id used in `<base>/<id>`. The id is
/// opaque to the server; we just need it to be wide enough to avoid
/// per-session collision and narrow enough to fit inside one URL
/// path segment without bloating logs.
const SESSION_ID_BYTES: usize = 16;

/// Per-session downlink queue: the driver task drains the GET body into it and
/// `Stream::poll_next` pops from it. Bounded by bytes rather than by frame
/// count — see [`crate::carrier_queue`]. The permit is released the moment the
/// reader takes the frame, so the budget tracks what is actually queued.
pub(super) type InboundSender = BudgetedSender<Result<Message, CarrierError>>;
pub(super) type InboundReceiver = mpsc::Receiver<Queued<Result<Message, CarrierError>>>;

/// Per-session uplink queue, drained by the driver into POSTs (packet-up) or
/// the request body (stream-one). The producer is `TransportStream`'s
/// `Sink<Message>`, hence the [`BudgetedSink`] half. A frame's permit is held
/// until its bytes have actually been handed to hyper / h3, so the budget
/// covers the POSTs in flight too, not just the queue.
pub(super) type OutboundReceiver = mpsc::Receiver<Queued<Message>>;

pub(super) fn inbound_channel() -> (InboundSender, InboundReceiver) {
    carrier_queue::channel()
}

pub(super) fn outbound_channel() -> (BudgetedSink<Message>, OutboundReceiver) {
    carrier_queue::sink_channel()
}

#[cfg(any(test, feature = "test-helpers"))]
pub(crate) fn test_stream_pair() -> (XhttpStream, XhttpStream) {
    fn endpoint(
        inbound: InboundReceiver,
        outgoing_sink: BudgetedSink<Message>,
        outbound: OutboundReceiver,
        peer_inbound: InboundSender,
    ) -> XhttpStream {
        let driver = tokio::spawn(async move {
            let mut outbound = outbound;
            while let Some(queued) = outbound.recv().await {
                let (frame, permit) = queued.into_parts();
                let bytes = message_bytes(&frame);
                if peer_inbound.send(Ok(frame), bytes).await.is_err() {
                    break;
                }
                drop(permit);
            }
        });
        XhttpStream::from_channels(
            inbound,
            outgoing_sink,
            crate::guards::AbortOnDrop::new(driver),
            XhttpSubmode::PacketUp,
            false,
            false,
            None,
            None,
        )
    }

    let (left_in_tx, left_in_rx) = inbound_channel();
    let (left_out_tx, left_out_rx) = outbound_channel();
    let (right_in_tx, right_in_rx) = inbound_channel();
    let (right_out_tx, right_out_rx) = outbound_channel();

    let left = endpoint(left_in_rx, left_out_tx, left_out_rx, right_in_tx);
    let right = endpoint(right_in_rx, right_out_tx, right_out_rx, left_in_tx);
    (left, right)
}

/// Payload bytes a message charges against the queue budget. Control frames
/// (Close/Ping/Pong) carry no payload worth accounting for; they ride the
/// unbudgeted path.
pub(super) fn message_bytes(msg: &Message) -> usize {
    match msg {
        Message::Binary(b) => b.len(),
        Message::Text(t) => t.len(),
        _ => 0,
    }
}

/// What the server confirmed in its reply to a session-opening request (the
/// packet-up GET or the stream-one POST). A capability counts as confirmed
/// only when the client asked for it *and* the server echoed it; symmetric
/// replay additionally needs the Ack-Prefix confirmation, without which it is
/// undefined.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SessionEcho {
    /// Session id the server issued or confirmed (`X-Outline-Session`).
    pub(crate) issued: Option<SessionId>,
    pub(crate) ack_prefix: bool,
    pub(crate) symmetric_replay: bool,
    /// Length-prefixed UDP records are in effect on the stream.
    pub(crate) udp_records: bool,
}

impl SessionEcho {
    /// Reads the echoes off the response `headers` to the request `open`.
    pub(crate) fn from_response(open: &SessionOpen, headers: &http::HeaderMap) -> Self {
        let ack_prefix = open.ack_prefix_requested && parse_ack_prefix_echo(headers);
        Self {
            issued: parse_session_response(headers),
            ack_prefix,
            symmetric_replay: open.symmetric_replay_requested
                && ack_prefix
                && parse_symmetric_replay_echo(headers),
            udp_records: parse_udp_records_echo(open.datagram_records, headers),
        }
    }
}

/// A connected XHTTP session and what was negotiated for it.
pub(crate) struct ConnectedXhttp {
    pub(crate) stream: XhttpStream,
    /// Session id to resume this session under, if the server issued one.
    pub(crate) issued: Option<SessionId>,
    pub(crate) ack_prefix_echo: bool,
    pub(crate) symmetric_replay_echo: bool,
}

/// What the client asks of the server when it opens or resumes an XHTTP
/// session. One value instead of five positional arguments, three of them
/// `bool`: every carrier (h1 / h2 / h3) threads the same set down to
/// [`build_session_request_headers`], and a swapped pair of flags used to
/// compile and silently break resume negotiation.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct SessionOpen {
    /// Session to resume; `None` opens a fresh one.
    pub(crate) resume_request: Option<SessionId>,
    /// Ask for the Ack-Prefix capability (`X-Outline-Resume-Ack-Prefix`).
    pub(crate) ack_prefix_requested: bool,
    /// Ask for symmetric downlink replay; only honoured with Ack-Prefix.
    pub(crate) symmetric_replay_requested: bool,
    /// Downlink bytes the client already holds, for a symmetric-replay resume.
    pub(crate) client_acked_offset: u64,
    /// Ask for length-prefixed UDP records on the stream.
    pub(crate) datagram_records: bool,
    /// Optional template [`SessionId`] identifying the pinned home exit shard
    /// for brand-new sessions after an automatic cluster failover. Ignored
    /// when `resume_request` is `Some`.
    pub(crate) home_affinity: Option<SessionId>,
}

/// Dials an XHTTP session against `url`. The host and port come from
/// `url`; the **path component** of `url` is the XHTTP base — the
/// server registers `<base>/<id>` and we generate `<id>` randomly.
/// This is the dispatcher: each `TransportMode::Xhttp*` arm hands
/// off to the corresponding carrier submodule.
///
/// `udp_datagram` offers this session's UDP as HTTP/3 datagrams. Only the h3
/// carrier reads it (and only on a connection that can carry them); the h2 /
/// h1 carriers ignore it, so their wire is unchanged.
pub(crate) async fn connect_xhttp(
    cache: &DnsCache,
    url: &Url,
    mode: TransportMode,
    network: crate::dial_plan::DialNetworkOptions,
    open: SessionOpen,
    combined_ss_kind: Option<SsPathKind>,
    #[cfg_attr(not(feature = "h3"), allow(unused_variables))] udp_datagram: bool,
) -> Result<ConnectedXhttp> {
    match mode {
        TransportMode::XhttpH2 => {
            h2::connect_xhttp_h2(cache, url, mode, network, open, combined_ss_kind).await
        },
        TransportMode::XhttpH1 => {
            let submode = resolve_effective_submode(url, mode).await;
            h1::connect_xhttp_h1(cache, url, submode, network, open, combined_ss_kind).await
        },
        #[cfg(feature = "h3")]
        TransportMode::XhttpH3 => {
            let submode = resolve_effective_submode(url, mode).await;
            h3::connect_xhttp_h3(cache, url, submode, network, open, combined_ss_kind, udp_datagram)
                .await
        },
        #[cfg(not(feature = "h3"))]
        TransportMode::XhttpH3 => {
            anyhow::bail!("xhttp_h3 requires the `h3` feature at build time");
        },
    }
}

pub(super) fn parse_session_response(headers: &http::HeaderMap) -> Option<SessionId> {
    headers
        .get(SESSION_RESPONSE_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(SessionId::parse_hex)
}

/// Reads the server-side echo of `X-Outline-Resume-Ack-Prefix: 1`.
/// Mirrors the carrier-upgrade detection logic in `connect_websocket_with
/// _resume`'s H1/H2/H3 paths: returns `true` when (and only when)
/// the response carries the literal `"1"`. Caller is expected to
/// AND this with their own `ack_prefix_requested` so an unsolicited
/// echo from the server is treated as `false`.
pub(super) fn parse_ack_prefix_echo(headers: &http::HeaderMap) -> bool {
    headers.get(ACK_PREFIX_HEADER).and_then(|v| v.to_str().ok()) == Some("1")
}

/// What a session-opening request (the long-lived GET, or the stream-one
/// POST) looks like to the browser-header layer.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SessionRequest<'a> {
    pub(crate) profile: Option<&'static crate::fingerprint_profile::Profile>,
    pub(crate) kind: crate::request_headers::RequestKind,
    pub(crate) version: crate::request_headers::HttpVersion,
    /// [`XhttpTarget::web_origin`] of the session.
    pub(crate) origin: &'a str,
    /// `Host` — HTTP/1.1 only.
    pub(crate) host: Option<&'a str>,
}

/// Headers of the session-opening request: the profile browser's headers
/// for this request kind and HTTP version, in its order, then the
/// `X-Outline-*` negotiation headers (a page's custom headers trail the
/// browser's own). No `host` on h2 / h3 — `:authority` carries it there.
///
/// `udp_datagram` offers UDP over HTTP/3 datagrams; only the h3 carrier sets
/// it, and only on the anchor request (the GET of packet-up, the POST of
/// stream-one), never on the uplink POSTs.
pub(crate) fn build_session_request_headers(
    request: SessionRequest<'_>,
    open: SessionOpen,
    udp_datagram: bool,
) -> Result<HeaderMap> {
    let host =
        match request.host {
            Some(host) => Some(HeaderValue::try_from(host).map_err(|_| {
                anyhow::anyhow!("invalid xhttp authority for the host header: {host}")
            })?),
            None => None,
        };
    let slots = crate::request_headers::CarrierSlots { host, ..Default::default() };
    let mut headers = HeaderMap::new();
    crate::request_headers::browser_headers(
        request.profile,
        request.kind,
        request.version,
        request.origin,
        &slots,
        &mut headers,
    );
    outline_wire::resume::ResumeRequestHeaders {
        resume_capable: true,
        resume_request: open.resume_request,
        home_affinity: open.home_affinity,
        ack_prefix: open.ack_prefix_requested,
        symmetric_replay: open.symmetric_replay_requested,
        down_acked: open.client_acked_offset,
        udp_datagram,
        udp_records: open.datagram_records,
    }
    .write_to(&mut headers);
    Ok(headers)
}

/// Header map shared by every packet-up POST of a session: the profile
/// browser's `fetch()` POST headers for `version`, in its order, with a
/// placeholder `Content-Length` at the browser's position (always on h1;
/// on h2 / h3 only for the aligned families), then the carrier's own. Built
/// once per session; each POST clones it and overwrites the length in place
/// ([`set_post_content_length`]) — `HeaderMap::insert` on an existing key
/// keeps its position, so every POST carries the same wire order.
pub(super) fn build_post_template(
    profile: Option<&'static crate::fingerprint_profile::Profile>,
    version: crate::request_headers::HttpVersion,
    origin: &str,
    host: Option<HeaderValue>,
    datagram_records: bool,
) -> HeaderMap {
    let slots = crate::request_headers::CarrierSlots {
        host,
        content_length: Some(HeaderValue::from(0_usize)),
        ..Default::default()
    };
    let mut headers = HeaderMap::new();
    crate::request_headers::browser_headers(
        profile,
        crate::request_headers::RequestKind::FetchPost,
        version,
        origin,
        &slots,
        &mut headers,
    );
    // Uplink POSTs advertise the capability too: a session whose first
    // request is a POST (seq=0 racing the GET) must reach the server with the
    // same negotiation state the GET carries.
    if datagram_records {
        headers.insert(
            http::HeaderName::from_static(UDP_RECORDS_HEADER),
            HeaderValue::from_static(UDP_RECORDS_ENABLED),
        );
    }
    headers
}

/// Set the real body length of one POST cloned from a
/// [`build_post_template`] map, in place. A template without the header
/// (h2 / h3 without a profile) is left alone: hyper appends its own
/// on h2, as before, and h3 sends none.
pub(super) fn set_post_content_length(headers: &mut HeaderMap, len: usize) {
    if let Some(value) = headers.get_mut(http::header::CONTENT_LENGTH) {
        *value = HeaderValue::from(len);
    }
}

/// Reads the server-side echo of `X-Outline-Udp-Records: 1`. Framing is on
/// only when we asked AND the server confirmed — an unsolicited echo (or a
/// server that never learned the header) leaves the wire unframed.
pub(super) fn parse_udp_records_echo(requested: bool, headers: &http::HeaderMap) -> bool {
    requested
        && headers.get(UDP_RECORDS_HEADER).and_then(|v| v.to_str().ok())
            == Some(UDP_RECORDS_ENABLED)
}

/// Reads the server-side echo of `X-Outline-Udp-Datagram: 1`. Datagrams are on
/// only when we offered AND the server confirmed — an unsolicited echo (or a
/// server that never learned the header) leaves every packet on the stream.
#[cfg_attr(
    all(not(feature = "h3"), not(test)),
    expect(dead_code, reason = "only the h3 carrier offers UDP over HTTP/3 datagrams")
)]
pub(super) fn parse_udp_datagram_echo(requested: bool, headers: &http::HeaderMap) -> bool {
    requested && offers_udp_datagrams(headers)
}

/// Reads the server-side echo of `X-Outline-Resume-Symmetric-Replay: 1`.
/// Caller ANDs this with their own `symmetric_replay_requested` AND
/// the v1 echo to enforce the spec's v2-on-v1 gate locally.
pub(super) fn parse_symmetric_replay_echo(headers: &http::HeaderMap) -> bool {
    headers
        .get(crate::resumption::SYMMETRIC_REPLAY_HEADER)
        .and_then(|v| v.to_str().ok())
        == Some("1")
}

pub(super) fn default_port_for(use_tls: bool) -> u16 {
    if use_tls { 443 } else { 80 }
}

/// `host[:port]` of an xhttp session, as a browser writes it in `:authority`,
/// `Host`, `Origin` and `Referer`: the port only when it is not the scheme's
/// default. `host` is the URL's (IPv6 already bracketed).
pub(crate) fn authority_for(use_tls: bool, host: &str, port: u16) -> String {
    if port == default_port_for(use_tls) {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    }
}

pub(super) struct XhttpTarget {
    pub(super) scheme: String,
    pub(super) authority: String,
    pub(super) base_path: String,
    pub(super) session_id: String,
}

impl XhttpTarget {
    /// `Origin` of the session's requests (same-origin: its own server).
    pub(super) fn web_origin(&self) -> String {
        crate::request_headers::web_origin(self.scheme == "https", &self.authority)
    }

    /// Origin-form request target of the session (`<base_path>/<session_id>`)
    /// — what an HTTP/1.1 request line carries. hyper's h1 client writes the
    /// URI it is given verbatim, so an absolute URI would go out in the
    /// proxy-style absolute form no browser sends to an origin server.
    pub(super) fn origin_form_path(&self) -> String {
        format!("{}/{}", self.base_path, self.session_id)
    }

    /// [`Self::uri_seq_prefix`] in origin form (see [`Self::origin_form_path`]).
    pub(super) fn origin_form_seq_prefix(&self) -> String {
        format!("{}/{}/", self.base_path, self.session_id)
    }

    pub(super) fn full_uri(&self) -> String {
        format!("{}://{}{}/{}", self.scheme, self.authority, self.base_path, self.session_id,)
    }

    /// Prefix shared by every packet-up POST URL in this session:
    /// `<scheme>://<authority><base_path>/<session_id>/`. The dial path
    /// builds this once and each POST appends only the decimal `seq`
    /// (`<base>/<session>/<seq>`), which matches xray / sing-box's
    /// `PlacementPath` default — the server still accepts the older
    /// header-based form (`X-Xhttp-Seq`) but this client emits the path
    /// form so the wire shape is byte-identical to xray-family clients.
    /// Computing the prefix per session instead of per POST keeps the
    /// hot uplink loop from re-`format!`-ing the whole absolute URI on
    /// every frame.
    pub(super) fn uri_seq_prefix(&self) -> String {
        format!("{}://{}{}/{}/", self.scheme, self.authority, self.base_path, self.session_id)
    }

    /// Same as [`Self::full_uri`] but with a `?mode=...` selector
    /// appended for the stream-one carrier. Packet-up sessions use
    /// the bare URI (the server defaults to packet-up when the
    /// query is absent or unrecognised).
    pub(super) fn full_uri_with_submode(&self, submode: XhttpSubmode) -> String {
        append_submode_to_query(submode, &self.full_uri())
    }
}

pub(crate) fn generate_session_id(kind: Option<SsPathKind>) -> Result<String> {
    use outline_wire::xhttp::{SESSION_ID_ALPHABET as ALPHABET, encode_kind_first_byte};
    let mut raw = [0_u8; SESSION_ID_BYTES];
    rand::rng().fill_bytes(&mut raw);
    // URL-safe alphanumeric. Bias from `% 62` is negligible at these
    // lengths and stays a strict subset of what the server-side
    // `outline_wire::xhttp::is_valid_session_id` accepts.
    //
    // On a combined SS path the first character carries the hidden TCP/UDP
    // discriminator (see `outline_wire::xhttp::SsPathKind`). The server
    // reads it only there, so off-combined dials (VLESS, split-path SS)
    // pass `None` and keep the historical fully-random shape.
    let id: String = raw
        .iter()
        .enumerate()
        .map(|(index, byte)| {
            let mapped = match (index, kind) {
                (0, Some(kind)) => encode_kind_first_byte(*byte, kind),
                _ => ALPHABET[(*byte as usize) % ALPHABET.len()],
            };
            char::from(mapped)
        })
        .collect();
    Ok(id)
}
