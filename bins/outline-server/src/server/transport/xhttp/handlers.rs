//! axum (HTTP/1.1 + HTTP/2) entry points for XHTTP packet-up.
//!
//! Wired as a single `any` handler per configured base path. The
//! handler dispatches on `Method`: `GET` opens (or resumes) the
//! downlink stream, `POST` enqueues an uplink packet identified
//! by `X-Xhttp-Seq`. Both paths share `XhttpAxumState`, which
//! carries the per-process registry plus the VLESS server/route
//! context needed to spawn the relay task on first contact.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    body::Body,
    extract::{ConnectInfo, OriginalUri, Path, Request, State},
    http::{HeaderMap, Method, StatusCode, Uri, Version},
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use futures_util::stream::unfold;
use std::net::SocketAddr;
use tracing::{debug, warn};

use outline_wire::xhttp::{SsPathKind, decode_kind};

use crate::metrics::{AppProtocol, Protocol, Transport};
use crate::server::cluster::mesh::{MeshFraming, MeshProtocol};
use crate::server::cluster::{ClusterCtx, RouteDecision};
use crate::server::resumption::SessionId;

use super::super::super::state::{AppState, Services, TransportRoute, VlessTransportRoute};
use super::super::mesh_relay::{EdgeUpstream, edge_session_id, edge_upstream, open_edge_relay};
use super::super::resume_headers::{ResumeContext, ResumeResponseEcho, edge_route};
use super::super::tcp::{WsTcpRouteCtx, run_tcp_relay};
use super::super::udp::{UdpRouteCtx, run_udp_relay};
use super::super::upstream_source::UpstreamSource;
use super::super::vless::{VlessWsRouteCtx, run_vless_relay};
use super::super::{finish_ws_session, is_normal_h3_shutdown, sink, unmatched_route_response};
use super::{
    AttachOutcome, FIN_HEADER, RelayPermit, SEQ_HEADER, SessionSlot, UDP_RECORDS_ENABLED,
    UDP_RECORDS_HEADER, UPLINK_ROOM_PATIENCE, UplinkIngestError, XhttpDuplex, XhttpRegistry,
    XhttpSession, XhttpSubmode, generate_anonymous_session_id, generate_padding_header,
    is_valid_session_id, masquerade_response_headers, post_response_headers,
};

/// Cap on the bytes a single POST may carry, to bound memory per
/// request. 256 KiB matches `xray`'s default `scMaxEachPostBytes`
/// upper end and is well above a single TCP MSS, so per-request
/// overhead stays small at typical chunk sizes.
const MAX_POST_BYTES: usize = 256 * 1024;

/// Wall-clock ceiling on reading a single packet-up POST body. A packet-up POST
/// carries one small packet (≤ [`MAX_POST_BYTES`]), so it must arrive promptly;
/// a client that opens the request and then dribbles or stalls the body would
/// otherwise pin the request task indefinitely — a slowloris the byte cap alone
/// does not catch (it bounds size, not time). Generous enough for one packet on
/// a poor link, far below indefinite.
const POST_BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Idle poll interval for the stream-up uplink pump. Unlike a packet-up POST,
/// the stream-up request body is the connection's whole uplink and may sit
/// legitimately silent for a long time (a pure download sends almost nothing
/// upward), so a fixed inter-frame timeout would wrongly tear down a healthy
/// session. Instead the pump wakes on this interval only to re-check whether the
/// session has been closed (by idle eviction or the relay exiting) and exits
/// promptly if so — bounding how long a stalled body outlives its session
/// without ever cutting a live one.
const STREAM_UP_IDLE_POLL: Duration = Duration::from_secs(30);

/// Which application protocol a given XHTTP base path carries. Fixed at
/// route-registration time — one base path serves exactly one protocol —
/// and threaded into every handler so `resolve_route` / `spawn_relay`
/// pick the matching route table and relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::server) enum XhttpAppProtocol {
    Vless,
    Ss,
    /// SS-UDP-over-XHTTP. A separate base path from `Ss` (the TCP path),
    /// mirroring the split WS SS endpoints (`ws_ss_tcp` / `ws_ss_udp`).
    SsUdp,
    /// Combined SS path: one base path carries both TCP and UDP, and the
    /// session-id's first character encodes which (see
    /// [`outline_wire::xhttp::SsPathKind`]). `resolve_route` decodes the bit
    /// to pick the `xhttp_ss` (TCP) or `xhttp_ss_udp` (UDP) route.
    SsCombined,
}

/// State threaded into every XHTTP axum handler. `registry` + `parent`
/// (which carries the per-path route tables and the VLESS/SS server
/// contexts) plus `protocol` are enough to spawn a relay task on first
/// contact and to look up the per-path authentication context.
#[derive(Clone)]
pub(in crate::server) struct XhttpAxumState {
    pub(in crate::server) base_path: Arc<str>,
    pub(in crate::server) protocol: XhttpAppProtocol,
    pub(in crate::server) registry: Arc<XhttpRegistry>,
    pub(in crate::server) parent: AppState,
}

/// A resolved XHTTP route, typed by the protocol the base path carries.
/// Unifies the lookup so the early-404 check stays protocol-agnostic
/// while `spawn_relay` still gets the concrete route record it needs.
/// Shared with the h3 entry point, which builds it from its own
/// per-connection route tables.
#[derive(Clone)]
pub(in crate::server) enum XhttpRoute {
    Vless(Arc<VlessTransportRoute>),
    Ss(Arc<TransportRoute>),
    SsUdp(Arc<TransportRoute>),
}

/// axum-extracted pieces of a single XHTTP request, bundled so the
/// method/submode dispatcher below stays within a readable arity.
struct XhttpHttpRequest {
    uri: Uri,
    method: Method,
    version: Version,
    headers: HeaderMap,
    peer_addr: SocketAddr,
    body: Body,
}

impl XhttpHttpRequest {
    fn is_malformed(&self, session_id: Option<&str>, path_seq: Option<u64>) -> bool {
        is_malformed_xhttp_request(
            session_id,
            path_seq,
            &self.method,
            self.uri.query(),
            &self.headers,
        )
    }
}

/// ANY-method handler for the `<base>/<session-id>` route shape.
/// Used by every XHTTP request that does not carry an upload-side
/// sequence number in the URL path — that is: every GET, every
/// stream-one POST, and packet-up POSTs from clients that put `seq`
/// into the `X-Xhttp-Seq` header instead of the URL.
#[allow(clippy::too_many_arguments)]
pub(in crate::server) async fn xhttp_handler(
    State(state): State<XhttpAxumState>,
    Path(session_id): Path<String>,
    OriginalUri(uri): OriginalUri,
    method: Method,
    version: Version,
    headers: HeaderMap,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    body: Body,
) -> Response {
    let request = XhttpHttpRequest {
        uri,
        method,
        version,
        headers,
        peer_addr,
        body,
    };
    dispatch_xhttp(state, session_id, None, request).await
}

/// ANY-method handler for the bare-`<base>` route shape — the
/// xray / sing-box wire format for stream-one carriers that
/// dial without a client-supplied session id (xray's client passes
/// `sessionId=""` to `OpenStream` for `mode = "stream-one"`, and
/// `ApplyMetaToRequest` simply skips the path-append when the id
/// is empty, leaving the URL at `<base>` / `<base>/`). Each
/// stream-one carrier is fully self-contained — request body =
/// uplink, response body = downlink, no companion GET — so a
/// fresh server-side id per request is correct: nothing else has
/// to attach to that registry slot.
pub(in crate::server) async fn xhttp_handler_no_session(
    State(state): State<XhttpAxumState>,
    OriginalUri(uri): OriginalUri,
    method: Method,
    version: Version,
    headers: HeaderMap,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    body: Body,
) -> Response {
    let request = XhttpHttpRequest {
        uri,
        method,
        version,
        headers,
        peer_addr,
        body,
    };
    // Only POST makes sense on this shape — GET against `<base>` is
    // a misrouted client (the carrier needs an id to attach the
    // downlink slot to anything reusable).
    if request.is_malformed(None, None) {
        return unmatched_xhttp_response(&state, request).await;
    }
    let session_id = generate_anonymous_session_id();
    dispatch_xhttp(state, session_id, None, request).await
}

/// ANY-method handler for the `<base>/<session-id>/<seq>` route
/// shape — the xray / sing-box default for packet-up uplink POSTs.
/// `seq` is taken from the URL path; the `X-Xhttp-Seq` header is
/// ignored on this route. GET / stream-one on this shape is
/// malformed and returns 400.
#[allow(clippy::too_many_arguments)]
pub(in crate::server) async fn xhttp_handler_with_path_seq(
    State(state): State<XhttpAxumState>,
    Path((session_id, seq)): Path<(String, u64)>,
    OriginalUri(uri): OriginalUri,
    method: Method,
    version: Version,
    headers: HeaderMap,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    body: Body,
) -> Response {
    let request = XhttpHttpRequest {
        uri,
        method,
        version,
        headers,
        peer_addr,
        body,
    };
    dispatch_xhttp(state, session_id, Some(seq), request).await
}

/// Whether a request on an XHTTP route has a shape no XHTTP client produces:
/// a bad session id, a method other than GET/POST, a GET on the sessionless
/// `<base>` form (`session_id = None`), on the uplink-only `<base>/<id>/<seq>`
/// form or with `?mode=stream-one`, an explicit stream-one POST that also
/// carries a seq. Shared by the axum and HTTP/3 dispatchers so both answer
/// such a request like one for an unknown path.
pub(in crate::server) fn is_malformed_xhttp_request(
    session_id: Option<&str>,
    path_seq: Option<u64>,
    method: &Method,
    query: Option<&str>,
    headers: &HeaderMap,
) -> bool {
    if session_id.is_some_and(|id| !is_valid_session_id(id)) {
        return true;
    }
    let stream_one = matches!(XhttpSubmode::parse_query(query), XhttpSubmode::StreamOne);
    match *method {
        // The sessionless form has no slot a downlink GET could attach to.
        Method::GET => session_id.is_none() || path_seq.is_some() || stream_one,
        Method::POST => stream_one && (path_seq.is_some() || parse_seq(headers).is_some()),
        _ => true,
    }
}

/// Malformed requests on an XHTTP route are answered like a request for an
/// unknown path (see [`unmatched_route_response`]). A dedicated 400/405 with an
/// `X-Padding` header would confirm the base path to anyone probing with a
/// plain `GET`.
async fn unmatched_xhttp_response(state: &XhttpAxumState, request: XhttpHttpRequest) -> Response {
    let XhttpHttpRequest {
        uri,
        method,
        version,
        headers,
        peer_addr,
        body,
    } = request;
    let mut rebuilt = Request::new(body);
    *rebuilt.method_mut() = method;
    *rebuilt.uri_mut() = uri.clone();
    *rebuilt.version_mut() = version;
    *rebuilt.headers_mut() = headers;
    unmatched_route_response(&state.parent, peer_addr, uri, rebuilt).await
}

async fn dispatch_xhttp(
    state: XhttpAxumState,
    session_id: String,
    path_seq: Option<u64>,
    request: XhttpHttpRequest,
) -> Response {
    if request.is_malformed(Some(&session_id), path_seq) {
        return unmatched_xhttp_response(&state, request).await;
    }
    let submode = XhttpSubmode::parse_query(request.uri.query());
    let has_seq = path_seq.is_some() || parse_seq(&request.headers).is_some();
    if request.method == Method::POST
        && matches!(
            (submode, has_seq),
            (XhttpSubmode::StreamOne, _) | (XhttpSubmode::PacketUp, false)
        )
        && matches!(request.version, Version::HTTP_09 | Version::HTTP_10 | Version::HTTP_11)
    {
        return unmatched_xhttp_response(&state, request).await;
    }
    let XhttpHttpRequest {
        uri,
        method,
        version,
        headers,
        peer_addr,
        body,
    } = request;
    // The `?mode=` query selector is our access-key generator's own
    // hint — xray / sing-box clients do not echo it on the wire.
    // The wire-format that xray emits is fully implicit: POST with a
    // seq → packet-up uplink, POST without a seq → stream-one /
    // stream-up uplink (xray's `ApplyMetaToRequest` simply omits the
    // seq segment for the non-packet-up carriers). So we let an
    // explicit `?mode=stream-one` pin the carrier when present, but
    // when it is absent we fall back to the "seq presence picks the
    // carrier" rule — that is what every xray-family client actually
    // produces.
    let _ = &uri;
    if method == Method::GET {
        return xhttp_get(state, session_id, version, peer_addr, &headers).await;
    }
    // POST: `is_malformed_xhttp_request` left only GET and POST.
    match (submode, path_seq.or_else(|| parse_seq(&headers))) {
        (XhttpSubmode::PacketUp, Some(_)) => {
            xhttp_post(state, session_id, path_seq, version, peer_addr, headers, body).await
        },
        // Explicit stream-one, or no seq and no `?mode=` — the xray default
        // for stream-one / stream-up. Our stream-one handler accepts both
        // shapes (it drains the request body chunk-by-chunk), so `stream-up`
        // mode clients land here too without extra wiring.
        (XhttpSubmode::StreamOne, _) | (XhttpSubmode::PacketUp, None) => {
            xhttp_stream_one(state, session_id, version, peer_addr, headers, body).await
        },
    }
}

async fn xhttp_get(
    state: XhttpAxumState,
    session_id: String,
    version: Version,
    peer_addr: SocketAddr,
    headers: &HeaderMap,
) -> Response {
    let route = match resolve_route(&state, &session_id) {
        Some(route) => route,
        None => {
            warn!(
                base = %state.base_path,
                "no vless route configured for xhttp base path; rejecting GET"
            );
            return short_status(StatusCode::NOT_FOUND);
        },
    };

    let protocol = protocol_from_http_version(version);
    // Parse the resume headers up-front so the create branch below
    // can mint an `issued_session_id` exactly once and stash it in
    // the session for any subsequent reconnect-attach to read back.
    let resume_for_create = ResumeContext::from_request_headers(
        headers,
        &state.parent.services.vless_server.orphan_registry,
    );
    // Snapshot the Ack-Prefix capability bit BEFORE `resume_for_create`
    // moves into `spawn_relay` — the field is still needed by the
    // response-header echo at the bottom of this handler.
    let ack_prefix_for_response = resume_for_create.ack_prefix_requested;
    // v2 Symmetric Downlink Replay echo. Gated at parse time on
    // (a) v1 also requested and (b) registry has v2 capacity, so a
    // true value here is safe to surface in the response.
    let symmetric_replay_for_response = resume_for_create.symmetric_replay_requested;
    let edge = xhttp_edge(
        state.parent.cluster.as_ref(),
        &state.parent.services,
        &state.registry,
        &route,
        &session_id,
        headers,
        peer_addr,
    )
    .await;
    // The edge decision is recorded on the session, not kept in this request:
    // every later request on the same id answers with it too (see
    // `XhttpSession::relayed_echo`). `edge` still moves into `spawn_relay`
    // below, and is dropped unused when this request did not create the session.
    let (session, created) = match state.registry.get_or_create(
        &session_id,
        peer_addr.ip(),
        edge.issued_id(&resume_for_create),
        edge.relayed_echo(),
    ) {
        SessionSlot::Ready { session, created } => (session, created),
        SessionSlot::Rejected(reason) => {
            state
                .parent
                .services
                .tcp_server
                .metrics
                .record_xhttp_session_rejected(protocol, reason);
            warn!(base = %state.base_path, "xhttp session registry at capacity; rejecting session");
            return short_status(StatusCode::SERVICE_UNAVAILABLE);
        },
    };

    // Latch the datagram-framing negotiation before the relay is spawned — it
    // reads the flag when it builds its duplex.
    let udp_records = negotiate_udp_records(&session, &route, headers);

    if created
        && !spawn_relay(
            Arc::clone(&session),
            &state.parent.services,
            Arc::clone(&state.registry),
            route,
            Arc::clone(&state.base_path),
            protocol,
            peer_addr,
            resume_for_create,
            edge,
        )
    {
        return short_status(StatusCode::SERVICE_UNAVAILABLE);
    }

    match session.try_attach_get() {
        AttachOutcome::Ok => {},
        AttachOutcome::Conflict => return short_status(StatusCode::CONFLICT),
        AttachOutcome::Gone => return short_status(StatusCode::GONE),
    }

    debug!(
        method = "GET", ?version, base = %state.base_path, %peer_addr,
        session = %session_id, created, udp_records,
        "xhttp downlink attached"
    );

    let echo = session.relayed_echo.unwrap_or(ResumeResponseEcho {
        session_id: session.issued_resume_id,
        ack_prefix: ack_prefix_for_response,
        symmetric_replay: symmetric_replay_for_response,
    });
    let body = build_downlink_body(Arc::clone(&session));
    let mut response = (StatusCode::OK, body).into_response();
    apply_response_masquerade(response.headers_mut());
    echo.apply(response.headers_mut());
    apply_udp_records_echo(response.headers_mut(), udp_records);
    response
}

async fn xhttp_post(
    state: XhttpAxumState,
    session_id: String,
    path_seq: Option<u64>,
    version: Version,
    peer_addr: SocketAddr,
    headers: HeaderMap,
    body: Body,
) -> Response {
    // Path-based seq (xray / sing-box default placement) wins over
    // the header-based seq, so a client that supplies both does not
    // get a silent disagreement between the two — the URL is the
    // authoritative one in that case.
    let seq = match path_seq.or_else(|| parse_seq(&headers)) {
        Some(seq) => seq,
        None => return short_status(StatusCode::BAD_REQUEST),
    };
    let fin = headers.contains_key(FIN_HEADER);

    let route = match resolve_route(&state, &session_id) {
        Some(route) => route,
        None => return short_status(StatusCode::NOT_FOUND),
    };
    let protocol = protocol_from_http_version(version);

    // Parse resume headers exactly once. If we end up creating the
    // session below, the minted `issued_session_id` is stashed in
    // `XhttpSession` for every later attach to surface in its
    // response; if we attach to an existing session, this context
    // is dropped — the resume token has been negotiated already by
    // whatever request created the session.
    let resume_for_create = ResumeContext::from_request_headers(
        &headers,
        &state.parent.services.vless_server.orphan_registry,
    );
    // Snapshot before the move into `spawn_relay`. Same rationale as
    // in `xhttp_get`: the response-header echo at the bottom needs
    // the field after `resume_for_create` is gone.
    let ack_prefix_for_response = resume_for_create.ack_prefix_requested;
    // v2 Symmetric Downlink Replay echo. Gated at parse time on
    // (a) v1 also requested and (b) registry has v2 capacity, so a
    // true value here is safe to surface in the response.
    let symmetric_replay_for_response = resume_for_create.symmetric_replay_requested;

    // Auto-create on seq=0 so a client that POSTs before its GET
    // is allowed to establish the session. Refuse seq>0 against a
    // dead session — at that point the client is replaying old
    // packets to a registry slot that has been swept.
    //
    // Only `seq == 0` can create a session, so only `seq == 0` may open a mesh
    // relay. A later POST that opened one would drop it unused — or, against a
    // swept session, open a relay on the home and then answer 410.
    let edge = if seq == 0 {
        xhttp_edge(
            state.parent.cluster.as_ref(),
            &state.parent.services,
            &state.registry,
            &route,
            &session_id,
            &headers,
            peer_addr,
        )
        .await
    } else {
        XhttpEdge::local()
    };
    // The edge decision is recorded on the session; see `xhttp_get`.
    let (session, created) = if seq == 0 {
        match state.registry.get_or_create(
            &session_id,
            peer_addr.ip(),
            edge.issued_id(&resume_for_create),
            edge.relayed_echo(),
        ) {
            SessionSlot::Ready { session, created } => (session, created),
            SessionSlot::Rejected(reason) => {
                state
                    .parent
                    .services
                    .tcp_server
                    .metrics
                    .record_xhttp_session_rejected(protocol, reason);
                warn!(base = %state.base_path, "xhttp session registry at capacity; rejecting session");
                return short_status(StatusCode::SERVICE_UNAVAILABLE);
            },
        }
    } else {
        match state.registry.get(&session_id) {
            Some(s) => (s, false),
            None => return short_status(StatusCode::GONE),
        }
    };

    if session.is_closed() {
        return short_status(StatusCode::GONE);
    }

    let udp_records = negotiate_udp_records(&session, &route, &headers);

    if created
        && !spawn_relay(
            Arc::clone(&session),
            &state.parent.services,
            Arc::clone(&state.registry),
            route,
            Arc::clone(&state.base_path),
            protocol,
            peer_addr,
            resume_for_create,
            edge,
        )
    {
        return short_status(StatusCode::SERVICE_UNAVAILABLE);
    }

    let bytes = match read_post_body(body, POST_BODY_READ_TIMEOUT).await {
        Ok(bytes) => bytes,
        Err(PostBodyError::TooLarge) => {
            debug!(session = %session_id, "xhttp POST body too large or aborted");
            return short_status(StatusCode::PAYLOAD_TOO_LARGE);
        },
        Err(PostBodyError::TimedOut) => {
            debug!(session = %session_id, "xhttp POST body read timed out");
            return short_status(StatusCode::REQUEST_TIMEOUT);
        },
    };

    debug!(
        method = "POST", ?version, base = %state.base_path, %peer_addr,
        session = %session_id, seq, len = bytes.len(), fin,
        "xhttp uplink chunk"
    );

    if let Err(error) = session.ingest_uplink_waiting(seq, bytes, UPLINK_ROOM_PATIENCE).await {
        match error {
            UplinkIngestError::Closed => return short_status(StatusCode::GONE),
            UplinkIngestError::GapTooLarge { expected, got } => {
                warn!(session = %session_id, expected, got, "xhttp uplink seq gap too large; tearing down");
                session.close();
                state.registry.remove_session_if_same(&session_id, &session);
                return short_status(StatusCode::CONFLICT);
            },
            UplinkIngestError::BufferFull | UplinkIngestError::ReadyFull => {
                return short_status(StatusCode::SERVICE_UNAVAILABLE);
            },
        }
    }
    if fin {
        session.close_uplink();
    }

    let mut response = StatusCode::OK.into_response();
    let resp_headers = response.headers_mut();
    for (name, value) in post_response_headers() {
        resp_headers.insert(name, value);
    }
    let (name, value) = generate_padding_header();
    resp_headers.insert(name, value);
    session
        .relayed_echo
        .unwrap_or(ResumeResponseEcho {
            session_id: session.issued_resume_id,
            ack_prefix: ack_prefix_for_response,
            symmetric_replay: symmetric_replay_for_response,
        })
        .apply(resp_headers);
    apply_udp_records_echo(resp_headers, udp_records);
    response
}

/// Stream-one carrier on h2: a single bidirectional POST whose
/// request body carries the uplink and whose response body carries
/// the downlink. Falls back with a clear status when h1 is the
/// negotiated version, since plain HTTP/1.1 cannot full-duplex.
async fn xhttp_stream_one(
    state: XhttpAxumState,
    session_id: String,
    version: Version,
    peer_addr: SocketAddr,
    headers: HeaderMap,
    body: Body,
) -> Response {
    if matches!(version, Version::HTTP_09 | Version::HTTP_10 | Version::HTTP_11) {
        // Stream-one needs h2 frame interleaving (or h3) to send
        // response frames before the request body has been fully
        // consumed. Reject loudly so the client switches to packet-up.
        return short_status(StatusCode::HTTP_VERSION_NOT_SUPPORTED);
    }
    let route = match resolve_route(&state, &session_id) {
        Some(route) => route,
        None => {
            warn!(
                base = %state.base_path,
                "no vless route configured for xhttp base path; rejecting stream-one"
            );
            return short_status(StatusCode::NOT_FOUND);
        },
    };
    let protocol = protocol_from_http_version(version);
    let resume_for_create = ResumeContext::from_request_headers(
        &headers,
        &state.parent.services.vless_server.orphan_registry,
    );
    // Snapshot before the move into `spawn_relay`. Same pattern as
    // `xhttp_get` / `xhttp_post`.
    let ack_prefix_for_response = resume_for_create.ack_prefix_requested;
    // v2 Symmetric Downlink Replay echo. Gated at parse time on
    // (a) v1 also requested and (b) registry has v2 capacity, so a
    // true value here is safe to surface in the response.
    let symmetric_replay_for_response = resume_for_create.symmetric_replay_requested;
    let edge = xhttp_edge(
        state.parent.cluster.as_ref(),
        &state.parent.services,
        &state.registry,
        &route,
        &session_id,
        &headers,
        peer_addr,
    )
    .await;
    // The edge decision is recorded on the session; see `xhttp_get`.
    let (session, created) = match state.registry.get_or_create(
        &session_id,
        peer_addr.ip(),
        edge.issued_id(&resume_for_create),
        edge.relayed_echo(),
    ) {
        SessionSlot::Ready { session, created } => (session, created),
        SessionSlot::Rejected(reason) => {
            state
                .parent
                .services
                .tcp_server
                .metrics
                .record_xhttp_session_rejected(protocol, reason);
            warn!(base = %state.base_path, "xhttp session registry at capacity; rejecting session");
            return short_status(StatusCode::SERVICE_UNAVAILABLE);
        },
    };
    if session.is_closed() {
        return short_status(StatusCode::GONE);
    }
    let udp_records = negotiate_udp_records(&session, &route, &headers);
    if created
        && !spawn_relay(
            Arc::clone(&session),
            &state.parent.services,
            Arc::clone(&state.registry),
            route,
            Arc::clone(&state.base_path),
            protocol,
            peer_addr,
            resume_for_create,
            edge,
        )
    {
        return short_status(StatusCode::SERVICE_UNAVAILABLE);
    }
    // Claim the downlink slot so a parallel packet-up GET on the
    // same id cannot race for the response body. A second
    // stream-one POST gets 409 just like the GET case.
    match session.try_attach_get() {
        AttachOutcome::Ok => {},
        AttachOutcome::Conflict => return short_status(StatusCode::CONFLICT),
        AttachOutcome::Gone => return short_status(StatusCode::GONE),
    }
    debug!(
        method = "POST", mode = "stream-one", ?version, base = %state.base_path,
        %peer_addr, session = %session_id, created,
        "xhttp stream-one duplex attached"
    );

    // Spawn the uplink pump: drain the request body frame-by-frame
    // and push each chunk into the session ring in order. The pump
    // closes the uplink half when the body ends so the relay sees
    // EOF and can decide whether to park or tear down.
    tokio::spawn(drain_stream_up_body(Arc::clone(&session), body, STREAM_UP_IDLE_POLL));

    let echo = session.relayed_echo.unwrap_or(ResumeResponseEcho {
        session_id: session.issued_resume_id,
        ack_prefix: ack_prefix_for_response,
        symmetric_replay: symmetric_replay_for_response,
    });
    let body = build_downlink_body(Arc::clone(&session));
    let mut response = (StatusCode::OK, body).into_response();
    apply_response_masquerade(response.headers_mut());
    echo.apply(response.headers_mut());
    apply_udp_records_echo(response.headers_mut(), udp_records);
    response
}

/// Why a packet-up POST body could not be read in full.
#[derive(Debug)]
enum PostBodyError {
    /// Exceeded [`MAX_POST_BYTES`] (or the body aborted mid-read).
    TooLarge,
    /// Did not complete within [`POST_BODY_READ_TIMEOUT`].
    TimedOut,
}

/// Reads a packet-up POST body under both a byte cap ([`MAX_POST_BYTES`]) and a
/// wall-clock timeout ([`POST_BODY_READ_TIMEOUT`]), so a stalled or dribbled
/// body cannot pin the request task indefinitely.
async fn read_post_body(body: Body, timeout: Duration) -> Result<Bytes, PostBodyError> {
    match tokio::time::timeout(timeout, axum::body::to_bytes(body, MAX_POST_BYTES)).await {
        Ok(Ok(bytes)) => Ok(bytes),
        Ok(Err(_)) => Err(PostBodyError::TooLarge),
        Err(_elapsed) => Err(PostBodyError::TimedOut),
    }
}

/// Uplink pump for a stream-up / stream-one carrier: drains the request body
/// frame by frame and ingests each chunk into the session ring in order, then
/// closes the uplink half when the body ends so the relay sees EOF.
///
/// Each `frame()` read is bounded by `idle_poll` so the pump cannot park forever
/// on a body that has gone silent: on timeout it re-checks
/// [`XhttpSession::is_closed`] and exits if the session is gone (idle-evicted or
/// relay-terminated), otherwise it keeps waiting. A healthy quiet uplink (the
/// client just is not sending — e.g. a pure download) is never torn down, only a
/// stalled one that outlived its session.
async fn drain_stream_up_body(session: Arc<XhttpSession>, body: Body, idle_poll: Duration) {
    use http_body_util::BodyExt;
    let mut body = body;
    loop {
        match tokio::time::timeout(idle_poll, body.frame()).await {
            Ok(Some(Ok(frame))) => {
                if let Ok(data) = frame.into_data() {
                    if data.is_empty() {
                        continue;
                    }
                    // Awaits when `ready` is full: the pump stops pulling body
                    // frames, so the h2 flow-control window brakes the client
                    // instead of `ready` growing without bound.
                    if session.ingest_uplink_inorder(data).await.is_err() {
                        break;
                    }
                }
            },
            Ok(Some(Err(error))) => {
                debug!(?error, "xhttp stream-one request body errored");
                break;
            },
            // Body ended cleanly.
            Ok(None) => break,
            // No frame within `idle_poll`: keep waiting on a live session, but
            // stop promptly once it has been closed out from under us.
            Err(_elapsed) => {
                if session.is_closed() {
                    break;
                }
            },
        }
    }
    session.close_uplink();
}

fn build_downlink_body(session: Arc<XhttpSession>) -> Body {
    // Stream straight from the session ring with no intermediate
    // mpsc: a chunk produced by `push_downlink` is drained here on
    // the next `poll_next`, which gives the h2 layer a direct line
    // of sight into the writer. When axum stops polling (slow or
    // disconnected client), `drain_downlink` is not called, the
    // ring fills, `push_downlink` parks, and the upstream TCP read
    // window collapses naturally. When the client disconnects, the
    // body future is dropped, so is `DownlinkStreamState`, and its
    // `Drop` releases the GET slot for a resumption-style reattach.
    let stream = unfold(
        DownlinkStreamState { session, queue: VecDeque::new() },
        |mut state| async move {
            loop {
                if let Some(chunk) = state.queue.pop_front() {
                    return Some((Ok::<_, std::io::Error>(chunk), state));
                }
                let mut buf: Vec<Bytes> = Vec::new();
                let closed = state.session.drain_downlink(&mut buf);
                state.queue.extend(buf);
                if let Some(chunk) = state.queue.pop_front() {
                    return Some((Ok(chunk), state));
                }
                if closed {
                    return None;
                }
                // Subscribe before re-checking so a chunk that lands
                // between the empty drain above and the await below
                // cannot lose its wake-up.
                let notified = state.session.downlink_notify.notified();
                let mut recheck: Vec<Bytes> = Vec::new();
                let closed_recheck = state.session.drain_downlink(&mut recheck);
                state.queue.extend(recheck);
                if !state.queue.is_empty() {
                    continue;
                }
                if closed_recheck {
                    return None;
                }
                notified.await;
            }
        },
    );
    Body::from_stream(stream)
}

/// Holds the GET-side reader state for the duration of a single
/// downlink HTTP body. Dropping it releases the GET slot — either
/// because the session closed and the stream ended naturally, or
/// because the client went away and axum dropped the body future
/// mid-stream. The latter case is the resumption hook: a fresh GET
/// on the same session id can reattach without waiting for the
/// idle eviction tick.
struct DownlinkStreamState {
    session: Arc<XhttpSession>,
    queue: VecDeque<Bytes>,
}

impl Drop for DownlinkStreamState {
    fn drop(&mut self) {
        self.session.detach_get();
    }
}

/// Negotiates datagram record framing for this request and reports whether the
/// session frames its wire.
///
/// Framing is on only when both halves agree: the route carries SS-UDP (a TCP
/// or VLESS path is a byte stream by design and must stay unframed) and the
/// client advertised [`UDP_RECORDS_HEADER`]. The decision is latched on the
/// session, because a packet-up client's GET and POST are separate requests and
/// either may be the one that creates it. A client that predates the feature
/// sends no header, gets no echo, and keeps the historical wire — so a
/// half-rolled-out pair degrades to today's behaviour instead of talking past
/// each other.
///
/// Must be called before `spawn_relay` on a session-creating request: the relay
/// reads the latched flag when it builds its duplex.
pub(in crate::server::transport::xhttp) fn negotiate_udp_records(
    session: &XhttpSession,
    route: &XhttpRoute,
    headers: &HeaderMap,
) -> bool {
    let client_wants = headers
        .get(UDP_RECORDS_HEADER)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value == UDP_RECORDS_ENABLED);
    if client_wants && matches!(route, XhttpRoute::SsUdp(_)) {
        session.enable_udp_records();
    }
    session.udp_records()
}

/// Echoes the negotiated capability back so the client knows to frame its
/// uplink. Absent when framing was not negotiated, which is what keeps an
/// unframed session's response headers byte-identical to before.
pub(in crate::server::transport::xhttp) fn apply_udp_records_echo(
    headers: &mut HeaderMap,
    negotiated: bool,
) {
    if negotiated {
        headers.insert(
            axum::http::HeaderName::from_static(UDP_RECORDS_HEADER),
            axum::http::HeaderValue::from_static(UDP_RECORDS_ENABLED),
        );
    }
}

/// The edge decision a session-creating XHTTP request has already committed to
/// by the time it answers.
///
/// Resolved *here*, before the response, for every carrier this path serves — SS,
/// VLESS and SS-UDP alike: the echo has to say which id the client should come
/// back with, and only the home's answer settles that.
pub(in crate::server::transport) struct XhttpEdge {
    /// An upstream on the home. `None` when this request is not relaying one:
    /// not clustered, an own-shard id, or a home that refused (no such park —
    /// the ordinary answer now that fresh sessions are never created over the
    /// mesh).
    pub(in crate::server::transport) stream: Option<EdgeUpstream>,
}

impl XhttpEdge {
    /// Nothing relays: serve this request locally.
    pub(in crate::server::transport::xhttp) fn local() -> Self {
        Self { stream: None }
    }

    /// The resume id to record on a new session — and exactly the id the
    /// response echoes.
    ///
    /// Defers to [`edge_session_id`], the same decision the WS and h3 upgrades
    /// make: the presented id when the home admitted the relay, the locally
    /// minted one when it did not.
    pub(in crate::server::transport) fn issued_id(
        &self,
        resume: &ResumeContext,
    ) -> Option<SessionId> {
        edge_session_id(self.stream.as_ref(), resume)
    }

    /// The response echo a relayed session answers with, or `None` when this
    /// request is not relaying one and the caller's local echo stands.
    ///
    /// Read before `self` moves into [`spawn_relay`] and handed to
    /// [`XhttpRegistry::get_or_create`], which records it on the session so that
    /// every later request on the same id answers with it too — an attaching
    /// request has no relay of its own to ask. Ignored when the id is already
    /// live: whatever created that session settled its echo.
    /// [`ResumeResponseEcho`] is `Copy`.
    pub(in crate::server::transport) fn relayed_echo(&self) -> Option<ResumeResponseEcho> {
        self.stream.as_ref().map(|edge| edge.echo)
    }
}

/// Resolves the edge decision for one XHTTP request, opening the mesh relay
/// before the caller answers.
///
/// Every carrier terminates its client crypto here, so the home is asked only
/// for the park behind the resume id — and it is asked *now*, not from inside the
/// relay task, because the response is what tells the client which session id
/// continues. A home that refuses must therefore be known before the headers go
/// out, exactly as on the WS and h3 upgrades.
///
/// Only a session-creating request may open a relay. Callers enforce that from
/// their side — a packet-up POST calls this only on `seq == 0`, the shape that
/// can create — and the registry check below covers the rest: an id already live
/// is being served by whatever request created it, so a relay opened here would
/// be dropped unused, resetting a stream the home has already acked for nothing.
/// That check races with a concurrent creator; losing that race costs one such
/// wasted open and nothing else.
pub(in crate::server::transport::xhttp) async fn xhttp_edge(
    cluster: Option<&Arc<ClusterCtx>>,
    services: &Services,
    registry: &XhttpRegistry,
    route: &XhttpRoute,
    session_id: &str,
    headers: &HeaderMap,
    peer_addr: SocketAddr,
) -> XhttpEdge {
    if registry.get(session_id).is_some() {
        return XhttpEdge::local();
    }
    let Some(cluster) = cluster else {
        return XhttpEdge::local();
    };
    let (RouteDecision::Relay(shard), Some(advert)) =
        edge_route(headers, services.orphan_registry.cluster_identity())
    else {
        return XhttpEdge::local();
    };
    // SS-UDP frames the mesh stream as datagrams — its packets are atomic, and a
    // byte splice would destroy the boundary the home's router keys on. The rest
    // is identical across the three carriers.
    let (metrics, orphan_registry, protocol, framing) = match route {
        XhttpRoute::Ss(_) => (
            &services.tcp_server.metrics,
            &services.tcp_server.orphan_registry,
            MeshProtocol::Ss,
            MeshFraming::Tcp,
        ),
        XhttpRoute::Vless(_) => (
            &services.vless_server.metrics,
            &services.vless_server.orphan_registry,
            MeshProtocol::Vless,
            MeshFraming::Tcp,
        ),
        XhttpRoute::SsUdp(_) => (
            &services.udp_server.metrics,
            &services.udp_server.orphan_registry,
            MeshProtocol::Ss,
            MeshFraming::Udp,
        ),
    };
    let stream = open_edge_relay(cluster, shard, &advert, framing, protocol, peer_addr)
        .await
        .map(|(pooled, shape)| {
            edge_upstream(pooled, shape, &advert, cluster, metrics, orphan_registry)
        });
    XhttpEdge { stream }
}

/// Spawn the per-session relay task for whichever protocol this base
/// path carries. VLESS rides `run_vless_relay`; SS rides the same
/// `run_tcp_relay` the WS path uses, and SS-UDP the same `run_udp_relay` — all
/// three are generic over the frame-oriented [`XhttpDuplex`] socket, so only the
/// route context and the metrics `AppProtocol` label differ. When `edge` carries
/// a relay (a foreign-shard resume on a clustered node), the session's *upstream*
/// lives on the home and the caller already opened it; the client is
/// authenticated here whichever way it goes.
/// Returns `false` when the process-wide relay-task ceiling
/// (`tuning.xhttp_max_concurrent_relay_tasks`) is reached: no task is spawned,
/// the just-created registry slot is torn down, and the caller must reject the
/// request with HTTP 503. Returns `true` once the relay task is spawned.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub(in crate::server::transport::xhttp) fn spawn_relay(
    session: Arc<XhttpSession>,
    services: &Arc<Services>,
    registry: Arc<XhttpRegistry>,
    route: XhttpRoute,
    base_path: Arc<str>,
    protocol: Protocol,
    peer_addr: SocketAddr,
    resume: ResumeContext,
    edge: XhttpEdge,
) -> bool {
    // Already resolved before the response went out, for every carrier.
    let XhttpEdge { stream: edge_stream } = edge;
    // Reserve a slot against the global relay-task ceiling before spawning.
    // Held for the relay task's lifetime (moved into the spawned future) so
    // the semaphore reflects in-flight work.
    let relay_permit = match registry.try_acquire_relay_permit() {
        RelayPermit::Acquired(permit) => permit,
        RelayPermit::AtCapacity => {
            // `get_or_create` already inserted the registry slot; tear it down
            // so a session with no relay driving it does not linger until idle
            // eviction. The caller responds 503.
            session.close();
            registry.remove_session_if_same(&session.id, &session);
            services
                .tcp_server
                .metrics
                .record_xhttp_session_rejected(protocol, "max_relay_tasks");
            warn!(base = %base_path, "xhttp global relay-task limit reached; rejecting session");
            return false;
        },
    };
    let session_for_task = Arc::clone(&session);
    let session_id = Arc::clone(&session.id);
    let topology_anchor = session.topology_anchor.as_ref().map(Arc::downgrade);
    match route {
        XhttpRoute::Vless(route) => {
            let server = Arc::clone(&services.vless_server);
            // Resolve the carrier-padding scheme before `base_path` moves into
            // the route context (mirrors the SS-over-XHTTP arm below).
            let padding = crate::server::transport::carrier_padding::scheme_for_path(&base_path);
            let route_ctx = VlessWsRouteCtx {
                users: Arc::clone(&route.users),
                protocol,
                path: base_path,
                candidate_users: Arc::clone(&route.candidate_users),
                padding,
                peer: Some(peer_addr.ip()),
            };
            let metrics_session =
                server
                    .metrics
                    .open_websocket_session(Transport::Tcp, protocol, AppProtocol::Vless);
            crate::server::topology::spawn_with_anchor(topology_anchor, async move {
                let _relay_permit = relay_permit;
                // Cluster edge (v5): the client is authenticated here whichever
                // way this goes — only the upstream may live on the home. A home
                // holding no park refused back in `xhttp_edge`, and this node
                // serves a fresh local session over the very same duplex.
                let (resume, upstream) = match edge_stream {
                    Some(edge) => (edge.resume, edge.source),
                    None => (resume, UpstreamSource::Direct),
                };
                let socket = XhttpDuplex::with_udp_records(Arc::clone(&session_for_task), false);
                // UDP over HTTP/3 datagrams, on the h3 carrier only, read from
                // the session as its anchor requests attach them (as on the
                // SS-UDP arm below). Only a plain VLESS-UDP session uses them;
                // the relay declines them for any other command.
                let datagram =
                    (protocol == Protocol::XhttpH3).then(|| session_for_task.datagram_anchor());
                let result = run_vless_relay::<XhttpDuplex>(
                    socket, &server, &route_ctx, resume, upstream, datagram,
                )
                .await;
                // Always drop the registry slot: even on a clean exit
                // the session id should not be reused for a fresh
                // handshake.
                session_for_task.close();
                registry.remove_session_if_same(&session_id, &session_for_task);
                finish_ws_session(metrics_session, classify_relay_result(result), "vless");
            });
        },
        XhttpRoute::Ss(route) => {
            let server = Arc::clone(&services.tcp_server);
            // SS-over-XHTTP TCP rides the same `run_tcp_relay` as SS-over-WS
            // (via the `XhttpDuplex` WsSocket adapter), so padding is resolved
            // and applied here exactly like the WS path — the relay's decode
            // (uplink) and `ChannelSink` encode (downlink) cover both carriers.
            let padding = crate::server::transport::carrier_padding::scheme_for_path(&base_path);
            let route_ctx = WsTcpRouteCtx {
                users: Arc::clone(&route.users),
                protocol,
                path: base_path,
                candidate_users: Arc::clone(&route.candidate_users),
                peer_user_cache: Arc::clone(&route.peer_user_cache),
                padding,
            };
            let metrics_session = server.metrics.open_websocket_session(
                Transport::Tcp,
                protocol,
                AppProtocol::Shadowsocks,
            );
            crate::server::topology::spawn_with_anchor(topology_anchor, async move {
                let _relay_permit = relay_permit;
                // Cluster edge (v5): the client is authenticated here whichever
                // way this goes — only the upstream may live on the home. A home
                // holding no park refused back in `xhttp_edge`, and this node
                // serves a fresh local session over the very same duplex.
                let (resume, upstream) = match edge_stream {
                    Some(edge) => (edge.resume, edge.source),
                    None => (resume, UpstreamSource::Direct),
                };
                let socket = XhttpDuplex::with_udp_records(Arc::clone(&session_for_task), false);
                let result = run_tcp_relay::<XhttpDuplex>(
                    socket,
                    &server,
                    &route_ctx,
                    resume,
                    Some(peer_addr),
                    upstream,
                )
                .await;
                session_for_task.close();
                registry.remove_session_if_same(&session_id, &session_for_task);
                finish_ws_session(metrics_session, classify_relay_result(result), "ss");
            });
        },
        XhttpRoute::SsUdp(route) => {
            let server = Arc::clone(&services.udp_server);
            // Combined-SS base resolves the same scheme as the TCP leg (both
            // reach here via the shared base path), so listing the base path
            // pads both legs uniformly.
            let padding = crate::server::transport::carrier_padding::scheme_for_path(&base_path);
            let route_ctx = Arc::new(UdpRouteCtx {
                users: Arc::clone(&route.users),
                protocol,
                path: base_path,
                candidate_users: Arc::clone(&route.candidate_users),
                padding,
                session_key_cache: Arc::clone(&route.session_key_cache),
            });
            let metrics_session = server.metrics.open_websocket_session(
                Transport::Udp,
                protocol,
                AppProtocol::Shadowsocks,
            );
            crate::server::topology::spawn_with_anchor(topology_anchor, async move {
                let _relay_permit = relay_permit;
                // Cluster edge (v5): the client's SS-UDP crypto is terminated
                // here whichever way this goes — only the NAT entries may live on
                // the home, reached over a datagram-framed mesh stream so each
                // packet stays atomic. A home holding no park refused back in
                // `xhttp_edge`, and this node serves a fresh local session over
                // the very same duplex.
                let (resume, upstream) = match edge_stream {
                    Some(edge) => (edge.resume, edge.source),
                    None => (resume, UpstreamSource::Direct),
                };
                // Datagram record framing, negotiated by the request that
                // created this session (see `negotiate_udp_records`). The
                // duplex recovers packet boundaries from the carrier's byte
                // stream on the way in and re-frames them on the way out.
                let socket = XhttpDuplex::with_udp_records(
                    Arc::clone(&session_for_task),
                    session_for_task.udp_records(),
                );
                // UDP over HTTP/3 datagrams, on the h3 carrier only. The anchor
                // request may attach its route after this relay starts (a
                // packet-up POST can create the session before the GET), so
                // the relay reads routes from the session as they come; the
                // datagram carries the bare packet, without the record
                // framing the stream above uses.
                let datagram =
                    (protocol == Protocol::XhttpH3).then(|| session_for_task.datagram_anchor());
                let result = run_udp_relay::<XhttpDuplex>(
                    socket, server, route_ctx, resume, upstream, datagram,
                )
                .await;
                session_for_task.close();
                registry.remove_session_if_same(&session_id, &session_for_task);
                finish_ws_session(metrics_session, classify_relay_result(result), "ss-udp");
            });
        },
    }
    true
}

/// Demote benign h3-shutdown / probe-rejection so dashboards stay
/// consistent across transports. A no-op mapping today (both `Err`
/// arms return the error) but keeps the hooks wired for both relays.
fn classify_relay_result(result: anyhow::Result<()>) -> anyhow::Result<()> {
    match result {
        Ok(()) => Ok(()),
        Err(error) if is_normal_h3_shutdown(&error) || sink::is_handshake_rejected(&error) => {
            Err(error)
        },
        Err(error) => Err(error),
    }
}

fn parse_seq(headers: &HeaderMap) -> Option<u64> {
    headers.get(SEQ_HEADER)?.to_str().ok()?.trim().parse::<u64>().ok()
}

fn resolve_route(state: &XhttpAxumState, session_id: &str) -> Option<XhttpRoute> {
    let routes_snap = state.parent.routes.load();
    let base = state.base_path.as_ref();
    let route = match state.protocol {
        XhttpAppProtocol::Vless => {
            routes_snap.xhttp_vless.get(base).cloned().map(XhttpRoute::Vless)
        },
        XhttpAppProtocol::Ss => routes_snap.xhttp_ss.get(base).cloned().map(XhttpRoute::Ss),
        XhttpAppProtocol::SsUdp => {
            routes_snap.xhttp_ss_udp.get(base).cloned().map(XhttpRoute::SsUdp)
        },
        // Combined path: the session-id's first character is the hidden
        // TCP/UDP discriminator. Decode it to pick the matching table; a
        // non-encoding id (e.g. a stray third-party client) defaults to TCP.
        XhttpAppProtocol::SsCombined => match decode_kind(session_id) {
            SsPathKind::Tcp => routes_snap.xhttp_ss.get(base).cloned().map(XhttpRoute::Ss),
            SsPathKind::Udp => routes_snap.xhttp_ss_udp.get(base).cloned().map(XhttpRoute::SsUdp),
        },
    };
    drop(routes_snap);
    route
}

fn protocol_from_http_version(version: Version) -> Protocol {
    // XHTTP is its own protocol family on the metrics dashboard:
    // map each HTTP version to its XHTTP-flavoured `Protocol`
    // variant rather than the generic Http1/Http2/Http3, so a
    // Grafana panel can split XHTTP from WebSocket-over-h*
    // cleanly. h1 is reachable for `mode=packet-up` (each packet
    // is its own short request, no full-duplex needed); stream-one
    // rejects h1 with 505 upstream and never lands here on h1.
    match version {
        Version::HTTP_2 => Protocol::XhttpH2,
        Version::HTTP_3 => Protocol::XhttpH3,
        _ => Protocol::XhttpH1,
    }
}

fn apply_response_masquerade(headers: &mut HeaderMap) {
    for (name, value) in masquerade_response_headers() {
        headers.insert(name, value);
    }
    let (name, value) = generate_padding_header();
    headers.insert(name, value);
}

fn short_status(status: StatusCode) -> Response {
    let mut response = status.into_response();
    let (name, value) = generate_padding_header();
    response.headers_mut().insert(name, value);
    response
}

#[cfg(test)]
#[path = "tests/handlers.rs"]
mod tests;
