use super::auth::{
    ROOT_HTTP_AUTH_MAX_FAILURES, build_not_found_response, build_root_http_auth_challenge_response,
    build_root_http_auth_forbidden_response, build_root_http_auth_success_response,
    parse_failed_root_auth_attempts, parse_root_http_auth_password, password_matches_any_user,
};

use std::{net::SocketAddr, sync::Arc};

use axum::{
    body::Body,
    extract::{ConnectInfo, OriginalUri, State},
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
};
use tracing::{debug, warn};

use crate::metrics::{DisconnectReason, Metrics, WebSocketSessionGuard};

use super::state::AppState;

pub(in crate::server) mod carrier_padding;
mod diagnostic_control;
mod fallback;
mod frame_writer;
mod h3_datagram;
mod held_header;
pub(in crate::server) mod mesh_relay;
pub(in crate::server) mod owf;
mod proxy_protocol;
mod resume_headers;
pub(in crate::server) mod session_socket;
pub(in crate::server) mod sink;
pub(in crate::server) mod sni_fallback;
mod tcp;
mod tcp_linger;
pub(in crate::server) mod throughput_monitor;
mod udp;
pub(in crate::server) mod upstream_source;
mod vless;
mod vless_mux;
mod vless_udp;
mod xhttp;

pub(in crate::server) use fallback::{
    HttpFallbackContext, h3_fallback_handle, http_fallback_handler, unmatched_route_response,
};
pub(in crate::server) use h3_datagram::{
    H3DatagramRoute, apply_udp_datagram_echo, offers_udp_datagrams,
};
pub(in crate::server) use owf::{
    OwfAxumState, OwfH1Registry, OwfRoute, OwfUser, owf_h1_get_handler, owf_h1_post_handler,
    owf_h2_handler, owf_h3_handle,
};
#[cfg(test)]
pub(in crate::server) use owf::{OwfDownlinkSink, OwfUplinkSource, run_owf_session};
pub(in crate::server) use resume_headers::{ResumeContext, edge_route};
pub(in crate::server) use tcp::{WsTcpRouteCtx, WsTcpServerCtx};
pub(in crate::server) use udp::{UdpRouteCtx, UdpServerCtx};
pub(in crate::server) use upstream_source::UpstreamSource;
pub(in crate::server) use vless::{VlessWsRouteCtx, VlessWsServerCtx};
pub(in crate::server) use xhttp::{
    XhttpAppProtocol, XhttpAxumState, XhttpH3Ctx, XhttpRegistry, XhttpRegistryLimits, XhttpRoute,
    generate_anonymous_xhttp_session_id, handle_xhttp_h3_request, is_malformed_xhttp_request,
    xhttp_handler, xhttp_handler_no_session, xhttp_handler_with_path_seq,
};
// Only the integration test in `server/tests/xhttp.rs` names this enum by path;
// production handlers reach it directly through the `xhttp` module.
#[cfg(test)]
pub(in crate::server) use owf::relay_tcp::map_connect_error as map_owf_connect_error;
#[cfg(test)]
pub(in crate::server) use xhttp::SessionSlot;

pub(super) async fn root_http_auth_handler(
    State(state): State<AppState>,
    OriginalUri(uri): OriginalUri,
    method: Method,
    headers: HeaderMap,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    request: axum::extract::Request,
) -> Response {
    if !state.auth.http_root_auth || !matches!(method, Method::GET | Method::HEAD) {
        return unmatched_route_response(&state, peer_addr, uri, request).await;
    }

    let ip = peer_addr.ip();
    let cookie_attempts = parse_failed_root_auth_attempts(&headers);
    let server_attempts = state.auth.rate_limiter.failed_attempts(ip);
    let current_attempts = cookie_attempts.max(server_attempts);

    if current_attempts >= ROOT_HTTP_AUTH_MAX_FAILURES {
        return build_root_http_auth_forbidden_response(Body::empty());
    }

    let users_snap = state.auth.users.load();
    match parse_root_http_auth_password(&headers) {
        Some(password) if password_matches_any_user(users_snap.0.as_ref(), &password) => {
            state.auth.rate_limiter.reset(ip);
            build_root_http_auth_success_response(Body::empty())
        },
        Some(_) => {
            let failed_attempts = state.auth.rate_limiter.record_failure(ip, cookie_attempts);
            if failed_attempts >= ROOT_HTTP_AUTH_MAX_FAILURES {
                build_root_http_auth_forbidden_response(Body::empty())
            } else {
                build_root_http_auth_challenge_response(
                    failed_attempts,
                    state.auth.http_root_realm.as_ref(),
                    Body::empty(),
                )
            }
        },
        None => build_root_http_auth_challenge_response(
            current_attempts,
            state.auth.http_root_realm.as_ref(),
            Body::empty(),
        ),
    }
}

pub(super) async fn not_found_handler() -> Response {
    build_not_found_response(Body::empty())
}

pub(super) async fn metrics_handler(State(metrics): State<Arc<Metrics>>) -> impl IntoResponse {
    (
        StatusCode::OK,
        [("content-type", "text/plain; version=0.0.4; charset=utf-8")],
        metrics.render_prometheus(),
    )
}

pub(super) fn finish_session(
    session: WebSocketSessionGuard,
    result: anyhow::Result<()>,
    kind: &'static str,
) {
    let outcome = match result {
        Ok(()) => DisconnectReason::Normal,
        Err(error) => {
            if is_normal_h3_shutdown(&error) {
                debug!(?error, "{kind} connection closed normally");
                DisconnectReason::Normal
            } else if is_expected_close(&error) {
                debug!(?error, "{kind} connection closed abruptly");
                DisconnectReason::ClientDisconnect
            } else if sink::is_handshake_rejected(&error) {
                debug!(?error, "{kind} session rejected at handshake");
                DisconnectReason::HandshakeRejected
            } else {
                warn!(?error, "{kind} connection terminated with error");
                DisconnectReason::Error
            }
        },
    };
    session.finish(outcome);
}

/// A benign cause for a WebSocket/QUIC connection to end without having to
/// log it as an error. Derived from the cause chain by downcasting to concrete
/// error types so that renaming a `Display` impl upstream cannot silently
/// demote a real error to a benign close.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BenignClose {
    /// Peer went away without completing the close handshake (TCP reset,
    /// broken pipe, UnexpectedEof on the socket, etc.).
    PeerAbort,
    /// Graceful HTTP/3 shutdown: `H3_NO_ERROR` from either side.
    H3NoError,
    /// QUIC idle timeout. Benign when a client simply stops talking.
    QuicTimeout,
}

fn classify_cause(cause: &(dyn std::error::Error + 'static)) -> Option<BenignClose> {
    if let Some(io) = cause.downcast_ref::<std::io::Error>() {
        return classify_io(io);
    }
    if let Some(hy) = cause.downcast_ref::<hyper::Error>() {
        return classify_hyper(hy);
    }
    if let Some(qc) = cause.downcast_ref::<quinn::ConnectionError>() {
        return classify_quinn(qc);
    }
    if let Some(h3) = cause.downcast_ref::<h3::error::ConnectionError>() {
        return classify_h3_connection(h3);
    }
    if let Some(h3) = cause.downcast_ref::<h3::error::StreamError>() {
        return classify_h3_stream(h3);
    }
    None
}

fn classify_io(err: &std::io::Error) -> Option<BenignClose> {
    use std::io::ErrorKind::*;
    match err.kind() {
        ConnectionReset | BrokenPipe | UnexpectedEof | ConnectionAborted => {
            Some(BenignClose::PeerAbort)
        },
        Other => classify_stringified_h3(&err.to_string()),
        _ => None,
    }
}

fn classify_hyper(err: &hyper::Error) -> Option<BenignClose> {
    if err.is_canceled() || err.is_incomplete_message() || err.is_closed() {
        Some(BenignClose::PeerAbort)
    } else {
        None
    }
}

fn classify_quinn(err: &quinn::ConnectionError) -> Option<BenignClose> {
    match err {
        quinn::ConnectionError::ApplicationClosed(close) if close.error_code.into_inner() == 0 => {
            Some(BenignClose::H3NoError)
        },
        quinn::ConnectionError::LocallyClosed | quinn::ConnectionError::Reset => {
            Some(BenignClose::PeerAbort)
        },
        quinn::ConnectionError::TimedOut => Some(BenignClose::QuicTimeout),
        _ => None,
    }
}

fn classify_h3_connection(err: &h3::error::ConnectionError) -> Option<BenignClose> {
    if err.is_h3_no_error() {
        return Some(BenignClose::H3NoError);
    }
    // h3::error::ConnectionError has `#[non_exhaustive]` variants so we cannot
    // match on `Timeout` directly; fall back to its Display string, which is
    // part of the public surface we already depend on.
    classify_stringified_h3(&err.to_string())
}

fn classify_h3_stream(err: &h3::error::StreamError) -> Option<BenignClose> {
    // `StreamError` exposes no public accessor and its variants are
    // `#[non_exhaustive]`; the Display impl is the only stable surface.
    classify_stringified_h3(&err.to_string())
}

fn classify_stringified_h3(msg: &str) -> Option<BenignClose> {
    if msg.contains("ApplicationClose: H3_NO_ERROR") || msg.contains("ApplicationClose: 0x0") {
        Some(BenignClose::H3NoError)
    } else if msg.contains("Connection error: Timeout") {
        Some(BenignClose::QuicTimeout)
    } else {
        None
    }
}

fn classify_error(error: &anyhow::Error) -> Option<BenignClose> {
    error.chain().find_map(classify_cause)
}

pub(super) fn is_expected_close(error: &anyhow::Error) -> bool {
    classify_error(error).is_some() || has_tls_close_notify(error)
}

pub(super) fn is_normal_h3_shutdown(error: &anyhow::Error) -> bool {
    matches!(classify_error(error), Some(BenignClose::H3NoError))
}

// rustls 0.23 signals this condition via an opaque `io::Error` whose kind is
// `Other` and whose message is the only distinguishing marker, so we keep a
// narrow string check here rather than downcasting.
fn has_tls_close_notify(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .to_string()
            .contains("peer closed connection without sending TLS close_notify")
    })
}

#[cfg(test)]
mod tests;
