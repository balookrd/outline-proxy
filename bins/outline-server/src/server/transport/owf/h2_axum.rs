//! Axum HTTP/2 handler for `[[endpoint]] kind = "owf"`.

use std::{convert::Infallible, net::SocketAddr, sync::Arc};

use axum::{
    body::Body,
    extract::{ConnectInfo, OriginalUri, Request, State},
    http::{Method, StatusCode, Version},
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use futures_util::StreamExt;
use http_body_util::StreamBody;
use hyper::body::Frame;
use tokio::sync::mpsc;
use tracing::debug;

use super::super::unmatched_route_response;
use super::OWF_DOWNLINK_CHANNEL_CAPACITY;
use super::auth::{
    apply_owf_response_headers, build_random_accept_marker, extract_authority,
    verify_request_cookie,
};
use super::h1_packet_up::OwfH1RelayPermit;
use super::relay_tcp::{OwfDownlinkSink, OwfUplinkSource, run_owf_session};
use crate::metrics::Protocol;
use crate::server::state::AppState;

pub(in crate::server) async fn owf_h2_handler(
    State(state): State<AppState>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    OriginalUri(uri): OriginalUri,
    request: Request,
) -> Response {
    let snap = state.routes.load_full();
    let Some(route) = snap.owf.get(uri.path()).cloned() else {
        return unmatched_route_response(&state, peer_addr, uri, request).await;
    };

    if request.method() != Method::POST {
        state
            .services
            .tcp_server
            .metrics
            .record_owf_auth_reject("h2", "method");
        debug!(%peer_addr, carrier = "h2", reason = "method", "OWF auth rejected");
        return unmatched_route_response(&state, peer_addr, uri, request).await;
    }
    if request.version() != Version::HTTP_2 {
        state
            .services
            .tcp_server
            .metrics
            .record_owf_auth_reject("h2", "version");
        debug!(%peer_addr, carrier = "h2", reason = "version", "OWF auth rejected");
        return unmatched_route_response(&state, peer_addr, uri, request).await;
    }

    let Some(authority) = extract_authority(request.uri(), request.headers()) else {
        state
            .services
            .tcp_server
            .metrics
            .record_owf_auth_reject("h2", "authority");
        debug!(%peer_addr, carrier = "h2", reason = "authority", "OWF auth rejected");
        return unmatched_route_response(&state, peer_addr, uri, request).await;
    };
    let Some((user, cookie_nonce)) =
        verify_request_cookie(request.headers(), &route, authority, uri.path())
    else {
        state
            .services
            .tcp_server
            .metrics
            .record_owf_auth_reject("h2", "cookie");
        debug!(%peer_addr, carrier = "h2", reason = "cookie", "OWF auth rejected");
        return unmatched_route_response(&state, peer_addr, uri, request).await;
    };
    let user = user.clone();

    let relay_permit = match state.services.owf_h1_registry.try_acquire_relay_permit() {
        OwfH1RelayPermit::Acquired(permit) => permit,
        OwfH1RelayPermit::AtCapacity => {
            state
                .services
                .tcp_server
                .metrics
                .record_xhttp_session_rejected(Protocol::XhttpH2, "max_relay_tasks");
            state
                .services
                .tcp_server
                .metrics
                .record_owf_auth_reject("h2", "capacity");
            debug!(%peer_addr, carrier = "h2", reason = "capacity", "OWF auth rejected");
            return unmatched_route_response(&state, peer_addr, uri, request).await;
        },
    };

    let marker = build_random_accept_marker(&user.auth_key, &cookie_nonce);
    state
        .services
        .tcp_server
        .metrics
        .add_owf_frame_bytes("h2", "down", "pad", marker.len() as u64);
    let (tx, rx) = mpsc::channel::<Bytes>(OWF_DOWNLINK_CHANNEL_CAPACITY);
    let rx_stream = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv()
            .await
            .map(|chunk| (Ok::<_, Infallible>(Frame::data(chunk)), rx))
    });
    let body_stream =
        futures_util::stream::once(std::future::ready(Ok::<_, Infallible>(Frame::data(marker))))
            .chain(rx_stream);
    let body = Body::new(StreamBody::new(Box::pin(body_stream)));

    let mut response = (StatusCode::OK, body).into_response();
    apply_owf_response_headers(response.headers_mut());

    let uplink = OwfUplinkSource::H2(request.into_body().into_data_stream());
    let sink = OwfDownlinkSink::H2(tx);
    let services = Arc::clone(&state.services);
    crate::server::topology::spawn_with_carrier(async move {
        let _relay_permit = relay_permit;
        run_owf_session(uplink, sink, services, user, peer_addr, Protocol::XhttpH2, None).await;
    });

    response
}
