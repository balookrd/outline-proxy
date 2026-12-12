//! HTTP/3 handler for `[[endpoint]] kind = "owf"`.

use std::{net::SocketAddr, sync::Arc, time::SystemTime};

use anyhow::{Context, Result, anyhow};
use axum::http::{self, HeaderValue, Method, StatusCode, Version, header};

use super::super::h3_datagram::H3DatagramRoute;
use super::super::h3_fallback_handle;
use super::OwfRoute;
use super::auth::{
    apply_owf_response_headers, build_random_accept_marker, extract_authority,
    verify_request_cookie,
};
use super::h1_packet_up::OwfH1RelayPermit;
use super::relay_tcp::{OwfDownlinkSink, OwfUplinkSource, run_owf_session};
use crate::metrics::Protocol;
use crate::server::h3::{
    H3ConnectionCtx,
    http::{H3ConnectionDatagrams, h3_http_response},
    vendored::{H3RequestStream, request_quarter_stream_id},
};

async fn reject_to_h3_fallback(
    request: http::Request<()>,
    mut stream: H3RequestStream,
    ctx: Arc<H3ConnectionCtx>,
    peer_addr: SocketAddr,
) -> Result<()> {
    let path = request.uri().path().to_owned();
    let is_root_auth = path == "/"
        && ctx.auth.http_root_auth
        && matches!(*request.method(), Method::GET | Method::HEAD);
    if !is_root_auth
        && let Some(fb) = ctx.http_fallback.as_ref()
        && fb.config.apply_to_h3
    {
        return h3_fallback_handle(request, stream, Arc::clone(fb), peer_addr).await;
    }

    let response =
        h3_http_response(&ctx.auth, peer_addr.ip(), request.method(), &path, request.headers());
    stream
        .send_response(response)
        .await
        .context("failed to send HTTP/3 plain response")?;
    let _ = stream.finish().await;
    Ok(())
}

pub(in crate::server) async fn owf_h3_handle(
    request: http::Request<()>,
    mut stream: H3RequestStream,
    ctx: Arc<H3ConnectionCtx>,
    route: Arc<OwfRoute>,
    peer_addr: SocketAddr,
    datagrams: H3ConnectionDatagrams,
) -> Result<()> {
    if request.method() != Method::POST || request.version() != Version::HTTP_3 {
        return reject_to_h3_fallback(request, stream, ctx, peer_addr).await;
    }

    let path = request.uri().path();
    let Some(authority) = extract_authority(request.uri(), request.headers()) else {
        return reject_to_h3_fallback(request, stream, ctx, peer_addr).await;
    };
    let Some((user, cookie_nonce)) =
        verify_request_cookie(request.headers(), &route, authority, path)
    else {
        return reject_to_h3_fallback(request, stream, ctx, peer_addr).await;
    };
    let user = user.clone();

    let relay_permit = match ctx.services.owf_h1_registry.try_acquire_relay_permit() {
        OwfH1RelayPermit::Acquired(permit) => permit,
        OwfH1RelayPermit::AtCapacity => {
            ctx.services
                .tcp_server
                .metrics
                .record_xhttp_session_rejected(Protocol::XhttpH3, "max_relay_tasks");
            return reject_to_h3_fallback(request, stream, ctx, peer_addr).await;
        },
    };

    let marker = build_random_accept_marker(&user.auth_key, &cookie_nonce);
    let mut response = http::Response::builder()
        .status(StatusCode::OK)
        .body(())
        .map_err(|e| anyhow!("failed to build OWF H3 response: {e}"))?;
    apply_owf_response_headers(response.headers_mut());
    if let Ok(date_val) = HeaderValue::from_str(&httpdate::fmt_http_date(SystemTime::now())) {
        response.headers_mut().insert(header::DATE, date_val);
    }

    // Register H3 DATAGRAM route before sending the HTTP response headers so the client's
    // first datagram cannot race ahead of route installation.
    let datagram_route = datagrams.map(|(connection, demux)| {
        let quarter_stream_id = request_quarter_stream_id(&stream);
        H3DatagramRoute {
            connection,
            quarter_stream_id,
            registration: demux.register(quarter_stream_id),
        }
    });

    stream
        .send_response(response)
        .await
        .context("failed to send OWF H3 response headers")?;
    let (mut send_half, recv_half) = stream.split();
    send_half
        .send_data(marker)
        .await
        .context("failed to send OWF H3 accept marker")?;

    let uplink = OwfUplinkSource::H3(recv_half);
    let sink = OwfDownlinkSink::h3(send_half);
    let services = Arc::clone(&ctx.services);
    tokio::spawn(async move {
        let _relay_permit = relay_permit;
        run_owf_session(uplink, sink, services, user, peer_addr, Protocol::XhttpH3, datagram_route)
            .await;
    });

    Ok(())
}
