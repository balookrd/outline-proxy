//! HTTP/3 inbound adapter for the fallback reverse-proxy. When
//! `[http_fallback]` is set with `apply_to_h3 = true`, requests on
//! the QUIC listener that did not match an XHTTP / WS-over-h3 path
//! and are not the `/` auth-root challenge are forwarded to the
//! configured upstream backend, exactly like the h1 listener does.
//!
//! Implementation notes:
//! - Request body is buffered before forwarding. Fallback traffic is
//!   typically small (probes, idle pings, GETs from active scanners
//!   touching `/`) — splitting the `RequestStream` and streaming both
//!   halves concurrently would buy throughput on a path that is not
//!   on the hot path. If anyone ever points high-volume uploads at
//!   the fallback we can revisit.
//! - Response body is *streamed* — `hyper::body::Incoming` is pumped
//!   chunk-by-chunk into `h3::server::RequestStream::send_data`, so a
//!   masquerade backend serving a large file or an SSE feed flows
//!   through without the server holding the whole response in RAM.
//! - PROXY-protocol uses `PpTransport::Dgram` because the inbound is
//!   QUIC/UDP. v1 is forbidden at config-load time (RFC 9000 / v1
//!   spec only define TCP), so by the time we get here we always
//!   emit v2.
//! - `X-Forwarded-Proto` is always `https` — QUIC is encrypted by
//!   spec, there is no "plain h3" listener.

use std::{net::SocketAddr, sync::Arc};

use anyhow::{Context, Result};
use axum::http;
use bytes::{Buf, Bytes, BytesMut};
use h3::server::RequestStream;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::{io::AsyncWriteExt, net::TcpStream, time::Duration};
use tracing::{debug, warn};

use super::shared::{
    HttpFallbackContext, build_upstream_parts, collect_connection_tokens, is_hop_by_hop,
};
use crate::config::BackendProto;
use crate::server::transport::proxy_protocol::{PpTransport, encode_proxy_protocol};

type H3Stream = RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

/// Upper bound on the request body we buffer before forwarding to the
/// backend. The h3 fallback is a catch-all that any unauthenticated
/// probe can POST to, and unlike the h1 adapter (which streams the body
/// straight into hyper) we hold the whole body in RAM to hand hyper a
/// `Full<Bytes>`. Without a cap a single request could balloon memory,
/// multiplied by `H3_MAX_CONCURRENT_STREAMS`. Mirrors XHTTP's
/// `MAX_POST_BYTES`; fallback traffic is small by design, so 256 KiB is
/// generous for the legitimate probe/GET workload this path serves.
const MAX_FALLBACK_BODY_BYTES: usize = 256 * 1024;

pub(in crate::server) async fn h3_fallback_handle(
    request: http::Request<()>,
    stream: H3Stream,
    ctx: Arc<HttpFallbackContext>,
    peer_addr: SocketAddr,
) -> Result<()> {
    let timeout = Duration::from_secs(ctx.config.request_timeout_secs);
    match tokio::time::timeout(timeout, proxy_h3_to_backend(request, stream, ctx, peer_addr)).await
    {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => {
            warn!(?error, "h3 fallback proxy failed");
            Err(error)
        },
        Err(_) => {
            // Caller already saw the timeout via the warn! emitted in
            // the timeout branch; the stream is dropped, which closes
            // the QUIC bidi cleanly.
            warn!(timeout_secs = timeout.as_secs(), "h3 fallback proxy timed out");
            Ok(())
        },
    }
}

/// Maximum idle gap while draining an H3 request body before forwarding the
/// received prefix to the fallback backend. Regular short requests finish
/// within microseconds; open-ended streaming POSTs (like OWF/XHTTP probes with a
/// wrong secret that keep the request body open while awaiting response headers)
/// must not deadlock waiting for client EOF.
const FALLBACK_BODY_IDLE_TIMEOUT: Duration = Duration::from_millis(50);

async fn proxy_h3_to_backend(
    request: http::Request<()>,
    mut stream: H3Stream,
    ctx: Arc<HttpFallbackContext>,
    peer_addr: SocketAddr,
) -> Result<()> {
    // Check explicit Content-Length before buffering or dialling the backend.
    if let Some(cl) = request
        .headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok())
        && cl > MAX_FALLBACK_BODY_BYTES
    {
        warn!(
            content_length = cl,
            cap = MAX_FALLBACK_BODY_BYTES,
            "h3 fallback request Content-Length exceeded cap; rejecting with 413"
        );
        return respond_with_status(stream, http::StatusCode::PAYLOAD_TOO_LARGE).await;
    }

    // Drain the request body up-front up to `MAX_FALLBACK_BODY_BYTES`, bounding
    // wait on an open-ended stream so streaming clients awaiting response
    // headers do not deadlock with the fallback handler.
    let mut body_buf = BytesMut::new();
    let mut body_eof = false;
    loop {
        let next = tokio::time::timeout(FALLBACK_BODY_IDLE_TIMEOUT, stream.recv_data()).await;
        let maybe_chunk = match next {
            Ok(res) => res.context("failed to read HTTP/3 request body")?,
            Err(_elapsed) => break,
        };
        let Some(mut chunk) = maybe_chunk else {
            body_eof = true;
            break;
        };
        // `Buf::chunk()` is a borrow of the current contiguous slice;
        // for h3 chunks this is the full payload, but we loop on
        // `has_remaining` so the code stays correct for any future
        // implementation that returns multiple slices per chunk.
        while chunk.has_remaining() {
            let slice = chunk.chunk();
            if body_buf.len() + slice.len() > MAX_FALLBACK_BODY_BYTES {
                // Reject before buffering the overflowing slice, and
                // before dialing the backend at all. The borrow from
                // `recv_data` has ended, so the stream can be moved.
                warn!(
                    cap = MAX_FALLBACK_BODY_BYTES,
                    "h3 fallback request body exceeded cap; rejecting with 413"
                );
                return respond_with_status(stream, http::StatusCode::PAYLOAD_TOO_LARGE).await;
            }
            body_buf.extend_from_slice(slice);
            let len = slice.len();
            chunk.advance(len);
        }
    }
    if body_eof {
        let _request_trailers = stream
            .recv_trailers()
            .await
            .context("failed to read HTTP/3 request trailers")?;
    }

    let original_uri = request.uri().clone();
    let (parts_in, _empty_body) = request.into_parts();
    let upstream_parts = build_upstream_parts(&ctx, peer_addr, &original_uri, &parts_in, true)?;

    let upstream_req = http::Request::from_parts(upstream_parts, Full::new(body_buf.freeze()));

    let tcp = TcpStream::connect(ctx.config.backend_authority.as_str())
        .await
        .with_context(|| {
            format!("failed to connect to {}", ctx.config.backend_authority.as_str())
        })?;
    let tcp = if let Some(version) = ctx.config.proxy_protocol {
        // Validation forbids v1 + apply_to_h3 — by here we always emit
        // v2 with `Dgram` transport so the backend can tell the
        // origin was UDP/QUIC.
        let dst = ctx
            .h3_inbound_listen
            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
        let mut header = Vec::with_capacity(64);
        encode_proxy_protocol(&mut header, version, peer_addr, dst, PpTransport::Dgram);
        let mut tcp = tcp;
        tcp.write_all(&header)
            .await
            .context("failed to write PROXY-protocol header to upstream")?;
        tcp
    } else {
        tcp
    };

    // Same dispatch as the h1 adapter — the only difference is the
    // request body type. The conn-driver task is spawned and then
    // forgotten; it lives until the response body is fully consumed.
    let response = match ctx.config.backend_proto {
        BackendProto::H1 => {
            let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
                .preserve_header_case(true)
                .handshake::<_, Full<Bytes>>(TokioIo::new(tcp))
                .await
                .context("failed to handshake with upstream over HTTP/1.1")?;
            tokio::spawn(async move {
                if let Err(error) = conn.await {
                    debug!(?error, "h1 upstream connection ended with error");
                }
            });
            sender
                .send_request(upstream_req)
                .await
                .context("failed to send request to upstream over HTTP/1.1")?
        },
        BackendProto::H2 => {
            let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                .handshake::<_, Full<Bytes>>(TokioIo::new(tcp))
                .await
                .context("failed to handshake with upstream over HTTP/2")?;
            tokio::spawn(async move {
                if let Err(error) = conn.await {
                    debug!(?error, "h2 upstream connection ended with error");
                }
            });
            sender
                .send_request(upstream_req)
                .await
                .context("failed to send request to upstream over HTTP/2")?
        },
    };

    let (resp_parts, mut resp_body) = response.into_parts();

    // Build the h3 response (headers only — body is streamed below).
    let mut response_only_headers = http::Response::builder().status(resp_parts.status);
    let dest_headers = response_only_headers.headers_mut().expect("response builder ok");
    let resp_skip = collect_connection_tokens(&resp_parts.headers);
    for (name, value) in resp_parts.headers.iter() {
        if is_hop_by_hop(name) || resp_skip.iter().any(|skip| skip == name.as_str()) {
            continue;
        }
        dest_headers.append(name.clone(), value.clone());
    }
    let response_meta = response_only_headers
        .body(())
        .context("failed to assemble HTTP/3 response head")?;
    stream
        .send_response(response_meta)
        .await
        .context("failed to send HTTP/3 response head")?;

    // Stream the upstream response body chunk-by-chunk into the h3
    // RequestStream. Trailers come last — `send_trailers` finishes
    // the body stream, but `finish()` is what closes the QUIC stream
    // cleanly; per h3 docs both must be called.
    let mut response_trailers: Option<http::HeaderMap> = None;
    while let Some(frame) = resp_body.frame().await {
        let frame = frame.context("upstream response body errored")?;
        match frame.into_data() {
            Ok(data) => {
                if !data.is_empty() {
                    stream
                        .send_data(data)
                        .await
                        .context("failed to forward upstream body chunk to h3")?;
                }
            },
            Err(non_data) => {
                if let Ok(trailers) = non_data.into_trailers() {
                    response_trailers = Some(trailers);
                }
            },
        }
    }
    if let Some(trailers) = response_trailers {
        // Strip hop-by-hop trailers symmetrically to headers — most
        // are RFC 7230 §6.1 names but a future upstream could surface
        // novel ones.
        let mut filtered = http::HeaderMap::with_capacity(trailers.len());
        for (name, value) in trailers.iter() {
            if !is_hop_by_hop(name) {
                filtered.append(name.clone(), value.clone());
            }
        }
        if !filtered.is_empty() {
            stream
                .send_trailers(filtered)
                .await
                .context("failed to send HTTP/3 trailers")?;
        }
    }
    stream
        .finish()
        .await
        .context("failed to finalize HTTP/3 response stream")?;
    Ok(())
}

/// Send a bodyless status response (e.g. 413) and finalize the stream.
/// Used to reject requests before we dial the backend. A best-effort
/// `finish()` closes the QUIC bidi cleanly; its error is not worth
/// propagating once the status has already gone out.
async fn respond_with_status(mut stream: H3Stream, status: http::StatusCode) -> Result<()> {
    let response = http::Response::builder()
        .status(status)
        .body(())
        .context("failed to build HTTP/3 fallback status response")?;
    stream
        .send_response(response)
        .await
        .context("failed to send HTTP/3 fallback status response")?;
    let _ = stream.finish().await;
    Ok(())
}
