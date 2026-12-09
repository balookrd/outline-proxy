//! HTTP/3 inbound adapter for the fallback reverse-proxy. When
//! `[http_fallback]` is set with `apply_to_h3 = true`, requests on
//! the QUIC listener that did not match an XHTTP / WS-over-h3 path
//! and are not the `/` auth-root challenge are forwarded to the
//! configured upstream backend, exactly like the h1 listener does.
//!
//! Implementation notes:
//! - Request body is streamed chunk-by-chunk into `hyper` through a
//!   bounded `StreamBody` (capped at `MAX_FALLBACK_BODY_BYTES = 256 KiB`)
//!   without any artificial pre-buffering delay, so `Content-Length`
//!   requests with slow or delayed body chunks relay intact and
//!   oversized bodies still reject with `413 Payload Too Large`.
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

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use anyhow::{Context, Result, anyhow};
use axum::http;
use bytes::{Buf, Bytes};
use http_body_util::{BodyExt, StreamBody, combinators::BoxBody};
use hyper::body::Frame;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::{io::AsyncWriteExt, net::TcpStream, time::Duration};
use tracing::{debug, warn};

use super::shared::{
    HttpFallbackContext, build_upstream_parts, collect_connection_tokens, is_hop_by_hop,
};
use crate::config::BackendProto;
use crate::server::h3::vendored::{
    H3RecvStream, H3RequestStream, H3SendStream, split_h3_request_stream,
};
use crate::server::transport::proxy_protocol::{PpTransport, encode_proxy_protocol};

type H3Stream = H3RequestStream;

/// Upper bound on the request body forwarded to the fallback backend.
/// The h3 fallback is a catch-all that any unauthenticated probe can
/// POST to; capping at 256 KiB mirrors XHTTP's `MAX_POST_BYTES` and
/// protects upstream backends from unbounded uploads.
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

enum RecvBodyState {
    Reading {
        recv: H3RequestStream<H3RecvStream>,
        received: usize,
    },
    Done,
}

async fn proxy_h3_to_backend(
    request: http::Request<()>,
    stream: H3Stream,
    ctx: Arc<HttpFallbackContext>,
    peer_addr: SocketAddr,
) -> Result<()> {
    // Check explicit Content-Length before splitting or dialling the backend.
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
        let (send_half, recv_half) = split_h3_request_stream(stream);
        drop(recv_half);
        return respond_with_status(send_half, http::StatusCode::PAYLOAD_TOO_LARGE).await;
    }

    let (mut send_half, recv_half) = split_h3_request_stream(stream);
    let overflowed = Arc::new(AtomicBool::new(false));
    let overflowed_flag = Arc::clone(&overflowed);

    let body_stream = futures_util::stream::unfold(
        RecvBodyState::Reading { recv: recv_half, received: 0 },
        move |state| {
            let overflowed_flag = Arc::clone(&overflowed_flag);
            async move {
                let RecvBodyState::Reading { mut recv, mut received } = state else {
                    return None;
                };
                loop {
                    match recv.recv_data().await {
                        Ok(Some(mut chunk)) => {
                            let len = chunk.remaining();
                            if len == 0 {
                                continue;
                            }
                            if received.saturating_add(len) > MAX_FALLBACK_BODY_BYTES {
                                warn!(
                                    cap = MAX_FALLBACK_BODY_BYTES,
                                    "h3 fallback request body exceeded cap; rejecting with 413"
                                );
                                // Do not call `recv.stop_sending`: `h3-quinn::RecvStream::poll_data`
                                // moves the inner `quinn::RecvStream` into `read_chunk_fut` whenever
                                // the underlying socket returns `Pending` while `h3::FrameStream` still
                                // yields buffered bytes, making `stop_sending()` panic on `unwrap()`.
                                // Dropping `recv` via `RecvBodyState::Done` drops `quinn::RecvStream`
                                // cleanly and issues `STOP_SENDING` without panicking.
                                overflowed_flag.store(true, Ordering::Release);
                                return Some((
                                    Err(std::io::Error::new(
                                        std::io::ErrorKind::InvalidData,
                                        "h3 fallback request body exceeded cap",
                                    )),
                                    RecvBodyState::Done,
                                ));
                            }
                            received += len;
                            let data = chunk.copy_to_bytes(len);
                            return Some((
                                Ok(Frame::data(data)),
                                RecvBodyState::Reading { recv, received },
                            ));
                        },
                        Ok(None) => match recv.recv_trailers().await {
                            Ok(Some(trailers)) if !trailers.is_empty() => {
                                return Some((Ok(Frame::trailers(trailers)), RecvBodyState::Done));
                            },
                            Ok(_) => return None,
                            Err(err) => {
                                return Some((
                                    Err(std::io::Error::other(err)),
                                    RecvBodyState::Done,
                                ));
                            },
                        },
                        Err(err) => {
                            return Some((Err(std::io::Error::other(err)), RecvBodyState::Done));
                        },
                    }
                }
            }
        },
    );
    let req_body: BoxBody<Bytes, std::io::Error> = StreamBody::new(body_stream).boxed();

    let original_uri = request.uri().clone();
    let (parts_in, _empty_body) = request.into_parts();
    let upstream_parts = build_upstream_parts(&ctx, peer_addr, &original_uri, &parts_in, true)?;

    let upstream_req = http::Request::from_parts(upstream_parts, req_body);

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
    let send_res = match ctx.config.backend_proto {
        BackendProto::H1 => {
            let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
                .preserve_header_case(true)
                .handshake::<_, BoxBody<Bytes, std::io::Error>>(TokioIo::new(tcp))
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
                .context("failed to send request to upstream over HTTP/1.1")
        },
        BackendProto::H2 => {
            let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                .handshake::<_, BoxBody<Bytes, std::io::Error>>(TokioIo::new(tcp))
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
                .context("failed to send request to upstream over HTTP/2")
        },
    };
    let response = match send_res {
        Ok(resp) => resp,
        Err(err) => {
            if overflowed.load(Ordering::Acquire) {
                return respond_with_status(send_half, http::StatusCode::PAYLOAD_TOO_LARGE).await;
            }
            return Err(anyhow!(err));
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
    send_half
        .send_response(response_meta)
        .await
        .context("failed to send HTTP/3 response head")?;

    // Stream the upstream response body chunk-by-chunk into the h3
    // send half. Trailers come last — `send_trailers` finishes
    // the body stream, but `finish()` is what closes the QUIC stream
    // cleanly; per h3 docs both must be called.
    let mut response_trailers: Option<http::HeaderMap> = None;
    while let Some(frame) = resp_body.frame().await {
        let frame = frame.context("upstream response body errored")?;
        match frame.into_data() {
            Ok(data) => {
                if !data.is_empty() {
                    send_half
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
            send_half
                .send_trailers(filtered)
                .await
                .context("failed to send HTTP/3 trailers")?;
        }
    }
    send_half
        .finish()
        .await
        .context("failed to finalize HTTP/3 response stream")?;
    Ok(())
}

/// Send a bodyless status response (e.g. 413) and finalize the stream.
/// A best-effort `finish()` closes the QUIC send half cleanly; its error is
/// not worth propagating once the status has already gone out.
async fn respond_with_status(
    mut send_half: H3RequestStream<H3SendStream>,
    status: http::StatusCode,
) -> Result<()> {
    let response = http::Response::builder()
        .status(status)
        .body(())
        .context("failed to build HTTP/3 fallback status response")?;
    send_half
        .send_response(response)
        .await
        .context("failed to send HTTP/3 fallback status response")?;
    let _ = send_half.finish().await;
    Ok(())
}
