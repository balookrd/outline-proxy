//! HTTP/1.1 carrier for the client-side XHTTP packet-up driver.
//!
//! Last-resort fallback when both `xhttp_h3` and `xhttp_h2` are
//! blocked. h1 has no multiplexing — a single TCP connection only
//! carries one in-flight request at a time and pipelining is too
//! brittle in the presence of CDN/proxy intermediaries — so this
//! module dials **two** keep-alive sockets per session:
//!
//! * **Downlink GET** — long-lived, chunked response body. The whole
//!   socket is dedicated to the response stream for the lifetime of
//!   the session.
//! * **Uplink POSTs** — strictly serialised on a second socket, one
//!   request at a time, awaiting `ready()` and the full response
//!   between sends. This is the deliberate trade-off: throughput is
//!   strictly worse than h2/h3, but the wire shape stays identical
//!   (path-based `<base>/<session>/<seq>`) and a hostile path can't
//!   distinguish us from a vanilla xray-style XHTTP/H1 client.
//!
//! Stream-one is not implemented here — the user-facing fallback
//! chain (`xhttp_h3 → xhttp_h2 → xhttp_h1`) only covers packet-up.
//! A `bail!` in `connect_xhttp_h1` catches misuse loudly instead of
//! silently downgrading the carrier shape.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::carrier_frame::CarrierFrame as Message;
use anyhow::{Context, Result, anyhow, bail};
use http::{HeaderMap, HeaderValue, Method, Request, Version};
use http_body_util::BodyExt;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tracing::{debug, warn};
use url::Url;

use crate::TransportOperation;
use crate::connect_tcp_socket;
use crate::dns::resolve_host_with_preference;
use crate::dns_cache::DnsCache;
use crate::guards::AbortOnDrop;

use super::post_status::{BusyRetry, check_post_status};
use super::stream::{BoxedIo, drain_hyper_body, io_carrier_err};
use crate::request_headers::{HttpVersion, RequestKind};

use super::{
    ConnectedXhttp, InboundSender, OutboundReceiver, RequestBody, SessionEcho, SessionOpen,
    SessionRequest, SsPathKind, XhttpStream, XhttpSubmode, XhttpTarget,
    build_session_request_headers, empty_request_body, full_request_body, generate_session_id,
    inbound_channel, outbound_channel,
};

use std::time::Duration;

/// Same dial budget as the h2/h3 paths — keeps fallback windows
/// uniform across carriers.
use crate::dial_timeouts::fresh_connect_timeout;

use super::MAX_POST_BYTES;
const POST_TIMEOUT: Duration = Duration::from_secs(30);

fn h1_tls_config() -> Arc<rustls::ClientConfig> {
    // Cache + per-dial fingerprint selection live in `build_client_config`
    // (keyed by `(fingerprint, ALPN)`); thin ALPN-pinning wrapper.
    crate::tls::build_client_config(&[b"http/1.1"])
}

pub(super) async fn connect_xhttp_h1(
    cache: &DnsCache,
    url: &Url,
    submode: XhttpSubmode,
    network: crate::dial_plan::DialNetworkOptions,
    open: SessionOpen,
    combined_ss_kind: Option<SsPathKind>,
) -> Result<ConnectedXhttp> {
    if !matches!(submode, XhttpSubmode::PacketUp) {
        bail!("xhttp/h1 carrier supports packet-up only (got submode {submode:?})");
    }

    let host = url
        .host_str()
        .ok_or_else(|| anyhow!("xhttp/h1 url missing host: {url}"))?
        .to_owned();
    let port = url
        .port_or_known_default()
        .ok_or_else(|| anyhow!("xhttp/h1 url missing port and no scheme default: {url}"))?;
    let base_path = url.path().trim_end_matches('/').to_owned();
    if base_path.is_empty() {
        bail!("xhttp/h1 url path must be a non-empty base (e.g. /xh): {url}");
    }
    let use_tls = matches!(url.scheme(), "https" | "wss");
    // Profile is picked once per dial — every GET / POST in this
    // session shares the same browser identity so a single peer
    // never sees one session split across two fingerprints.
    let profile = crate::fingerprint_profile::select(url);

    let dial = async {
        let addrs = resolve_host_with_preference(
            cache,
            &host,
            port,
            "failed to resolve xhttp/h1 host",
            network.ipv6_first,
            network.ipv4_only,
        )
        .await?;
        let server_addr = *addrs.first().ok_or_else(|| {
            anyhow::Error::new(TransportOperation::DnsResolveNoAddresses { host: host.clone() })
        })?;

        // Dial two keep-alive sockets: downlink GET on `down_send`,
        // serialised uplink POSTs on `up_send`. They cost two TCP
        // connections (and two TLS handshakes) per session — the
        // explicit price h1 charges for not multiplexing.
        // Header case of both sockets follows the profile's browser as far
        // as hyper allows (see `spawn_h1`).
        let browser_case = crate::request_headers::h1_browser_case(profile);
        let mark = network.socket_mark();
        let down_send = h1_handshake(server_addr, &host, use_tls, mark, browser_case).await?;
        let up_send = h1_handshake(server_addr, &host, use_tls, mark, browser_case).await?;
        let session_id = generate_session_id(combined_ss_kind)?;

        let authority = super::authority_for(use_tls, &host, port);
        let scheme = if use_tls { "https" } else { "http" };
        let target = Arc::new(XhttpTarget {
            scheme: scheme.into(),
            authority,
            base_path,
            session_id: session_id.clone(),
        });

        let (in_tx, in_rx) = inbound_channel();
        let (out_tx, out_rx) = outbound_channel();

        // Open the GET synchronously so the resume-id round-trip
        // completes before we hand the stream to the caller. Mirrors
        // the h2/h3 packet-up dial shape.
        let (echo, body) = open_h1_get(down_send, &target, open, profile).await?;
        let driver = tokio::spawn(driver_loop_h1(
            up_send,
            target.clone(),
            in_tx,
            out_rx,
            body,
            open.datagram_records,
            profile,
        ));

        debug!(
            %url, %session_id, mode = "xhttp_h1",
            issued_session_id = ?echo.issued, ?open.resume_request,
            open.ack_prefix_requested, ack_prefix_echo = echo.ack_prefix,
            "xhttp h1 session opened"
        );
        Ok::<_, anyhow::Error>(ConnectedXhttp {
            stream: XhttpStream::from_channels(
                in_rx,
                out_tx,
                AbortOnDrop::new(driver),
                XhttpSubmode::PacketUp,
                false,
                echo.udp_records,
                // h1 dials two plain sockets (downlink GET, uplink POSTs) with
                // no single carrier connection to attribute a probe to; this
                // last-resort fallback carrier is out of scope for loss
                // measurement (see the h2/h3 siblings for the covered carriers).
                None,
                // No owned QUIC carrier either — h1 is TCP-only.
                None,
            ),
            issued: echo.issued,
            ack_prefix_echo: echo.ack_prefix,
            symmetric_replay_echo: echo.symmetric_replay,
        })
    };

    // The dial-scoped TLS fingerprint is set once by `DialPlan::connect`;
    // the TLS handshake inside `dial` reads it through `build_client_config`.
    timeout(fresh_connect_timeout(), dial)
        .await
        .with_context(|| format!("xhttp/h1 dial to {url} timed out"))?
        .with_context(|| format!("xhttp/h1 dial to {url} failed"))
}

async fn h1_handshake(
    addr: SocketAddr,
    host: &str,
    use_tls: bool,
    mark: crate::SocketMark,
    browser_case: bool,
) -> Result<http1::SendRequest<RequestBody>> {
    let tcp = connect_tcp_socket(addr, mark).await?;
    if use_tls {
        let connector = TlsConnector::from(h1_tls_config());
        let server_name = if let Ok(ip) = host.parse::<IpAddr>() {
            ServerName::IpAddress(ip.into())
        } else {
            ServerName::try_from(host.to_string())
                .map_err(|_| anyhow!("invalid TLS server name for xhttp/h1: {host}"))?
        };
        let tls = connector
            .connect(server_name, tcp)
            .await
            .context("TLS handshake for xhttp/h1 failed")?;
        spawn_h1(TokioIo::new(BoxedIo::Tls(Box::new(tls))), browser_case).await
    } else {
        spawn_h1(TokioIo::new(BoxedIo::Plain(tcp)), browser_case).await
    }
}

/// `browser_case`: the session has a browser profile, so its requests carry a
/// header case map ([`crate::hyper_vendored::set_h1_header_case`]) and hyper
/// writes each name the way that browser does. `preserve_header_case` only
/// affects how hyper parses responses — the request case comes from the map
/// alone — and is enabled together with it. Without a profile there is no map
/// and hyper writes lowercase names, as before.
pub(super) async fn spawn_h1<T>(
    io: TokioIo<T>,
    browser_case: bool,
) -> Result<http1::SendRequest<RequestBody>>
where
    T: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (send_request, conn) = http1::Builder::new()
        .preserve_header_case(browser_case)
        .handshake(io)
        .await
        .context("xhttp h1 handshake failed")?;
    // Hyper's connection future drives the keep-alive loop; without
    // this background task the socket freezes immediately after the
    // first request.
    tokio::spawn(async move {
        if let Err(error) = conn.await {
            debug!(?error, "xhttp h1 connection ended");
        }
    });
    Ok(send_request)
}

async fn open_h1_get(
    mut send: http1::SendRequest<RequestBody>,
    target: &XhttpTarget,
    open: SessionOpen,
    profile: Option<&'static crate::fingerprint_profile::Profile>,
) -> Result<(SessionEcho, hyper::body::Incoming)> {
    let req = get_request(target, open, profile)?;
    send.ready().await.context("xhttp h1 not ready for GET")?;
    let resp = send
        .send_request(req)
        .await
        .context("xhttp/h1 GET send_request failed")?;
    if !resp.status().is_success() {
        bail!("xhttp/h1 GET returned {}", resp.status());
    }
    Ok((SessionEcho::from_response(&open, resp.headers()), resp.into_body()))
}

/// The session's downlink GET, header case included.
pub(super) fn get_request(
    target: &XhttpTarget,
    open: SessionOpen,
    profile: Option<&'static crate::fingerprint_profile::Profile>,
) -> Result<Request<RequestBody>> {
    let mut req = Request::builder()
        .method(Method::GET)
        .uri(target.origin_form_path())
        .version(Version::HTTP_11)
        .body(empty_request_body())
        .context("failed to build xhttp/h1 GET request")?;
    let origin = target.web_origin();
    *req.headers_mut() = build_session_request_headers(
        SessionRequest {
            profile,
            kind: RequestKind::FetchGet,
            version: HttpVersion::H1,
            origin: &origin,
            host: Some(&target.authority),
        },
        open,
        // UDP over HTTP/3 datagrams is an h3-only offer.
        false,
    )?;
    crate::hyper_vendored::set_h1_header_case(&mut req, profile);
    Ok(req)
}

async fn driver_loop_h1(
    up_send: http1::SendRequest<RequestBody>,
    target: Arc<XhttpTarget>,
    in_tx: InboundSender,
    mut out_rx: OutboundReceiver,
    body: hyper::body::Incoming,
    datagram_records: bool,
    profile: Option<&'static crate::fingerprint_profile::Profile>,
) {
    // GET drain sub-task. Headers were exchanged synchronously in
    // `open_h1_get`; this task just pulls body chunks until EOF and
    // forwards them to the inbound channel.
    let drain_in_tx = in_tx.clone();
    let _drain_task = AbortOnDrop::new(tokio::spawn(async move {
        if let Err(error) = drain_hyper_body(body, &drain_in_tx).await {
            debug!(?error, "xhttp/h1 GET reader exited");
            let _ = drain_in_tx
                .send_control(Err(io_carrier_err("xhttp/h1 downlink ended")))
                .await;
        } else {
            let _ = drain_in_tx.send_control(Ok(Message::Close(None))).await;
        }
    }));

    // Per-POST request template, built once per session. `Content-Length`
    // is seeded with a placeholder at the browser's position; each POST
    // clones this map and overwrites the value in place — that keeps the
    // entry's position, so every POST has the same wire order while the
    // browser headers are laid out only once.
    let base_headers = match build_post_headers(&target, datagram_records, profile) {
        Ok(headers) => headers,
        Err(error) => {
            warn!(?error, "xhttp/h1 POST header template build failed");
            let _ = in_tx
                .send_control(Err(io_carrier_err("xhttp/h1 POST header build failed")))
                .await;
            return;
        },
    };
    let base_headers = Arc::new(base_headers);
    // Origin form on h1: see `XhttpTarget::origin_form_path`.
    let uri_prefix: Arc<str> = Arc::from(target.origin_form_seq_prefix());
    // The closing FIN has to be issuable after this task is gone (a dropped
    // transport aborts it), and `http1::SendRequest` is not `Clone` — so the
    // uplink handle is shared instead. Uncontended in practice: the POST loop
    // below is the only holder until the FIN, and h1 pays an HTTP round-trip
    // per POST anyway.
    let up_send = Arc::new(tokio::sync::Mutex::new(up_send));

    // POST loop: strictly serialised on the uplink connection.
    // h1 only allows one in-flight request per socket, and pipelining
    // is too unreliable through CDN/proxy intermediaries to risk —
    // await each POST to completion before starting the next.
    let next_seq = Arc::new(AtomicU64::new(0));
    // Ends the session's uplink on every exit from this loop — see the h2
    // sibling and [`super::FinOnDrop`].
    let mut fin = {
        let up_send = Arc::clone(&up_send);
        let uri_prefix = Arc::clone(&uri_prefix);
        let base_headers = Arc::clone(&base_headers);
        super::FinOnDrop::new(Arc::clone(&next_seq), move |seq| {
            Box::pin(send_fin(up_send, uri_prefix, base_headers, seq, profile))
        })
    };
    let mut pending = None;
    'uplink: loop {
        let queued = match match pending.take() {
            Some(queued) => Some(queued),
            None => out_rx.recv().await,
        } {
            Some(queued) => queued,
            None => break,
        };
        let (msg, permit) = queued.into_parts();
        let mut bytes = match msg {
            Message::Binary(b) => b,
            Message::Ping(_) | Message::Pong(_) => continue,
            Message::Text(_) => {
                let _ = in_tx
                    .send_control(Err(io_carrier_err("xhttp/h1 does not carry text")))
                    .await;
                continue;
            },
            Message::Close(_) => break,
        };
        // Keep each frame's byte budget until its last byte has been written to
        // the POST socket; frames may cross POST boundaries.
        let mut permits = std::collections::VecDeque::from([(bytes.len(), permit)]);
        let mut tail = None;
        loop {
            if bytes.is_empty()
                && let Some(part) = tail.take()
            {
                bytes = part;
            }
            // While the previous POST was in flight, producers may have queued
            // more frames. Fill the current POST (including any short tail from
            // an oversized frame) from already-queued data without waiting.
            if bytes.len() < MAX_POST_BYTES && pending.is_none() && tail.is_none() {
                let mut combined = None;
                loop {
                    let len = combined.as_ref().map_or(bytes.len(), |b: &bytes::BytesMut| b.len());
                    if len >= MAX_POST_BYTES {
                        break;
                    }
                    let Ok(next) = out_rx.try_recv() else { break };
                    if !matches!(next.item(), Message::Binary(_)) {
                        pending = Some(next);
                        break;
                    }
                    let (message, permit) = next.into_parts();
                    let Message::Binary(mut part) = message else { unreachable!("checked above") };
                    permits.push_back((part.len(), permit));
                    let buffer =
                        combined.get_or_insert_with(|| bytes::BytesMut::from(bytes.as_ref()));
                    let take = part.len().min(MAX_POST_BYTES - len);
                    buffer.extend_from_slice(&part.split_to(take));
                    if !part.is_empty() {
                        tail = Some(part);
                        break;
                    }
                }
                if let Some(buffer) = combined {
                    bytes = buffer.freeze();
                }
            }
            let payload = super::take_post_chunk(&mut bytes);
            let mut sent = payload.len();
            let seq = next_seq.fetch_add(1, Ordering::Relaxed);
            let mut send = up_send.lock().await;
            if let Err(error) = send.ready().await {
                warn!(?error, "xhttp h1 uplink connection lost while waiting for capacity");
                let _ = in_tx
                    .send_control(Err(io_carrier_err("xhttp/h1 uplink not ready")))
                    .await;
                fin.disarm();
                break 'uplink;
            }
            // Re-sent while the server answers busy (503, see `super::post_status`).
            let attempts = async {
                let mut retry = BusyRetry::new();
                loop {
                    let result = post_one(
                        &mut send,
                        &uri_prefix,
                        &base_headers,
                        seq,
                        payload.clone(),
                        profile,
                    )
                    .await;
                    if !retry.again(&result).await {
                        return result;
                    }
                    if let Err(error) = send.ready().await {
                        return Err(anyhow::Error::new(error)
                            .context("xhttp h1 uplink connection lost before a POST retry"));
                    }
                }
            };
            let result = match timeout(POST_TIMEOUT, attempts).await {
                Ok(r) => r,
                Err(_) => Err(anyhow::anyhow!(
                    "xhttp/h1 POST seq={seq} timed out after {}s",
                    POST_TIMEOUT.as_secs()
                )),
            };
            if let Err(error) = result {
                warn!(?error, seq, "xhttp/h1 POST failed");
                let _ = in_tx
                    .send_control(Err(io_carrier_err("xhttp/h1 uplink POST failed")))
                    .await;
                // A single POST failure tears the keep-alive socket down
                // (hyper's connection task will exit on the next read), so
                // breaking the driver loop here matches reality — we
                // can't recover the in-flight stream without re-dialing.
                fin.disarm();
                break 'uplink;
            }
            while let Some((remaining, _)) = permits.front_mut() {
                if *remaining > sent {
                    *remaining -= sent;
                    break;
                }
                sent -= *remaining;
                permits.pop_front();
                if sent == 0 {
                    break;
                }
            }
            if bytes.is_empty() && tail.is_none() {
                break;
            }
        }
    }
    // The uplink is serialised here, so the loop exit *is* the point where every
    // earlier POST has been answered — dropping `fin` now puts the FIN last, as
    // the server's uplink-collapsing semantics require.
    drop(fin);
    debug!("xhttp/h1 driver exiting");
}

/// Closes the session's uplink with an empty `X-Xhttp-Fin` POST — the h1 twin of
/// the h2 sibling's `send_fin`; see [`super::FinOnDrop`].
async fn send_fin(
    up_send: Arc<tokio::sync::Mutex<http1::SendRequest<RequestBody>>>,
    uri_prefix: Arc<str>,
    base_headers: Arc<HeaderMap>,
    seq: u64,
    profile: Option<&'static crate::fingerprint_profile::Profile>,
) {
    let headers = super::fin_post_headers(&base_headers);
    let send_fut = async {
        let mut send = up_send.lock().await;
        if send.ready().await.is_err() {
            return Ok(());
        }
        post_one(&mut send, &uri_prefix, &headers, seq, bytes::Bytes::new(), profile).await
    };
    match timeout(super::FIN_TIMEOUT, send_fut).await {
        Ok(Ok(())) => {},
        Ok(Err(error)) => debug!(?error, seq, "xhttp/h1 FIN POST failed"),
        Err(_) => debug!(seq, "xhttp/h1 FIN POST timed out"),
    }
}

/// Header map shared by every packet-up POST in an h1 session (see
/// [`super::build_post_template`]): `Host` and the placeholder
/// `Content-Length` sit at the browser's positions.
pub(super) fn build_post_headers(
    target: &XhttpTarget,
    datagram_records: bool,
    profile: Option<&'static crate::fingerprint_profile::Profile>,
) -> Result<HeaderMap> {
    let host = HeaderValue::try_from(target.authority.as_str())
        .context("invalid xhttp/h1 authority for POST host header")?;
    Ok(super::build_post_template(
        profile,
        HttpVersion::H1,
        &target.web_origin(),
        Some(host),
        datagram_records,
    ))
}

/// One uplink POST (`seq`, `payload`) from the session's header template,
/// header case included.
pub(super) fn post_request(
    uri_prefix: &str,
    base_headers: &HeaderMap,
    seq: u64,
    payload: bytes::Bytes,
    profile: Option<&crate::fingerprint_profile::Profile>,
) -> Result<Request<RequestBody>> {
    // Path-based seq matches xray / sing-box's `PlacementPath` default
    // and mirrors the h2/h3 siblings — the request path stays identical
    // across all three carriers.
    let content_length = payload.len();
    let mut req = Request::builder()
        .method(Method::POST)
        .uri(format!("{uri_prefix}{seq}"))
        .version(Version::HTTP_11)
        .body(full_request_body(payload))
        .context("failed to build xhttp/h1 POST request")?;
    let mut headers = base_headers.clone();
    super::set_post_content_length(&mut headers, content_length);
    *req.headers_mut() = headers;
    crate::hyper_vendored::set_h1_header_case(&mut req, profile);
    Ok(req)
}

async fn post_one(
    send: &mut http1::SendRequest<RequestBody>,
    uri_prefix: &str,
    base_headers: &HeaderMap,
    seq: u64,
    payload: bytes::Bytes,
    profile: Option<&crate::fingerprint_profile::Profile>,
) -> Result<()> {
    let req = post_request(uri_prefix, base_headers, seq, payload, profile)?;
    let resp = send
        .send_request(req)
        .await
        .context("xhttp/h1 POST send_request failed")?;
    let status = resp.status();
    // Drain the (small) response body so hyper releases the keep-alive
    // socket back into the ready state for the next POST.
    let _ = resp.into_body().collect().await;
    check_post_status("xhttp/h1", seq, status)
}
