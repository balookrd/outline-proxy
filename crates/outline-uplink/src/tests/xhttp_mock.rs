//! Minimal XHTTP/H1 and H2 mock server for the standby-pool and resume tests.
//!
//! The WebSocket carriers were removed, so the integration tests that used to
//! stand up a mock WebSocket server (`tokio_tungstenite::accept_async` /
//! `accept_hdr_async`) now stand up a mock XHTTP/H1 packet-up server instead:
//! the client dials two keep-alive sockets per session (a long-lived downlink
//! GET and serialised uplink POSTs), and this mock answers both with hyper's
//! HTTP/1.1 server. On the anchor GET it captures the request path + headers
//! (so tests can assert the resume headers and the combined-SS token) and,
//! when asked, mints a session id echoed in `X-Outline-Session`. Loss-probe
//! tests use H2: H1 deliberately exposes no single-carrier loss probe.

use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, StreamBody, combinators::BoxBody};
use hyper::body::Incoming;
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use url::Url;

use outline_transport::SessionId;

/// One captured request from the mock.
#[derive(Debug)]
pub(crate) struct CapturedRequest {
    pub method: Method,
    pub path: String,
    pub headers: HeaderMap,
    /// The session id the mock minted for this anchor GET, if any.
    pub issued: Option<SessionId>,
}

pub(crate) struct MockXhttp {
    pub url: Url,
    pub captured: mpsc::UnboundedReceiver<CapturedRequest>,
    /// Number of anchor GETs served (one per dial/session).
    pub accepted: Arc<AtomicUsize>,
    pub shutdown: oneshot::Sender<()>,
    pub task: JoinHandle<()>,
}

/// Options for [`spawn_xhttp_mock`].
#[derive(Default)]
pub(crate) struct MockXhttpOpts {
    /// Session ids to mint on the anchor GET, one per GET (i.e. per session).
    /// Empty means "mint nothing" (no `X-Outline-Session` header).
    pub minted: Vec<SessionId>,
    /// Number of anchor GETs whose body completes empty — i.e. the client's
    /// pooled stream ends and its acquisition-time peek discards it as stale.
    /// Later GETs stream an open body that never ends.
    pub stale_first: usize,
    /// Close the first non-stale anchor GET after this delay. Used to exercise
    /// maintenance-time eviction of a carrier that went idle after acquisition.
    pub close_first_after: Option<Duration>,
}

/// Spawn an XHTTP/H1 mock server. `url` is the base URL (`http://addr/base`)
/// the caller dials.
pub(crate) async fn spawn_xhttp_mock(opts: MockXhttpOpts) -> MockXhttp {
    spawn_xhttp_mock_with_protocol(opts, false).await
}

/// Spawn a cleartext H2 packet-up server for carrier loss-probe tests.
pub(crate) async fn spawn_xhttp_h2_mock(opts: MockXhttpOpts) -> MockXhttp {
    spawn_xhttp_mock_with_protocol(opts, true).await
}

async fn spawn_xhttp_mock_with_protocol(opts: MockXhttpOpts, http2: bool) -> MockXhttp {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (captured_tx, captured_rx) = mpsc::unbounded_channel();
    let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
    let accepted = Arc::new(AtomicUsize::new(0));

    let get_index = Arc::new(AtomicUsize::new(0));
    let minted = opts.minted;
    let stale_first = opts.stale_first;
    let close_first_after = opts.close_first_after;
    let accepted_in_task = Arc::clone(&accepted);

    let task = tokio::spawn(async move {
        loop {
            let stream = tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok((stream, _)) => stream,
                    Err(_) => break,
                },
                _ = &mut shutdown_rx => break,
            };
            let captured_tx = captured_tx.clone();
            let get_index = Arc::clone(&get_index);
            let minted = minted.clone();
            let accepted_in_task = Arc::clone(&accepted_in_task);
            let close_first_after = close_first_after;
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let captured_tx = captured_tx.clone();
                    let get_index = Arc::clone(&get_index);
                    let minted = minted.clone();
                    let accepted_in_task = Arc::clone(&accepted_in_task);
                    let close_first_after = close_first_after;
                    async move {
                        handle(
                            req,
                            captured_tx,
                            get_index,
                            minted,
                            accepted_in_task,
                            stale_first,
                            close_first_after,
                        )
                        .await
                    }
                });
                // A keep-alive server connection serves the session's GET, then
                // any subsequent POSTs on that socket. `serve_connection`
                // returns when the client closes the socket.
                if http2 {
                    let _ = http2::Builder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                } else {
                    let _ = http1::Builder::new().serve_connection(io, svc).await;
                }
            });
        }
    });

    MockXhttp {
        url: Url::parse(&format!(
            "http://{addr}/base{}",
            if http2 { "?mode=packet-up" } else { "" }
        ))
        .unwrap(),
        captured: captured_rx,
        accepted,
        shutdown: shutdown_tx,
        task,
    }
}

async fn handle(
    req: Request<Incoming>,
    captured_tx: mpsc::UnboundedSender<CapturedRequest>,
    get_index: Arc<AtomicUsize>,
    minted: Vec<SessionId>,
    accepted: Arc<AtomicUsize>,
    stale_first: usize,
    close_first_after: Option<Duration>,
) -> Result<Response<BoxBody<Bytes, Infallible>>, Infallible> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let headers = req.headers().clone();

    match method {
        Method::GET => {
            // Anchor GET: one per session, so this index doubles as the "dials
            // made" counter and picks the per-session minted id.
            let get_n = get_index.fetch_add(1, Ordering::SeqCst);
            accepted.fetch_add(1, Ordering::SeqCst);
            let issued = minted.get(get_n).copied();
            let _ = captured_tx.send(CapturedRequest {
                method: method.clone(),
                path,
                headers,
                issued,
            });
            let mut builder = Response::builder().status(StatusCode::OK);
            if let Some(id) = issued {
                builder = builder.header("X-Outline-Session", id.to_hex());
            }
            builder = builder.header("content-type", "application/octet-stream");
            // A "stale" anchor completes with an empty body; a live one
            // streams an open body that never ends.
            let body: BoxBody<Bytes, Infallible> = if get_n < stale_first {
                Full::new(Bytes::new()).boxed()
            } else if get_n == stale_first
                && let Some(delay) = close_first_after
            {
                StreamBody::new(futures_util::stream::unfold(Some(delay), |delay| async move {
                    tokio::time::sleep(delay?).await;
                    None
                }))
                .boxed()
            } else {
                StreamBody::new(futures_util::stream::pending()).boxed()
            };
            Ok(builder.body(body).unwrap())
        },
        Method::POST => {
            let _ = captured_tx.send(CapturedRequest {
                method: method.clone(),
                path,
                headers,
                issued: None,
            });
            Ok(Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::new()).boxed())
                .unwrap())
        },
        _ => Ok(Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .body(Full::new(Bytes::new()).boxed())
            .unwrap()),
    }
}

/// Convenience: await the first captured request within a timeout.
pub(crate) async fn next_captured(
    rx: &mut mpsc::UnboundedReceiver<CapturedRequest>,
) -> CapturedRequest {
    tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("the dial must reach the mock server within the timeout")
        .expect("the mock server must capture the request")
}

/// Convenience: await a captured GET within a timeout.
pub(crate) async fn next_captured_get(
    rx: &mut mpsc::UnboundedReceiver<CapturedRequest>,
) -> CapturedRequest {
    let mut request = next_captured(rx).await;
    while request.method != Method::GET {
        request = next_captured(rx).await;
    }
    request
}
