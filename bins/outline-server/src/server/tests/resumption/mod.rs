//! End-to-end smoke tests for cross-transport session resumption.
//!
//! These tests boot a real outline-server HTTP/1 (and, in the
//! cross-transport case, HTTP/2) WebSocket listener with
//! `[session_resumption] enabled = true`, dial it from a manual
//! `tokio_tungstenite` / `hyper` client, and assert resumption
//! observably on the wire.
//!
//! The mock upstream is a TCP echo server with an
//! `Arc<AtomicUsize>` accept counter — a fresh `connect_tcp_target`
//! on the server bumps it, while a resume hit short-circuits before
//! the connect. The counter is the load-bearing signal of every
//! test in this file.

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, atomic::AtomicUsize},
    time::Duration,
};

use anyhow::{Result, bail};
use arc_swap::ArcSwap;
use axum::http::{Method, Request, StatusCode, Version, header};
use bytes::Bytes;
use futures_util::StreamExt;
use http_body_util::Empty;
use hyper::{client::conn::http2, ext::Protocol};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    sync::Mutex,
    task::JoinHandle,
};
use tokio_tungstenite::{
    WebSocketStream, connect_async,
    tungstenite::{Message as WsMessage, client::IntoClientRequest, http::HeaderValue, protocol},
};

use super::super::bootstrap::serve_listener_with_h2_connect;
use super::super::endpoint_routes::{build_route_registry, build_ss_user_pool};
use super::super::nat::NatTable;
use super::super::resumption::{OrphanRegistry, ResumptionConfig, SessionId};
use super::super::shutdown::ShutdownSignal;
use super::super::state::UserKeySlice;
use super::super::{AuthPolicy, DnsCache, Services, UdpServices, build_app};
use crate::config::{EndpointConfig, EndpointKind};
use crate::crypto::UserKey;
use crate::metrics::Metrics;
use crate::protocol::vless::VlessUser;

pub(in crate::server::tests) mod cluster;
mod cross_protocol;
mod ss;
mod vless;

// ── Mock upstream ─────────────────────────────────────────────────────────────

/// Spins up a UDP echo server on a random localhost port and returns
/// `(addr, unique_sources)`. Each datagram is echoed straight back
/// to the sender; the `unique_sources` set tracks every distinct
/// source `SocketAddr` ever observed.
///
/// This is the UDP analogue of [`spawn_echo_target`]'s accept
/// counter: the number of unique sources is `1` while the server
/// reuses one parked `UdpSocket`, and `2` after a fresh
/// `bind_and_connect_udp` allocates a new ephemeral port.
async fn spawn_echo_udp_target()
-> Result<(SocketAddr, Arc<Mutex<std::collections::HashSet<SocketAddr>>>)> {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = socket.local_addr()?;
    let sources = Arc::new(Mutex::new(std::collections::HashSet::new()));
    let sources_clone = Arc::clone(&sources);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while let Ok((n, src)) = socket.recv_from(&mut buf).await {
            sources_clone.lock().await.insert(src);
            let _ = socket.send_to(&buf[..n], src).await;
        }
    });
    Ok((addr, sources))
}

/// Spins up a UDP echo server that holds each datagram for `delay`
/// before echoing it back to its source. The delay opens a
/// deterministic window in which a *second* client carrier can register
/// against the same NAT entry before the first carrier's response
/// arrives — exactly the interleaving the shared-NAT last-writer-wins
/// slot misroutes. Used by the concurrent-carrier collision test.
async fn spawn_delayed_echo_udp_target(delay: Duration) -> Result<SocketAddr> {
    let socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?);
    let addr = socket.local_addr()?;
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while let Ok((n, src)) = socket.recv_from(&mut buf).await {
            let datagram = buf[..n].to_vec();
            let socket = Arc::clone(&socket);
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let _ = socket.send_to(&datagram, src).await;
            });
        }
    });
    Ok(addr)
}

/// Spins up a TCP echo server on a random localhost port and returns
/// `(addr, accept_counter)`. Each successful `accept` bumps the
/// counter before forking off the per-connection echo loop.
async fn spawn_echo_target() -> Result<(SocketAddr, Arc<AtomicUsize>)> {
    use std::sync::atomic::Ordering;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let counter = Arc::new(AtomicUsize::new(0));
    let counter_clone = Arc::clone(&counter);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            counter_clone.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        },
                        Err(_) => break,
                    }
                }
            });
        }
    });
    Ok((addr, counter))
}

// ── Server harness ────────────────────────────────────────────────────────────

/// A running outline-server test server with cross-transport
/// resumption enabled. Aborts the underlying tokio task on drop so
/// tests don't leak listeners between cases.
struct ResumptionTestServer {
    listen_addr: SocketAddr,
    task: JoinHandle<Result<()>>,
    metrics: Arc<Metrics>,
}

impl Drop for ResumptionTestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Builds the full app state from a parsed `Config` (and optional VLESS
/// route table) and starts serving on a fresh random localhost port.
/// Caller-supplied `mutator` runs against the default `sample_config`
/// to flip the resumption flag and tweak TTL / caps as needed.
async fn spawn_test_server(
    config: crate::config::Config,
    vless_users: Vec<VlessUser>,
) -> Result<ResumptionTestServer> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let listen_addr = listener.local_addr()?;

    let effective = config.effective_users()?;
    let ss_users = build_ss_user_pool(&effective, config.method)?;
    let users: Arc<[UserKey]> = Arc::from(ss_users.clone().into_boxed_slice());

    let metrics = Metrics::new(&config);
    let orphan_registry = Arc::new(OrphanRegistry::new(
        ResumptionConfig::from(&config.session_resumption),
        Arc::clone(&metrics),
    ));

    let nat_table = NatTable::new(Duration::from_secs(300));
    let dns_cache = DnsCache::new(Duration::from_secs(30));

    // `sample_config` carries the `/tcp` + `/udp` SS endpoints; a VLESS test
    // mounts its user(s) on `/vless`, so add that endpoint when any are given.
    let mut endpoints = config.endpoints.clone();
    if !vless_users.is_empty() {
        endpoints.push(EndpointConfig {
            path: "/vless".to_owned(),
            kind: EndpointKind::WsVless,
            padded: false,
            cookie_name: outline_wire::owf::DEFAULT_COOKIE_NAME.to_owned(),
        });
    }
    let routes =
        Arc::new(ArcSwap::from_pointee(build_route_registry(&endpoints, &ss_users, &vless_users)));
    let services = Arc::new(Services::new(
        Arc::clone(&metrics),
        dns_cache,
        false,
        None,
        UdpServices {
            nat_table,
            replay_store: super::super::replay::ReplayStore::new(Duration::from_secs(300), 0, 0),
            relay_semaphore: None,
        },
        Some(orphan_registry),
        16,
        crate::server::transport::XhttpRegistryLimits::unbounded(),
        crate::server::salt_replay::SaltReplayStore::new(std::time::Duration::from_secs(60), 0),
    ));
    let auth = Arc::new(AuthPolicy::new(
        Arc::new(ArcSwap::from_pointee(UserKeySlice(users))),
        false,
        "Authorization required".into(),
    ));
    let app = build_app(routes, services, auth, None, None);
    let metrics_for_handle = Arc::clone(&metrics);
    let task = tokio::spawn(async move {
        serve_listener_with_h2_connect(listener, app, ShutdownSignal::never()).await
    });
    Ok(ResumptionTestServer {
        listen_addr,
        task,
        metrics: metrics_for_handle,
    })
}

// ── Client helpers ────────────────────────────────────────────────────────────

/// HTTP/1 WebSocket connect with optional `X-Outline-Resume` /
/// `X-Outline-Resume-Capable` headers. Returns the open socket and
/// the Session ID the server returned in `X-Outline-Session`.
async fn connect_ws_h1(
    listen_addr: SocketAddr,
    path: &str,
    resume: Option<SessionId>,
    capable: bool,
) -> Result<(
    WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    Option<SessionId>,
)> {
    let (socket, issued, _) =
        connect_ws_h1_ack_prefix(listen_addr, path, resume, capable, false).await?;
    Ok((socket, issued))
}

/// [`connect_ws_h1`] plus the Ack-Prefix (v1) advertisement, and the third
/// thing the response can say: whether the server confirmed the capability.
///
/// A client that advertises v1 is promising to read a 14-byte `"ORSM"` control
/// frame at the head of the resumed session, so the confirmation and the frame
/// have to be asserted together — which is why the flag comes back here rather
/// than being re-derived from the headers by each caller.
async fn connect_ws_h1_ack_prefix(
    listen_addr: SocketAddr,
    path: &str,
    resume: Option<SessionId>,
    capable: bool,
    ack_prefix: bool,
) -> Result<(
    WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    Option<SessionId>,
    bool,
)> {
    let mut req = format!("ws://{listen_addr}{path}").into_client_request()?;
    if capable {
        req.headers_mut()
            .insert("x-outline-resume-capable", HeaderValue::from_static("1"));
    }
    if ack_prefix {
        req.headers_mut()
            .insert("x-outline-resume-ack-prefix", HeaderValue::from_static("1"));
    }
    if let Some(id) = resume {
        req.headers_mut()
            .insert("x-outline-resume", HeaderValue::from_str(&id.to_hex())?);
    }
    let (socket, response) = connect_async(req).await?;
    let issued = response
        .headers()
        .get("x-outline-session")
        .and_then(|v| v.to_str().ok())
        .and_then(SessionId::parse_hex);
    let ack_prefix_confirmed = response
        .headers()
        .get("x-outline-resume-ack-prefix")
        .and_then(|v| v.to_str().ok())
        == Some("1");
    Ok((socket, issued, ack_prefix_confirmed))
}

/// What a v2-capable client learned from the upgrade response: the id it must
/// come back with, and which of the two resume protocols the server confirmed.
#[derive(Debug)]
struct V2HandshakeOutcome {
    issued_session_id: Option<SessionId>,
    ack_prefix_confirmed: bool,
    symmetric_replay_confirmed: bool,
}

/// [`connect_ws_h1_ack_prefix`] plus the v2 Symmetric Downlink Replay
/// advertisement and the client's downstream-acked offset.
///
/// v2 only ever rides on top of v1, so both capability headers always travel
/// together; `down_acked` is meaningful only on a resume request and is simply
/// what the client claims it has already observed. Both confirmations come back
/// because a v2 session's correctness depends on the pair: a server that
/// confirms v2 owes the client a framed `"ORDR"` reply, and one that withholds
/// it owes the same bytes as plain stream continuation.
async fn connect_ws_h1_symmetric_replay(
    listen_addr: SocketAddr,
    path: &str,
    resume: Option<SessionId>,
    down_acked: u64,
) -> Result<(
    WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    V2HandshakeOutcome,
)> {
    let mut req = format!("ws://{listen_addr}{path}").into_client_request()?;
    let headers = req.headers_mut();
    headers.insert("x-outline-resume-capable", HeaderValue::from_static("1"));
    headers.insert("x-outline-resume-ack-prefix", HeaderValue::from_static("1"));
    headers.insert("x-outline-resume-symmetric-replay", HeaderValue::from_static("1"));
    if let Some(id) = resume {
        headers.insert("x-outline-resume", HeaderValue::from_str(&id.to_hex())?);
        headers
            .insert("x-outline-resume-down-acked", HeaderValue::from_str(&down_acked.to_string())?);
    }
    let (socket, response) = connect_async(req).await?;
    let header_is_one = |name: &str| {
        response
            .headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            == Some("1")
    };
    let outcome = V2HandshakeOutcome {
        issued_session_id: response
            .headers()
            .get("x-outline-session")
            .and_then(|v| v.to_str().ok())
            .and_then(SessionId::parse_hex),
        ack_prefix_confirmed: header_is_one("x-outline-resume-ack-prefix"),
        symmetric_replay_confirmed: header_is_one("x-outline-resume-symmetric-replay"),
    };
    Ok((socket, outcome))
}

/// Wire-level outcome of the HTTP/2 CONNECT WebSocket handshake.
/// Returned by [`connect_ws_h2`] alongside the upgraded socket.
struct H2HandshakeOutcome {
    issued_session_id: Option<SessionId>,
    /// JoinHandle for the hyper HTTP/2 driver task; abort on drop so the
    /// driver does not outlive the test.
    _driver: JoinHandle<()>,
}

/// HTTP/2 (RFC 8441) WebSocket CONNECT to `listen_addr`. Mirrors
/// [`connect_ws_h1`]: optional resume headers, returns the upgraded
/// socket and the issued Session ID. Used only by the cross-transport
/// test, so the driver-task plumbing is local to this module.
async fn connect_ws_h2(
    listen_addr: SocketAddr,
    path: &str,
    resume: Option<SessionId>,
    capable: bool,
) -> Result<(WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>, H2HandshakeOutcome)> {
    let tcp = tokio::net::TcpStream::connect(listen_addr).await?;
    let (mut send_request, conn) = http2::Builder::new(TokioExecutor::new())
        .handshake::<_, Empty<Bytes>>(TokioIo::new(tcp))
        .await?;
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut request = Request::builder()
        .method(Method::CONNECT)
        .uri(format!("http://{listen_addr}{path}"))
        .version(Version::HTTP_2)
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .extension(Protocol::from_static("websocket"));
    if capable {
        request = request.header("x-outline-resume-capable", "1");
    }
    if let Some(id) = resume {
        request = request.header("x-outline-resume", id.to_hex());
    }
    let request = request.body(Empty::<Bytes>::new())?;

    let mut response = send_request.send_request(request).await?;
    if response.status() != StatusCode::OK {
        bail!("HTTP/2 CONNECT returned status {}", response.status());
    }
    let issued = response
        .headers()
        .get("x-outline-session")
        .and_then(|v| v.to_str().ok())
        .and_then(SessionId::parse_hex);

    let upgraded = hyper::upgrade::on(&mut response).await?;
    let socket =
        WebSocketStream::from_raw_socket(TokioIo::new(upgraded), protocol::Role::Client, None)
            .await;
    Ok((
        socket,
        H2HandshakeOutcome {
            issued_session_id: issued,
            _driver: driver,
        },
    ))
}

/// Reads exactly one binary message from the WebSocket within 2 s.
/// Returns the encrypted bytes verbatim — the tests do not decrypt
/// the reply because the on-the-wire arrival of any binary frame is
/// already proof that the relay completed (with or without resume).
async fn expect_binary_reply<S>(socket: &mut S) -> Result<Bytes>
where
    S: futures_util::Stream<Item = Result<WsMessage, tokio_tungstenite::tungstenite::Error>>
        + Unpin,
{
    let next = tokio::time::timeout(Duration::from_secs(2), socket.next()).await?;
    match next {
        Some(Ok(WsMessage::Binary(bytes))) => Ok(bytes),
        other => bail!("expected encrypted binary reply, got {other:?}"),
    }
}

/// Reads the first binary message of a VLESS session and strips the
/// `[VERSION, 0x00]` response header it must start with: the server sends the
/// header in front of its first data, never as a message of its own (a fixed
/// 2-byte message is a record-size marker). Returns the rest of that message —
/// the first data.
async fn expect_vless_header_with_reply<S>(socket: &mut S) -> Result<Bytes>
where
    S: futures_util::Stream<Item = Result<WsMessage, tokio_tungstenite::tungstenite::Error>>
        + Unpin,
{
    let mut first = expect_binary_reply(socket).await?;
    let header = [crate::protocol::vless::VERSION, 0x00];
    if !first.starts_with(&header) {
        bail!("first VLESS message does not start with the response header: {first:?}");
    }
    let reply = first.split_off(header.len());
    if reply.is_empty() {
        bail!("the VLESS response header went out as a message of its own");
    }
    Ok(reply)
}

/// Reads `want` bytes of SS plaintext off a WS carrier, decrypting the AEAD
/// stream as it arrives.
///
/// SS rides one continuous AEAD stream, so a resumed session's control frames
/// and its replayed suffix may arrive in one WebSocket frame or several, and a
/// real client decodes the stream rather than the framing. Returns as soon as
/// `want` bytes are available, so a caller that also wants "and nothing more"
/// asserts the length itself.
async fn read_ss_plaintext<S>(
    socket: &mut S,
    user: &crate::crypto::UserKey,
    want: usize,
) -> Result<Vec<u8>>
where
    S: futures_util::Stream<Item = Result<WsMessage, tokio_tungstenite::tungstenite::Error>>
        + Unpin,
{
    let mut decryptor =
        crate::crypto::AeadStreamDecryptor::new(Arc::from(vec![user.clone()].into_boxed_slice()));
    let mut plaintext = Vec::new();
    while plaintext.len() < want {
        let frame = expect_binary_reply(socket).await?;
        decryptor.feed_ciphertext(&frame);
        decryptor.drain_plaintext(&mut plaintext)?;
    }
    Ok(plaintext)
}
