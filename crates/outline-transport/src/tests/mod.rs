// ClientHello parsing / JA4 / handshake helpers shared by the TLS test modules.
pub(crate) mod client_hello;

use super::*;
#[cfg(feature = "metrics")]
use crate::config::TransportMode;
#[cfg(feature = "metrics")]
use bytes::Bytes;
#[cfg(feature = "metrics")]
use http::{Method, Request, Response, Version};
#[cfg(feature = "metrics")]
use http_body_util::Empty;
use shadowsocks_crypto::CipherKind;
use std::sync::Arc;
#[cfg(feature = "metrics")]
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(feature = "metrics")]
use std::time::Duration;
use tokio::io::AsyncReadExt;
#[cfg(feature = "metrics")]
use tokio::net::TcpStream;
use tokio::net::{TcpListener, UdpSocket};
#[cfg(feature = "metrics")]
use url::Url;

#[cfg(feature = "metrics")]
use hyper::body::Incoming;
#[cfg(feature = "metrics")]
use hyper::ext::Protocol;
#[cfg(feature = "metrics")]
use hyper::server::conn::http2 as hyper_http2;
#[cfg(feature = "metrics")]
use hyper::service::service_fn;
#[cfg(feature = "metrics")]
use hyper_util::rt::{TokioExecutor, TokioIo};

#[tokio::test]
async fn tcp_writer_splits_large_aead_payload_into_multiple_chunks() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 128 * 1024];
        let mut total = 0usize;
        loop {
            let read = stream.read(&mut buf[total..]).await.unwrap();
            if read == 0 {
                break;
            }
            total += read;
        }
        total
    });

    let stream = TcpStream::connect(addr).await.unwrap();
    let (_reader_half, writer_half) = stream.into_split();
    let cipher = CipherKind::Chacha20IetfPoly1305;
    let master_key = cipher.derive_master_key("password").unwrap();
    let lifetime = UpstreamTransportGuard::new("test", "tcp");
    let mut writer =
        TcpShadowsocksWriter::connect_socket(writer_half, cipher, &master_key, lifetime).unwrap();
    let payload = vec![0x42; 40_000];

    writer.send_chunk(&payload).await.unwrap();
    writer.close().await.unwrap();

    let total = server.await.unwrap();
    assert!(total > payload.len());
}

#[tokio::test]
async fn udp_socket_transport_close_wakes_blocked_reader() {
    let transport = Arc::new(
        UdpWsTransport::from_socket(
            UdpSocket::bind(("127.0.0.1", 0)).await.unwrap(),
            CipherKind::Chacha20IetfPoly1305,
            "password",
            "test",
        )
        .unwrap(),
    );
    let reader_transport = Arc::clone(&transport);
    let read_task = tokio::spawn(async move { reader_transport.read_packet().await });

    transport.close().await.unwrap();

    let error = tokio::time::timeout(std::time::Duration::from_secs(1), async {
        read_task.await.unwrap().unwrap_err()
    })
    .await
    .unwrap();
    assert!(format!("{error:#}").contains("udp transport closed"));
}

#[tokio::test]
async fn connect_tcp_socket_enables_nodelay() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (_stream, _) = listener.accept().await.unwrap();
    });

    let stream = connect_tcp_socket(addr, crate::SocketMark::default()).await.unwrap();
    assert!(stream.nodelay().unwrap());

    drop(stream);
    server.await.unwrap();
}

#[cfg(feature = "metrics")]
struct TestH2Server {
    addr: std::net::SocketAddr,
    accepted_connections: Arc<AtomicUsize>,
    connect_requests: Arc<AtomicUsize>,
}

#[cfg(feature = "metrics")]
impl TestH2Server {
    async fn start() -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted_connections = Arc::new(AtomicUsize::new(0));
        let connect_requests = Arc::new(AtomicUsize::new(0));
        let accepted_task = Arc::clone(&accepted_connections);
        let requests_task = Arc::clone(&connect_requests);

        tokio::spawn(async move {
            loop {
                let (stream, _) = match listener.accept().await {
                    Ok(values) => values,
                    Err(_) => break,
                };
                accepted_task.fetch_add(1, Ordering::SeqCst);
                let requests = Arc::clone(&requests_task);
                tokio::spawn(async move {
                    let _ = serve_h2_websocket_connection(stream, requests).await;
                });
            }
        });

        Self {
            addr,
            accepted_connections,
            connect_requests,
        }
    }

    fn url(&self) -> Url {
        Url::parse(&format!("ws://{}/shared-h2", self.addr)).unwrap()
    }

    async fn wait_for_counts(&self, expected_connections: usize, expected_requests: usize) {
        for _ in 0..40 {
            if self.accepted_connections.load(Ordering::SeqCst) == expected_connections
                && self.connect_requests.load(Ordering::SeqCst) == expected_requests
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        panic!(
            "unexpected h2 server counts: connections={}, requests={}",
            self.accepted_connections.load(Ordering::SeqCst),
            self.connect_requests.load(Ordering::SeqCst),
        );
    }
}

#[cfg(feature = "metrics")]
async fn connect_test_transport(
    url: &Url,
    mode: TransportMode,
    source: &'static str,
) -> TransportStream {
    connect_test_transport_with_resume(url, mode, source, DialResumeOptions::default()).await
}

#[cfg(feature = "metrics")]
async fn connect_test_transport_with_resume(
    url: &Url,
    mode: TransportMode,
    source: &'static str,
    resume: DialResumeOptions,
) -> TransportStream {
    let cache = DnsCache::default();
    connect_transport(TransportDialOptions::new(&cache, url, mode, source).with_resume(resume))
        .await
        .unwrap()
}

#[cfg(feature = "metrics")]
async fn serve_h2_websocket_connection(
    stream: TcpStream,
    connect_requests: Arc<AtomicUsize>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut builder = hyper_http2::Builder::new(TokioExecutor::new());
    builder.enable_connect_protocol();
    builder
        .serve_connection(
            TokioIo::new(stream),
            service_fn(move |req: Request<Incoming>| {
                let requests = Arc::clone(&connect_requests);
                async move {
                    requests.fetch_add(1, Ordering::SeqCst);
                    assert_eq!(req.method(), Method::CONNECT);
                    assert_eq!(req.version(), Version::HTTP_2);
                    assert_eq!(
                        req.extensions().get::<Protocol>(),
                        Some(&Protocol::from_static("websocket"))
                    );
                    assert_eq!(
                        req.headers().get(http::header::SEC_WEBSOCKET_VERSION),
                        Some(&http::HeaderValue::from_static("13"))
                    );

                    let on_upgrade = hyper::upgrade::on(req);
                    tokio::spawn(async move {
                        if let Ok(upgraded) = on_upgrade.await {
                            let _upgraded = upgraded;
                            std::future::pending::<()>().await;
                        }
                    });

                    Ok::<_, hyper::Error>(Response::new(Empty::<Bytes>::new()))
                }
            }),
        )
        .await?;
    Ok(())
}

#[cfg(feature = "metrics")]
#[tokio::test]
async fn h2_reuses_shared_connection_for_non_probe_sources() {
    let server = TestH2Server::start().await;
    let url = server.url();

    let ws_one = connect_test_transport(&url, TransportMode::WsH2, "test_h2").await;
    let ws_two = connect_test_transport(&url, TransportMode::WsH2, "test_h2").await;

    assert!(matches!(ws_one, TransportStream::H2 { .. }));
    assert!(matches!(ws_two, TransportStream::H2 { .. }));
    server.wait_for_counts(1, 2).await;
}

#[cfg(feature = "metrics")]
#[tokio::test]
async fn h2_probe_sources_do_not_reuse_shared_connections() {
    let server = TestH2Server::start().await;
    let url = server.url();

    let ws_one = connect_test_transport(&url, TransportMode::WsH2, "probe_ws").await;
    let ws_two = connect_test_transport(&url, TransportMode::WsH2, "probe_ws").await;

    assert!(matches!(ws_one, TransportStream::H2 { .. }));
    assert!(matches!(ws_two, TransportStream::H2 { .. }));
    server.wait_for_counts(2, 2).await;
}

#[cfg(feature = "metrics")]
struct TestHttp1WsServer {
    addr: std::net::SocketAddr,
    _task: tokio::task::JoinHandle<()>,
}

#[cfg(feature = "metrics")]
impl TestHttp1WsServer {
    async fn start() -> Self {
        use tokio::io::AsyncWriteExt as _;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut byte = [0u8; 1];
                    while !head.ends_with(b"\r\n\r\n") {
                        match socket.read(&mut byte).await {
                            Ok(1) => head.push(byte[0]),
                            _ => return,
                        }
                    }
                    let head_str = String::from_utf8_lossy(&head);
                    let Some(key) = head_str.lines().find_map(|l| {
                        let (n, v) = l.split_once(": ")?;
                        n.eq_ignore_ascii_case("sec-websocket-key").then_some(v.trim())
                    }) else {
                        return;
                    };
                    let accept = tokio_tungstenite::tungstenite::handshake::derive_accept_key(
                        key.as_bytes(),
                    );
                    let response = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: websocket\r\nsec-websocket-accept: {accept}\r\n\r\n"
                    );
                    if socket.write_all(response.as_bytes()).await.is_err() {
                        return;
                    }
                    let _ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
                        socket,
                        tokio_tungstenite::tungstenite::protocol::Role::Server,
                        None,
                    )
                    .await;
                    std::future::pending::<()>().await;
                });
            }
        });
        Self { addr, _task: task }
    }

    fn url(&self) -> Url {
        Url::parse(&format!("ws://{}/", self.addr)).unwrap()
    }
}

#[cfg(feature = "metrics")]
#[tokio::test]
async fn ws_mode_cache_clamp_marks_stream_as_downgraded_from_requested() {
    // Pre-populating the per-host `ws_mode_cache` with an H3 failure forces
    // `effective_mode` to clamp the next H3 dial directly down to H1 before any
    // handshake. The returned stream should carry `downgraded_from = Some(H3)`
    // so uplink-manager callsites can mirror the downgrade into their
    // per-uplink window.
    let server = TestHttp1WsServer::start().await;
    let url = server.url();
    super::ws_mode_cache::record_failure(&url, TransportMode::WsH3).await;

    let stream = connect_test_transport(&url, TransportMode::WsH3, "test_downgrade_clamp").await;

    assert!(matches!(stream, TransportStream::Http1 { .. }));
    assert_eq!(stream.downgraded_from(), Some(TransportMode::WsH3));
}

#[cfg(feature = "metrics")]
#[tokio::test]
async fn record_success_clears_cache_when_succeeded_meets_or_exceeds_cap() {
    // Use a unique URL per test so the process-global cache map does
    // not bleed state between concurrent tests on the same host:port.
    let url = Url::parse("wss://record-success-meets.test:443/").unwrap();
    super::ws_mode_cache::record_failure(&url, TransportMode::WsH3).await;
    assert_eq!(
        super::ws_mode_cache::effective_mode(&url, TransportMode::WsH3).await,
        TransportMode::WsH1,
        "failure must clamp directly to WsH1"
    );
    super::ws_mode_cache::record_success(&url, TransportMode::WsH3).await;
    assert_eq!(
        super::ws_mode_cache::effective_mode(&url, TransportMode::WsH3).await,
        TransportMode::WsH3,
        "successful h3 must drop the clamp so the next dial is not held back"
    );
}

#[cfg(feature = "metrics")]
#[tokio::test]
async fn record_success_at_ws_h1_clears_ws_h1_cap() {
    let url = Url::parse("wss://record-success-h1-clears.test:443/").unwrap();
    super::ws_mode_cache::record_failure(&url, TransportMode::WsH3).await;
    assert_eq!(
        super::ws_mode_cache::effective_mode(&url, TransportMode::WsH3).await,
        TransportMode::WsH1,
    );
    // Cap is now WsH1 (the floor of the WsH3 → WsH1 ladder). A successful
    // Http1 dial meets the cap and clears it.
    super::ws_mode_cache::record_success(&url, TransportMode::WsH1).await;
    assert_eq!(
        super::ws_mode_cache::effective_mode(&url, TransportMode::WsH3).await,
        TransportMode::WsH3,
        "an Http1 success meets the WsH1 cap and clears it"
    );
}

#[tokio::test]
async fn ws_h3_failure_downgrades_directly_to_ws_h1() {
    let url = url::Url::parse("wss://ws-h3-direct-h1.test:443/ws").unwrap();
    super::ws_mode_cache::record_failure(&url, TransportMode::WsH3).await;
    assert_eq!(
        super::ws_mode_cache::effective_mode(&url, TransportMode::WsH3).await,
        TransportMode::WsH1,
        "WsH3 failure must downgrade directly to WsH1 without WsH2"
    );
}

#[cfg(feature = "metrics")]
#[tokio::test]
async fn dial_at_requested_mode_carries_no_downgrade_marker() {
    let server = TestH2Server::start().await;
    let url = server.url();

    let stream = connect_test_transport(&url, TransportMode::WsH2, "test_no_downgrade").await;

    assert!(matches!(stream, TransportStream::H2 { .. }));
    assert_eq!(stream.downgraded_from(), None);
}

#[cfg(feature = "metrics")]
#[tokio::test]
async fn vless_udp_mux_invokes_on_downgrade_hook_after_clamp_and_latches() {
    use crate::vless::{VlessUdpDowngradeNotifier, VlessUdpSessionMux};
    use socks5_proto::TargetAddr;
    use std::net::Ipv4Addr;

    // Pre-populate the per-host clamp so any H3 dial against this URL is
    // silently routed to H1 inside `connect_transport`. The mux
    // should observe `downgraded_from = Some(H3)` on its first per-target
    // dial and fire the hook exactly once.
    let server = TestHttp1WsServer::start().await;
    let url = server.url();
    super::ws_mode_cache::record_failure(&url, TransportMode::WsH3).await;

    let counter = Arc::new(AtomicUsize::new(0));
    let observed_mode = Arc::new(parking_lot::Mutex::new(None::<TransportMode>));
    let counter_for_hook = Arc::clone(&counter);
    let observed_for_hook = Arc::clone(&observed_mode);
    let hook: VlessUdpDowngradeNotifier = Arc::new(move |requested: TransportMode| {
        counter_for_hook.fetch_add(1, Ordering::SeqCst);
        *observed_for_hook.lock() = Some(requested);
    });

    let mux = VlessUdpSessionMux::new(
        Arc::new(DnsCache::default()),
        url,
        TransportMode::WsH3,
        [0u8; 16],
        crate::DialNetworkOptions::default(),
        "test_vless_downgrade",
        None,
    )
    .with_on_downgrade(Some(hook));

    let target1 = TargetAddr::IpV4(Ipv4Addr::new(127, 0, 0, 1), 9999);
    let _ = mux.session_for(&target1).await;
    assert_eq!(
        counter.load(Ordering::SeqCst),
        1,
        "hook must fire once on the first downgraded dial"
    );
    assert_eq!(
        *observed_mode.lock(),
        Some(TransportMode::WsH3),
        "hook must receive the originally-requested mode, not the dialed one"
    );

    // Latch: a second per-target dial during the same outage window must
    // not refire the hook (otherwise we'd spam the uplink-manager every
    // time a UDP burst opens fresh sessions).
    let target2 = TargetAddr::IpV4(Ipv4Addr::new(127, 0, 0, 1), 9998);
    let _ = mux.session_for(&target2).await;
    assert_eq!(
        counter.load(Ordering::SeqCst),
        1,
        "hook must latch — only fire once per mux instance"
    );
}

#[cfg(feature = "metrics")]
#[tokio::test]
async fn vless_udp_mux_resets_downgrade_latch_after_recovery_dial() {
    use crate::vless::{VlessUdpDowngradeNotifier, VlessUdpSessionMux};
    use socks5_proto::TargetAddr;
    use std::net::Ipv4Addr;

    // First downgrade — hook fires, latch flips to true.
    let server = TestHttp1WsServer::start().await;
    let url = server.url();
    super::ws_mode_cache::record_failure(&url, TransportMode::WsH3).await;

    let counter = Arc::new(AtomicUsize::new(0));
    let counter_for_hook = Arc::clone(&counter);
    let hook: VlessUdpDowngradeNotifier = Arc::new(move |_requested: TransportMode| {
        counter_for_hook.fetch_add(1, Ordering::SeqCst);
    });

    let mux = VlessUdpSessionMux::new(
        Arc::new(DnsCache::default()),
        url,
        TransportMode::WsH3,
        [0u8; 16],
        crate::DialNetworkOptions::default(),
        "test_vless_recovery",
        None,
    )
    .with_on_downgrade(Some(hook));

    let target1 = TargetAddr::IpV4(Ipv4Addr::new(127, 0, 0, 1), 9999);
    let _ = mux.session_for(&target1).await;
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    assert!(mux.downgrade_latch_for_test());

    // Recovery: simulate `downgraded_from = None` by resetting the latch.
    // The Mux runs this branch automatically whenever a per-target dial
    // succeeds at the requested mode (real H3 came back); we drive it via
    // the test-only helper because there's no public API to clear an
    // entry from `ws_mode_cache` on demand.
    mux.force_reset_downgrade_latch_for_test();
    assert!(!mux.downgrade_latch_for_test());

    // A subsequent downgrade during the *same* mux instance must refire
    // the hook now that the latch has been cleared.
    let target2 = TargetAddr::IpV4(Ipv4Addr::new(127, 0, 0, 1), 9998);
    let _ = mux.session_for(&target2).await;
    assert_eq!(
        counter.load(Ordering::SeqCst),
        2,
        "after the recovery branch resets the latch, a fresh downgrade must fire the hook again"
    );
    assert!(mux.downgrade_latch_for_test());
}

// ── VLESS-UDP durable cross-node resume ───────────────────────────────────────
//
// A VLESS-UDP session keeps each target's server-issued Session ID in the
// process-wide `global_vless_udp_resume_cache`, keyed by `<scope>#<target>`, so
// the id survives the mux being re-created when the active UDP wire moves to
// another edge. The id carries the session's home shard, so the new edge relays
// the resumed carrier home. This mock captures the `X-Outline-Resume` id each
// dial presents and issues a fixed `X-Outline-Session`, so the test can prove a
// fresh mux with the same scope re-presents the durable id — the client half of
// cross-node VLESS-UDP migration.

#[cfg(feature = "metrics")]
async fn serve_h2_resume_capture_connection(
    stream: TcpStream,
    captured_resume: Arc<parking_lot::Mutex<Vec<Option<String>>>>,
    issued_session_hex: &'static str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut builder = hyper_http2::Builder::new(TokioExecutor::new());
    builder.enable_connect_protocol();
    builder
        .serve_connection(
            TokioIo::new(stream),
            service_fn(move |req: Request<Incoming>| {
                let captured = Arc::clone(&captured_resume);
                async move {
                    let presented = req
                        .headers()
                        .get(crate::resumption::RESUME_REQUEST_HEADER)
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.to_string());
                    captured.lock().push(presented);

                    let on_upgrade = hyper::upgrade::on(req);
                    tokio::spawn(async move {
                        if let Ok(upgraded) = on_upgrade.await {
                            let _upgraded = upgraded;
                            std::future::pending::<()>().await;
                        }
                    });

                    let mut response = Response::new(Empty::<Bytes>::new());
                    response.headers_mut().insert(
                        crate::resumption::SESSION_RESPONSE_HEADER,
                        http::HeaderValue::from_static(issued_session_hex),
                    );
                    Ok::<_, hyper::Error>(response)
                }
            }),
        )
        .await?;
    Ok(())
}

/// A fresh mux with the same resume scope re-presents the durable per-target
/// Session ID issued to a previous mux — the mechanism that lets a VLESS-UDP
/// session migrate to a new edge (the fresh mux is what the manager builds for
/// the new active UDP wire). The first (cold-cache) dial presents no id; the
/// second mux presents the id the first stored.
#[cfg(feature = "metrics")]
#[tokio::test]
async fn vless_udp_mux_re_presents_durable_resume_id_across_recreation() {
    use crate::vless::VlessUdpSessionMux;
    use socks5_proto::TargetAddr;
    use std::net::Ipv4Addr;

    // Fixed id the mock issues on every dial's WS-upgrade response.
    const ISSUED_HEX: &str = "0102030405060708090a0b0c0d0e0f10";
    // Scope + target unique to this test — the durable cache is a process-wide
    // singleton shared across the whole test binary.
    const SCOPE: &str = "phaseb-durable-resume-scope";
    let target = TargetAddr::IpV4(Ipv4Addr::new(127, 0, 0, 1), 4711);

    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(parking_lot::Mutex::new(Vec::<Option<String>>::new()));
    let recorder = Arc::clone(&captured);
    tokio::spawn(async move {
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => break,
            };
            let recorder = Arc::clone(&recorder);
            tokio::spawn(async move {
                let _ = serve_h2_resume_capture_connection(stream, recorder, ISSUED_HEX).await;
            });
        }
    });
    let url = Url::parse(&format!("ws://{addr}/vless-udp-resume")).unwrap();

    let make_mux = || {
        VlessUdpSessionMux::new(
            Arc::new(DnsCache::default()),
            url.clone(),
            TransportMode::WsH2,
            [0u8; 16],
            crate::DialNetworkOptions::default(),
            "test_vless_durable_resume",
            None,
        )
        .with_resume_scope(SCOPE)
    };

    // Mux #1 (cold durable cache): the dial presents no resume id and stores the
    // issued id under `<scope>#<target>`.
    let mux1 = make_mux();
    mux1.session_for(&target).await.expect("first dial succeeds");

    // Mux #2 (fresh instance = the manager rebuilding the mux on an edge switch):
    // the dial must re-present the durable id issued to mux #1.
    let mux2 = make_mux();
    mux2.session_for(&target).await.expect("second dial succeeds");

    let cap = captured.lock();
    assert_eq!(cap.len(), 2, "each mux dialed exactly once");
    assert_eq!(cap[0], None, "first dial (cold durable cache) presents no resume id");
    assert_eq!(
        cap[1].as_deref(),
        Some(ISSUED_HEX),
        "the second mux re-presents the durable per-target id issued to the first",
    );
}

// ── Ack-Prefix Protocol v1 capability negotiation ─────────────────────────────
//
// These tests cover the request-side advertise + response-side echo glue
// for `connect_transport`. The wire-format parser itself is
// tested in `tests/ack_prefix.rs`; here we verify that:
//   1. Advertise + echo → `ack_prefix_advertised_by_server() == true`.
//   2. No advertise → flag stays `false`, regardless of server behaviour.
//   3. Advertise but server stays silent → flag stays `false`.
//
// We use a parallel H2 mock instead of extending `TestH2Server` so the
// existing tests' assertions about request shape stay verbatim.

#[cfg(feature = "metrics")]
struct TestH2AckPrefixServer {
    addr: std::net::SocketAddr,
    last_request_advertised: Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(feature = "metrics")]
impl TestH2AckPrefixServer {
    /// Spawns a server that, on each CONNECT, records whether the request
    /// carried `X-Outline-Resume-Ack-Prefix: 1` and — if `echo_back` —
    /// echoes the same header on the response. The recorded bit lets a
    /// test assert that the *client* actually sent the advertise header
    /// even when no echo comes back.
    async fn start(echo_back: bool) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let last_request_advertised = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let recorder = Arc::clone(&last_request_advertised);

        tokio::spawn(async move {
            loop {
                let (stream, _) = match listener.accept().await {
                    Ok(values) => values,
                    Err(_) => break,
                };
                let recorder = Arc::clone(&recorder);
                tokio::spawn(async move {
                    let _ = serve_h2_ack_prefix_connection(stream, recorder, echo_back).await;
                });
            }
        });

        Self { addr, last_request_advertised }
    }

    fn url(&self) -> Url {
        Url::parse(&format!("ws://{}/ack-prefix-h2", self.addr)).unwrap()
    }

    fn last_request_advertised(&self) -> bool {
        self.last_request_advertised.load(Ordering::SeqCst)
    }
}

#[cfg(feature = "metrics")]
async fn serve_h2_ack_prefix_connection(
    stream: TcpStream,
    last_request_advertised: Arc<std::sync::atomic::AtomicBool>,
    echo_back: bool,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut builder = hyper_http2::Builder::new(TokioExecutor::new());
    builder.enable_connect_protocol();
    builder
        .serve_connection(
            TokioIo::new(stream),
            service_fn(move |req: Request<Incoming>| {
                let recorder = Arc::clone(&last_request_advertised);
                async move {
                    let advertised = req
                        .headers()
                        .get(crate::resumption::ACK_PREFIX_HEADER)
                        .and_then(|v| v.to_str().ok())
                        == Some("1");
                    recorder.store(advertised, Ordering::SeqCst);

                    let on_upgrade = hyper::upgrade::on(req);
                    tokio::spawn(async move {
                        if let Ok(upgraded) = on_upgrade.await {
                            let _upgraded = upgraded;
                            std::future::pending::<()>().await;
                        }
                    });

                    let mut response = Response::new(Empty::<Bytes>::new());
                    if echo_back && advertised {
                        response.headers_mut().insert(
                            crate::resumption::ACK_PREFIX_HEADER,
                            http::HeaderValue::from_static("1"),
                        );
                    }
                    Ok::<_, hyper::Error>(response)
                }
            }),
        )
        .await?;
    Ok(())
}

#[cfg(feature = "metrics")]
#[tokio::test]
async fn ack_prefix_negotiation_succeeds_when_both_peers_set_header() {
    let server = TestH2AckPrefixServer::start(true).await;
    let url = server.url();

    let stream = connect_test_transport_with_resume(
        &url,
        TransportMode::WsH2,
        "test_ack_prefix_pos",
        DialResumeOptions {
            ack_prefix_requested: true,
            // Existing v1 negotiation tests don't exercise v2.
            symmetric_replay_requested: false,
            ..DialResumeOptions::default()
        },
    )
    .await;

    assert!(matches!(stream, TransportStream::H2 { .. }));
    assert!(
        server.last_request_advertised(),
        "client must send X-Outline-Resume-Ack-Prefix when ack_prefix_requested = true",
    );
    assert!(
        stream.ack_prefix_advertised_by_server(),
        "server echoed the capability — accessor must return true",
    );
}

#[cfg(feature = "metrics")]
#[tokio::test]
async fn ack_prefix_flag_stays_false_when_client_does_not_advertise() {
    // Even with an echoing server, a client that does not advertise must
    // never see the flag set — gates the receiver against accidental
    // 14-byte parse on a stream where the first chunk is real data.
    let server = TestH2AckPrefixServer::start(true).await;
    let url = server.url();

    let stream = connect_test_transport_with_resume(
        &url,
        TransportMode::WsH2,
        "test_ack_prefix_no_advertise",
        DialResumeOptions {
            ack_prefix_requested: false,
            // v1 off -> v2 also off (gated on v1).
            symmetric_replay_requested: false,
            ..DialResumeOptions::default()
        },
    )
    .await;

    assert!(matches!(stream, TransportStream::H2 { .. }));
    assert!(
        !server.last_request_advertised(),
        "client must NOT send the header when ack_prefix_requested = false",
    );
    assert!(
        !stream.ack_prefix_advertised_by_server(),
        "client did not advertise — accessor must stay false",
    );
}

#[cfg(feature = "metrics")]
#[tokio::test]
async fn ack_prefix_flag_stays_false_when_server_does_not_echo() {
    // Old/disabled servers omit the response header even when the client
    // advertises. The negotiation must collapse to "off" so the receiver
    // does not look for a control frame in the byte stream.
    let server = TestH2AckPrefixServer::start(false).await;
    let url = server.url();

    let stream = connect_test_transport_with_resume(
        &url,
        TransportMode::WsH2,
        "test_ack_prefix_silent_server",
        DialResumeOptions {
            ack_prefix_requested: true,
            // Existing v1-silence test doesn't exercise v2.
            symmetric_replay_requested: false,
            ..DialResumeOptions::default()
        },
    )
    .await;

    assert!(matches!(stream, TransportStream::H2 { .. }));
    assert!(
        server.last_request_advertised(),
        "client still sends the request-side header when ack_prefix_requested = true",
    );
    assert!(
        !stream.ack_prefix_advertised_by_server(),
        "server stayed silent — accessor must stay false",
    );
}

// ── Symmetric Downlink Replay v2 capability negotiation ───────────────────────
//
// Mirror of the v1 H2-mock harness, extended to record/echo BOTH headers
// so the v2-on-v1 gating can be exercised end-to-end. The four tests
// below cover: positive happy path, client-no-advertise, server-silent,
// and the v2-without-v1 gate (server MUST NOT echo v2 if the client
// did not also advertise v1).

#[cfg(feature = "metrics")]
struct TestH2SymmetricReplayServer {
    addr: std::net::SocketAddr,
    last_request_v1_advertised: Arc<std::sync::atomic::AtomicBool>,
    last_request_v2_advertised: Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(feature = "metrics")]
impl TestH2SymmetricReplayServer {
    /// Spawns a server that records whether each capability header was
    /// present on the request. `echo_v1`/`echo_v2` toggle the per-side
    /// echo independently so the gating tests can simulate buggy or
    /// half-implemented servers.
    async fn start(echo_v1: bool, echo_v2: bool) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let last_request_v1_advertised = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let last_request_v2_advertised = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let recorder_v1 = Arc::clone(&last_request_v1_advertised);
        let recorder_v2 = Arc::clone(&last_request_v2_advertised);

        tokio::spawn(async move {
            loop {
                let (stream, _) = match listener.accept().await {
                    Ok(values) => values,
                    Err(_) => break,
                };
                let recorder_v1 = Arc::clone(&recorder_v1);
                let recorder_v2 = Arc::clone(&recorder_v2);
                tokio::spawn(async move {
                    let _ = serve_h2_symmetric_replay_connection(
                        stream,
                        recorder_v1,
                        recorder_v2,
                        echo_v1,
                        echo_v2,
                    )
                    .await;
                });
            }
        });

        Self {
            addr,
            last_request_v1_advertised,
            last_request_v2_advertised,
        }
    }

    fn url(&self) -> Url {
        Url::parse(&format!("ws://{}/symmetric-replay-h2", self.addr)).unwrap()
    }

    fn last_request_v1_advertised(&self) -> bool {
        self.last_request_v1_advertised.load(Ordering::SeqCst)
    }

    fn last_request_v2_advertised(&self) -> bool {
        self.last_request_v2_advertised.load(Ordering::SeqCst)
    }
}

#[cfg(feature = "metrics")]
async fn serve_h2_symmetric_replay_connection(
    stream: TcpStream,
    recorder_v1: Arc<std::sync::atomic::AtomicBool>,
    recorder_v2: Arc<std::sync::atomic::AtomicBool>,
    echo_v1: bool,
    echo_v2: bool,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut builder = hyper_http2::Builder::new(TokioExecutor::new());
    builder.enable_connect_protocol();
    builder
        .serve_connection(
            TokioIo::new(stream),
            service_fn(move |req: Request<Incoming>| {
                let recorder_v1 = Arc::clone(&recorder_v1);
                let recorder_v2 = Arc::clone(&recorder_v2);
                async move {
                    let v1_advertised = req
                        .headers()
                        .get(crate::resumption::ACK_PREFIX_HEADER)
                        .and_then(|v| v.to_str().ok())
                        == Some("1");
                    let v2_advertised = req
                        .headers()
                        .get(crate::resumption::SYMMETRIC_REPLAY_HEADER)
                        .and_then(|v| v.to_str().ok())
                        == Some("1");
                    recorder_v1.store(v1_advertised, Ordering::SeqCst);
                    recorder_v2.store(v2_advertised, Ordering::SeqCst);

                    let on_upgrade = hyper::upgrade::on(req);
                    tokio::spawn(async move {
                        if let Ok(upgraded) = on_upgrade.await {
                            let _upgraded = upgraded;
                            std::future::pending::<()>().await;
                        }
                    });

                    let mut response = Response::new(Empty::<Bytes>::new());
                    if echo_v1 && v1_advertised {
                        response.headers_mut().insert(
                            crate::resumption::ACK_PREFIX_HEADER,
                            http::HeaderValue::from_static("1"),
                        );
                    }
                    if echo_v2 && v2_advertised {
                        response.headers_mut().insert(
                            crate::resumption::SYMMETRIC_REPLAY_HEADER,
                            http::HeaderValue::from_static("1"),
                        );
                    }
                    Ok::<_, hyper::Error>(response)
                }
            }),
        )
        .await?;
    Ok(())
}

#[cfg(feature = "metrics")]
#[tokio::test]
async fn symmetric_replay_negotiation_succeeds_when_both_peers_set_both_headers() {
    let server = TestH2SymmetricReplayServer::start(true, true).await;
    let url = server.url();

    let stream = connect_test_transport_with_resume(
        &url,
        TransportMode::WsH2,
        "test_symmetric_replay_pos",
        DialResumeOptions {
            ack_prefix_requested: true,
            symmetric_replay_requested: true,
            ..DialResumeOptions::default()
        },
    )
    .await;

    assert!(matches!(stream, TransportStream::H2 { .. }));
    assert!(
        server.last_request_v1_advertised(),
        "client must send v1 header when ack_prefix_requested = true",
    );
    assert!(
        server.last_request_v2_advertised(),
        "client must send v2 header when symmetric_replay_requested = true",
    );
    assert!(
        stream.ack_prefix_advertised_by_server(),
        "server echoed v1 — accessor must return true",
    );
    assert!(
        stream.symmetric_replay_advertised_by_server(),
        "server echoed v2 — accessor must return true",
    );
}

#[cfg(feature = "metrics")]
#[tokio::test]
async fn symmetric_replay_flag_stays_false_when_client_does_not_advertise_v2() {
    // Client opts into v1 only. v2 echo must stay off because the
    // request never carried `X-Outline-Resume-Symmetric-Replay`.
    let server = TestH2SymmetricReplayServer::start(true, true).await;
    let url = server.url();

    let stream = connect_test_transport_with_resume(
        &url,
        TransportMode::WsH2,
        "test_symmetric_replay_no_v2_advertise",
        DialResumeOptions {
            ack_prefix_requested: true,
            symmetric_replay_requested: false,
            ..DialResumeOptions::default()
        },
    )
    .await;

    assert!(server.last_request_v1_advertised(), "v1 still advertised independently",);
    assert!(
        !server.last_request_v2_advertised(),
        "client must NOT send v2 header when symmetric_replay_requested = false",
    );
    assert!(
        stream.ack_prefix_advertised_by_server(),
        "v1 negotiation still succeeds in this scenario",
    );
    assert!(
        !stream.symmetric_replay_advertised_by_server(),
        "client did not advertise v2 — accessor must stay false",
    );
}

#[cfg(feature = "metrics")]
#[tokio::test]
async fn symmetric_replay_flag_stays_false_when_server_silent_on_v2_only() {
    // Server echoes v1 but suppresses v2 — old or partially-rolled-out
    // server. v1 must light up; v2 must stay off.
    let server = TestH2SymmetricReplayServer::start(true, false).await;
    let url = server.url();

    let stream = connect_test_transport_with_resume(
        &url,
        TransportMode::WsH2,
        "test_symmetric_replay_silent_v2_server",
        DialResumeOptions {
            ack_prefix_requested: true,
            symmetric_replay_requested: true,
            ..DialResumeOptions::default()
        },
    )
    .await;

    assert!(
        server.last_request_v1_advertised() && server.last_request_v2_advertised(),
        "client advertises both even when server is partially-implemented",
    );
    assert!(
        stream.ack_prefix_advertised_by_server(),
        "v1 echo present — accessor must reflect it",
    );
    assert!(
        !stream.symmetric_replay_advertised_by_server(),
        "server stayed silent on v2 — accessor must stay false",
    );
}

#[cfg(feature = "metrics")]
#[tokio::test]
async fn symmetric_replay_flag_stays_false_when_v1_negotiation_collapsed() {
    // Server echoes neither header → v1 collapses to off, and per spec
    // v2 cannot exist without v1. Local gate inside the dialer enforces
    // this even if the server were to echo v2 alone.
    let server = TestH2SymmetricReplayServer::start(false, false).await;
    let url = server.url();

    let stream = connect_test_transport_with_resume(
        &url,
        TransportMode::WsH2,
        "test_symmetric_replay_v1_collapsed",
        DialResumeOptions {
            ack_prefix_requested: true,
            symmetric_replay_requested: true,
            ..DialResumeOptions::default()
        },
    )
    .await;

    assert!(
        !stream.ack_prefix_advertised_by_server(),
        "server suppressed v1 echo — accessor must be false",
    );
    assert!(
        !stream.symmetric_replay_advertised_by_server(),
        "v1 collapsed → v2 must collapse too (gated on v1)",
    );
}

/// The client WS carriers must cap a single inbound message so a broken or
/// hostile upstream cannot make the WS layer buffer a frame far larger than any
/// legitimate one (and the datagram downlink park a slot's worth of them).
mod ws_message_cap {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::WebSocketStream;
    use tokio_tungstenite::tungstenite::Error as WsError;
    use tokio_tungstenite::tungstenite::protocol::{Message, Role};

    use crate::{WS_MAX_MESSAGE_SIZE, ws_client_config};

    /// Drives one server→client Binary message of `payload_len` bytes through a
    /// tungstenite client built with [`ws_client_config`] and returns what the
    /// client's stream yields. The server half uses tungstenite's defaults (a
    /// 64 MiB ceiling), so a message the client refuses is refused by the
    /// client's own cap, not the server's.
    async fn client_reads_server_binary(payload_len: usize) -> Result<Message, WsError> {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let mut client =
            WebSocketStream::from_raw_socket(client_io, Role::Client, Some(ws_client_config()))
                .await;
        let server = tokio::spawn(async move {
            let mut server = WebSocketStream::from_raw_socket(server_io, Role::Server, None).await;
            // For an oversize payload the client rejects at frame-header parse
            // and never drains the body, so this send may never complete —
            // ignore it and hold the half open until the task is aborted.
            let _ = server.send(Message::Binary(vec![0u8; payload_len].into())).await;
            futures_util::future::pending::<()>().await;
        });
        let item = client.next().await.expect("client stream yielded no item");
        server.abort();
        item
    }

    #[test]
    fn caps_message_and_frame_size_to_one_mib() {
        let cfg = ws_client_config();
        assert_eq!(WS_MAX_MESSAGE_SIZE, 1024 * 1024);
        assert_eq!(cfg.max_message_size, Some(WS_MAX_MESSAGE_SIZE));
        assert_eq!(cfg.max_frame_size, Some(WS_MAX_MESSAGE_SIZE));
    }

    /// tungstenite defaults reserve a 128 KiB read buffer eagerly on every
    /// session and let the write buffer grow to another 128 KiB. Each tunnelled
    /// flow dials its own carrier, so that reserve is paid per flow — on a
    /// 700 MiB budget with bursts reaching ~574 concurrent sessions it is the
    /// difference between surviving a burst and being OOM-killed. The write
    /// buffer is dropped entirely (the SS/VLESS writers already coalesce up to
    /// `FRAME_SOFT_CAP`), mirroring the server's `write_buffer_size(0)`.
    #[test]
    fn shrinks_carrier_read_and_write_buffers() {
        let cfg = ws_client_config();
        assert_eq!(cfg.read_buffer_size, 32 * 1024);
        assert_eq!(cfg.write_buffer_size, 0);
        // Deliberately left at the tungstenite default: capping it would turn a
        // congested carrier from "buffer grows" into `WriteBufferFull` and a
        // torn session, and `carrier_queue` already applies backpressure
        // upstream.
        assert_eq!(cfg.max_write_buffer_size, usize::MAX);
    }

    #[tokio::test]
    async fn rejects_inbound_message_larger_than_cap() {
        // 2 MiB is under tungstenite's 64 MiB default but over our 1 MiB cap:
        // with the cap absent this message is accepted, so a pass here is the
        // signal the cap is missing. The client must reject it instead.
        let result = client_reads_server_binary(2 * 1024 * 1024).await;
        assert!(
            result.is_err(),
            "a message above WS_MAX_MESSAGE_SIZE must be rejected, got {result:?}",
        );
    }

    #[tokio::test]
    async fn accepts_inbound_message_within_cap() {
        // A realistic datagram / coalesced frame sits far below the cap and must
        // pass through untouched.
        let payload = 512 * 1024;
        let msg = client_reads_server_binary(payload)
            .await
            .expect("a message within WS_MAX_MESSAGE_SIZE must be accepted");
        match msg {
            Message::Binary(bytes) => assert_eq!(bytes.len(), payload),
            other => panic!("expected a Binary message, got {other:?}"),
        }
    }
}

// ── Measured browser request headers (shared by the header tests) ─────────────

/// Request kinds of [`measured_browser_headers`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MeasuredKind {
    FetchGet,
    FetchPost,
    WebSocket,
}

/// Authority, origin and referer every measured table is rendered for.
pub(crate) const MEASURED_AUTHORITY: &str = "example.test:8443";
pub(crate) const MEASURED_ORIGIN: &str = "https://example.test:8443";
/// `Sec-WebSocket-Key` / `Content-Length` the tables are rendered with.
pub(crate) const MEASURED_WS_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
pub(crate) const MEASURED_CONTENT_LENGTH: &str = "4";

/// The request headers Chrome 156 / Firefox 159 sent on 2026-10-30 (macOS,
/// same-origin page; dumps in the plan's measurement notes), transcribed by
/// hand and rendered with `profile`'s own identity values. `h1 = true`
/// returns the names in the case the browser writes them on HTTP/1.1,
/// otherwise lowercase (h2). Two deliberate, documented differences from the
/// raw dumps, both decided in the plan: `Referer` is the site root (the
/// carrier has no page path) and the POST has no `Content-Type` (xhttp's
/// body is binary; the dump's `text/plain;charset=UTF-8` is a string body).
///
/// Chromium and Firefox were measured 2026-10-30; Safari 27.0.1 on
/// 2026-10-31 (its h3 is not measured and uses the h2 rows).
pub(crate) fn measured_browser_headers(
    profile: &crate::fingerprint_profile::Profile,
    kind: MeasuredKind,
    h1: bool,
) -> Vec<(String, String)> {
    use crate::fingerprint_profile::TlsFingerprint;
    let post = kind == MeasuredKind::FetchPost;
    let referer = format!("{MEASURED_ORIGIN}/");
    let ua = profile.user_agent;
    let al = profile.accept_language;
    let ae = profile.accept_encoding;
    // (h1 name, value, included)
    let rows: Vec<(&str, String, bool)> = match (profile.tls, kind, h1) {
        (TlsFingerprint::Chromium, MeasuredKind::WebSocket, true) => vec![
            ("Host", MEASURED_AUTHORITY.into(), true),
            ("Connection", "Upgrade".into(), true),
            ("Pragma", "no-cache".into(), true),
            ("Cache-Control", "no-cache".into(), true),
            ("User-Agent", ua.into(), true),
            ("Upgrade", "websocket".into(), true),
            ("Origin", MEASURED_ORIGIN.into(), true),
            ("Sec-WebSocket-Version", "13".into(), true),
            ("Accept-Encoding", ae.into(), true),
            ("Accept-Language", al.into(), true),
            ("Sec-WebSocket-Key", MEASURED_WS_KEY.into(), true),
            (
                "Sec-WebSocket-Extensions",
                "permessage-deflate; client_max_window_bits".into(),
                true,
            ),
        ],
        (TlsFingerprint::Chromium, MeasuredKind::WebSocket, false) => vec![
            ("pragma", "no-cache".into(), true),
            ("cache-control", "no-cache".into(), true),
            ("user-agent", ua.into(), true),
            ("origin", MEASURED_ORIGIN.into(), true),
            ("sec-websocket-version", "13".into(), true),
            ("accept-encoding", ae.into(), true),
            ("accept-language", al.into(), true),
            (
                "sec-websocket-extensions",
                "permessage-deflate; client_max_window_bits".into(),
                true,
            ),
        ],
        (TlsFingerprint::Chromium, _, true) => vec![
            ("Host", MEASURED_AUTHORITY.into(), true),
            ("Connection", "keep-alive".into(), true),
            ("Content-Length", MEASURED_CONTENT_LENGTH.into(), post),
            ("sec-ch-ua-platform", profile.sec_ch_ua_platform.unwrap().into(), true),
            ("User-Agent", ua.into(), true),
            ("sec-ch-ua", profile.sec_ch_ua.unwrap().into(), true),
            ("sec-ch-ua-mobile", profile.sec_ch_ua_mobile.unwrap().into(), true),
            ("Accept", "*/*".into(), true),
            ("Origin", MEASURED_ORIGIN.into(), post),
            ("Sec-Fetch-Site", "same-origin".into(), true),
            ("Sec-Fetch-Mode", "cors".into(), true),
            ("Sec-Fetch-Dest", "empty".into(), true),
            ("Referer", referer, true),
            ("Accept-Encoding", ae.into(), true),
            ("Accept-Language", al.into(), true),
        ],
        (TlsFingerprint::Chromium, _, false) => vec![
            ("content-length", MEASURED_CONTENT_LENGTH.into(), post),
            ("sec-ch-ua-platform", profile.sec_ch_ua_platform.unwrap().into(), true),
            ("user-agent", ua.into(), true),
            ("sec-ch-ua", profile.sec_ch_ua.unwrap().into(), true),
            ("sec-ch-ua-mobile", profile.sec_ch_ua_mobile.unwrap().into(), true),
            ("accept", "*/*".into(), true),
            ("origin", MEASURED_ORIGIN.into(), post),
            ("sec-fetch-site", "same-origin".into(), true),
            ("sec-fetch-mode", "cors".into(), true),
            ("sec-fetch-dest", "empty".into(), true),
            ("referer", referer, true),
            ("accept-encoding", ae.into(), true),
            ("accept-language", al.into(), true),
            ("priority", "u=1, i".into(), true),
        ],
        (TlsFingerprint::Firefox, MeasuredKind::WebSocket, true) => vec![
            ("Host", MEASURED_AUTHORITY.into(), true),
            ("User-Agent", ua.into(), true),
            ("Accept", "*/*".into(), true),
            ("Accept-Language", al.into(), true),
            ("Accept-Encoding", ae.into(), true),
            ("Sec-WebSocket-Version", "13".into(), true),
            ("Origin", MEASURED_ORIGIN.into(), true),
            ("Sec-WebSocket-Extensions", "permessage-deflate".into(), true),
            ("Sec-WebSocket-Key", MEASURED_WS_KEY.into(), true),
            ("Connection", "Upgrade".into(), true),
            ("Sec-Fetch-Dest", "empty".into(), true),
            ("Sec-Fetch-Mode", "websocket".into(), true),
            ("Sec-Fetch-Site", "same-origin".into(), true),
            ("Pragma", "no-cache".into(), true),
            ("Cache-Control", "no-cache".into(), true),
            ("Upgrade", "websocket".into(), true),
        ],
        (TlsFingerprint::Firefox, MeasuredKind::WebSocket, false) => vec![
            ("user-agent", ua.into(), true),
            ("accept", "*/*".into(), true),
            ("accept-language", al.into(), true),
            ("accept-encoding", ae.into(), true),
            ("sec-websocket-version", "13".into(), true),
            ("origin", MEASURED_ORIGIN.into(), true),
            ("sec-websocket-extensions", "permessage-deflate".into(), true),
            ("sec-fetch-dest", "empty".into(), true),
            ("sec-fetch-mode", "websocket".into(), true),
            ("sec-fetch-site", "same-origin".into(), true),
            ("pragma", "no-cache".into(), true),
            ("cache-control", "no-cache".into(), true),
        ],
        (TlsFingerprint::Firefox, _, true) => vec![
            ("Host", MEASURED_AUTHORITY.into(), true),
            ("User-Agent", ua.into(), true),
            ("Accept", "*/*".into(), true),
            ("Accept-Language", al.into(), true),
            ("Accept-Encoding", ae.into(), true),
            ("Referer", referer, true),
            ("Content-Length", MEASURED_CONTENT_LENGTH.into(), post),
            ("Origin", MEASURED_ORIGIN.into(), post),
            ("Connection", "keep-alive".into(), true),
            ("Sec-Fetch-Dest", "empty".into(), true),
            ("Sec-Fetch-Mode", "cors".into(), true),
            ("Sec-Fetch-Site", "same-origin".into(), true),
            ("Priority", "u=4".into(), true),
        ],
        (TlsFingerprint::Firefox, _, false) => vec![
            ("user-agent", ua.into(), true),
            ("accept", "*/*".into(), true),
            ("accept-language", al.into(), true),
            ("accept-encoding", ae.into(), true),
            ("referer", referer, true),
            ("content-length", MEASURED_CONTENT_LENGTH.into(), post),
            ("origin", MEASURED_ORIGIN.into(), post),
            ("sec-fetch-dest", "empty".into(), true),
            ("sec-fetch-mode", "cors".into(), true),
            ("sec-fetch-site", "same-origin".into(), true),
            ("priority", "u=4".into(), true),
            ("te", "trailers".into(), true),
        ],
        // Safari 27.0.1 (2026-10-31): fetch GET and POST differ in order.
        (TlsFingerprint::Safari, MeasuredKind::WebSocket, true) => vec![
            ("Host", MEASURED_AUTHORITY.into(), true),
            ("Origin", MEASURED_ORIGIN.into(), true),
            ("Pragma", "no-cache".into(), true),
            ("Sec-Fetch-Site", "same-origin".into(), true),
            ("Sec-WebSocket-Version", "13".into(), true),
            ("Sec-Fetch-Mode", "websocket".into(), true),
            ("User-Agent", ua.into(), true),
            ("Sec-WebSocket-Extensions", "permessage-deflate".into(), true),
            ("Cache-Control", "no-cache".into(), true),
            ("Sec-Fetch-Dest", "websocket".into(), true),
            ("Accept", "*/*".into(), true),
            ("Accept-Language", al.into(), true),
            ("Priority", "u=3, i".into(), true),
            ("Accept-Encoding", ae.into(), true),
            ("Sec-WebSocket-Key", MEASURED_WS_KEY.into(), true),
            ("Connection", "Upgrade".into(), true),
            ("Upgrade", "websocket".into(), true),
        ],
        (TlsFingerprint::Safari, MeasuredKind::WebSocket, false) => vec![
            ("origin", MEASURED_ORIGIN.into(), true),
            ("pragma", "no-cache".into(), true),
            ("sec-fetch-site", "same-origin".into(), true),
            ("sec-websocket-version", "13".into(), true),
            ("sec-fetch-mode", "websocket".into(), true),
            ("user-agent", ua.into(), true),
            ("sec-websocket-extensions", "permessage-deflate".into(), true),
            ("cache-control", "no-cache".into(), true),
            ("sec-fetch-dest", "websocket".into(), true),
            ("accept", "*/*".into(), true),
            ("accept-language", al.into(), true),
            ("priority", "u=3, i".into(), true),
            ("accept-encoding", ae.into(), true),
        ],
        (TlsFingerprint::Safari, MeasuredKind::FetchGet, true) => vec![
            ("Host", MEASURED_AUTHORITY.into(), true),
            ("Sec-Fetch-Dest", "empty".into(), true),
            ("User-Agent", ua.into(), true),
            ("Accept", "*/*".into(), true),
            ("Referer", referer, true),
            ("Sec-Fetch-Site", "same-origin".into(), true),
            ("Sec-Fetch-Mode", "cors".into(), true),
            ("Accept-Language", al.into(), true),
            ("Priority", "u=3, i".into(), true),
            ("Accept-Encoding", ae.into(), true),
            ("Connection", "keep-alive".into(), true),
        ],
        (TlsFingerprint::Safari, MeasuredKind::FetchGet, false) => vec![
            ("sec-fetch-dest", "empty".into(), true),
            ("user-agent", ua.into(), true),
            ("accept", "*/*".into(), true),
            ("referer", referer, true),
            ("sec-fetch-site", "same-origin".into(), true),
            ("sec-fetch-mode", "cors".into(), true),
            ("accept-language", al.into(), true),
            ("priority", "u=3, i".into(), true),
            ("accept-encoding", ae.into(), true),
        ],
        (TlsFingerprint::Safari, MeasuredKind::FetchPost, true) => vec![
            ("Host", MEASURED_AUTHORITY.into(), true),
            ("Accept", "*/*".into(), true),
            ("Origin", MEASURED_ORIGIN.into(), true),
            ("Sec-Fetch-Site", "same-origin".into(), true),
            ("Sec-Fetch-Mode", "cors".into(), true),
            ("User-Agent", ua.into(), true),
            ("Referer", referer, true),
            ("Sec-Fetch-Dest", "empty".into(), true),
            ("Content-Length", MEASURED_CONTENT_LENGTH.into(), true),
            ("Accept-Language", al.into(), true),
            ("Priority", "u=3, i".into(), true),
            ("Accept-Encoding", ae.into(), true),
            ("Connection", "keep-alive".into(), true),
        ],
        (TlsFingerprint::Safari, MeasuredKind::FetchPost, false) => vec![
            ("accept", "*/*".into(), true),
            ("origin", MEASURED_ORIGIN.into(), true),
            ("sec-fetch-site", "same-origin".into(), true),
            ("sec-fetch-mode", "cors".into(), true),
            ("user-agent", ua.into(), true),
            ("referer", referer, true),
            ("sec-fetch-dest", "empty".into(), true),
            ("content-length", MEASURED_CONTENT_LENGTH.into(), true),
            ("accept-language", al.into(), true),
            ("priority", "u=3, i".into(), true),
            ("accept-encoding", ae.into(), true),
        ],
    };
    rows.into_iter()
        .filter(|(_, _, included)| *included)
        .map(|(name, value, _)| {
            let name = if h1 { name.to_owned() } else { name.to_ascii_lowercase() };
            (name, value)
        })
        .collect()
}

/// Every profile of the catalog (all three families are measured).
pub(crate) fn measured_profiles() -> Vec<&'static crate::fingerprint_profile::Profile> {
    crate::fingerprint_profile::PROFILES.iter().collect()
}

/// `(lowercase name, value)` pairs in `HeaderMap` (= wire) order.
pub(crate) fn header_pairs(headers: &http::HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(n, v)| (n.as_str().to_owned(), String::from_utf8_lossy(v.as_bytes()).into_owned()))
        .collect()
}

/// [`measured_browser_headers`] with lowercase names (for `HeaderMap`
/// comparisons of an h1 table).
pub(crate) fn lowercased(rows: Vec<(String, String)>) -> Vec<(String, String)> {
    rows.into_iter().map(|(n, v)| (n.to_ascii_lowercase(), v)).collect()
}
