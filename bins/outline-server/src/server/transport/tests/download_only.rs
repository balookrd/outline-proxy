//! A download-only relay session (no uplink frames after setup) must survive
//! past the relay keepalive `pong_deadline` on the XHTTP carrier.
//!
//! `XhttpDuplex::has_pong_liveness()` is false because XHTTP keepalive is an
//! out-of-band session touch; these tests drive the actual SS-TCP and VLESS
//! relay loops with an `XhttpDuplex` and verify that advancing virtual time
//! past the deadline neither tears the relay down nor blocks the next echo.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use bytes::{Bytes, BytesMut};
use tokio::net::TcpListener;

use crate::config::CipherKind;
use crate::crypto::{AeadStreamDecryptor, AeadStreamEncryptor, UserKey};
use crate::metrics::{Metrics, Protocol};
use crate::protocol::TargetAddr;
use crate::protocol::vless::VlessUser;
use crate::server::dns_cache::DnsCache;
use crate::server::nat::NatTable;
use crate::server::peer_user_cache::PeerUserCache;
use crate::server::replay::ReplayStore;
use crate::server::salt_replay::SaltReplayStore;
use crate::server::state::{Services, UdpServices};
use crate::server::tests::sample_config;
use crate::server::transport::XhttpRegistryLimits;
use crate::server::transport::resume_headers::ResumeContext;
use crate::server::transport::tcp::{WsTcpRouteCtx, run_tcp_relay};
use crate::server::transport::upstream_source::UpstreamSource;
use crate::server::transport::vless::{VlessWsRouteCtx, run_vless_relay};
use crate::server::transport::xhttp::{SessionSlot, XhttpDuplex, XhttpRegistry};

fn test_metrics() -> Arc<Metrics> {
    Metrics::new(&sample_config(SocketAddr::from((Ipv4Addr::LOCALHOST, 3000))))
}

fn test_services() -> Arc<Services> {
    Arc::new(Services::new(
        test_metrics(),
        DnsCache::new(Duration::from_secs(30)),
        false,
        None,
        UdpServices {
            nat_table: NatTable::new(Duration::from_secs(300)),
            replay_store: ReplayStore::new(Duration::from_secs(300), 0, 0),
            relay_semaphore: None,
        },
        None,
        16,
        XhttpRegistryLimits::unbounded(),
        SaltReplayStore::new(Duration::from_secs(60), 0),
    ))
}

fn new_session() -> Arc<crate::server::transport::xhttp::XhttpSession> {
    let registry = XhttpRegistry::with_limits(XhttpRegistryLimits::unbounded());
    match registry.get_or_create("download-only", Ipv4Addr::LOCALHOST.into(), None, None) {
        SessionSlot::Ready { session, .. } => session,
        SessionSlot::Rejected(_) => unreachable!("an unbounded registry never rejects"),
    }
}

async fn spawn_echo() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut reader, mut writer) = socket.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });
    addr
}

async fn advance_past_pong_deadline() {
    for _ in 0..40 {
        tokio::time::advance(Duration::from_secs(10)).await;
        tokio::task::yield_now().await;
    }
}

fn ss_frame(encryptor: &mut AeadStreamEncryptor, target: SocketAddr, payload: &[u8]) -> Bytes {
    let mut plaintext = TargetAddr::from(target).to_wire_bytes().unwrap();
    plaintext.extend_from_slice(payload);
    let mut buf = BytesMut::new();
    encryptor.encrypt_chunk(&plaintext, &mut buf).unwrap();
    buf.freeze()
}

fn decrypt(decryptor: &mut AeadStreamDecryptor, chunks: &[Bytes]) -> Vec<u8> {
    let mut plaintext = Vec::new();
    for chunk in chunks {
        decryptor.feed_ciphertext(chunk);
        let mut out = Vec::new();
        decryptor.drain_plaintext(&mut out).unwrap();
        plaintext.extend_from_slice(&out);
    }
    plaintext
}

#[tokio::test]
async fn ss_download_only_xhttp_relay_survives_pong_deadline() -> Result<()> {
    let target = spawn_echo().await;
    let services = test_services();
    let user = UserKey::new("alice", "secret", None, CipherKind::Aes256Gcm, None)?;
    let route = WsTcpRouteCtx {
        users: Arc::from(vec![user.clone()]),
        protocol: Protocol::XhttpH2,
        path: Arc::from("/ss"),
        candidate_users: Arc::from(vec![user.id_arc()]),
        peer_user_cache: Arc::new(PeerUserCache::with_capacity(64)),
        padding: outline_wire::padding::PaddingScheme::disabled(),
    };
    let session = new_session();
    let duplex = XhttpDuplex::with_udp_records(Arc::clone(&session), false);
    let server = services.tcp_server_ctx();
    let relay = tokio::spawn(async move {
        let _ = run_tcp_relay::<XhttpDuplex>(
            duplex,
            &server,
            &route,
            ResumeContext::default(),
            None,
            UpstreamSource::Direct,
        )
        .await;
    });

    let mut encryptor = AeadStreamEncryptor::new(&user, None).unwrap();
    let mut decryptor = AeadStreamDecryptor::new(Arc::from(vec![user.clone()]));
    session
        .ingest_uplink_inorder(ss_frame(&mut encryptor, target, b"first"))
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let first = loop {
        let mut raw = Vec::new();
        session.drain_downlink(&mut raw);
        if !raw.is_empty() {
            let plain = decrypt(&mut decryptor, &raw);
            if plain.len() >= 5 {
                break plain;
            }
        }
        assert!(tokio::time::Instant::now() < deadline, "first echo never arrived");
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    assert_eq!(&first, b"first");

    // Download-only: no uplink frames while virtual time passes the pong
    // deadline. With a wire-pong carrier this would close the relay.
    tokio::time::pause();
    advance_past_pong_deadline().await;
    assert!(
        !relay.is_finished(),
        "download-only SS XHTTP relay must not be reaped by the pong deadline"
    );
    tokio::time::resume();

    session
        .ingest_uplink_inorder(ss_frame(&mut encryptor, target, b"second"))
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut second = Vec::new();
    loop {
        let mut raw = Vec::new();
        session.drain_downlink(&mut raw);
        if !raw.is_empty() {
            let mut plain = decrypt(&mut decryptor, &raw);
            second.append(&mut plain);
            if second.len() >= 6 {
                break;
            }
        }
        assert!(tokio::time::Instant::now() < deadline, "second echo never arrived");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        second.ends_with(b"second"),
        "relay must still carry downlink after pong deadline, got {second:?}"
    );
    session.close();
    relay.abort();
    Ok(())
}

async fn wait_for_vless_echo(
    session: &crate::server::transport::xhttp::XhttpSession,
    want_suffix: &[u8],
) -> Vec<u8> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut received = Vec::new();
    let mut downlink = Vec::new();
    loop {
        session.drain_downlink(&mut downlink);
        for chunk in downlink.drain(..) {
            received.extend_from_slice(&chunk);
        }
        if received.ends_with(want_suffix) {
            return received;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "VLESS echo never arrived; got {received:?}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn vless_download_only_xhttp_relay_survives_pong_deadline() -> Result<()> {
    let target = spawn_echo().await;
    let services = test_services();
    let uuid = "11111111-1111-1111-1111-111111111111";
    let user = VlessUser::new(uuid.to_string(), Arc::from("alice"), None, None)?;
    let route = VlessWsRouteCtx {
        users: Arc::from(vec![user]),
        protocol: Protocol::XhttpH2,
        path: Arc::from("/vless"),
        candidate_users: Arc::from(Vec::new()),
        padding: outline_wire::padding::PaddingScheme::disabled(),
        peer: None,
    };
    let session = new_session();
    let duplex = XhttpDuplex::with_udp_records(Arc::clone(&session), false);
    let server = services.vless_server_ctx();
    let relay = tokio::spawn(async move {
        let _ = run_vless_relay::<XhttpDuplex>(
            duplex,
            &server,
            &route,
            ResumeContext::default(),
            UpstreamSource::Direct,
            None,
        )
        .await;
    });

    let mut header = Vec::new();
    header.push(0u8); // VLESS version
    header.extend_from_slice(&[0x11; 16]);
    header.push(0u8); // addons length
    header.push(1u8); // TCP command
    // VLESS puts the port before the address type+bytes (unlike SOCKS5).
    header.extend_from_slice(&target.port().to_be_bytes());
    header.push(1u8); // IPv4 address type
    let std::net::SocketAddr::V4(v4) = target else {
        unreachable!("echo target is IPv4");
    };
    header.extend_from_slice(&v4.ip().octets());
    header.extend_from_slice(b"first");
    session.ingest_uplink_inorder(Bytes::from(header)).await.unwrap();
    wait_for_vless_echo(&session, b"first").await;

    tokio::time::pause();
    advance_past_pong_deadline().await;
    assert!(
        !relay.is_finished(),
        "download-only VLESS XHTTP relay must not be reaped by the pong deadline"
    );
    tokio::time::resume();

    session
        .ingest_uplink_inorder(Bytes::from_static(b"second"))
        .await
        .unwrap();
    wait_for_vless_echo(&session, b"second").await;
    session.close();
    relay.abort();
    Ok(())
}

async fn spawn_h2_downlink_server(
    session: Arc<crate::server::transport::xhttp::XhttpSession>,
    keepalive_interval: Duration,
    keepalive_timeout: Duration,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    use axum::{Router, http::StatusCode, response::IntoResponse, routing::get};
    use hyper::server::conn::http2;
    use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
    use hyper_util::service::TowerToHyperService;

    let app = Router::new().route(
        "/ss",
        get({
            let session = Arc::clone(&session);
            move || {
                let session = Arc::clone(&session);
                async move {
                    match session.try_attach_get() {
                        crate::server::transport::xhttp::AttachOutcome::Ok => (
                            StatusCode::OK,
                            crate::server::transport::xhttp::handlers::build_downlink_body(session),
                        )
                            .into_response(),
                        _ => StatusCode::CONFLICT.into_response(),
                    }
                }
            }
        }),
    );

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let mut builder = http2::Builder::new(TokioExecutor::new());
        builder
            .timer(TokioTimer::new())
            .keep_alive_interval(Some(keepalive_interval))
            .keep_alive_timeout(keepalive_timeout);
        let _ = builder
            .serve_connection(TokioIo::new(stream), TowerToHyperService::new(app))
            .await;
    });
    (addr, task)
}

async fn spawn_blackhole_proxy(
    upstream_addr: SocketAddr,
    frozen: Arc<std::sync::atomic::AtomicBool>,
) -> SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let Ok((mut client, _)) = listener.accept().await else {
            return;
        };
        let Ok(mut upstream) = tokio::net::TcpStream::connect(upstream_addr).await else {
            return;
        };
        let (mut cr, mut cw) = client.split();
        let (mut ur, mut uw) = upstream.split();
        let c2u = async {
            let mut buf = [0u8; 4096];
            while let Ok(n) = cr.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                if frozen.load(std::sync::atomic::Ordering::SeqCst) {
                    // Keep both sockets open while swallowing all frames (NAT black-hole).
                    std::future::pending::<()>().await;
                }
                if uw.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        };
        let u2c = async {
            let mut buf = [0u8; 4096];
            while let Ok(n) = ur.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                if frozen.load(std::sync::atomic::Ordering::SeqCst) {
                    std::future::pending::<()>().await;
                }
                if cw.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        };
        tokio::select! {
            _ = c2u => {},
            _ = u2c => {},
        }
    });
    addr
}

async fn open_h2_get(addr: SocketAddr) -> (hyper::body::Incoming, tokio::task::JoinHandle<()>) {
    use http_body_util::Empty;
    use hyper::Request;
    use hyper::client::conn::http2;
    use hyper_util::rt::{TokioExecutor, TokioIo};

    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
        .await
        .unwrap();
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .uri("http://localhost/ss")
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), axum::http::StatusCode::OK);
    let holder = tokio::spawn(async move {
        let _keep_sender = sender;
        let _ = conn_task.await;
    });
    (resp.into_body(), holder)
}

#[tokio::test]
async fn h2_quiet_download_survives_keepalive_and_dead_client_is_evicted() -> Result<()> {
    use http_body_util::BodyExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant as StdInstant;

    let keepalive_interval = Duration::from_millis(80);
    let keepalive_timeout = Duration::from_millis(120);
    let target = spawn_echo().await;
    let services = test_services();
    let user = UserKey::new("alice", "secret", None, CipherKind::Aes256Gcm, None)?;
    let make_route = || WsTcpRouteCtx {
        users: Arc::from(vec![user.clone()]),
        protocol: Protocol::XhttpH2,
        path: Arc::from("/ss"),
        candidate_users: Arc::from(vec![user.id_arc()]),
        peer_user_cache: Arc::new(PeerUserCache::with_capacity(64)),
        padding: outline_wire::padding::PaddingScheme::disabled(),
    };

    // --- 1. Live quiet download-only H2 client survives server PINGs ---
    let live_session = new_session();
    let (live_addr, live_server) =
        spawn_h2_downlink_server(Arc::clone(&live_session), keepalive_interval, keepalive_timeout)
            .await;
    let live_relay = tokio::spawn({
        let duplex = XhttpDuplex::with_udp_records(Arc::clone(&live_session), false);
        let server = services.tcp_server_ctx();
        let route = make_route();
        async move {
            let _ = run_tcp_relay::<XhttpDuplex>(
                duplex,
                &server,
                &route,
                ResumeContext::default(),
                None,
                UpstreamSource::Direct,
            )
            .await;
        }
    });
    let (mut live_body, live_client) = open_h2_get(live_addr).await;
    assert!(live_session.is_get_attached());

    // Stay silent on uplink past multiple server h2 PING + timeout windows.
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_millis(90)).await;
        live_session.touch_keepalive();
    }
    assert!(
        live_session.is_get_attached(),
        "live h2 client answering PING must stay attached"
    );
    let live_cutoff = StdInstant::now() - Duration::from_millis(120);
    assert!(
        !live_session.is_evictable(live_cutoff),
        "live quiet download-only session must survive keepalive window"
    );

    let mut enc = AeadStreamEncryptor::new(&user, None).unwrap();
    let mut dec = AeadStreamDecryptor::new(Arc::from(vec![user.clone()]));
    live_session
        .ingest_uplink_inorder(ss_frame(&mut enc, target, b"still-alive"))
        .await
        .unwrap();
    let frame = tokio::time::timeout(Duration::from_secs(2), live_body.frame())
        .await
        .expect("downlink frame arrives after keepalive")
        .expect("body still open")
        .expect("valid frame");
    let plain = decrypt(&mut dec, &[frame.into_data().unwrap()]);
    assert_eq!(plain, b"still-alive");

    live_session.close();
    live_relay.abort();
    live_client.abort();
    live_server.abort();

    // --- 2. Dead H2 client (black-hole) is dropped by PING and evicted ---
    let dead_session = new_session();
    let (dead_upstream, dead_server) =
        spawn_h2_downlink_server(Arc::clone(&dead_session), keepalive_interval, keepalive_timeout)
            .await;
    let frozen = Arc::new(AtomicBool::new(false));
    let dead_proxy = spawn_blackhole_proxy(dead_upstream, Arc::clone(&frozen)).await;
    let dead_relay = tokio::spawn({
        let duplex = XhttpDuplex::with_udp_records(Arc::clone(&dead_session), false);
        let server = services.tcp_server_ctx();
        let route = make_route();
        async move {
            let _ = run_tcp_relay::<XhttpDuplex>(
                duplex,
                &server,
                &route,
                ResumeContext::default(),
                None,
                UpstreamSource::Direct,
            )
            .await;
        }
    });
    let (_dead_body, dead_client) = open_h2_get(dead_proxy).await;
    assert!(dead_session.is_get_attached());

    // Freeze both directions without closing TCP (NAT black-hole).
    frozen.store(true, Ordering::SeqCst);

    let detach_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while dead_session.is_get_attached() {
        assert!(
            tokio::time::Instant::now() < detach_deadline,
            "server h2 keepalive must drop the black-holed GET stream"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // Even if the relay keeps calling touch_keepalive(), once the reconnect
    // window past detach expires the session must be evictable and tear down.
    tokio::time::sleep(Duration::from_millis(40)).await;
    dead_session.touch_keepalive();
    let dead_cutoff = StdInstant::now() - Duration::from_millis(20);
    assert!(
        dead_session.is_evictable(dead_cutoff),
        "dead packet-up session with detached GET must be evictable despite fresh keepalive"
    );
    dead_session.close();
    tokio::time::timeout(Duration::from_secs(2), dead_relay)
        .await
        .expect("relay must exit once evicted session closes")
        .expect("join dead relay");
    dead_client.abort();
    dead_server.abort();
    Ok(())
}
