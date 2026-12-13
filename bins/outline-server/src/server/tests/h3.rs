use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
};

use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use axum::http::{Method, Request, StatusCode, Version, header};
use futures_util::SinkExt;
use futures_util::StreamExt;
use h3::ext::Protocol as H3Protocol;
use quinn::Endpoint;
use sockudo_ws::{
    Config as H3WsConfig, Http3 as H3Transport, Message as H3Message, Role as H3Role,
    Stream as H3Stream, WebSocketServer as H3WebSocketServer, WebSocketStream as H3WebSocketStream,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
};

use super::super::h3::build_h3_quinn_server_config;
use super::super::h3::vendored::h3_ws_server_from_endpoint;
use super::super::nat::NatTable;
use super::super::shutdown::ShutdownSignal;
use super::super::state::{AuthPolicy, RouteRegistry, Services, UdpServices, UserKeySlice};
use super::super::{DnsCache, H3ServeCtx, serve_h3_server};
use super::{build_test_state, sample_config, test_h3_client_config, test_h3_server_tls};
use crate::metrics::Metrics;
use crate::protocol::TargetAddr;
use crate::protocol::vless::{
    COMMAND_MUX, COMMAND_TCP, COMMAND_UDP, VERSION, VlessUser, parse_uuid,
};
use crate::protocol::vless_mux::{
    OPTION_DATA, ParsedFrame, SessionStatus, encode_frame, parse_frame,
};
use bytes::BytesMut;

#[tokio::test]
async fn websocket_rfc9220_http3_connect_smoke() -> Result<()> {
    let server_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let (tls_config, cert_der) = test_h3_server_tls()?;
    let server =
        H3WebSocketServer::<H3Transport>::bind(server_addr, tls_config, H3WsConfig::default())
            .await?;
    let addr = server.local_addr()?;

    let config = sample_config(addr);
    let metrics = Metrics::new(&config);
    let nat_table = NatTable::new(std::time::Duration::from_secs(300));
    let dns_cache = DnsCache::new(std::time::Duration::from_secs(30));
    let (routes, services, auth) = build_test_state(
        &config,
        metrics,
        nat_table,
        dns_cache,
        false,
        config.http_root_realm.clone(),
    );
    let server = tokio::spawn(async move {
        serve_h3_server(
            server,
            H3ServeCtx {
                udp_datagrams: true,
                routes,
                services,
                auth,
                alpn: std::sync::Arc::from(vec![crate::config::H3Alpn::H3].into_boxed_slice()),
                http_fallback: None,
                cluster: None,
                max_connections_per_ip: None,
            },
            ShutdownSignal::never(),
        )
        .await
    });

    let mut endpoint = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    endpoint.set_default_client_config(test_h3_client_config(cert_der)?);

    let connection = endpoint.connect(addr, "localhost")?.await?;
    let (mut driver, mut send_request) =
        h3::client::new(h3_quinn::Connection::new(connection)).await?;
    let driver =
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });

    let request = Request::builder()
        .method(Method::CONNECT)
        .uri(format!("https://localhost:{}/tcp", addr.port()))
        .version(Version::HTTP_3)
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .extension(H3Protocol::WEBSOCKET)
        .body(())?;

    let stream = send_request.send_request(request).await?;
    let mut stream = stream;
    let response = stream.recv_response().await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.version(), Version::HTTP_3);

    let h3_stream = H3Stream::<H3Transport>::from_h3_client(stream);
    let mut socket = H3WebSocketStream::from_raw(h3_stream, H3Role::Client, H3WsConfig::default());
    socket.send(H3Message::Close(None)).await?;

    driver.abort();
    server.abort();
    let _ = driver.await;
    let _ = server.await;
    Ok(())
}

#[test]
fn h3_max_udp_payload_size_is_1452() {
    assert_eq!(super::super::constants::H3_MAX_UDP_PAYLOAD_SIZE, 1452);
}

/// A client announcing HTTP/3 DATAGRAM in SETTINGS gets a usable datagram size
/// from the server (> the 1200-byte QUIC floor) and CONNECT still works.
#[tokio::test]
async fn http3_datagram_client_sees_max_datagram_size_and_connect_works() -> Result<()> {
    let (tls_config, cert_der) = test_h3_server_tls()?;
    // Build the endpoint with the production QUIC server config, so the
    // datagram buffers under test are the ones the real listener uses.
    let probe_config = sample_config(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    let server_config =
        build_h3_quinn_server_config(tls_config, &probe_config.tuning, None, None, true)?;
    let socket = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    let endpoint = quinn::Endpoint::new(
        super::super::h3::build_h3_endpoint_config()?,
        Some(server_config),
        socket,
        Arc::new(quinn::TokioRuntime),
    )?;
    let addr = endpoint.local_addr()?;
    let server = h3_ws_server_from_endpoint(endpoint, H3WsConfig::default());

    let config = sample_config(addr);
    let metrics = Metrics::new(&config);
    let nat_table = NatTable::new(std::time::Duration::from_secs(300));
    let dns_cache = DnsCache::new(std::time::Duration::from_secs(30));
    let (routes, services, auth) = build_test_state(
        &config,
        metrics,
        nat_table,
        dns_cache,
        false,
        config.http_root_realm.clone(),
    );
    let server = tokio::spawn(async move {
        serve_h3_server(
            server,
            H3ServeCtx {
                udp_datagrams: true,
                routes,
                services,
                auth,
                alpn: std::sync::Arc::from(vec![crate::config::H3Alpn::H3].into_boxed_slice()),
                http_fallback: None,
                cluster: None,
                max_connections_per_ip: None,
            },
            ShutdownSignal::never(),
        )
        .await
    });

    let mut endpoint = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    let mut client_config = test_h3_client_config(cert_der)?;
    // Start above the 1200-byte QUIC floor, as the real listener does for its
    // own sends; otherwise the client's datagram size waits on MTU discovery.
    let mut client_transport = quinn::TransportConfig::default();
    client_transport.initial_mtu(1400);
    client_config.transport_config(Arc::new(client_transport));
    endpoint.set_default_client_config(client_config);

    let connection = endpoint.connect(addr, "localhost")?.await?;
    let quic = connection.clone();
    let (mut driver, mut send_request) = h3::client::builder()
        .enable_datagram(true)
        .build(h3_quinn::Connection::new(connection))
        .await?;
    let driver =
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });

    let size = quic.max_datagram_size();
    assert!(
        size.is_some_and(|n| n > 1200),
        "expected a negotiated datagram size above 1200, got {size:?}"
    );

    let request = Request::builder()
        .method(Method::CONNECT)
        .uri(format!("https://localhost:{}/tcp", addr.port()))
        .version(Version::HTTP_3)
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .extension(H3Protocol::WEBSOCKET)
        .body(())?;
    let mut stream = send_request.send_request(request).await?;
    let response = stream.recv_response().await?;
    assert_eq!(response.status(), StatusCode::OK);

    let h3_stream = H3Stream::<H3Transport>::from_h3_client(stream);
    let mut socket = H3WebSocketStream::from_raw(h3_stream, H3Role::Client, H3WsConfig::default());
    socket.send(H3Message::Close(None)).await?;

    driver.abort();
    server.abort();
    let _ = driver.await;
    let _ = server.await;
    Ok(())
}

/// Header-only h3 counterpart of
/// `websocket_upgrade_ignores_the_browser_permessage_deflate_offer`
/// (`tests/websocket.rs`): the extended CONNECT response to a Chrome-style
/// `permessage-deflate` offer carries no `Sec-WebSocket-Extensions`. Data flow
/// with the offer is covered end to end by the client's
/// `e2e_tls_carriers::tls_carriers_work_with_browser_profiles` (`ws_h3`).
#[tokio::test]
async fn websocket_http3_connect_response_omits_sec_websocket_extensions() -> Result<()> {
    let server_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let (tls_config, cert_der) = test_h3_server_tls()?;
    let server =
        H3WebSocketServer::<H3Transport>::bind(server_addr, tls_config, H3WsConfig::default())
            .await?;
    let addr = server.local_addr()?;

    let config = sample_config(addr);
    let metrics = Metrics::new(&config);
    let nat_table = NatTable::new(std::time::Duration::from_secs(300));
    let dns_cache = DnsCache::new(std::time::Duration::from_secs(30));
    let (routes, services, auth) = build_test_state(
        &config,
        metrics,
        nat_table,
        dns_cache,
        false,
        config.http_root_realm.clone(),
    );
    let server = tokio::spawn(async move {
        serve_h3_server(
            server,
            H3ServeCtx {
                udp_datagrams: true,
                routes,
                services,
                auth,
                alpn: std::sync::Arc::from(vec![crate::config::H3Alpn::H3].into_boxed_slice()),
                http_fallback: None,
                cluster: None,
                max_connections_per_ip: None,
            },
            ShutdownSignal::never(),
        )
        .await
    });

    let mut endpoint = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    endpoint.set_default_client_config(test_h3_client_config(cert_der)?);

    let connection = endpoint.connect(addr, "localhost")?.await?;
    let (mut driver, mut send_request) =
        h3::client::new(h3_quinn::Connection::new(connection)).await?;
    let driver =
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });

    let request = Request::builder()
        .method(Method::CONNECT)
        .uri(format!("https://localhost:{}/tcp", addr.port()))
        .version(Version::HTTP_3)
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .header(header::SEC_WEBSOCKET_EXTENSIONS, "permessage-deflate; client_max_window_bits")
        .extension(H3Protocol::WEBSOCKET)
        .body(())?;

    let stream = send_request.send_request(request).await?;
    let mut stream = stream;
    let response = stream.recv_response().await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.version(), Version::HTTP_3);
    // The client offers it like Chrome but implements no extension; the
    // server never accepts one (`build_extended_connect_response(_, None)`).
    assert!(!response.headers().contains_key(header::SEC_WEBSOCKET_EXTENSIONS));

    let h3_stream = H3Stream::<H3Transport>::from_h3_client(stream);
    let mut socket = H3WebSocketStream::from_raw(h3_stream, H3Role::Client, H3WsConfig::default());
    socket.send(H3Message::Close(None)).await?;

    driver.abort();
    server.abort();
    let _ = driver.await;
    let _ = server.await;
    Ok(())
}

#[tokio::test]
async fn http3_connect_echoes_resume_capabilities_like_h1_h2() -> Result<()> {
    use super::super::resumption::{OrphanRegistry, ResumptionConfig};

    let server_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let (tls_config, cert_der) = test_h3_server_tls()?;
    let server =
        H3WebSocketServer::<H3Transport>::bind(server_addr, tls_config, H3WsConfig::default())
            .await?;
    let addr = server.local_addr()?;

    let mut config = sample_config(addr);
    config.session_resumption.enabled = true;
    config.session_resumption.downlink_buffer_bytes = 64 * 1024;
    let ss_users = super::config_ss_users(&config);
    let users = super::super::state::UserKeySlice(Arc::from(ss_users.clone().into_boxed_slice()));
    let metrics = Metrics::new(&config);
    let orphan_registry = std::sync::Arc::new(OrphanRegistry::new(
        ResumptionConfig::from(&config.session_resumption),
        std::sync::Arc::clone(&metrics),
    ));
    let nat_table = NatTable::new(std::time::Duration::from_secs(300));
    let dns_cache = DnsCache::new(std::time::Duration::from_secs(30));
    let routes = std::sync::Arc::new(ArcSwap::from_pointee(
        super::super::endpoint_routes::build_route_registry(&config.endpoints, &ss_users, &[]),
    ));
    let services = std::sync::Arc::new(Services::new(
        std::sync::Arc::clone(&metrics),
        dns_cache,
        false,
        None,
        UdpServices {
            nat_table,
            replay_store: super::super::replay::ReplayStore::new(
                std::time::Duration::from_secs(300),
                0,
                0,
            ),
            relay_semaphore: None,
        },
        Some(orphan_registry),
        16,
        crate::server::transport::XhttpRegistryLimits::unbounded(),
        crate::server::salt_replay::SaltReplayStore::new(std::time::Duration::from_secs(60), 0),
    ));
    let auth = std::sync::Arc::new(AuthPolicy::new(
        std::sync::Arc::new(ArcSwap::from_pointee(users)),
        false,
        "Authorization required".into(),
    ));

    let server = tokio::spawn(async move {
        serve_h3_server(
            server,
            H3ServeCtx {
                udp_datagrams: true,
                routes,
                services,
                auth,
                alpn: std::sync::Arc::from(vec![crate::config::H3Alpn::H3].into_boxed_slice()),
                http_fallback: None,
                cluster: None,
                max_connections_per_ip: None,
            },
            ShutdownSignal::never(),
        )
        .await
    });

    let mut endpoint = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    endpoint.set_default_client_config(test_h3_client_config(cert_der)?);
    let connection = endpoint.connect(addr, "localhost")?.await?;
    let (mut driver, mut send_request) =
        h3::client::new(h3_quinn::Connection::new(connection)).await?;
    let driver =
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });

    let connect = |path: &str| {
        Request::builder()
            .method(Method::CONNECT)
            .uri(format!("https://localhost:{}{path}", addr.port()))
            .version(Version::HTTP_3)
            .header(header::SEC_WEBSOCKET_VERSION, "13")
            .header("x-outline-resume-capable", "1")
            .header("x-outline-resume-ack-prefix", "1")
            .header("x-outline-resume-symmetric-replay", "1")
            .extension(H3Protocol::WEBSOCKET)
            .body(())
    };

    // SS-WS TCP path: full echo, mirroring the h1/h2 upgrade responses —
    // the client arms its ORSM/ORDR consumption off these headers.
    let mut stream = send_request.send_request(connect("/tcp")?).await?;
    let response = stream.recv_response().await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response.headers().get("x-outline-session").is_some(),
        "tcp path must issue a session id"
    );
    assert_eq!(
        response
            .headers()
            .get("x-outline-resume-ack-prefix")
            .and_then(|v| v.to_str().ok()),
        Some("1"),
        "tcp path must confirm the v1 capability"
    );
    assert_eq!(
        response
            .headers()
            .get("x-outline-resume-symmetric-replay")
            .and_then(|v| v.to_str().ok()),
        Some("1"),
        "tcp path must confirm the v2 capability"
    );
    let h3_stream = H3Stream::<H3Transport>::from_h3_client(stream);
    let mut socket = H3WebSocketStream::from_raw(h3_stream, H3Role::Client, H3WsConfig::default());
    socket.send(H3Message::Close(None)).await?;

    // UDP path: Session-ID-only echo — the v1/v2 replay protocols are
    // TCP-stream features, same as on the h1/h2 upgrade path.
    let mut stream = send_request.send_request(connect("/udp")?).await?;
    let response = stream.recv_response().await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        response.headers().get("x-outline-session").is_some(),
        "udp path must issue a session id"
    );
    assert!(
        response.headers().get("x-outline-resume-ack-prefix").is_none(),
        "udp path must not confirm v1"
    );
    assert!(
        response.headers().get("x-outline-resume-symmetric-replay").is_none(),
        "udp path must not confirm v2"
    );
    let h3_stream = H3Stream::<H3Transport>::from_h3_client(stream);
    let mut socket = H3WebSocketStream::from_raw(h3_stream, H3Role::Client, H3WsConfig::default());
    socket.send(H3Message::Close(None)).await?;

    driver.abort();
    server.abort();
    let _ = driver.await;
    let _ = server.await;
    Ok(())
}

#[tokio::test]
async fn vless_websocket_http3_tcp_relay_smoke() -> Result<()> {
    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let upstream_addr = upstream.local_addr()?;
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await?;
        let mut request = [0_u8; 4];
        stream.read_exact(&mut request).await?;
        stream.write_all(b"pong").await?;
        Result::<_, anyhow::Error>::Ok(request)
    });

    let server_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let (tls_config, cert_der) = test_h3_server_tls()?;
    let server =
        H3WebSocketServer::<H3Transport>::bind(server_addr, tls_config, H3WsConfig::default())
            .await?;
    let addr = server.local_addr()?;

    let config = sample_config(addr);
    let metrics = Metrics::new(&config);
    let vless_user = VlessUser::new(
        "550e8400-e29b-41d4-a716-446655440000".into(),
        std::sync::Arc::from("test"),
        None,
        None,
    )?;
    let vless_routes = super::vless_ws_route_map("/vless", std::slice::from_ref(&vless_user));
    let routes = Arc::new(ArcSwap::from_pointee(RouteRegistry {
        tcp: Arc::new(BTreeMap::new()),
        udp: Arc::new(BTreeMap::new()),
        vless: vless_routes,
        xhttp_vless: Arc::new(BTreeMap::new()),
        xhttp_ss: Arc::new(std::collections::BTreeMap::new()),
        xhttp_ss_udp: Arc::new(std::collections::BTreeMap::new()),
        owf: Arc::new(std::collections::BTreeMap::new()),
    }));
    let services = Arc::new(Services::new(
        metrics,
        DnsCache::new(std::time::Duration::from_secs(30)),
        false,
        None,
        UdpServices {
            nat_table: NatTable::new(std::time::Duration::from_secs(300)),
            replay_store: super::super::replay::ReplayStore::new(
                std::time::Duration::from_secs(300),
                0,
                0,
            ),
            relay_semaphore: None,
        },
        None,
        16,
        crate::server::transport::XhttpRegistryLimits::unbounded(),
        crate::server::salt_replay::SaltReplayStore::new(std::time::Duration::from_secs(60), 0),
    ));
    let auth = Arc::new(AuthPolicy::new(
        Arc::new(ArcSwap::from_pointee(UserKeySlice(Arc::from(
            Vec::<crate::crypto::UserKey>::new().into_boxed_slice(),
        )))),
        false,
        Arc::from("Authorization required"),
    ));
    let server_task = tokio::spawn(async move {
        serve_h3_server(
            server,
            H3ServeCtx {
                udp_datagrams: true,
                routes,
                services,
                auth,
                alpn: std::sync::Arc::from(vec![crate::config::H3Alpn::H3].into_boxed_slice()),
                http_fallback: None,
                cluster: None,
                max_connections_per_ip: None,
            },
            ShutdownSignal::never(),
        )
        .await
    });

    let mut endpoint = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    endpoint.set_default_client_config(test_h3_client_config(cert_der)?);
    let connection = endpoint.connect(addr, "localhost")?.await?;
    let (mut driver, mut send_request) =
        h3::client::new(h3_quinn::Connection::new(connection)).await?;
    let driver =
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });

    let request = Request::builder()
        .method(Method::CONNECT)
        .uri(format!("https://localhost:{}/vless", addr.port()))
        .version(Version::HTTP_3)
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .extension(H3Protocol::WEBSOCKET)
        .body(())?;

    let mut stream = send_request.send_request(request).await?;
    let response = stream.recv_response().await?;
    assert_eq!(response.status(), StatusCode::OK);

    let h3_stream = H3Stream::<H3Transport>::from_h3_client(stream);
    let mut socket = H3WebSocketStream::from_raw(h3_stream, H3Role::Client, H3WsConfig::default());

    let mut payload = Vec::new();
    payload.push(VERSION);
    payload.extend_from_slice(&parse_uuid("550e8400-e29b-41d4-a716-446655440000")?);
    payload.push(0);
    payload.push(COMMAND_TCP);
    payload.extend_from_slice(&upstream_addr.port().to_be_bytes());
    payload.push(0x01);
    payload.extend_from_slice(&[127, 0, 0, 1]);
    payload.extend_from_slice(b"ping");
    socket.send(H3Message::Binary(payload.into())).await?;

    // The response header rides in the same message as the first upstream bytes.
    let reply = match socket.next().await {
        Some(Ok(H3Message::Binary(bytes))) => bytes,
        other => anyhow::bail!("missing vless upstream reply: {other:?}"),
    };
    assert_eq!(reply.as_ref(), &[VERSION, 0x00, b'p', b'o', b'n', b'g']);

    socket.send(H3Message::Close(None)).await?;
    assert_eq!(upstream_task.await??, *b"ping");

    driver.abort();
    server_task.abort();
    let _ = driver.await;
    let _ = server_task.await;
    Ok(())
}

/// A WebSocket-over-h3 stream whose send side fails must not take the shared
/// QUIC connection with it.
///
/// h3-quinn clears its `writing` slot only on the success path, so a failed
/// drain leaves the send side occupied. `poll_write` in the vendored transport
/// stream then still calls `queue_send` for the *next* write — the WebSocket
/// layer's own Close frame is exactly such a write — and that second
/// `send_data` trips h3-quinn's misuse guard, which h3 escalates to a
/// connection-level `H3_INTERNAL_ERROR`. Every other session multiplexed on the
/// same QUIC connection dies with it; the witness stream below is what proves
/// it. (`poll_shutdown` already guards on `send_poisoned`; `poll_write` is the
/// path that was left open.)
#[tokio::test]
async fn ws_h3_send_failure_does_not_collapse_the_shared_connection() -> Result<()> {
    // Floods the doomed session so the server is mid-write when its peer leaves.
    let flooding = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let flooding_addr = flooding.local_addr()?;
    let flooding_task = tokio::spawn(async move {
        let (mut stream, _) = flooding.accept().await?;
        let mut request = [0_u8; 4];
        stream.read_exact(&mut request).await?;
        let chunk = vec![0x5A_u8; 64 * 1024];
        for _ in 0..128 {
            if stream.write_all(&chunk).await.is_err() {
                break;
            }
        }
        Result::<_, anyhow::Error>::Ok(())
    });

    let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let echo_addr = echo.local_addr()?;
    let echo_task = tokio::spawn(async move {
        let (mut stream, _) = echo.accept().await?;
        let mut request = [0_u8; 4];
        stream.read_exact(&mut request).await?;
        stream.write_all(b"pong").await?;
        Result::<_, anyhow::Error>::Ok(request)
    });

    let server_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let (tls_config, cert_der) = test_h3_server_tls()?;
    let server =
        H3WebSocketServer::<H3Transport>::bind(server_addr, tls_config, H3WsConfig::default())
            .await?;
    let addr = server.local_addr()?;

    let config = sample_config(addr);
    let metrics = Metrics::new(&config);
    let vless_user = VlessUser::new(
        "550e8400-e29b-41d4-a716-446655440000".into(),
        std::sync::Arc::from("test"),
        None,
        None,
    )?;
    let vless_routes = super::vless_ws_route_map("/vless", std::slice::from_ref(&vless_user));
    let routes = Arc::new(ArcSwap::from_pointee(RouteRegistry {
        tcp: Arc::new(BTreeMap::new()),
        udp: Arc::new(BTreeMap::new()),
        vless: vless_routes,
        xhttp_vless: Arc::new(BTreeMap::new()),
        xhttp_ss: Arc::new(std::collections::BTreeMap::new()),
        xhttp_ss_udp: Arc::new(std::collections::BTreeMap::new()),
        owf: Arc::new(std::collections::BTreeMap::new()),
    }));
    let services = Arc::new(Services::new(
        metrics,
        DnsCache::new(std::time::Duration::from_secs(30)),
        false,
        None,
        UdpServices {
            nat_table: NatTable::new(std::time::Duration::from_secs(300)),
            replay_store: super::super::replay::ReplayStore::new(
                std::time::Duration::from_secs(300),
                0,
                0,
            ),
            relay_semaphore: None,
        },
        None,
        16,
        crate::server::transport::XhttpRegistryLimits::unbounded(),
        crate::server::salt_replay::SaltReplayStore::new(std::time::Duration::from_secs(60), 0),
    ));
    let auth = Arc::new(AuthPolicy::new(
        Arc::new(ArcSwap::from_pointee(UserKeySlice(Arc::from(
            Vec::<crate::crypto::UserKey>::new().into_boxed_slice(),
        )))),
        false,
        Arc::from("Authorization required"),
    ));
    let server_task = tokio::spawn(async move {
        serve_h3_server(
            server,
            H3ServeCtx {
                udp_datagrams: true,
                routes,
                services,
                auth,
                alpn: std::sync::Arc::from(vec![crate::config::H3Alpn::H3].into_boxed_slice()),
                http_fallback: None,
                cluster: None,
                max_connections_per_ip: None,
            },
            ShutdownSignal::never(),
        )
        .await
    });

    let mut endpoint = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    endpoint.set_default_client_config(test_h3_client_config(cert_der)?);
    let connection = endpoint.connect(addr, "localhost")?.await?;
    let (mut driver, mut send_request) =
        h3::client::new(h3_quinn::Connection::new(connection)).await?;
    let driver =
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });

    let connect_request = || {
        Request::builder()
            .method(Method::CONNECT)
            .uri(format!("https://localhost:{}/vless", addr.port()))
            .version(Version::HTTP_3)
            .header(header::SEC_WEBSOCKET_VERSION, "13")
            .extension(H3Protocol::WEBSOCKET)
            .body(())
    };
    let vless_payload = |port: u16, body: &[u8]| -> Result<Vec<u8>> {
        let mut payload = Vec::new();
        payload.push(VERSION);
        payload.extend_from_slice(&parse_uuid("550e8400-e29b-41d4-a716-446655440000")?);
        payload.push(0);
        payload.push(COMMAND_TCP);
        payload.extend_from_slice(&port.to_be_bytes());
        payload.push(0x01);
        payload.extend_from_slice(&[127, 0, 0, 1]);
        payload.extend_from_slice(body);
        Ok(payload)
    };

    // Doomed session: take one downlink frame, then walk away while the server
    // is still pumping the flood into it.
    let mut doomed = send_request.send_request(connect_request()?).await?;
    assert_eq!(doomed.recv_response().await?.status(), StatusCode::OK);
    let doomed_ws = H3Stream::<H3Transport>::from_h3_client(doomed);
    let mut doomed_ws =
        H3WebSocketStream::from_raw(doomed_ws, H3Role::Client, H3WsConfig::default());
    doomed_ws
        .send(H3Message::Binary(vless_payload(flooding_addr.port(), b"ping")?.into()))
        .await?;
    match doomed_ws.next().await {
        Some(Ok(H3Message::Binary(_))) => {},
        other => anyhow::bail!("doomed session got no downlink: {other:?}"),
    }
    drop(doomed_ws);

    // Witness on the same QUIC connection: reachable only if the carrier lived.
    let mut witness = send_request.send_request(connect_request()?).await?;
    let status = tokio::time::timeout(std::time::Duration::from_secs(10), witness.recv_response())
        .await
        .map_err(|_| anyhow::anyhow!("witness timed out: the shared QUIC connection collapsed"))??
        .status();
    assert_eq!(status, StatusCode::OK);
    let witness_ws = H3Stream::<H3Transport>::from_h3_client(witness);
    let mut witness_ws =
        H3WebSocketStream::from_raw(witness_ws, H3Role::Client, H3WsConfig::default());
    witness_ws
        .send(H3Message::Binary(vless_payload(echo_addr.port(), b"ping")?.into()))
        .await?;

    let mut seen = Vec::new();
    while seen.len() < 6 {
        match tokio::time::timeout(std::time::Duration::from_secs(10), witness_ws.next())
            .await
            .map_err(|_| anyhow::anyhow!("witness stalled: the shared QUIC connection collapsed"))?
        {
            Some(Ok(H3Message::Binary(bytes))) => seen.extend_from_slice(&bytes),
            Some(Ok(_)) => continue,
            other => anyhow::bail!("witness session ended early: {other:?}"),
        }
    }
    assert_eq!(&seen[..2], &[VERSION, 0x00], "witness vless response header");
    assert_eq!(&seen[2..6], b"pong", "witness must round-trip through the relay");
    assert_eq!(echo_task.await??, *b"ping");

    driver.abort();
    server_task.abort();
    flooding_task.abort();
    Ok(())
}

#[tokio::test]
async fn http3_root_auth_challenges_get_root_when_enabled() -> Result<()> {
    let server_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let (tls_config, cert_der) = test_h3_server_tls()?;
    let server =
        H3WebSocketServer::<H3Transport>::bind(server_addr, tls_config, H3WsConfig::default())
            .await?;
    let addr = server.local_addr()?;

    let mut config = sample_config(addr);
    config.h3_listen = Some(addr);
    config.h3_cert_path = Some("cert.pem".into());
    config.h3_key_path = Some("key.pem".into());
    config.http_root_auth = true;
    let metrics = Metrics::new(&config);
    let nat_table = NatTable::new(std::time::Duration::from_secs(300));
    let dns_cache = DnsCache::new(std::time::Duration::from_secs(30));
    let (routes, services, auth) = build_test_state(
        &config,
        metrics,
        nat_table,
        dns_cache,
        true,
        config.http_root_realm.clone(),
    );
    let server = tokio::spawn(async move {
        serve_h3_server(
            server,
            H3ServeCtx {
                udp_datagrams: true,
                routes,
                services,
                auth,
                alpn: std::sync::Arc::from(vec![crate::config::H3Alpn::H3].into_boxed_slice()),
                http_fallback: None,
                cluster: None,
                max_connections_per_ip: None,
            },
            ShutdownSignal::never(),
        )
        .await
    });

    let mut endpoint = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    endpoint.set_default_client_config(test_h3_client_config(cert_der)?);

    let connection = endpoint.connect(addr, "localhost")?.await?;
    let (mut driver, mut send_request) =
        h3::client::new(h3_quinn::Connection::new(connection)).await?;
    let driver =
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });

    let request = Request::builder()
        .method(Method::GET)
        .uri(format!("https://localhost:{}/", addr.port()))
        .version(Version::HTTP_3)
        .body(())?;

    let mut stream = send_request.send_request(request).await?;
    let response = stream.recv_response().await?;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(
        response
            .headers()
            .get(header::SET_COOKIE)
            .context("missing HTTP/3 auth challenge cookie")?
            .to_str()?
            .contains("Max-Age=300")
    );

    driver.abort();
    server.abort();
    let _ = driver.await;
    let _ = server.await;
    Ok(())
}

#[tokio::test]
async fn websocket_http3_connect_still_works_with_root_auth_enabled() -> Result<()> {
    let server_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let (tls_config, cert_der) = test_h3_server_tls()?;
    let server =
        H3WebSocketServer::<H3Transport>::bind(server_addr, tls_config, H3WsConfig::default())
            .await?;
    let addr = server.local_addr()?;

    let mut config = sample_config(addr);
    config.h3_listen = Some(addr);
    config.h3_cert_path = Some("cert.pem".into());
    config.h3_key_path = Some("key.pem".into());
    config.http_root_auth = true;
    let metrics = Metrics::new(&config);
    let nat_table = NatTable::new(std::time::Duration::from_secs(300));
    let dns_cache = DnsCache::new(std::time::Duration::from_secs(30));
    let (routes, services, auth) = build_test_state(
        &config,
        metrics,
        nat_table,
        dns_cache,
        true,
        config.http_root_realm.clone(),
    );
    let server = tokio::spawn(async move {
        serve_h3_server(
            server,
            H3ServeCtx {
                udp_datagrams: true,
                routes,
                services,
                auth,
                alpn: std::sync::Arc::from(vec![crate::config::H3Alpn::H3].into_boxed_slice()),
                http_fallback: None,
                cluster: None,
                max_connections_per_ip: None,
            },
            ShutdownSignal::never(),
        )
        .await
    });

    let mut endpoint = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    endpoint.set_default_client_config(test_h3_client_config(cert_der)?);

    let connection = endpoint.connect(addr, "localhost")?.await?;
    let (mut driver, mut send_request) =
        h3::client::new(h3_quinn::Connection::new(connection)).await?;
    let driver =
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });

    let request = Request::builder()
        .method(Method::CONNECT)
        .uri(format!("https://localhost:{}/tcp", addr.port()))
        .version(Version::HTTP_3)
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .extension(H3Protocol::WEBSOCKET)
        .body(())?;

    let mut stream = send_request.send_request(request).await?;
    let response = stream.recv_response().await?;
    assert_eq!(response.status(), StatusCode::OK);

    let h3_stream = H3Stream::<H3Transport>::from_h3_client(stream);
    let mut socket = H3WebSocketStream::from_raw(h3_stream, H3Role::Client, H3WsConfig::default());
    socket.send(H3Message::Close(None)).await?;

    driver.abort();
    server.abort();
    let _ = driver.await;
    let _ = server.await;
    Ok(())
}

#[tokio::test]
async fn vless_websocket_http3_udp_relay_smoke() -> Result<()> {
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let upstream_addr = upstream.local_addr()?;
    let upstream_task = tokio::spawn(async move {
        let mut buf = [0_u8; 1500];
        let (n, peer) = upstream.recv_from(&mut buf).await?;
        let received = buf[..n].to_vec();
        upstream.send_to(b"pong", peer).await?;
        Result::<_, anyhow::Error>::Ok(received)
    });

    let server_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let (tls_config, cert_der) = test_h3_server_tls()?;
    let server =
        H3WebSocketServer::<H3Transport>::bind(server_addr, tls_config, H3WsConfig::default())
            .await?;
    let addr = server.local_addr()?;

    let config = sample_config(addr);
    let metrics = Metrics::new(&config);
    let vless_user = VlessUser::new(
        "550e8400-e29b-41d4-a716-446655440000".into(),
        std::sync::Arc::from("test"),
        None,
        None,
    )?;
    let vless_routes = super::vless_ws_route_map("/vless", std::slice::from_ref(&vless_user));
    let routes = Arc::new(ArcSwap::from_pointee(RouteRegistry {
        tcp: Arc::new(BTreeMap::new()),
        udp: Arc::new(BTreeMap::new()),
        vless: vless_routes,
        xhttp_vless: Arc::new(BTreeMap::new()),
        xhttp_ss: Arc::new(std::collections::BTreeMap::new()),
        xhttp_ss_udp: Arc::new(std::collections::BTreeMap::new()),
        owf: Arc::new(std::collections::BTreeMap::new()),
    }));
    let services = Arc::new(Services::new(
        metrics,
        DnsCache::new(std::time::Duration::from_secs(30)),
        false,
        None,
        UdpServices {
            nat_table: NatTable::new(std::time::Duration::from_secs(300)),
            replay_store: super::super::replay::ReplayStore::new(
                std::time::Duration::from_secs(300),
                0,
                0,
            ),
            relay_semaphore: None,
        },
        None,
        16,
        crate::server::transport::XhttpRegistryLimits::unbounded(),
        crate::server::salt_replay::SaltReplayStore::new(std::time::Duration::from_secs(60), 0),
    ));
    let auth = Arc::new(AuthPolicy::new(
        Arc::new(ArcSwap::from_pointee(UserKeySlice(Arc::from(
            Vec::<crate::crypto::UserKey>::new().into_boxed_slice(),
        )))),
        false,
        Arc::from("Authorization required"),
    ));
    let server_task = tokio::spawn(async move {
        serve_h3_server(
            server,
            H3ServeCtx {
                udp_datagrams: true,
                routes,
                services,
                auth,
                alpn: std::sync::Arc::from(vec![crate::config::H3Alpn::H3].into_boxed_slice()),
                http_fallback: None,
                cluster: None,
                max_connections_per_ip: None,
            },
            ShutdownSignal::never(),
        )
        .await
    });

    let mut endpoint = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    endpoint.set_default_client_config(test_h3_client_config(cert_der)?);
    let connection = endpoint.connect(addr, "localhost")?.await?;
    let (mut driver, mut send_request) =
        h3::client::new(h3_quinn::Connection::new(connection)).await?;
    let driver =
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });

    let request = Request::builder()
        .method(Method::CONNECT)
        .uri(format!("https://localhost:{}/vless", addr.port()))
        .version(Version::HTTP_3)
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .extension(H3Protocol::WEBSOCKET)
        .body(())?;

    let mut stream = send_request.send_request(request).await?;
    let response = stream.recv_response().await?;
    assert_eq!(response.status(), StatusCode::OK);

    let h3_stream = H3Stream::<H3Transport>::from_h3_client(stream);
    let mut socket = H3WebSocketStream::from_raw(h3_stream, H3Role::Client, H3WsConfig::default());

    let mut frame = Vec::new();
    frame.push(VERSION);
    frame.extend_from_slice(&parse_uuid("550e8400-e29b-41d4-a716-446655440000")?);
    frame.push(0);
    frame.push(COMMAND_UDP);
    frame.extend_from_slice(&upstream_addr.port().to_be_bytes());
    frame.push(0x01);
    frame.extend_from_slice(&[127, 0, 0, 1]);
    let payload: &[u8] = b"ping";
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    socket.send(H3Message::Binary(frame.into())).await?;

    // The response header leads the first reply, never a message of its own.
    let reply = match socket.next().await {
        Some(Ok(H3Message::Binary(bytes))) => bytes,
        other => anyhow::bail!("missing vless upstream udp reply: {other:?}"),
    };
    assert_eq!(&reply[..2], &[VERSION, 0x00]);
    let reply = reply.slice(2..);
    assert_eq!(reply.len(), 2 + 4);
    let reply_len = u16::from_be_bytes([reply[0], reply[1]]) as usize;
    assert_eq!(reply_len, 4);
    assert_eq!(&reply[2..], b"pong");

    socket.send(H3Message::Close(None)).await?;
    assert_eq!(upstream_task.await??, b"ping");

    driver.abort();
    server_task.abort();
    let _ = driver.await;
    let _ = server_task.await;
    Ok(())
}

#[tokio::test]
async fn vless_websocket_http3_accepts_large_initial_frame() -> Result<()> {
    const PAYLOAD_LEN: usize = 2048;

    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let upstream_addr = upstream.local_addr()?;
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await?;
        let mut request = vec![0_u8; PAYLOAD_LEN];
        stream.read_exact(&mut request).await?;
        stream.write_all(b"pong").await?;
        Result::<_, anyhow::Error>::Ok(request)
    });

    let server_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let (tls_config, cert_der) = test_h3_server_tls()?;
    let server =
        H3WebSocketServer::<H3Transport>::bind(server_addr, tls_config, H3WsConfig::default())
            .await?;
    let addr = server.local_addr()?;

    let config = sample_config(addr);
    let metrics = Metrics::new(&config);
    let vless_user = VlessUser::new(
        "550e8400-e29b-41d4-a716-446655440000".into(),
        std::sync::Arc::from("test"),
        None,
        None,
    )?;
    let vless_routes = super::vless_ws_route_map("/vless", std::slice::from_ref(&vless_user));
    let routes = Arc::new(ArcSwap::from_pointee(RouteRegistry {
        tcp: Arc::new(BTreeMap::new()),
        udp: Arc::new(BTreeMap::new()),
        vless: vless_routes,
        xhttp_vless: Arc::new(BTreeMap::new()),
        xhttp_ss: Arc::new(std::collections::BTreeMap::new()),
        xhttp_ss_udp: Arc::new(std::collections::BTreeMap::new()),
        owf: Arc::new(std::collections::BTreeMap::new()),
    }));
    let services = Arc::new(Services::new(
        metrics,
        DnsCache::new(std::time::Duration::from_secs(30)),
        false,
        None,
        UdpServices {
            nat_table: NatTable::new(std::time::Duration::from_secs(300)),
            replay_store: super::super::replay::ReplayStore::new(
                std::time::Duration::from_secs(300),
                0,
                0,
            ),
            relay_semaphore: None,
        },
        None,
        16,
        crate::server::transport::XhttpRegistryLimits::unbounded(),
        crate::server::salt_replay::SaltReplayStore::new(std::time::Duration::from_secs(60), 0),
    ));
    let auth = Arc::new(AuthPolicy::new(
        Arc::new(ArcSwap::from_pointee(UserKeySlice(Arc::from(
            Vec::<crate::crypto::UserKey>::new().into_boxed_slice(),
        )))),
        false,
        Arc::from("Authorization required"),
    ));
    let server_task = tokio::spawn(async move {
        serve_h3_server(
            server,
            H3ServeCtx {
                udp_datagrams: true,
                routes,
                services,
                auth,
                alpn: std::sync::Arc::from(vec![crate::config::H3Alpn::H3].into_boxed_slice()),
                http_fallback: None,
                cluster: None,
                max_connections_per_ip: None,
            },
            ShutdownSignal::never(),
        )
        .await
    });

    let mut endpoint = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    endpoint.set_default_client_config(test_h3_client_config(cert_der)?);
    let connection = endpoint.connect(addr, "localhost")?.await?;
    let (mut driver, mut send_request) =
        h3::client::new(h3_quinn::Connection::new(connection)).await?;
    let driver =
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });

    let request = Request::builder()
        .method(Method::CONNECT)
        .uri(format!("https://localhost:{}/vless", addr.port()))
        .version(Version::HTTP_3)
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .extension(H3Protocol::WEBSOCKET)
        .body(())?;

    let mut stream = send_request.send_request(request).await?;
    let response = stream.recv_response().await?;
    assert_eq!(response.status(), StatusCode::OK);

    let h3_stream = H3Stream::<H3Transport>::from_h3_client(stream);
    let mut socket = H3WebSocketStream::from_raw(h3_stream, H3Role::Client, H3WsConfig::default());

    let mut payload_frame = Vec::new();
    payload_frame.push(VERSION);
    payload_frame.extend_from_slice(&parse_uuid("550e8400-e29b-41d4-a716-446655440000")?);
    payload_frame.push(0);
    payload_frame.push(COMMAND_TCP);
    payload_frame.extend_from_slice(&upstream_addr.port().to_be_bytes());
    payload_frame.push(0x01);
    payload_frame.extend_from_slice(&[127, 0, 0, 1]);
    let payload: Vec<u8> = (0..PAYLOAD_LEN).map(|i| (i % 251) as u8).collect();
    payload_frame.extend_from_slice(&payload);
    socket.send(H3Message::Binary(payload_frame.into())).await?;

    // The response header rides in the same message as the first upstream bytes.
    let reply = match socket.next().await {
        Some(Ok(H3Message::Binary(bytes))) => bytes,
        other => anyhow::bail!("missing vless upstream reply: {other:?}"),
    };
    assert_eq!(reply.as_ref(), &[VERSION, 0x00, b'p', b'o', b'n', b'g']);

    socket.send(H3Message::Close(None)).await?;
    assert_eq!(upstream_task.await??, payload);

    driver.abort();
    server_task.abort();
    let _ = driver.await;
    let _ = server_task.await;
    Ok(())
}

#[tokio::test]
async fn vless_websocket_http3_mux_tcp_relay_smoke() -> Result<()> {
    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let upstream_addr = upstream.local_addr()?;
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await?;
        let mut request = [0_u8; 4];
        stream.read_exact(&mut request).await?;
        stream.write_all(b"pong").await?;
        Result::<_, anyhow::Error>::Ok(request)
    });

    let server_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let (tls_config, cert_der) = test_h3_server_tls()?;
    let server =
        H3WebSocketServer::<H3Transport>::bind(server_addr, tls_config, H3WsConfig::default())
            .await?;
    let addr = server.local_addr()?;

    let config = sample_config(addr);
    let metrics = Metrics::new(&config);
    let vless_user = VlessUser::new(
        "550e8400-e29b-41d4-a716-446655440000".into(),
        std::sync::Arc::from("test"),
        None,
        None,
    )?;
    let vless_routes = super::vless_ws_route_map("/vless", std::slice::from_ref(&vless_user));
    let routes = Arc::new(ArcSwap::from_pointee(RouteRegistry {
        tcp: Arc::new(BTreeMap::new()),
        udp: Arc::new(BTreeMap::new()),
        vless: vless_routes,
        xhttp_vless: Arc::new(BTreeMap::new()),
        xhttp_ss: Arc::new(std::collections::BTreeMap::new()),
        xhttp_ss_udp: Arc::new(std::collections::BTreeMap::new()),
        owf: Arc::new(std::collections::BTreeMap::new()),
    }));
    let services = Arc::new(Services::new(
        metrics,
        DnsCache::new(std::time::Duration::from_secs(30)),
        false,
        None,
        UdpServices {
            nat_table: NatTable::new(std::time::Duration::from_secs(300)),
            replay_store: super::super::replay::ReplayStore::new(
                std::time::Duration::from_secs(300),
                0,
                0,
            ),
            relay_semaphore: None,
        },
        None,
        16,
        crate::server::transport::XhttpRegistryLimits::unbounded(),
        crate::server::salt_replay::SaltReplayStore::new(std::time::Duration::from_secs(60), 0),
    ));
    let auth = Arc::new(AuthPolicy::new(
        Arc::new(ArcSwap::from_pointee(UserKeySlice(Arc::from(
            Vec::<crate::crypto::UserKey>::new().into_boxed_slice(),
        )))),
        false,
        Arc::from("Authorization required"),
    ));
    let server_task = tokio::spawn(async move {
        serve_h3_server(
            server,
            H3ServeCtx {
                udp_datagrams: true,
                routes,
                services,
                auth,
                alpn: std::sync::Arc::from(vec![crate::config::H3Alpn::H3].into_boxed_slice()),
                http_fallback: None,
                cluster: None,
                max_connections_per_ip: None,
            },
            ShutdownSignal::never(),
        )
        .await
    });

    let mut endpoint = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    endpoint.set_default_client_config(test_h3_client_config(cert_der)?);
    let connection = endpoint.connect(addr, "localhost")?.await?;
    let (mut driver, mut send_request) =
        h3::client::new(h3_quinn::Connection::new(connection)).await?;
    let driver =
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });

    let request = Request::builder()
        .method(Method::CONNECT)
        .uri(format!("https://localhost:{}/vless", addr.port()))
        .version(Version::HTTP_3)
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .extension(H3Protocol::WEBSOCKET)
        .body(())?;

    let mut stream = send_request.send_request(request).await?;
    let response = stream.recv_response().await?;
    assert_eq!(response.status(), StatusCode::OK);

    let h3_stream = H3Stream::<H3Transport>::from_h3_client(stream);
    let mut socket = H3WebSocketStream::from_raw(h3_stream, H3Role::Client, H3WsConfig::default());

    let mut payload = Vec::new();
    payload.push(VERSION);
    payload.extend_from_slice(&parse_uuid("550e8400-e29b-41d4-a716-446655440000")?);
    payload.push(0);
    // Mux carriers omit the port/atyp/address (Xray-core and sing-box alike);
    // the mux frame stream starts right after the command byte.
    payload.push(COMMAND_MUX);

    let mut new_frame = BytesMut::new();
    let target = TargetAddr::from(SocketAddr::from((Ipv4Addr::LOCALHOST, upstream_addr.port())));
    encode_frame(
        &mut new_frame,
        1,
        SessionStatus::New,
        OPTION_DATA,
        Some(crate::protocol::vless_mux::Network::Tcp),
        Some(&target),
        Some(b"ping"),
    )?;
    payload.extend_from_slice(&new_frame);
    socket.send(H3Message::Binary(payload.into())).await?;

    // The response header leads the first reply, never a message of its own.
    let reply = match socket.next().await {
        Some(Ok(H3Message::Binary(bytes))) => bytes,
        other => anyhow::bail!("missing mux upstream reply frame: {other:?}"),
    };
    assert_eq!(&reply[..2], &[VERSION, 0x00]);
    let reply = reply.slice(2..);
    let ParsedFrame { meta, data, consumed } =
        parse_frame(&reply)?.expect("complete mux frame in single binary message");
    assert_eq!(consumed, reply.len());
    assert_eq!(meta.session_id, 1);
    assert_eq!(meta.status, SessionStatus::Keep);
    assert_eq!(data, Some(b"pong".as_ref()));

    socket.send(H3Message::Close(None)).await?;
    assert_eq!(upstream_task.await??, *b"ping");

    driver.abort();
    server_task.abort();
    let _ = driver.await;
    let _ = server_task.await;
    Ok(())
}

/// Control-plane mutations must reach the XHTTP-over-HTTP/3 dispatcher.
/// Blocking, deleting or re-keying a user makes the manager publish a fresh
/// `RouteRegistry`; from that moment the base path the user owned must stop
/// resolving on h3, exactly as it already does on the CONNECT paths (which
/// read `routes.load()` per request) and on the axum h1/h2 XHTTP handlers.
/// The h3 listener used to clone the xhttp route tables once at startup, so a
/// revoked user kept being served — and a leaked password kept working — until
/// the process was restarted.
#[tokio::test]
async fn xhttp_h3_route_lookup_follows_control_plane_updates() -> Result<()> {
    const XHTTP_BASE: &str = "/xhs";

    let server_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let (tls_config, cert_der) = test_h3_server_tls()?;
    let server =
        H3WebSocketServer::<H3Transport>::bind(server_addr, tls_config, H3WsConfig::default())
            .await?;
    let addr = server.local_addr()?;

    let config = sample_config(addr);
    let ss_users = super::config_ss_users(&config);
    let user = ss_users.first().context("sample config must define a user")?.clone();
    let metrics = Metrics::new(&config);
    let nat_table = NatTable::new(std::time::Duration::from_secs(300));
    let dns_cache = DnsCache::new(std::time::Duration::from_secs(30));

    // The registry a rebuild publishes once `XHTTP_BASE` is no longer served
    // (its endpoint dropped from the snapshot): the base path is absent from
    // the map entirely, so the lookup must miss.
    let empty_registry = || RouteRegistry {
        tcp: Arc::new(BTreeMap::new()),
        udp: Arc::new(BTreeMap::new()),
        vless: Arc::new(BTreeMap::new()),
        xhttp_vless: Arc::new(BTreeMap::new()),
        xhttp_ss: Arc::new(BTreeMap::new()),
        xhttp_ss_udp: Arc::new(BTreeMap::new()),
        owf: Arc::new(BTreeMap::new()),
    };
    let routes = Arc::new(ArcSwap::from_pointee(RouteRegistry {
        xhttp_ss: super::ss_xhttp_route_map(XHTTP_BASE, std::slice::from_ref(&user)),
        ..empty_registry()
    }));
    let services = Arc::new(Services::new(
        metrics,
        dns_cache,
        false,
        None,
        UdpServices {
            nat_table,
            replay_store: super::super::replay::ReplayStore::new(
                std::time::Duration::from_secs(300),
                0,
                0,
            ),
            relay_semaphore: None,
        },
        None,
        16,
        crate::server::transport::XhttpRegistryLimits::unbounded(),
        crate::server::salt_replay::SaltReplayStore::new(std::time::Duration::from_secs(60), 0),
    ));
    let auth = Arc::new(AuthPolicy::new(
        Arc::new(ArcSwap::from_pointee(UserKeySlice(Arc::from(
            ss_users.clone().into_boxed_slice(),
        )))),
        false,
        "Authorization required".into(),
    ));

    let serve_routes = Arc::clone(&routes);
    let server_task = tokio::spawn(async move {
        serve_h3_server(
            server,
            H3ServeCtx {
                udp_datagrams: true,
                routes: serve_routes,
                services,
                auth,
                alpn: Arc::from(vec![crate::config::H3Alpn::H3].into_boxed_slice()),
                http_fallback: None,
                cluster: None,
                max_connections_per_ip: None,
            },
            ShutdownSignal::never(),
        )
        .await
    });

    let mut endpoint = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    endpoint.set_default_client_config(test_h3_client_config(cert_der)?);
    let connection = endpoint.connect(addr, "localhost")?.await?;
    let (mut driver, mut send_request) =
        h3::client::new(h3_quinn::Connection::new(connection)).await?;
    let driver =
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });

    // Packet-up downlink GET on `<base>/<session-id>`, the shape every XHTTP
    // client opens first.
    let xhttp_get = |session: &str| {
        Request::builder()
            .method(Method::GET)
            .uri(format!("https://localhost:{}{XHTTP_BASE}/{session}", addr.port()))
            .version(Version::HTTP_3)
            .body(())
    };

    let mut stream = send_request.send_request(xhttp_get("aaaabbbbcccc")?).await?;
    let response = stream.recv_response().await?;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "a live xhttp-ss route must serve the packet-up downlink"
    );

    // Control-plane mutation: the user is blocked / deleted, so the rebuilt
    // registry no longer carries the base path.
    routes.store(Arc::new(empty_registry()));

    let mut stream = send_request.send_request(xhttp_get("ddddeeeeffff")?).await?;
    let response = stream.recv_response().await?;
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "xhttp/h3 must resolve routes from the live snapshot, not a startup copy"
    );
    assert_eq!(
        response
            .headers()
            .get(axum::http::header::SERVER)
            .map(|v| v.as_bytes()),
        Some(b"Caddy".as_slice())
    );

    driver.abort();
    server_task.abort();
    let _ = driver.await;
    let _ = server_task.await;
    Ok(())
}

/// UDP relay standing in for a path narrower than both hosts (exit-b sits behind a
/// provider tunnel that carries at most 1448-byte UDP payloads): it forwards
/// datagrams both ways and drops every server→client datagram larger than `limit`.
async fn spawn_narrow_downlink(
    server: SocketAddr,
    limit: usize,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let front = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
    let back = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
    back.connect(server).await?;
    let addr = front.local_addr()?;
    let task = tokio::spawn(async move {
        let mut client = None;
        let mut up = vec![0u8; 65_536];
        let mut down = vec![0u8; 65_536];
        loop {
            tokio::select! {
                Ok((n, from)) = front.recv_from(&mut up) => {
                    client = Some(from);
                    let _ = back.send(&up[..n]).await;
                }
                Ok(n) = back.recv(&mut down) => {
                    if n <= limit
                        && let Some(to) = client
                    {
                        let _ = front.send_to(&down[..n], to).await;
                    }
                }
            }
        }
    });
    Ok((addr, task))
}

/// Path MTU discovery on the production server config gets within a few bytes of
/// a narrow path instead of stopping ~20 short. On a 1448-byte path the default
/// step (20) settles at 1426, where an SS2022 record of a 1350-byte packet
/// (~1408 bytes plus ~36 of QUIC and datagram overhead) no longer fits a datagram.
#[tokio::test]
async fn mtu_discovery_gets_within_a_few_bytes_of_a_narrow_path() -> Result<()> {
    const PATH_LIMIT: u16 = 1448;
    let (tls_config, cert_der) = test_h3_server_tls()?;
    let probe_config = sample_config(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    let server_config =
        build_h3_quinn_server_config(tls_config, &probe_config.tuning, None, None, true)?;
    let mut endpoint_config = quinn::EndpointConfig::default();
    endpoint_config.max_udp_payload_size(super::super::constants::H3_MAX_UDP_PAYLOAD_SIZE)?;
    let socket = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    let server = quinn::Endpoint::new(
        endpoint_config,
        Some(server_config),
        socket,
        Arc::new(quinn::TokioRuntime),
    )?;
    let (path, relay) = spawn_narrow_downlink(server.local_addr()?, PATH_LIMIT.into()).await?;

    let accept = tokio::spawn({
        let server = server.clone();
        async move {
            server
                .accept()
                .await
                .context("server endpoint closed")?
                .await
                .map_err(anyhow::Error::from)
        }
    });
    let mut client = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    client.set_default_client_config(test_h3_client_config(cert_der)?);
    let _client_conn = client.connect(path, "localhost")?.await?;
    let conn = accept.await??;

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut mtu = conn.stats().path.current_mtu;
    while mtu < PATH_LIMIT && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        mtu = conn.stats().path.current_mtu;
    }
    relay.abort();
    assert!(
        (1444..=PATH_LIMIT).contains(&mtu),
        "server path MTU settled at {mtu}, expected 1444..={PATH_LIMIT}"
    );
    Ok(())
}

/// `[server.h3].mtu_first_probe` on a path that carries it: the server sends a
/// single MTU probe instead of the 1426 → 1439 → 1445 → 1452 ladder.
#[tokio::test]
async fn mtu_first_probe_on_a_wide_path_is_the_only_probe() -> Result<()> {
    let (tls_config, cert_der) = test_h3_server_tls()?;
    let probe_config = sample_config(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    let server_config =
        build_h3_quinn_server_config(tls_config, &probe_config.tuning, None, Some(1452), true)?;
    let mut endpoint_config = quinn::EndpointConfig::default();
    endpoint_config.max_udp_payload_size(super::super::constants::H3_MAX_UDP_PAYLOAD_SIZE)?;
    let socket = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    let server = quinn::Endpoint::new(
        endpoint_config,
        Some(server_config),
        socket,
        Arc::new(quinn::TokioRuntime),
    )?;
    let (path, relay) = spawn_narrow_downlink(server.local_addr()?, 65_535).await?;

    let accept = tokio::spawn({
        let server = server.clone();
        async move {
            server
                .accept()
                .await
                .context("server endpoint closed")?
                .await
                .map_err(anyhow::Error::from)
        }
    });
    let mut client = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    client.set_default_client_config(test_h3_client_config(cert_der)?);
    let _client_conn = client.connect(path, "localhost")?.await?;
    let conn = accept.await??;

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut stats = conn.stats().path;
    while !(stats.plpmtud_settled && stats.sent_plpmtud_probes > 0)
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        stats = conn.stats().path;
    }
    relay.abort();
    assert_eq!(stats.current_mtu, 1452, "{stats:?}");
    assert_eq!(stats.sent_plpmtud_probes, 1, "{stats:?}");
    Ok(())
}
