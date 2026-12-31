//! Ported non-WebSocket H3 tests: root auth, live XHTTP route lookup, MTU
//! discovery and first-probe behavior, driven directly through `quinn::Endpoint`
//! and the production `serve_h3_server` accept loop.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use axum::http::{Method, Request, StatusCode, Version, header};
use quinn::Endpoint;

use super::super::endpoint_routes::build_ss_user_pool;
use super::super::h3::build_h3_quinn_server_config;
use super::super::h3::{build_h3_endpoint_config, serve_h3_server};
use super::super::nat::NatTable;
use super::super::shutdown::ShutdownSignal;
use super::super::state::{AuthPolicy, RouteRegistry, Services, UserKeySlice};
use super::super::{DnsCache, H3ServeCtx};
use super::{build_test_state, sample_config, test_h3_client_config, test_h3_server_tls};
use crate::config::{Config, EndpointKind};
use crate::metrics::Metrics;

use super::test_endpoint;

struct TestListener {
    addr: SocketAddr,
    cert_der: rustls::pki_types::CertificateDer<'static>,
    task: tokio::task::JoinHandle<Result<()>>,
}

impl Drop for TestListener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn start_listener_with(config: Config, udp_datagrams: bool) -> Result<TestListener> {
    let (tls_config, cert_der) = test_h3_server_tls()?;
    let server_config =
        build_h3_quinn_server_config(tls_config, &config.tuning, None, None, udp_datagrams)?;
    let socket = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    let endpoint = Endpoint::new(
        build_h3_endpoint_config()?,
        Some(server_config),
        socket,
        Arc::new(quinn::TokioRuntime),
    )?;
    let addr = endpoint.local_addr()?;

    let metrics = Metrics::new(&config);
    let nat_table = NatTable::new(std::time::Duration::from_secs(300));
    let dns_cache = DnsCache::new(std::time::Duration::from_secs(30));
    let (routes, services, auth) = build_test_state(
        &config,
        metrics,
        nat_table,
        dns_cache,
        config.http_root_auth,
        config.http_root_realm.clone(),
    );
    let task = tokio::spawn(async move {
        serve_h3_server(
            endpoint,
            H3ServeCtx {
                routes,
                services,
                auth,
                alpn: Arc::from(vec![crate::config::H3Alpn::H3].into_boxed_slice()),
                http_fallback: None,
                cluster: None,
                udp_datagrams,
                max_connections_per_ip: None,
            },
            ShutdownSignal::never(),
        )
        .await
    });
    Ok(TestListener { addr, cert_der, task })
}

fn client_endpoint(cert_der: rustls::pki_types::CertificateDer<'static>) -> Result<Endpoint> {
    let mut endpoint = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    endpoint.set_default_client_config(test_h3_client_config(cert_der)?);
    Ok(endpoint)
}

#[test]
fn h3_max_udp_payload_size_is_1452() {
    assert_eq!(super::super::constants::H3_MAX_UDP_PAYLOAD_SIZE, 1452);
}

#[tokio::test]
async fn http3_root_auth_challenges_get_root_when_enabled() -> Result<()> {
    let mut config = sample_config(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    config.http_root_auth = true;
    let listener = start_listener_with(config, true).await?;

    let endpoint = client_endpoint(listener.cert_der.clone())?;
    let connection = endpoint.connect(listener.addr, "localhost")?.await?;
    let (mut driver, mut send_request) =
        h3::client::new(h3_quinn::Connection::new(connection)).await?;
    let driver =
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });

    let request = Request::builder()
        .method(Method::GET)
        .uri(format!("https://localhost:{}/", listener.addr.port()))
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
    let _ = driver.await;
    Ok(())
}

#[tokio::test]
async fn xhttp_h3_route_lookup_follows_control_plane_updates() -> Result<()> {
    const XHTTP_BASE: &str = "/xhs";

    let mut config = sample_config(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    config
        .endpoints
        .push(test_endpoint(XHTTP_BASE, EndpointKind::XhttpSsTcp));
    let (tls_config, cert_der) = test_h3_server_tls()?;
    let server_config = build_h3_quinn_server_config(tls_config, &config.tuning, None, None, true)?;
    let socket = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    let endpoint = Endpoint::new(
        build_h3_endpoint_config()?,
        Some(server_config),
        socket,
        Arc::new(quinn::TokioRuntime),
    )?;
    let addr = endpoint.local_addr()?;

    let effective = config.effective_users()?;
    let ss_users = build_ss_user_pool(&effective, config.method)?;
    let user = ss_users.first().context("sample config must define a user")?.clone();
    let metrics = Metrics::new(&config);
    let nat_table = NatTable::new(std::time::Duration::from_secs(300));
    let dns_cache = DnsCache::new(std::time::Duration::from_secs(30));

    let empty_registry = || RouteRegistry {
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
        super::super::state::UdpServices {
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
        Arc::new(ArcSwap::from_pointee(UserKeySlice(Arc::from(ss_users.into_boxed_slice())))),
        false,
        "Authorization required".into(),
    ));

    let serve_routes = Arc::clone(&routes);
    let server_task = tokio::spawn(async move {
        serve_h3_server(
            endpoint,
            H3ServeCtx {
                routes: serve_routes,
                services,
                auth,
                alpn: Arc::from(vec![crate::config::H3Alpn::H3].into_boxed_slice()),
                http_fallback: None,
                cluster: None,
                udp_datagrams: true,
                max_connections_per_ip: None,
            },
            ShutdownSignal::never(),
        )
        .await
    });

    let client = client_endpoint(cert_der)?;
    let connection = client.connect(addr, "localhost")?.await?;
    let (mut driver, mut send_request) =
        h3::client::new(h3_quinn::Connection::new(connection)).await?;
    let driver =
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });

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

async fn spawn_narrow_downlink(
    server: SocketAddr,
    limit: usize,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let front = tokio::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
    let back = tokio::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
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

#[tokio::test]
async fn mtu_discovery_gets_within_a_few_bytes_of_a_narrow_path() -> Result<()> {
    const PATH_LIMIT: u16 = 1448;
    let (tls_config, cert_der) = test_h3_server_tls()?;
    let probe_config = sample_config(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    let server_config =
        build_h3_quinn_server_config(tls_config, &probe_config.tuning, None, None, true)?;
    let socket = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    let server = Endpoint::new(
        build_h3_endpoint_config()?,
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
    let client = client_endpoint(cert_der)?;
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

#[tokio::test]
async fn mtu_first_probe_on_a_wide_path_is_the_only_probe() -> Result<()> {
    let (tls_config, cert_der) = test_h3_server_tls()?;
    let probe_config = sample_config(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    let server_config =
        build_h3_quinn_server_config(tls_config, &probe_config.tuning, None, Some(1452), true)?;
    let socket = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    let server = Endpoint::new(
        build_h3_endpoint_config()?,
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
    let client = client_endpoint(cert_der)?;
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
