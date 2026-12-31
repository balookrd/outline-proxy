//! Ported XHTTP/HTTP3 cluster end-to-end tests.
//!
//! Each test boots real in-process `outline-server` nodes wired with `[cluster]`
//! (PSK mesh endpoint + peer pool) and session resumption enabled, then drives
//! an XHTTP client through an edge relay to a home node. WebSocket carriers are
//! intentionally absent: the mesh relay and replay-echo contracts are pinned on
//! XHTTP h2/h3 packet-up and stream-one.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use arc_swap::ArcSwap;
use axum::http::{Method, Request, StatusCode, Version, header};
use bytes::Bytes;
use futures_util::StreamExt;
use http_body_util::{BodyExt, Full, StreamBody, combinators::BoxBody};
use hyper_util::rt::{TokioExecutor, TokioIo};
use outline_transport::{
    CarrierReadDiag, DialNetworkOptions, DnsCache as ClientDnsCache, SessionId as ClientSessionId,
    TcpShadowsocksReader, TcpShadowsocksWriter, TransportMode, UdpCarrierTransport,
    UpstreamTransportGuard, vless::VlessUdpTransport, vless::vless_tcp_pair_from_ws,
};
use outline_wire::cluster::{ObfuscationKey, ShardId};
use outline_wire::resume::{
    ACK_PREFIX_HEADER, RESUME_CAPABLE_HEADER, RESUME_REQUEST_HEADER, SESSION_RESPONSE_HEADER,
    SYMMETRIC_REPLAY_HEADER,
};
use quinn::Endpoint;
use rustls::pki_types::CertificateDer;
use std::convert::Infallible;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinHandle;
use url::Url;

use super::super::super::bootstrap::serve_listener;
use super::super::super::cluster::ClusterCtx;
use super::super::super::endpoint_routes::build_route_registry;
use super::super::super::endpoint_routes::build_ss_user_pool;
use super::super::super::h3::{build_h3_endpoint_config, build_h3_quinn_server_config};
use super::super::super::nat::NatTable;
use super::super::super::replay::ReplayStore;
use super::super::super::resumption::{OrphanRegistry, ResumptionConfig, SessionId};
use super::super::super::shutdown::ShutdownSignal;
use super::super::super::state::{AuthPolicy, Services, UserKeySlice};
use super::super::super::transport::mesh_relay::run_mesh_listener;
use super::super::super::{
    DnsCache, H3ServeCtx, build_app, ensure_rustls_provider_installed, serve_h3_server,
};
use super::super::xhttp::http_client;
use super::super::{
    connect_websocket_with_resume, sample_config, test_endpoint, test_h3_client_config,
    test_h3_server_tls,
};
use crate::config::{CipherKind, ClusterConfig, ClusterPsk, EndpointKind, H3Alpn};
use crate::crypto::UserKey;
use crate::metrics::Metrics;
use crate::protocol::TargetAddr;
use crate::protocol::vless::{VlessUser, parse_uuid};

const TEST_CIPHER: CipherKind = CipherKind::Chacha20IetfPoly1305;
const TEST_PASSWORD: &str = "secret-b";
const V2_DOWNLINK_BUFFER_BYTES: usize = 64 * 1024;
const CLUSTER_VLESS_UUID: &str = "550e8400-e29b-41d4-a716-446655440000";

struct ClusterNode {
    listen_addr: SocketAddr,
    mesh_addr: SocketAddr,
    registry: Arc<OrphanRegistry>,
    tasks: Vec<JoinHandle<Result<()>>>,
}

impl Drop for ClusterNode {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

struct ClusterParts {
    routes: super::super::super::state::RoutesSnapshot,
    services: Arc<Services>,
    auth: Arc<AuthPolicy>,
    cluster: Arc<ClusterCtx>,
    mesh_addr: SocketAddr,
    user: UserKey,
}

#[allow(clippy::too_many_arguments)]
fn build_cluster_parts(
    psk: &[u8],
    shard: u8,
    peers: HashMap<ShardId, SocketAddr>,
    budget: Duration,
    xhttp_ss_path: Option<&str>,
    xhttp_ss_udp_path: Option<&str>,
    downlink_buffer_bytes: usize,
    ss2022: bool,
    vless_path: Option<&str>,
) -> Result<ClusterParts> {
    ensure_rustls_provider_installed();
    let mut config = sample_config(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    if ss2022 {
        config.method = CipherKind::Aes128Gcm2022;
        config.users[0].password = Some("MDEyMzQ1Njc4OWFiY2RlZg==".to_string());
    }
    config.session_resumption.enabled = true;
    config.session_resumption.downlink_buffer_bytes = downlink_buffer_bytes;
    if let Some(path) = xhttp_ss_path {
        config.endpoints.push(test_endpoint(path, EndpointKind::XhttpSsTcp));
    }
    if let Some(path) = xhttp_ss_udp_path {
        config.endpoints.push(test_endpoint(path, EndpointKind::XhttpSsUdp));
    }
    if let Some(path) = vless_path {
        config.endpoints.push(test_endpoint(path, EndpointKind::XhttpVless));
    }

    let ss_users = build_ss_user_pool(&config.effective_users()?, config.method)?;
    let user = ss_users[0].clone();
    let users = Arc::from(ss_users.clone().into_boxed_slice());
    let vless_users = if vless_path.is_some() {
        vec![VlessUser::new(CLUSTER_VLESS_UUID.into(), Arc::from("cluster-vless"), None, None)?]
    } else {
        Vec::new()
    };
    let metrics = Metrics::new(&config);
    let shard = ShardId::new(shard).unwrap();
    let obf_key = ObfuscationKey::derive_from_psk(psk);
    let orphan_registry = Arc::new(
        OrphanRegistry::new(
            ResumptionConfig::from(&config.session_resumption),
            Arc::clone(&metrics),
        )
        .with_cluster(obf_key, shard),
    );
    let routes = Arc::new(ArcSwap::from_pointee(build_route_registry(
        &config.endpoints,
        &ss_users,
        &vless_users,
    )));
    let services = Arc::new(Services::new(
        Arc::clone(&metrics),
        DnsCache::new(Duration::from_secs(30)),
        false,
        None,
        super::super::super::state::UdpServices {
            nat_table: NatTable::new(Duration::from_secs(300)),
            replay_store: ReplayStore::new(Duration::from_secs(300), 0, 0),
            relay_semaphore: None,
        },
        Some(orphan_registry),
        16,
        crate::server::transport::XhttpRegistryLimits::unbounded(),
        crate::server::salt_replay::SaltReplayStore::new(Duration::from_secs(60), 0),
    ));
    let auth = Arc::new(AuthPolicy::new(
        Arc::new(ArcSwap::from_pointee(UserKeySlice(users))),
        false,
        "Authorization required".into(),
    ));
    let cluster_cfg = ClusterConfig {
        shard,
        psk: ClusterPsk::from_bytes(psk.to_vec()),
        mesh_listen: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        mesh_relay_budget: budget,
        peers,
    };
    let cluster = ClusterCtx::build(&cluster_cfg, Arc::clone(&metrics))?;
    let mesh_addr = cluster.endpoint.local_addr()?;
    Ok(ClusterParts {
        routes,
        services,
        auth,
        cluster,
        mesh_addr,
        user,
    })
}

async fn boot_node(parts: ClusterParts) -> Result<(ClusterNode, UserKey)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let listen_addr = listener.local_addr()?;
    let ClusterParts {
        routes,
        services,
        auth,
        cluster,
        mesh_addr,
        user,
    } = parts;
    let app = build_app(
        Arc::clone(&routes),
        Arc::clone(&services),
        auth,
        None,
        Some(Arc::clone(&cluster)),
    );
    let registry = Arc::clone(&services.orphan_registry);
    let serve_task =
        tokio::spawn(async move { serve_listener(listener, app, ShutdownSignal::never()).await });
    let mesh_task = tokio::spawn(run_mesh_listener(cluster, services, ShutdownSignal::never()));
    Ok((
        ClusterNode {
            listen_addr,
            mesh_addr,
            registry,
            tasks: vec![serve_task, mesh_task],
        },
        user,
    ))
}

async fn spawn_xhttp_node(
    psk: &[u8],
    shard: u8,
    peers: HashMap<ShardId, SocketAddr>,
    budget: Duration,
    xhttp_ss_path: &str,
) -> Result<(ClusterNode, UserKey)> {
    let parts =
        build_cluster_parts(psk, shard, peers, budget, Some(xhttp_ss_path), None, 0, false, None)?;
    boot_node(parts).await
}

async fn spawn_xhttp_v2_node(
    psk: &[u8],
    shard: u8,
    peers: HashMap<ShardId, SocketAddr>,
    budget: Duration,
    xhttp_ss_path: &str,
) -> Result<(ClusterNode, UserKey)> {
    let parts = build_cluster_parts(
        psk,
        shard,
        peers,
        budget,
        Some(xhttp_ss_path),
        None,
        V2_DOWNLINK_BUFFER_BYTES,
        false,
        None,
    )?;
    boot_node(parts).await
}

struct H3EdgeNode {
    addr: SocketAddr,
    cert_der: CertificateDer<'static>,
    task: JoinHandle<Result<()>>,
}

impl Drop for H3EdgeNode {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn spawn_xhttp_h3_v2_edge_node(
    psk: &[u8],
    shard: u8,
    peers: HashMap<ShardId, SocketAddr>,
    budget: Duration,
    xhttp_ss_path: &str,
) -> Result<(H3EdgeNode, UserKey)> {
    let parts = build_cluster_parts(
        psk,
        shard,
        peers,
        budget,
        Some(xhttp_ss_path),
        None,
        V2_DOWNLINK_BUFFER_BYTES,
        false,
        None,
    )?;
    let (tls_config, cert_der) = test_h3_server_tls()?;
    let probe_config = sample_config(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    let server_config =
        build_h3_quinn_server_config(tls_config, &probe_config.tuning, None, None, true)?;
    let socket = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    let endpoint = Endpoint::new(
        build_h3_endpoint_config()?,
        Some(server_config),
        socket,
        Arc::new(quinn::TokioRuntime),
    )?;
    let addr = endpoint.local_addr()?;
    let ClusterParts {
        routes, services, auth, cluster, user, ..
    } = parts;
    let ctx = H3ServeCtx {
        routes,
        services,
        auth,
        alpn: Arc::from(vec![H3Alpn::H3].into_boxed_slice()),
        http_fallback: None,
        cluster: Some(cluster),
        udp_datagrams: true,
        max_connections_per_ip: None,
    };
    let task = tokio::spawn(serve_h3_server(endpoint, ctx, ShutdownSignal::never()));
    Ok((H3EdgeNode { addr, cert_der, task }, user))
}

async fn spawn_ss_udp_xhttp_node(
    psk: &[u8],
    shard: u8,
    peers: HashMap<ShardId, SocketAddr>,
    budget: Duration,
    path: &str,
) -> Result<(ClusterNode, UserKey)> {
    let parts = build_cluster_parts(psk, shard, peers, budget, None, Some(path), 0, false, None)?;
    boot_node(parts).await
}

async fn vless_udp_connect(
    url: &Url,
    resume: Option<ClientSessionId>,
    target: SocketAddr,
    label: &'static str,
) -> Result<(VlessUdpTransport, ClientSessionId)> {
    let cache = ClientDnsCache::new(Duration::from_secs(30));
    let uuid = parse_uuid(CLUSTER_VLESS_UUID)?;
    let target = TargetAddr::IpV4(
        match target.ip() {
            std::net::IpAddr::V4(v4) => v4,
            std::net::IpAddr::V6(_) => unreachable!("test upstream is ipv4"),
        },
        target.port(),
    );
    let (transport, issued, downgraded, _) = VlessUdpTransport::connect_with_resume(
        &cache,
        url,
        TransportMode::XhttpH2,
        &uuid,
        &target,
        DialNetworkOptions::default(),
        label,
        None,
        resume,
    )
    .await?;
    anyhow::ensure!(downgraded.is_none(), "VLESS UDP must stay on xhttp_h2");
    let issued = issued.context("the server must mint a resume id for a new VLESS-UDP session")?;
    Ok((transport, issued))
}

async fn spawn_echo_udp_target() -> Result<SocketAddr> {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = socket.local_addr()?;
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&buf[..n], peer).await;
        }
    });
    Ok(addr)
}

async fn udp_xhttp_connect(
    url: &Url,
    resume: Option<ClientSessionId>,
    label: &'static str,
) -> Result<(UdpCarrierTransport, ClientSessionId)> {
    let cache = ClientDnsCache::new(Duration::from_secs(30));
    let (transport, issued, _downgraded) = UdpCarrierTransport::connect_with_resume(
        &cache,
        url,
        TransportMode::XhttpH2,
        TEST_CIPHER,
        TEST_PASSWORD,
        DialNetworkOptions::default(),
        label,
        None,
        resume,
        None,
    )
    .await?;
    let issued = issued.context("the server must mint a resume id for a new SS-UDP session")?;
    Ok((transport, issued))
}

async fn park_udp_session_on_home(
    home: &ClusterNode,
    path: &str,
    target: SocketAddr,
) -> Result<SessionId> {
    let url = Url::parse(&format!("http://{}{}", home.listen_addr, path))?;
    let (transport, issued) = udp_xhttp_connect(&url, None, "cluster-udp-park").await?;
    transport.send_packet(&ss_first_chunk(target, b"seed")).await?;
    let reply = transport.read_packet().await?;
    anyhow::ensure!(reply.ends_with(b"seed"), "the home must echo the parking datagram");
    transport.close().await?;
    let server_id = SessionId::from_bytes(*issued.as_bytes());
    wait_for_park_in(&home.registry, server_id).await?;
    Ok(server_id)
}

async fn spawn_vless_xhttp_node(
    psk: &[u8],
    shard: u8,
    peers: HashMap<ShardId, SocketAddr>,
    budget: Duration,
    vless_path: &str,
) -> Result<(ClusterNode, UserKey)> {
    let parts =
        build_cluster_parts(psk, shard, peers, budget, None, None, 0, false, Some(vless_path))?;
    boot_node(parts).await
}

async fn vless_tcp_over_xhttp(
    url: &Url,
    resume: Option<ClientSessionId>,
    target: SocketAddr,
    payload: &[u8],
    label: &'static str,
) -> Result<(ClientSessionId, Vec<u8>)> {
    let cache = ClientDnsCache::new(Duration::from_secs(30));
    let stream = connect_websocket_with_resume(
        &cache,
        url,
        TransportMode::XhttpH2,
        None,
        false,
        label,
        resume,
        false,
        false,
        0,
    )
    .await?;
    let issued = stream
        .issued_session_id()
        .context("the server must mint a resume id for a new VLESS session")?;
    let uuid = parse_uuid(CLUSTER_VLESS_UUID)?;
    let lifetime = UpstreamTransportGuard::new(label, "vless-xhttp");
    let target = TargetAddr::IpV4(
        match target.ip() {
            std::net::IpAddr::V4(v4) => v4,
            std::net::IpAddr::V6(_) => unreachable!("test upstream is ipv4"),
        },
        target.port(),
    );
    let (mut writer, mut reader) = vless_tcp_pair_from_ws(
        stream,
        &uuid,
        &target,
        Arc::clone(&lifetime),
        CarrierReadDiag::default(),
        None,
    )?;
    writer.send_chunk(payload).await?;
    let echoed = reader.read_chunk().await?;
    Ok((issued, echoed.to_vec()))
}

async fn park_vless_session_on_home(
    home: &ClusterNode,
    path: &str,
    target: SocketAddr,
    payload: &[u8],
) -> Result<SessionId> {
    let url = Url::parse(&format!("http://{}{}", home.listen_addr, path))?;
    let (issued, echoed) =
        vless_tcp_over_xhttp(&url, None, target, payload, "cluster-vless-park").await?;
    anyhow::ensure!(echoed == payload, "the home must echo the VLESS parking payload");
    let server_id = SessionId::from_bytes(*issued.as_bytes());
    wait_for_park_in(&home.registry, server_id).await?;
    Ok(server_id)
}

async fn spawn_echo_target() -> Result<(SocketAddr, Arc<AtomicUsize>)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let accepts = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepts);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        },
                    }
                }
            });
        }
    });
    Ok((addr, accepts))
}

fn ss_first_chunk(target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut chunk = vec![0x01];
    match target.ip() {
        std::net::IpAddr::V4(v4) => chunk.extend_from_slice(&v4.octets()),
        std::net::IpAddr::V6(_) => unreachable!("test upstream is always ipv4"),
    }
    chunk.extend_from_slice(&target.port().to_be_bytes());
    chunk.extend_from_slice(payload);
    chunk
}

async fn ss_stream_over_xhttp(
    url: &Url,
    resume: Option<ClientSessionId>,
    target: SocketAddr,
    payload: &[u8],
    label: &'static str,
) -> Result<(ClientSessionId, Vec<u8>)> {
    let cache = ClientDnsCache::new(Duration::from_secs(30));
    let stream = connect_websocket_with_resume(
        &cache,
        url,
        TransportMode::XhttpH2,
        None,
        false,
        label,
        resume,
        false,
        false,
        0,
    )
    .await?;
    let issued = stream
        .issued_session_id()
        .context("the server must mint a resume id for a new session")?;
    let master_key = TEST_CIPHER.derive_master_key(TEST_PASSWORD)?;
    let lifetime = UpstreamTransportGuard::new(label, "tcp");
    let (sink, source) = stream.split();
    let (mut writer, ctrl_tx) = TcpShadowsocksWriter::connect(
        sink,
        TEST_CIPHER,
        &master_key,
        Arc::clone(&lifetime),
        false,
        true,
    )
    .await?;
    let request_salt = writer.request_salt();
    let mut reader = TcpShadowsocksReader::new(source, TEST_CIPHER, &master_key, lifetime, ctrl_tx)
        .with_request_salt(request_salt);
    writer.send_chunk(&ss_first_chunk(target, payload)).await?;
    let mut echoed = Vec::new();
    while echoed.len() < payload.len() {
        let chunk = reader.read_chunk().await?;
        if chunk.is_empty() {
            break;
        }
        echoed.extend_from_slice(&chunk);
    }
    Ok((issued, echoed))
}

async fn wait_for_park_in(registry: &OrphanRegistry, id: SessionId) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !registry.has_park(id) {
        if Instant::now() >= deadline {
            bail!("the node never parked the session under {}", id.to_hex());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    Ok(())
}

async fn park_session_on_home(
    home: &ClusterNode,
    path: &str,
    target: SocketAddr,
) -> Result<SessionId> {
    let url = Url::parse(&format!("http://{}{}", home.listen_addr, path))?;
    let (issued, echoed) =
        ss_stream_over_xhttp(&url, None, target, b"seed", "cluster-xhttp-park").await?;
    anyhow::ensure!(echoed == b"seed", "the home must echo the parking seed");
    let server_id = SessionId::from_bytes(*issued.as_bytes());
    wait_for_park_in(&home.registry, server_id).await?;
    Ok(server_id)
}

#[tokio::test]
async fn cluster_xhttp_edge_relays_to_home() -> Result<()> {
    const PSK: &[u8] = b"cluster-e2e-xhttp-psk";
    let (upstream_addr, accepts) = spawn_echo_target().await?;

    let (home, _user) =
        spawn_xhttp_node(PSK, 1, HashMap::new(), Duration::from_secs(4), "/ssx").await?;
    let peers = HashMap::from([(ShardId::new(1).unwrap(), home.mesh_addr)]);
    let (edge, _user) = spawn_xhttp_node(PSK, 2, peers, Duration::from_secs(4), "/ssx").await?;

    let parked = park_session_on_home(&home, "/ssx", upstream_addr).await?;
    assert_eq!(accepts.load(Ordering::SeqCst), 1, "parking opened one upstream");

    let url = Url::parse(&format!("http://{}/ssx", edge.listen_addr))?;
    let (_issued, echoed) = ss_stream_over_xhttp(
        &url,
        Some(ClientSessionId::from_bytes(*parked.as_bytes())),
        upstream_addr,
        b"ping",
        "cluster-xhttp-relay",
    )
    .await?;
    assert_eq!(echoed, b"ping", "SS-over-XHTTP echo relayed home->edge->client");
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "the resumed relay must reuse the parked upstream"
    );
    Ok(())
}

fn with_v2_resume_headers(
    builder: axum::http::request::Builder,
    parked: SessionId,
) -> axum::http::request::Builder {
    builder
        .header(RESUME_CAPABLE_HEADER, "1")
        .header(RESUME_REQUEST_HEADER, parked.to_hex())
        .header(ACK_PREFIX_HEADER, "1")
        .header(SYMMETRIC_REPLAY_HEADER, "1")
}

fn assert_relayed_edge_echo(
    headers: &axum::http::HeaderMap,
    parked: SessionId,
    carrier: &str,
) -> Result<()> {
    let echoed = headers.get(SESSION_RESPONSE_HEADER).and_then(|v| v.to_str().ok());
    if echoed != Some(parked.to_hex().as_str()) {
        bail!(
            "{carrier}: expected the echo to continue the relayed session {}, got {echoed:?}",
            parked.to_hex(),
        );
    }
    if headers.get(ACK_PREFIX_HEADER).and_then(|v| v.to_str().ok()) != Some("1") {
        bail!("{carrier}: a relayed session must still confirm Ack-Prefix (v1)");
    }
    if headers.contains_key(SYMMETRIC_REPLAY_HEADER) {
        bail!(
            "{carrier}: the echo confirmed v2 Symmetric Downlink Replay, which a \
             mesh-relayed session cannot honour",
        );
    }
    Ok(())
}

#[tokio::test]
async fn cluster_xhttp_edge_echo_withholds_symmetric_replay() -> Result<()> {
    const PSK: &[u8] = b"cluster-e2e-xhttp-echo-psk";
    let (echo_addr, _accepts) = spawn_echo_target().await?;
    let (home, _user) =
        spawn_xhttp_node(PSK, 1, HashMap::new(), Duration::from_secs(4), "/ssx").await?;
    let peers = HashMap::from([(ShardId::new(1).unwrap(), home.mesh_addr)]);
    let (edge, _user) = spawn_xhttp_v2_node(PSK, 2, peers, Duration::from_secs(4), "/ssx").await?;
    let client = http_client();

    let parked = park_session_on_home(&home, "/ssx", echo_addr).await?;
    let request = with_v2_resume_headers(
        Request::builder()
            .method(Method::GET)
            .uri(format!("http://{}/ssx/edge-echo-get", edge.listen_addr)),
        parked,
    )
    .body(Full::new(Bytes::new()))?;
    let response = client.request(request).await?;
    assert_eq!(response.status(), StatusCode::OK, "the packet-up GET must be served");
    assert_relayed_edge_echo(response.headers(), parked, "packet-up GET")?;
    drop(response);

    let parked = park_session_on_home(&home, "/ssx", echo_addr).await?;
    let request = with_v2_resume_headers(
        Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}/ssx/edge-echo-post", edge.listen_addr))
            .header("x-xhttp-seq", "0"),
        parked,
    )
    .body(Full::new(Bytes::new()))?;
    let response = client.request(request).await?;
    assert_eq!(response.status(), StatusCode::OK, "the packet-up POST must be served");
    assert_relayed_edge_echo(response.headers(), parked, "packet-up POST seq=0")?;

    let parked = park_session_on_home(&home, "/ssx", echo_addr).await?;
    let tcp = tokio::net::TcpStream::connect(edge.listen_addr).await?;
    let (mut send, connection) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .handshake::<_, BoxBody<Bytes, Infallible>>(TokioIo::new(tcp))
        .await?;
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });
    let (frame_tx, frame_rx) =
        tokio::sync::mpsc::channel::<Result<hyper::body::Frame<Bytes>, Infallible>>(1);
    let uplink = BodyExt::boxed(StreamBody::new(futures_util::stream::unfold(
        frame_rx,
        |mut rx| async move { rx.recv().await.map(|frame| (frame, rx)) },
    )));
    let request = with_v2_resume_headers(
        Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}/ssx/edge-echo-stream-one?mode=stream-one", edge.listen_addr))
            .header(header::HOST, edge.listen_addr.to_string()),
        parked,
    )
    .body(uplink)?;
    send.ready().await?;
    let response = send.send_request(request).await?;
    assert_eq!(response.status(), StatusCode::OK, "the stream-one POST must be served");
    assert_relayed_edge_echo(response.headers(), parked, "stream-one POST")?;
    drop(frame_tx);
    connection_task.abort();
    Ok(())
}

#[tokio::test]
async fn cluster_xhttp_attach_echo_withholds_symmetric_replay() -> Result<()> {
    const PSK: &[u8] = b"cluster-e2e-xhttp-attach-echo-psk";
    let (echo_addr, _accepts) = spawn_echo_target().await?;
    let (home, _user) =
        spawn_xhttp_node(PSK, 1, HashMap::new(), Duration::from_secs(4), "/ssx").await?;
    let peers = HashMap::from([(ShardId::new(1).unwrap(), home.mesh_addr)]);
    let (edge, _user) = spawn_xhttp_v2_node(PSK, 2, peers, Duration::from_secs(4), "/ssx").await?;
    let client = http_client();

    let parked = park_session_on_home(&home, "/ssx", echo_addr).await?;
    let uri = format!("http://{}/ssx/attach-echo-get-first", edge.listen_addr);
    let request = with_v2_resume_headers(Request::builder().method(Method::GET).uri(&uri), parked)
        .body(Full::new(Bytes::new()))?;
    let created = client.request(request).await?;
    assert_eq!(created.status(), StatusCode::OK, "the creating GET must be served");
    assert_relayed_edge_echo(created.headers(), parked, "creating packet-up GET")?;
    let request = with_v2_resume_headers(
        Request::builder()
            .method(Method::POST)
            .uri(&uri)
            .header("x-xhttp-seq", "0"),
        parked,
    )
    .body(Full::new(Bytes::new()))?;
    let attached = client.request(request).await?;
    assert_eq!(attached.status(), StatusCode::OK, "the attaching POST must be served");
    assert_relayed_edge_echo(attached.headers(), parked, "attaching packet-up POST")?;
    drop(created);

    let parked = park_session_on_home(&home, "/ssx", echo_addr).await?;
    let uri = format!("http://{}/ssx/attach-echo-post-first", edge.listen_addr);
    let request = with_v2_resume_headers(
        Request::builder()
            .method(Method::POST)
            .uri(&uri)
            .header("x-xhttp-seq", "0"),
        parked,
    )
    .body(Full::new(Bytes::new()))?;
    let created = client.request(request).await?;
    assert_eq!(created.status(), StatusCode::OK, "the creating POST must be served");
    assert_relayed_edge_echo(created.headers(), parked, "creating packet-up POST")?;
    let request = with_v2_resume_headers(Request::builder().method(Method::GET).uri(&uri), parked)
        .body(Full::new(Bytes::new()))?;
    let attached = client.request(request).await?;
    assert_eq!(attached.status(), StatusCode::OK, "the attaching GET must be served");
    assert_relayed_edge_echo(attached.headers(), parked, "attaching packet-up GET")?;
    drop(attached);
    Ok(())
}

#[tokio::test]
async fn cluster_xhttp_h3_edge_echo_withholds_symmetric_replay() -> Result<()> {
    const PSK: &[u8] = b"cluster-e2e-xhttp-h3-echo-psk";
    let (echo_addr, _accepts) = spawn_echo_target().await?;
    let (home, _user) =
        spawn_xhttp_node(PSK, 1, HashMap::new(), Duration::from_secs(4), "/ssx").await?;
    let peers = HashMap::from([(ShardId::new(1).unwrap(), home.mesh_addr)]);
    let (edge, _user) =
        spawn_xhttp_h3_v2_edge_node(PSK, 2, peers, Duration::from_secs(4), "/ssx").await?;

    let mut endpoint = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    endpoint.set_default_client_config(test_h3_client_config(edge.cert_der.clone())?);
    let connection = endpoint.connect(edge.addr, "localhost")?.await?;
    let (mut driver, mut send_request) =
        h3::client::new(h3_quinn::Connection::new(connection)).await?;
    let driver_task =
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
    let base = format!("https://localhost:{}/ssx", edge.addr.port());

    let parked = park_session_on_home(&home, "/ssx", echo_addr).await?;
    let request = with_v2_resume_headers(
        Request::builder()
            .method(Method::GET)
            .uri(format!("{base}/edge-echo-h3-get"))
            .version(Version::HTTP_3),
        parked,
    )
    .body(())?;
    let mut req_stream = send_request.send_request(request).await?;
    req_stream.finish().await?;
    let response = req_stream.recv_response().await?;
    assert_eq!(response.status(), StatusCode::OK, "the xhttp/h3 GET must be served");
    assert_relayed_edge_echo(response.headers(), parked, "xhttp/h3 packet-up GET")?;
    drop(req_stream);

    let parked = park_session_on_home(&home, "/ssx", echo_addr).await?;
    let request = with_v2_resume_headers(
        Request::builder()
            .method(Method::POST)
            .uri(format!("{base}/edge-echo-h3-post"))
            .version(Version::HTTP_3)
            .header("x-xhttp-seq", "0"),
        parked,
    )
    .body(())?;
    let mut req_stream = send_request.send_request(request).await?;
    req_stream.finish().await?;
    let response = req_stream.recv_response().await?;
    assert_eq!(response.status(), StatusCode::OK, "the xhttp/h3 POST must be served");
    assert_relayed_edge_echo(response.headers(), parked, "xhttp/h3 packet-up POST seq=0")?;
    drop(req_stream);

    let parked = park_session_on_home(&home, "/ssx", echo_addr).await?;
    let request = with_v2_resume_headers(
        Request::builder()
            .method(Method::POST)
            .uri(format!("{base}/edge-echo-h3-stream-one"))
            .version(Version::HTTP_3),
        parked,
    )
    .body(())?;
    let mut req_stream = send_request.send_request(request).await?;
    let response = req_stream.recv_response().await?;
    assert_eq!(response.status(), StatusCode::OK, "the xhttp/h3 stream-one must be served");
    assert_relayed_edge_echo(response.headers(), parked, "xhttp/h3 stream-one POST")?;
    driver_task.abort();
    Ok(())
}

#[tokio::test]
async fn cluster_xhttp_h3_attach_echo_withholds_symmetric_replay() -> Result<()> {
    const PSK: &[u8] = b"cluster-e2e-xhttp-h3-attach-echo-psk";
    let (echo_addr, _accepts) = spawn_echo_target().await?;
    let (home, _user) =
        spawn_xhttp_node(PSK, 1, HashMap::new(), Duration::from_secs(4), "/ssx").await?;
    let peers = HashMap::from([(ShardId::new(1).unwrap(), home.mesh_addr)]);
    let (edge, _user) =
        spawn_xhttp_h3_v2_edge_node(PSK, 2, peers, Duration::from_secs(4), "/ssx").await?;

    let mut endpoint = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    endpoint.set_default_client_config(test_h3_client_config(edge.cert_der.clone())?);
    let connection = endpoint.connect(edge.addr, "localhost")?.await?;
    let (mut driver, mut send_request) =
        h3::client::new(h3_quinn::Connection::new(connection)).await?;
    let driver_task =
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
    let uri = format!("https://localhost:{}/ssx/attach-echo-h3", edge.addr.port());

    let parked = park_session_on_home(&home, "/ssx", echo_addr).await?;
    let request = with_v2_resume_headers(
        Request::builder()
            .method(Method::POST)
            .uri(&uri)
            .version(Version::HTTP_3)
            .header("x-xhttp-seq", "0"),
        parked,
    )
    .body(())?;
    let mut req_stream = send_request.send_request(request).await?;
    req_stream.finish().await?;
    let response = req_stream.recv_response().await?;
    assert_eq!(response.status(), StatusCode::OK, "the creating xhttp/h3 POST must be served");
    assert_relayed_edge_echo(response.headers(), parked, "creating xhttp/h3 POST")?;
    drop(req_stream);

    let request = with_v2_resume_headers(
        Request::builder()
            .method(Method::GET)
            .uri(&uri)
            .version(Version::HTTP_3),
        parked,
    )
    .body(())?;
    let mut req_stream = send_request.send_request(request).await?;
    req_stream.finish().await?;
    let response = req_stream.recv_response().await?;
    assert_eq!(response.status(), StatusCode::OK, "the attaching xhttp/h3 GET must be served");
    assert_relayed_edge_echo(response.headers(), parked, "attaching xhttp/h3 GET")?;
    drop(req_stream);

    driver_task.abort();
    Ok(())
}

#[tokio::test]
async fn cluster_vless_tcp_survives_edge_switch() -> Result<()> {
    const PSK: &[u8] = b"cluster-e2e-vless-tcp-switch-psk";
    let (echo_addr, echo_accepts) = spawn_echo_target().await?;

    let (home, _user) =
        spawn_vless_xhttp_node(PSK, 1, HashMap::new(), Duration::from_secs(4), "/vless").await?;
    let peers = HashMap::from([(ShardId::new(1).unwrap(), home.mesh_addr)]);
    let (edge_a, _user) =
        spawn_vless_xhttp_node(PSK, 2, peers.clone(), Duration::from_secs(4), "/vless").await?;
    let (edge_b, _user) =
        spawn_vless_xhttp_node(PSK, 3, peers, Duration::from_secs(4), "/vless").await?;

    let session_id = park_vless_session_on_home(&home, "/vless", echo_addr, b"via-home").await?;
    assert_eq!(
        echo_accepts.load(Ordering::SeqCst),
        1,
        "the first session must open exactly one upstream"
    );

    let url_a = Url::parse(&format!("http://{}/vless", edge_a.listen_addr))?;
    let (_issued, echoed_a) = vless_tcp_over_xhttp(
        &url_a,
        Some(ClientSessionId::from_bytes(*session_id.as_bytes())),
        echo_addr,
        b"via-edge-a",
        "cluster-vless-edge-a",
    )
    .await?;
    assert_eq!(echoed_a, b"via-edge-a", "the relay must carry VLESS payload byte-exact");
    assert_eq!(
        echo_accepts.load(Ordering::SeqCst),
        1,
        "the relay must reuse the parked upstream (no fresh connect)"
    );
    wait_for_park_in(&home.registry, session_id).await?;

    let url_b = Url::parse(&format!("http://{}/vless", edge_b.listen_addr))?;
    let (_issued, echoed_b) = vless_tcp_over_xhttp(
        &url_b,
        Some(ClientSessionId::from_bytes(*session_id.as_bytes())),
        echo_addr,
        b"via-edge-b",
        "cluster-vless-edge-b",
    )
    .await?;
    assert_eq!(echoed_b, b"via-edge-b", "payload survives the second edge switch");
    assert_eq!(
        echo_accepts.load(Ordering::SeqCst),
        1,
        "resume across the edge switch must reuse the parked upstream"
    );
    Ok(())
}

#[tokio::test]
async fn cluster_udp_xhttp_relays_to_home() -> Result<()> {
    const PSK: &[u8] = b"cluster-e2e-udp-xhttp-psk";
    let target_addr = spawn_echo_udp_target().await?;

    let (home, _user) =
        spawn_ss_udp_xhttp_node(PSK, 1, HashMap::new(), Duration::from_secs(4), "/ssu").await?;
    let peers = HashMap::from([(ShardId::new(1).unwrap(), home.mesh_addr)]);
    let (edge, _user) =
        spawn_ss_udp_xhttp_node(PSK, 2, peers, Duration::from_secs(4), "/ssu").await?;

    let session_id = park_udp_session_on_home(&home, "/ssu", target_addr).await?;
    let client_resume = ClientSessionId::from_bytes(*session_id.as_bytes());

    let url = Url::parse(&format!("http://{}/ssu", edge.listen_addr))?;
    let (transport, _issued) =
        udp_xhttp_connect(&url, Some(client_resume), "cluster-udp-xhttp").await?;
    transport.send_packet(&ss_first_chunk(target_addr, b"ping")).await?;
    let reply = tokio::time::timeout(Duration::from_secs(5), transport.read_packet())
        .await
        .context("no SS-UDP reply from the relayed edge")??;
    assert!(
        reply.ends_with(b"ping"),
        "SS-UDP-over-XHTTP datagram relayed home->edge->client byte-exact: {reply:?}",
    );
    transport.close().await?;
    Ok(())
}

#[tokio::test]
async fn cluster_vless_udp_relay_preserves_datagram_boundaries() -> Result<()> {
    const PSK: &[u8] = b"cluster-e2e-vless-udp-boundary-psk";
    let target_addr = spawn_echo_udp_target().await?;

    let (home, _user) =
        spawn_vless_xhttp_node(PSK, 1, HashMap::new(), Duration::from_secs(4), "/vless").await?;
    let peers = HashMap::from([(ShardId::new(1).unwrap(), home.mesh_addr)]);
    let (edge, _user) =
        spawn_vless_xhttp_node(PSK, 2, peers, Duration::from_secs(4), "/vless").await?;

    let home_url = Url::parse(&format!("http://{}/vless", home.listen_addr))?;
    let (home_transport, issued) =
        vless_udp_connect(&home_url, None, target_addr, "cluster-vless-udp-park").await?;
    home_transport.send_packet(b"seed").await?;
    let reply = tokio::time::timeout(Duration::from_secs(5), home_transport.read_packet())
        .await
        .context("no VLESS-UDP parking reply")??;
    assert_eq!(&reply[..], b"seed");
    home_transport.close().await?;
    let session_id = SessionId::from_bytes(*issued.as_bytes());
    wait_for_park_in(&home.registry, session_id).await?;

    let edge_url = Url::parse(&format!("http://{}/vless", edge.listen_addr))?;
    let (transport, _issued) = vless_udp_connect(
        &edge_url,
        Some(ClientSessionId::from_bytes(*session_id.as_bytes())),
        target_addr,
        "cluster-vless-udp-edge",
    )
    .await?;
    for payload in [b"first".as_slice(), b"second".as_slice(), b"third-datagram".as_slice()] {
        transport.send_packet(payload).await?;
        let reply = tokio::time::timeout(Duration::from_secs(5), transport.read_packet())
            .await
            .context("relayed VLESS-UDP reply timed out")??;
        assert_eq!(&reply[..], payload, "VLESS-UDP relay must preserve datagram boundaries");
    }
    transport.close().await?;
    Ok(())
}
