use std::{collections::BTreeMap, net::SocketAddr, sync::Arc};

use anyhow::{Context, Result};
use axum::http::header;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use super::endpoint_routes::{
    build_owf_user_pool, build_route_registry, build_route_registry_with_owf, build_ss_user_pool,
    build_vless_user_pool,
};
use super::nat::NatTable;
use super::state::{RoutesSnapshot, TransportRoute, UserKeySlice, VlessTransportRoute};
use super::{AuthPolicy, DnsCache, Services, UdpServices};
use crate::config::{CipherKind, Config, EndpointConfig, EndpointKind, UserEntry};
use crate::crypto::UserKey;
use crate::metrics::Metrics;
use crate::protocol::vless::VlessUser;
use arc_swap::ArcSwap;

mod auth;
mod connect;
mod cross_repo_ss_h3_datagram;
mod cross_repo_ss_xhttp;
mod cross_repo_vless;
mod cross_repo_vless_h3_datagram;
mod cross_repo_xhttp;
mod dns_cache;
mod fallback;
mod h3;
mod nat;
mod owf;
mod relay;
mod resumption;
mod sni_fallback;
mod tcp_caddy_emulation;
mod tls_first_request;
pub(in crate::server::tests) mod vless;
mod websocket;
mod xhttp;

/// Builds the shared app state from a parsed `Config`, driving routes off
/// `config.endpoints` exactly as `services::build` does — the SS/VLESS pools
/// are path-independent, and the endpoint list decides which route maps a user
/// lands in.
pub(in crate::server) fn build_test_state(
    config: &Config,
    metrics: Arc<Metrics>,
    nat_table: Arc<NatTable>,
    dns_cache: Arc<DnsCache>,
    http_root_auth: bool,
    http_root_realm: impl Into<Arc<str>>,
) -> (RoutesSnapshot, Arc<Services>, Arc<AuthPolicy>) {
    let effective = config.effective_users().expect("test config resolves to valid users");
    let ss_users =
        build_ss_user_pool(&effective, config.method).expect("test config builds an ss pool");
    let vless_users = build_vless_user_pool(&effective).expect("test config builds a vless pool");
    let owf_users = build_owf_user_pool(&effective).expect("test config builds an owf pool");
    let registry =
        build_route_registry_with_owf(&config.endpoints, &ss_users, &vless_users, &owf_users);
    let users: Arc<[UserKey]> = Arc::from(ss_users.into_boxed_slice());
    let routes: RoutesSnapshot = Arc::new(ArcSwap::from_pointee(registry));
    let services = Arc::new(Services::new(
        metrics,
        dns_cache,
        config.prefer_ipv4_upstream,
        None,
        UdpServices {
            nat_table,
            replay_store: super::replay::ReplayStore::new(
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
        Arc::new(ArcSwap::from_pointee(UserKeySlice(users))),
        http_root_auth,
        http_root_realm.into(),
    ));
    (routes, services, auth)
}

/// The SS `UserKey`s a config resolves to (password-bearing, enabled users),
/// in config order. Tests that used to reach into `build_user_routes(..)[i].user`
/// for a client-side SS key now derive it from the config the same way
/// `services::build` does.
fn config_ss_users(config: &Config) -> Vec<UserKey> {
    let effective = config.effective_users().expect("test config resolves to valid users");
    build_ss_user_pool(&effective, config.method).expect("test config builds an ss pool")
}

/// One unpadded endpoint record — the building block for the single-path
/// route-map helpers below.
fn test_endpoint(path: &str, kind: EndpointKind) -> EndpointConfig {
    EndpointConfig {
        path: path.to_owned(),
        kind,
        padded: kind.is_owf(),
        cookie_name: outline_wire::owf::DEFAULT_COOKIE_NAME.to_owned(),
    }
}

/// A one-path VLESS-over-WS route map carrying `users`, extracted from a
/// freshly built registry. Replaces the retired
/// `build_vless_transport_route_map(&[VlessUserRoute { .. }])` that the many
/// single-path VLESS tests used to hand-assemble.
fn vless_ws_route_map(
    path: &str,
    users: &[VlessUser],
) -> Arc<BTreeMap<String, Arc<VlessTransportRoute>>> {
    build_route_registry(&[test_endpoint(path, EndpointKind::WsVless)], &[], users).vless
}

/// A one-path VLESS-over-XHTTP route map. XHTTP analogue of
/// [`vless_ws_route_map`].
fn vless_xhttp_route_map(
    path: &str,
    users: &[VlessUser],
) -> Arc<BTreeMap<String, Arc<VlessTransportRoute>>> {
    build_route_registry(&[test_endpoint(path, EndpointKind::XhttpVless)], &[], users).xhttp_vless
}

/// A one-path SS-over-XHTTP (TCP-leg) route map carrying `users`.
fn ss_xhttp_route_map(path: &str, users: &[UserKey]) -> Arc<BTreeMap<String, Arc<TransportRoute>>> {
    build_route_registry(&[test_endpoint(path, EndpointKind::XhttpSsTcp)], users, &[]).xhttp_ss
}

pub(in crate::server) fn sample_config(listen: SocketAddr) -> Config {
    sample_config_with_users(
        listen,
        vec![UserEntry {
            id: "bob".into(),
            password: Some("secret-b".into()),
            fwmark: None,
            method: None,
            vless_id: None,
            owf_secret: None,
            enabled: None,
            aliases: None,
        }],
    )
}

pub(in crate::server) fn enable_topology(config: &mut Config) {
    #[cfg(feature = "control")]
    {
        config.control = Some(crate::config::ControlConfig {
            listen: "127.0.0.1:0".parse().expect("valid test control address"),
            token: "test-token".into(),
            access_keys_generator: None,
            access_keys_python: "python3".into(),
            access_keys_timeout_secs: 15,
        });
    }
    #[cfg(not(feature = "control"))]
    {
        let _ = config;
    }
}

#[cfg(feature = "control")]
pub(in crate::server) fn topology_sessions(metrics: &Metrics) -> Vec<serde_json::Value> {
    let snapshot = serde_json::to_value(
        metrics
            .topology
            .as_ref()
            .expect("test config must enable the topology registry")
            .snapshot(),
    )
    .expect("topology snapshot must serialize");
    snapshot["sessions"]
        .as_array()
        .expect("topology snapshot sessions must be an array")
        .clone()
}

#[cfg(feature = "control")]
pub(in crate::server) async fn wait_for_topology_sessions(
    metrics: &Metrics,
    expected: usize,
) -> Vec<serde_json::Value> {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let sessions = topology_sessions(metrics);
            if sessions.len() == expected {
                return sessions;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "timed out waiting for {expected} topology session(s); current: {:?}",
            topology_sessions(metrics)
        )
    })
}

#[cfg(feature = "control")]
pub(in crate::server) fn assert_topology_session(
    row: &serde_json::Value,
    user: &str,
    protocol: &str,
    carrier: &str,
    transport: &str,
    sessions: u64,
) {
    assert_eq!(row["user"], user);
    assert_eq!(row["protocol"], protocol);
    assert_eq!(row["carrier"], carrier);
    assert_eq!(row["transport"], transport);
    assert_eq!(row["sessions"].as_u64(), Some(sessions));
    let mut keys: Vec<&str> = row
        .as_object()
        .expect("topology row must be an object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        ["carrier", "protocol", "quality", "rtt_ms", "sessions", "transport", "user"],
        "topology row must not expose addresses, keys or session identifiers"
    );
}

fn sample_config_with_users(listen: SocketAddr, users: Vec<UserEntry>) -> Config {
    Config {
        listen: Some(listen),
        tls_cert_path: None,
        tls_key_path: None,
        tls_certs: Vec::new(),
        max_connections_per_ip: None,
        h3_listen: None,
        h3_cert_path: None,
        h3_key_path: None,
        h3_certs: Vec::new(),
        h3_alpn: vec![crate::config::H3Alpn::H3],
        h3_initial_mtu: None,
        h3_mtu_first_probe: None,
        h3_udp_datagrams: true,
        metrics_listen: None,
        metrics_path: "/metrics".into(),
        prefer_ipv4_upstream: false,
        outbound_ipv6_prefix: None,
        outbound_ipv6_interface: None,
        outbound_ipv6_prefix_interface: None,
        outbound_ipv6_refresh_secs: 30,
        outbound_ipv6_sticky: false,
        outbound_ipv6_sticky_ttl_secs: 1800,
        outbound_block_private_ips: false,
        outbound_allowed_subnets: Vec::new(),
        http_root_auth: false,
        http_root_realm: "Authorization required".into(),
        users,
        method: CipherKind::Chacha20IetfPoly1305,
        tuning: Default::default(),
        session_resumption: Default::default(),
        padding: Default::default(),
        http_fallback: None,
        sni_fallback: None,
        cluster: None,
        // The default SS-over-WS split: `/tcp` carries the TCP leg, `/udp` the
        // UDP leg. `build_test_state` and the resumption harness derive their
        // route tables from this endpoint list.
        endpoints: vec![
            EndpointConfig {
                path: "/tcp".into(),
                kind: EndpointKind::WsSsTcp,
                padded: false,
                cookie_name: outline_wire::owf::DEFAULT_COOKIE_NAME.to_owned(),
            },
            EndpointConfig {
                path: "/udp".into(),
                kind: EndpointKind::WsSsUdp,
                padded: false,
                cookie_name: outline_wire::owf::DEFAULT_COOKIE_NAME.to_owned(),
            },
        ],
        config_path: None,
        control: None,
    }
}

fn basic_auth_header(password: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("ignored:{password}")))
}

fn set_cookie_pair<T>(response: &axum::http::Response<T>) -> Result<String> {
    Ok(response
        .headers()
        .get(header::SET_COOKIE)
        .context("missing set-cookie header")?
        .to_str()?
        .split(';')
        .next()
        .context("invalid set-cookie header")?
        .to_owned())
}

pub(in crate::server) fn test_h3_server_tls()
-> Result<(rustls::ServerConfig, CertificateDer<'static>)> {
    super::ensure_rustls_provider_installed();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));

    let mut tls_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key)?;
    tls_config.alpn_protocols = vec![b"h3".to_vec()];
    Ok((tls_config, cert_der))
}

pub(in crate::server) fn test_h3_client_config(
    cert_der: CertificateDer<'static>,
) -> Result<quinn::ClientConfig> {
    super::ensure_rustls_provider_installed();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der)?;

    let mut tls_config = rustls::ClientConfig::builder()
        .with_root_certificates(Arc::new(roots))
        .with_no_client_auth();
    tls_config.alpn_protocols = vec![b"h3".to_vec()];

    let quic_config = quinn::crypto::rustls::QuicClientConfig::try_from(tls_config)
        .map_err(|error| anyhow::anyhow!(error))?;
    Ok(quinn::ClientConfig::new(Arc::new(quic_config)))
}

/// Lazy, process-wide self-signed cert reused by every cross-repo
/// integration test that needs TLS. Returns DER-encoded cert + key
/// bytes plus an owned `CertificateDer<'static>`. Building the
/// `rustls::ServerConfig` is left to each test (h3 / h2 / vless /
/// ss ALPN sets differ); the bytes themselves are shared so that
/// `outline_transport::install_test_tls_root` — which is
/// last-writer-wins — pins the same root for every dial in this
/// process.
/// Process-wide CA + leaf cert pair reused by every cross-repo
/// integration test that needs TLS. Split because webpki (used by
/// `tokio_rustls`) rejects a single self-signed leaf installed as
/// a trust root with `CaUsedAsEndEntity`; quinn's verifier is
/// laxer but we want the same fixture to satisfy both.
///
/// Tuple shape: `(ca_cert_der, leaf_cert_der, leaf_key_der,
/// owned_ca_der)`. Server-side `ServerConfig` is built from the
/// leaf cert + key; the client's trust override is installed with
/// the CA cert.
pub(super) fn cross_repo_shared_test_cert()
-> &'static (Vec<u8>, Vec<u8>, Vec<u8>, CertificateDer<'static>) {
    static CELL: std::sync::OnceLock<(Vec<u8>, Vec<u8>, Vec<u8>, CertificateDer<'static>)> =
        std::sync::OnceLock::new();
    CELL.get_or_init(|| {
        super::ensure_rustls_provider_installed();
        // CA: self-signed, marked as a real CA so webpki accepts
        // it as a trust anchor.
        let mut ca_params =
            rcgen::CertificateParams::new(Vec::<String>::new()).expect("rcgen CA params");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "outline-cross-repo-test-ca");
        let ca_key = rcgen::KeyPair::generate().expect("rcgen CA KeyPair");
        let ca_cert = ca_params.self_signed(&ca_key).expect("rcgen CA self-signed");
        let ca_der = ca_cert.der().to_vec();
        // Leaf: signed by the CA above, SAN = `localhost`.
        let leaf_params =
            rcgen::CertificateParams::new(vec!["localhost".into()]).expect("rcgen leaf params");
        let leaf_key = rcgen::KeyPair::generate().expect("rcgen leaf KeyPair");
        let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &issuer)
            .expect("rcgen leaf signed by CA");
        let leaf_der = leaf_cert.der().to_vec();
        let leaf_key_der = leaf_key.serialize_der();
        let ca_cert_der = CertificateDer::from(ca_der.clone());
        let _ = ca_cert; // silence unused warning — kept for clarity
        (ca_der, leaf_der, leaf_key_der, ca_cert_der)
    })
}

/// Builds a fresh `rustls::ServerConfig` for the shared cross-repo
/// cert with the given ALPN list. `H3WebSocketServer::bind` and
/// the axum-over-TLS test path both consume the config by value,
/// so each test rebuilds its own from the cached cert/key bytes.
pub(super) fn cross_repo_test_server_tls_config(alpn: &[&[u8]]) -> rustls::ServerConfig {
    let (_, leaf_bytes, key_bytes, _) = cross_repo_shared_test_cert();
    let leaf_der = CertificateDer::from(leaf_bytes.clone());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_bytes.clone()));
    let mut cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![leaf_der], key)
        .expect("test server tls config");
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    cfg
}

/// Installs the shared self-signed root into the client's TLS
/// override slot exactly once per process. Idempotent on its own,
/// and `install_test_tls_root` is also idempotent if called
/// repeatedly with the same cert.
pub(super) fn cross_repo_install_test_tls_root_on_client() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let (_, _, _, ca_der) = cross_repo_shared_test_cert();
        outline_transport::install_test_tls_root(ca_der.clone());
    });
}

#[allow(clippy::too_many_arguments)]
async fn connect_websocket_with_resume(
    cache: &outline_transport::DnsCache,
    url: &url::Url,
    mode: outline_transport::TransportMode,
    fwmark: Option<u32>,
    ipv6_first: bool,
    source: &'static str,
    resume_request: Option<outline_transport::SessionId>,
    ack_prefix_requested: bool,
    symmetric_replay_requested: bool,
    client_acked_offset: u64,
) -> Result<outline_transport::TransportStream> {
    let network = outline_transport::DialNetworkOptions {
        fwmark,
        dscp: None,
        ipv6_first,
        ipv4_only: false,
        disable_udp_gso: false,
    };
    let resume = outline_transport::DialResumeOptions {
        resume_request,
        ack_prefix_requested,
        symmetric_replay_requested,
        client_acked_offset,
        udp_datagram_requested: false,
        home_affinity: None,
    };
    let options = outline_transport::TransportDialOptions::new(cache, url, mode, source)
        .with_network(network)
        .with_resume(resume);
    outline_transport::connect_transport(options).await
}

/// Minimal axum-over-TLS serve loop for cross-repo fallback tests.
/// Mirrors `crate::server::bootstrap::axum::serve_tls_listener` in
/// shape but skips the production hardening (semaphores, JoinSet
/// drain, TuningProfile windows) — tests don't need any of that
/// and dragging the prod helper through `pub(in crate::server)`
/// would be more invasive than it's worth. RFC 8441 (WebSocket
/// over h2) needs `enable_connect_protocol` on the h2 builder, so
/// the h2-TLS path mounts the same WS upgrade route as plain TCP.
pub(super) async fn cross_repo_serve_axum_with_tls(
    listener: tokio::net::TcpListener,
    app: axum::Router,
    acceptor: tokio_rustls::TlsAcceptor,
) -> anyhow::Result<()> {
    use hyper_util::{
        rt::{TokioExecutor, TokioIo, TokioTimer},
        server::conn::auto,
        service::TowerToHyperService,
    };
    use std::net::SocketAddr;

    loop {
        let (tcp, peer_addr): (_, SocketAddr) = match listener.accept().await {
            Ok(v) => v,
            Err(_) => continue,
        };
        let acceptor = acceptor.clone();
        let app = app.clone();
        tokio::spawn(async move {
            let tls = match acceptor.accept(tcp).await {
                Ok(s) => s,
                Err(_) => return,
            };
            // Inject `ConnectInfo<SocketAddr>` so the WS upgrade
            // handler keys the same per-route peer-user cache the
            // production listener uses.
            let app_with_addr = app.layer(axum::Extension(axum::extract::ConnectInfo(peer_addr)));
            let svc = TowerToHyperService::new(app_with_addr);
            let mut builder = auto::Builder::new(TokioExecutor::new());
            builder.http2().timer(TokioTimer::new()).enable_connect_protocol();
            let _ = builder.serve_connection_with_upgrades(TokioIo::new(tls), svc).await;
        });
    }
}

/// Plain-TCP, h1-only serve loop for cross-repo h2→h1 fallback
/// tests. Drives the dispatcher's WsH2 → WsH1 downgrade: a client
/// dialing with `TransportMode::WsH2` opens a TCP connection and
/// writes the h2 preface (`PRI * HTTP/2.0\r\n…`); h1-only hyper
/// rejects it as a malformed h1 request, the dispatcher records the
/// failure and retries on h1 with the same `X-Outline-Resume`
/// header. No TLS — `ws://` URL keeps tungstenite happy and avoids
/// the webpki / override mismatch on the h1 path (tungstenite uses
/// its own webpki bundle for `wss://`, which would not see our
/// shared self-signed root).
pub(super) async fn cross_repo_serve_axum_h1_only(
    listener: tokio::net::TcpListener,
    app: axum::Router,
) -> anyhow::Result<()> {
    use hyper_util::{rt::TokioIo, service::TowerToHyperService};
    use std::net::SocketAddr;

    loop {
        let (tcp, peer_addr): (_, SocketAddr) = match listener.accept().await {
            Ok(v) => v,
            Err(_) => continue,
        };
        let app = app.clone();
        tokio::spawn(async move {
            let app_with_addr = app.layer(axum::Extension(axum::extract::ConnectInfo(peer_addr)));
            let svc = TowerToHyperService::new(app_with_addr);
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(tcp), svc)
                .with_upgrades()
                .await;
        });
    }
}

fn write_test_h2_tls_cert()
-> Result<(std::path::PathBuf, std::path::PathBuf, CertificateDer<'static>)> {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let cert_pem = cert.cert.pem();
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_pem = cert.signing_key.serialize_pem();
    let base = std::env::temp_dir().join(format!(
        "outline-server-h2-tls-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    ));
    let cert_path = base.with_extension("crt.pem");
    let key_path = base.with_extension("key.pem");
    std::fs::write(&cert_path, cert_pem)?;
    std::fs::write(&key_path, key_pem)?;
    Ok((cert_path, key_path, cert_der))
}
