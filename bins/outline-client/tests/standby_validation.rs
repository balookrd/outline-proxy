use std::net::SocketAddr;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use outline_transport::TransportMode;
use outline_uplink::{
    LoadBalancingConfig, LoadBalancingMode, ProbeConfig, RoutingScope, UplinkConfig, UplinkManager,
    UplinkTransport, VlessUdpMuxLimits, WsProbeConfig,
};
use shadowsocks_crypto::CipherKind;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, mpsc};
use tokio_tungstenite::{accept_async, tungstenite::protocol::Message};
#[cfg(feature = "env-filter")]
use tracing_subscriber::EnvFilter;
use url::Url;

#[tokio::test]
async fn tcp_standby_validation_replaces_closed_idle_connection() {
    init_test_tracing();
    let server = TestWsServer::start().await;
    let manager = build_manager(server.url(), None, 1, 0).await;

    manager.run_standby_maintenance().await;
    wait_for_standby(&manager, 1, 0, &server).await;
    assert_eq!(server.accepted_connections(), 1);

    server.close_all().await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    manager.run_standby_maintenance().await;
    wait_for_standby(&manager, 1, 0, &server).await;
    assert!(
        server.accepted_connections() >= 2,
        "expected standby validation to reconnect after idle close"
    );
}

#[tokio::test]
async fn udp_standby_validation_replaces_closed_idle_connection() {
    init_test_tracing();
    let server = TestWsServer::start().await;
    let manager = build_manager(server.url(), Some(server.url()), 0, 1).await;

    manager.run_standby_maintenance().await;
    wait_for_standby(&manager, 0, 1, &server).await;
    assert_eq!(server.accepted_connections(), 1);

    server.close_all().await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    manager.run_standby_maintenance().await;
    wait_for_standby(&manager, 0, 1, &server).await;
    assert!(
        server.accepted_connections() >= 2,
        "expected standby validation to reconnect after idle close"
    );
}

async fn build_manager(
    tcp_ws_url: Url,
    udp_ws_url: Option<Url>,
    warm_standby_tcp: usize,
    warm_standby_udp: usize,
) -> UplinkManager {
    UplinkManager::new(
        "test",
        vec![UplinkConfig {
            name: "test".to_string(),
            transport: UplinkTransport::Ss,
            tcp_ws_url: Some(tcp_ws_url),
            tcp_xhttp_url: None,
            tcp_mode: TransportMode::WsH1,
            udp_ws_url,
            udp_xhttp_url: None,
            udp_mode: TransportMode::WsH1,
            vless_ws_url: None,
            vless_xhttp_url: None,
            vless_mode: TransportMode::WsH1,
            ss_ws_url: None,
            ss_xhttp_url: None,
            ss_mode: None,
            owf_secret: None,
            owf_url: None,
            owf_mode: outline_uplink::TransportMode::XhttpH3,
            owf_cookie_name: String::new(),
            cipher: CipherKind::Chacha20IetfPoly1305,
            password: "Secret0".to_string(),
            weight: 1.0,
            fwmark: None,
            dscp: None,
            disable_udp_gso: false,
            ipv6_first: false,
            ipv4_only: false,
            vless_id: None,
            fingerprint_profile: None,
            fallbacks: Vec::new(),
            shuffle_wires: false,
            carrier_downgrade: true,
            padding: None,
            shuffle_timer: None,
            allow_exit: true,
        }],
        ProbeConfig {
            interval: Duration::from_secs(30),
            timeout: Duration::from_secs(5),
            max_concurrent: 2,
            max_dials: 1,
            min_failures: 1,
            attempts: 1,
            skip_when_active: true,
            liveness_interval: std::time::Duration::from_secs(300),
            standby_interval: std::time::Duration::ZERO,
            endpoint_check: false,
            endpoint_check_timeout: Duration::from_millis(2000),
            ws: WsProbeConfig { enabled: false },
            http: None,
            dns: None,
            tcp: None,
            tls: None,
        },
        LoadBalancingConfig {
            mode: LoadBalancingMode::ActiveActive,
            routing_scope: RoutingScope::PerFlow,
            shared_resume: false,
            single_exit: false,
            sticky_ttl: Duration::from_secs(300),
            hysteresis: Duration::from_millis(50),
            failure_cooldown: Duration::from_secs(10),
            tcp_chunk0_failover_timeout: Duration::from_secs(10),
            warm_standby_tcp,
            warm_standby_udp,
            rtt_ewma_alpha: 0.3,
            rtt_ewma_halflife: Duration::from_secs(300),
            loss_latency_penalty_k: 0.0,
            loss_latency_inflation_max: 4.0,
            loss_sample_interval: Duration::from_secs(30),
            loss_sample_min_packets: 50,
            loss_ewma_alpha: 0.2,
            failure_penalty: Duration::from_millis(500),
            failure_penalty_max: Duration::from_secs(30),
            failure_penalty_halflife: Duration::from_secs(60),
            mode_downgrade_duration: Duration::from_secs(60),
            carrier_degraded_failover: None,
            mode_downgrade_max_duration: std::time::Duration::from_secs(900),
            loss_downgrade_ratio: 0.0,
            loss_downgrade_duration: None,
            loss_failover_ratio: 0.0,
            loss_failover_duration: None,
            latency_failover_delta: None,
            latency_failover_ratio: 1.0,
            latency_failover_duration: None,
            runtime_failure_window: Duration::from_secs(60),
            chunk0_failure_window: Duration::from_secs(300),
            global_udp_strict_health: false,
            udp_ws_keepalive_interval: None,
            tcp_ws_keepalive_interval: None,
            tcp_ws_standby_keepalive_interval: None,
            tcp_active_keepalive_interval: None,
            warm_probe_keepalive_interval: None,
            auto_failback: false,
            health_weighted_selection: false,
            tun_wire_dial: false,
            health_weight_floor: 0.05,
            vless_udp_mux_limits: VlessUdpMuxLimits::default(),
            tcp_mid_session_retry_buffer_bytes: 256 * 1024,
            tcp_mid_session_retry_budget: 1,
            tcp_mid_session_retry_overflow_policy: outline_uplink::OverflowPolicy::Soft,
            tcp_mid_session_retry_consume_timeout: Duration::from_secs(5),
            tcp_symmetric_replay_enabled: true,
            tcp_symmetric_replay_max_bytes: 1_048_576,
            tun_suppress_icmp_reply_when_down: false,
            tun_icmp_liveness_window: None,
            bypass_when_down: false,
            reselect_at: Vec::new(),
            reselect_interval: None,
            reselect_sync: false,
        },
        std::sync::Arc::new(outline_transport::DnsCache::default()),
    )
    .expect("manager must build")
}

async fn wait_for_standby(
    manager: &UplinkManager,
    tcp_ready: usize,
    udp_ready: usize,
    server: &TestWsServer,
) {
    for _ in 0..20 {
        manager.run_standby_maintenance().await;
        let snapshot = manager.snapshot().await;
        let uplink = &snapshot.uplinks[0];
        if uplink.standby_tcp_ready == tcp_ready && uplink.standby_udp_ready == udp_ready {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let snapshot = manager.snapshot().await;
    panic!(
        "unexpected standby state: tcp={}, udp={}, accepted_connections={}",
        snapshot.uplinks[0].standby_tcp_ready,
        snapshot.uplinks[0].standby_udp_ready,
        server.accepted_connections(),
    );
}

fn init_test_tracing() {
    #[cfg(feature = "env-filter")]
    let _ = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new("debug,outline_client=debug"))
        .with_test_writer()
        .try_init();

    #[cfg(not(feature = "env-filter"))]
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
}

struct TestWsServer {
    addr: SocketAddr,
    accepted: Arc<AtomicUsize>,
    connections: Arc<Mutex<Vec<mpsc::UnboundedSender<()>>>>,
}

impl TestWsServer {
    async fn start() -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind ws server");
        let addr = listener.local_addr().expect("ws server addr");
        let accepted = Arc::new(AtomicUsize::new(0));
        let connections = Arc::new(Mutex::new(Vec::new()));

        let accepted_task = Arc::clone(&accepted);
        let connections_task = Arc::clone(&connections);
        tokio::spawn(async move {
            loop {
                let (stream, _) = match listener.accept().await {
                    Ok(v) => v,
                    Err(_) => break,
                };
                accepted_task.fetch_add(1, Ordering::SeqCst);
                let connections = Arc::clone(&connections_task);
                tokio::spawn(async move {
                    let _ = handle_ws_connection(stream, connections).await;
                });
            }
        });

        Self { addr, accepted, connections }
    }

    fn url(&self) -> Url {
        Url::parse(&format!("ws://{}/standby", self.addr)).expect("valid ws url")
    }

    fn accepted_connections(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }

    async fn close_all(&self) {
        let senders = self.connections.lock().await.clone();
        for sender in senders {
            let _ = sender.send(());
        }
    }
}

async fn handle_ws_connection(
    stream: TcpStream,
    connections: Arc<Mutex<Vec<mpsc::UnboundedSender<()>>>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut ws = accept_async(stream).await?;
    let (close_tx, mut close_rx) = mpsc::unbounded_channel();
    connections.lock().await.push(close_tx);

    loop {
        tokio::select! {
            maybe_message = ws.next() => {
                let Some(message) = maybe_message else {
                    break;
                };
                match message? {
                    Message::Ping(payload) => ws.send(Message::Pong(payload)).await?,
                    Message::Close(_) => break,
                    Message::Text(_) | Message::Binary(_) | Message::Pong(_) | Message::Frame(_) => {}
                }
            }
            close = close_rx.recv() => {
                if close.is_some() {
                    ws.close(None).await?;
                }
                break;
            }
        }
    }

    Ok(())
}
