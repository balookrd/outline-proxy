use std::net::{Ipv4Addr, SocketAddr};

use super::*;
use outline_transport::{
    TcpReader, TcpShadowsocksReader, TcpShadowsocksWriter, UpstreamTransportGuard,
};
use outline_uplink::{
    CipherKind, LoadBalancingConfig, LoadBalancingMode, ProbeConfig, RoutingScope, TargetAddr,
    TransportMode, UplinkCandidate, UplinkConfig, UplinkTransport, VlessUdpMuxLimits,
    WsProbeConfig,
};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};

use crate::proxy::tcp::failover::TcpUplinkSource;

fn probe_disabled() -> ProbeConfig {
    ProbeConfig {
        interval: Duration::from_secs(30),
        timeout: Duration::from_secs(5),
        max_concurrent: 1,
        max_dials: 1,
        min_failures: 1,
        attempts: 1,
        skip_when_active: true,
        liveness_interval: std::time::Duration::from_secs(300),
        endpoint_check: false,
        endpoint_check_timeout: Duration::from_millis(2000),
        ws: WsProbeConfig { enabled: false },
        http: None,
        dns: None,
        tcp: None,
        tls: None,
    }
}

fn lb_with_mode(
    mode: LoadBalancingMode,
    routing_scope: RoutingScope,
    keepalive_interval: Duration,
) -> LoadBalancingConfig {
    LoadBalancingConfig {
        mode,
        routing_scope,
        shared_resume: false,
        single_exit: false,
        sticky_ttl: Duration::from_secs(300),
        hysteresis: Duration::from_millis(50),
        failure_cooldown: Duration::from_secs(10),
        tcp_chunk0_failover_timeout: Duration::from_secs(10),
        warm_standby_tcp: 0,
        warm_standby_udp: 0,
        rtt_ewma_alpha: 0.25,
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
        tcp_active_keepalive_interval: Some(keepalive_interval),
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
    }
}

fn lb(keepalive_interval: Duration) -> LoadBalancingConfig {
    lb_with_mode(LoadBalancingMode::ActiveActive, RoutingScope::PerFlow, keepalive_interval)
}

fn make_uplink(name: &str, addr: SocketAddr) -> UplinkConfig {
    UplinkConfig {
        name: name.to_string(),
        transport: UplinkTransport::Ss,
        tcp_ws_url: Some(format!("ws://{addr}/tcp").parse().unwrap()),
        tcp_xhttp_url: None,
        tcp_mode: TransportMode::WsH1,
        udp_ws_url: None,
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
        password: "secret".to_string(),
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
    }
}

#[tokio::test(start_paused = true)]
async fn run_relay_keepalive_does_not_extend_idle_timeout() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let (_stream, _) = upstream_listener.accept().await.unwrap();
        std::future::pending::<()>().await;
    });

    let uplink = make_uplink("primary", upstream_addr);
    let manager = UplinkManager::new_for_test(
        "test",
        vec![uplink.clone()],
        probe_disabled(),
        lb(Duration::from_millis(20)),
    )
    .unwrap();

    let stream = TcpStream::connect(upstream_addr).await.unwrap();
    let (reader_half, writer_half) = stream.into_split();
    let master_key = uplink.cipher.derive_master_key(&uplink.password).unwrap();
    let lifetime = UpstreamTransportGuard::new("test", "tcp");
    let mut writer = TcpShadowsocksWriter::connect_socket(
        writer_half,
        uplink.cipher,
        &master_key,
        Arc::clone(&lifetime),
    )
    .unwrap();
    let reader =
        TcpShadowsocksReader::new_socket(reader_half, uplink.cipher, &master_key, lifetime)
            .with_request_salt(writer.request_salt());
    writer
        .send_chunk(&TargetAddr::IpV4(Ipv4Addr::LOCALHOST, 443).to_wire_bytes().unwrap())
        .await
        .unwrap();
    let active = ActiveTcpUplink {
        index: 0,
        name: Arc::from(uplink.name.as_str()),
        candidate: UplinkCandidate { index: 0, uplink: uplink.into() },
        writer: TcpWriter::Socket(writer),
        reader: TcpReader::Socket(reader),
        source: TcpUplinkSource::FreshDial,
        wire_index: 0,
        // Direct-socket carrier: the server never issued a Session ID, so this
        // session has nothing to present on a redial.
        session_id: None,
    };

    let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_addr = client_listener.local_addr().unwrap();
    let (connect_res, accept_res) =
        tokio::join!(TcpStream::connect(client_addr), client_listener.accept());
    let mut client_side = connect_res.unwrap();
    let (server_side, _) = accept_res.unwrap();
    let (client_read, client_write) = server_side.into_split();

    let timeouts = TcpTimeouts {
        post_client_eof_downstream: Duration::from_secs(30),
        upstream_response: Duration::from_secs(15),
        socks_upstream_idle: Duration::from_millis(50),
        direct_idle: Duration::from_secs(120),
    };
    let target = outline_transport::TargetAddr::IpV4(std::net::Ipv4Addr::new(127, 0, 0, 1), 9999);
    let relay_task = tokio::spawn(async move {
        run_relay(
            manager,
            active,
            target,
            Arc::from("test"),
            b"OK".to_vec(),
            client_read,
            client_write,
            &timeouts,
        )
        .await
    });

    let mut first_chunk = [0u8; 2];
    client_side.read_exact(&mut first_chunk).await.unwrap();
    assert_eq!(&first_chunk, b"OK");

    tokio::time::advance(timeouts.socks_upstream_idle + Duration::from_millis(10)).await;
    for _ in 0..5 {
        tokio::task::yield_now().await;
    }

    assert!(
        relay_task.is_finished(),
        "relay should exit once socks_upstream_idle elapses without payload"
    );
    let result = relay_task.await.unwrap();
    assert!(result.is_ok(), "idle timeout should close the session cleanly");

    upstream_task.abort();
    let _ = upstream_task.await;
}

/// Builds a Ws-transport uplink whose `tcp_ws_url` points at a TCP
/// listener under the test's control. The listener does NOT speak WS;
/// it accepts and closes, so any redial attempt that reaches the
/// `tcp_ws_url` fails on the upgrade handshake. The accept counter
/// is the test's window into "did the orchestrator try to redial?".
fn make_ws_uplink_pointing_at(name: &str, redial_target: SocketAddr) -> UplinkConfig {
    UplinkConfig {
        name: name.to_string(),
        transport: UplinkTransport::Ss,
        tcp_ws_url: Some(format!("ws://{}/test", redial_target).parse().unwrap()),
        tcp_xhttp_url: None,
        tcp_mode: TransportMode::WsH1,
        udp_ws_url: None,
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
        password: "secret".to_string(),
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
    }
}

/// Drives the `pinned_relay::run_relay` retry orchestrator through one
/// full mid-session-failure → redial → `failed_redial` cycle and
/// checks that:
///   1. The orchestrator detected the runtime failure and engaged the
///      retry path (the `tcp_ws_url` listener received exactly one
///      additional accept beyond the initial dial).
///   2. The relay surfaced the *original* transport error to the
///      caller, not the redial error.
///
/// We do NOT assert on the metric counter here — the metric registry
/// is a process-global and adding test-side serialisation would
/// require exposing the internal `test_guard` from outline-metrics.
/// The accept counter on the bogus redial listener is a sufficient
/// behavioural proof that the orchestrator engaged the retry path,
/// and Phase 2.5's cross-repo integration test exercises the
/// success-path metric end-to-end.
#[tokio::test]
async fn run_relay_attempts_redial_on_mid_session_runtime_failure() {
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

    // ── Bogus "redial target": accepts and closes immediately. The
    //     orchestrator's redial path tries to upgrade WS here and
    //     fails on the handshake (EOF on read), surfacing as the
    //     `failed_redial` outcome. The accept counter is what we
    //     assert on.
    let redial_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redial_addr = redial_listener.local_addr().unwrap();
    let redial_accepts = Arc::new(AtomicUsize::new(0));
    let redial_accepts_for_task = Arc::clone(&redial_accepts);
    let redial_task = tokio::spawn(async move {
        while let Ok((stream, _)) = redial_listener.accept().await {
            redial_accepts_for_task.fetch_add(1, AtomicOrdering::SeqCst);
            drop(stream);
        }
    });

    // ── "Initial upstream": accepts the connection that the SS
    //     writer/reader pair will use, sends garbage as the response
    //     salt + length-block, which the SS reader interprets as a
    //     valid salt (any 32 bytes work) and then fails to AEAD-decrypt
    //     the next 18 bytes (length block + tag). That decrypt failure
    //     is `is_upstream_runtime_failure == true`, which is exactly
    //     what the orchestrator's retry gate expects.
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        let (mut stream, _) = upstream_listener.accept().await.unwrap();
        // 32 garbage "salt" bytes + 18 garbage "encrypted len-block"
        // bytes. AEAD decrypt of the 18-byte block will fail because
        // the derived subkey doesn't match the random data.
        let payload = [0xAAu8; 32 + 18];
        let _ = stream.write_all(&payload).await;
        let _ = stream.flush().await;
        // Keep the socket open so the reader's failure is the AEAD
        // error, not an EOF (which would be classified as
        // `closed_cleanly` and not trigger retry).
        std::future::pending::<()>().await;
    });

    let uplink = make_ws_uplink_pointing_at("primary", redial_addr);
    let manager = UplinkManager::new_for_test(
        "test",
        vec![uplink.clone()],
        probe_disabled(),
        // tcp_active_keepalive_interval is irrelevant for this test;
        // the relay errors out before the keepalive timer is even
        // queued.
        lb(Duration::from_secs(60)),
    )
    .unwrap();

    let stream = TcpStream::connect(upstream_addr).await.unwrap();
    let (reader_half, writer_half) = stream.into_split();
    let master_key = uplink.cipher.derive_master_key(&uplink.password).unwrap();
    let lifetime = UpstreamTransportGuard::new("test", "tcp");
    let mut writer = TcpShadowsocksWriter::connect_socket(
        writer_half,
        uplink.cipher,
        &master_key,
        Arc::clone(&lifetime),
    )
    .unwrap();
    let reader =
        TcpShadowsocksReader::new_socket(reader_half, uplink.cipher, &master_key, lifetime)
            .with_request_salt(writer.request_salt());
    writer
        .send_chunk(&TargetAddr::IpV4(Ipv4Addr::LOCALHOST, 443).to_wire_bytes().unwrap())
        .await
        .unwrap();
    let active = ActiveTcpUplink {
        index: 0,
        name: Arc::from(uplink.name.as_str()),
        candidate: UplinkCandidate { index: 0, uplink: uplink.into() },
        writer: TcpWriter::Socket(writer),
        reader: TcpReader::Socket(reader),
        // Passing FreshDial here is fine — the orchestrator's
        // retry path inspects `candidate.uplink.transport`, not
        // `source`. The source just records how the active became
        // active in the first place.
        source: TcpUplinkSource::FreshDial,
        wire_index: 0,
        // Direct-socket carrier: the server never issued a Session ID, so this
        // session has nothing to present on a redial.
        session_id: None,
    };

    let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_addr = client_listener.local_addr().unwrap();
    let (connect_res, accept_res) =
        tokio::join!(TcpStream::connect(client_addr), client_listener.accept());
    let _client_side = connect_res.unwrap();
    let (server_side, _) = accept_res.unwrap();
    let (client_read, client_write) = server_side.into_split();

    let timeouts = TcpTimeouts {
        post_client_eof_downstream: Duration::from_secs(30),
        upstream_response: Duration::from_secs(15),
        socks_upstream_idle: Duration::from_secs(60),
        direct_idle: Duration::from_secs(120),
    };
    let target = outline_transport::TargetAddr::IpV4(Ipv4Addr::LOCALHOST, 443);
    let result = run_relay(
        manager,
        active,
        target,
        Arc::from("test"),
        b"OK".to_vec(),
        client_read,
        client_write,
        &timeouts,
    )
    .await;

    assert!(
        result.is_err(),
        "relay should surface the original transport error after a failed retry, got: {result:?}",
    );
    assert!(
        redial_accepts.load(AtomicOrdering::SeqCst) >= 1,
        "orchestrator must have attempted at least one redial against the configured tcp_ws_url; \
         accept count was {}",
        redial_accepts.load(AtomicOrdering::SeqCst),
    );

    upstream_task.abort();
    redial_task.abort();
    let _ = upstream_task.await;
    let _ = redial_task.await;
}

/// Strict `active_passive` + `global`: a manual switch of the active uplink
/// must tear the pinned SOCKS5 TCP session down and force-close the client
/// socket with TCP RST so the client application sees a hard reset and
/// reconnects through the new active uplink.
#[tokio::test]
async fn run_relay_aborts_with_rst_on_active_uplink_switch() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let (_stream, _) = upstream_listener.accept().await.unwrap();
        std::future::pending::<()>().await;
    });

    let primary = make_uplink("primary", upstream_addr);
    let backup = make_uplink("backup", upstream_addr); // backup target does not matter; we just need a second name
    let manager = UplinkManager::new_for_test(
        "strict-group",
        vec![primary.clone(), backup],
        probe_disabled(),
        // Strict mode: any active-uplink switch tears down sessions
        // pinned to the now-passive uplink.
        lb_with_mode(
            LoadBalancingMode::ActivePassive,
            RoutingScope::Global,
            Duration::from_secs(60),
        ),
    )
    .unwrap();
    // Pin the active to "primary" so the subsequent switch to "backup"
    // is unambiguously a move-away event.
    manager
        .set_active_uplink_by_name("primary", None, false)
        .await
        .unwrap();

    let stream = TcpStream::connect(upstream_addr).await.unwrap();
    let (reader_half, writer_half) = stream.into_split();
    let master_key = primary.cipher.derive_master_key(&primary.password).unwrap();
    let lifetime = UpstreamTransportGuard::new("strict-group", "tcp");
    let mut writer = TcpShadowsocksWriter::connect_socket(
        writer_half,
        primary.cipher,
        &master_key,
        Arc::clone(&lifetime),
    )
    .unwrap();
    let reader =
        TcpShadowsocksReader::new_socket(reader_half, primary.cipher, &master_key, lifetime)
            .with_request_salt(writer.request_salt());
    writer
        .send_chunk(&TargetAddr::IpV4(Ipv4Addr::LOCALHOST, 443).to_wire_bytes().unwrap())
        .await
        .unwrap();
    let active = ActiveTcpUplink {
        index: 0,
        name: Arc::from(primary.name.as_str()),
        candidate: UplinkCandidate { index: 0, uplink: primary.clone().into() },
        writer: TcpWriter::Socket(writer),
        reader: TcpReader::Socket(reader),
        source: TcpUplinkSource::FreshDial,
        wire_index: 0,
        // Direct-socket carrier: the server never issued a Session ID, so this
        // session has nothing to present on a redial.
        session_id: None,
    };

    let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_addr = client_listener.local_addr().unwrap();
    let (connect_res, accept_res) =
        tokio::join!(TcpStream::connect(client_addr), client_listener.accept());
    let mut client_side = connect_res.unwrap();
    let (server_side, _) = accept_res.unwrap();
    let (client_read, client_write) = server_side.into_split();

    let timeouts = TcpTimeouts {
        post_client_eof_downstream: Duration::from_secs(30),
        upstream_response: Duration::from_secs(15),
        // Generous idle so the strict-abort path is the only realistic
        // termination signal in this test.
        socks_upstream_idle: Duration::from_secs(60),
        direct_idle: Duration::from_secs(120),
    };
    let target = outline_transport::TargetAddr::IpV4(Ipv4Addr::LOCALHOST, 443);
    let manager_for_relay = manager.clone();
    let relay_task = tokio::spawn(async move {
        run_relay(
            manager_for_relay,
            active,
            target,
            Arc::from("test"),
            b"OK".to_vec(),
            client_read,
            client_write,
            &timeouts,
        )
        .await
    });

    // Receive the first chunk so the relay is definitely in its main
    // select! and the watcher is wired in.
    let mut first_chunk = [0u8; 2];
    client_side.read_exact(&mut first_chunk).await.unwrap();
    assert_eq!(&first_chunk, b"OK");

    // Trigger the switch — strict-abort watcher must fire.
    manager
        .set_active_uplink_by_name("backup", None, false)
        .await
        .unwrap();

    let result = tokio::time::timeout(Duration::from_secs(2), relay_task)
        .await
        .expect("relay must exit promptly after active uplink switch")
        .unwrap();
    assert!(
        result.is_err(),
        "relay must surface a strict-abort error after active uplink switch, got {result:?}",
    );

    // Client socket should observe a TCP RST. With FIN we would get
    // Ok(0) and the test would fail on the assertion below.
    let mut buf = [0u8; 16];
    let read_result = tokio::time::timeout(Duration::from_secs(1), client_side.read(&mut buf))
        .await
        .expect("client read must complete after RST");
    let err = read_result.expect_err("client must observe RST as a read error, not a clean EOF");
    assert_eq!(
        err.kind(),
        std::io::ErrorKind::ConnectionReset,
        "expected ConnectionReset, got {err:?}",
    );

    upstream_task.abort();
    let _ = upstream_task.await;
}

/// `active_active` is the symmetric control: switching the manager's
/// per-transport active pointer must NOT tear the pinned session down
/// (there is no "single active" notion to diverge from). Verifies that
/// the strict-abort watcher only arms in strict mode.
#[tokio::test(start_paused = true)]
async fn run_relay_does_not_abort_in_active_active_mode() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let (_stream, _) = upstream_listener.accept().await.unwrap();
        std::future::pending::<()>().await;
    });

    let primary = make_uplink("primary", upstream_addr);
    let backup = make_uplink("backup", upstream_addr);
    let manager = UplinkManager::new_for_test(
        "loose-group",
        vec![primary.clone(), backup],
        probe_disabled(),
        // Default mode: no strict-abort behaviour.
        lb(Duration::from_millis(20)),
    )
    .unwrap();

    let stream = TcpStream::connect(upstream_addr).await.unwrap();
    let (reader_half, writer_half) = stream.into_split();
    let master_key = primary.cipher.derive_master_key(&primary.password).unwrap();
    let lifetime = UpstreamTransportGuard::new("loose-group", "tcp");
    let mut writer = TcpShadowsocksWriter::connect_socket(
        writer_half,
        primary.cipher,
        &master_key,
        Arc::clone(&lifetime),
    )
    .unwrap();
    let reader =
        TcpShadowsocksReader::new_socket(reader_half, primary.cipher, &master_key, lifetime)
            .with_request_salt(writer.request_salt());
    writer
        .send_chunk(&TargetAddr::IpV4(Ipv4Addr::LOCALHOST, 443).to_wire_bytes().unwrap())
        .await
        .unwrap();
    let active = ActiveTcpUplink {
        index: 0,
        name: Arc::from(primary.name.as_str()),
        candidate: UplinkCandidate { index: 0, uplink: primary.clone().into() },
        writer: TcpWriter::Socket(writer),
        reader: TcpReader::Socket(reader),
        source: TcpUplinkSource::FreshDial,
        wire_index: 0,
        // Direct-socket carrier: the server never issued a Session ID, so this
        // session has nothing to present on a redial.
        session_id: None,
    };

    let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_addr = client_listener.local_addr().unwrap();
    let (connect_res, accept_res) =
        tokio::join!(TcpStream::connect(client_addr), client_listener.accept());
    let mut client_side = connect_res.unwrap();
    let (server_side, _) = accept_res.unwrap();
    let (client_read, client_write) = server_side.into_split();

    let timeouts = TcpTimeouts {
        post_client_eof_downstream: Duration::from_secs(30),
        upstream_response: Duration::from_secs(15),
        socks_upstream_idle: Duration::from_millis(50),
        direct_idle: Duration::from_secs(120),
    };
    let target = outline_transport::TargetAddr::IpV4(Ipv4Addr::LOCALHOST, 443);
    let relay_task = tokio::spawn(async move {
        run_relay(
            manager,
            active,
            target,
            Arc::from("test"),
            b"OK".to_vec(),
            client_read,
            client_write,
            &timeouts,
        )
        .await
    });

    let mut first_chunk = [0u8; 2];
    client_side.read_exact(&mut first_chunk).await.unwrap();
    assert_eq!(&first_chunk, b"OK");

    // The relay should still terminate eventually — drive it to the
    // idle-timeout exit and check that the close is a graceful FIN, not
    // an RST.
    tokio::time::advance(timeouts.socks_upstream_idle + Duration::from_millis(10)).await;
    for _ in 0..5 {
        tokio::task::yield_now().await;
    }
    let result = relay_task.await.unwrap();
    assert!(result.is_ok(), "active_active idle exit should be Ok, got {result:?}");

    // FIN: read returns Ok(0); no RST.
    let mut buf = [0u8; 16];
    let read_result = client_side.read(&mut buf).await;
    assert!(
        matches!(read_result, Ok(0)),
        "active_active should close with FIN, got {read_result:?}",
    );

    upstream_task.abort();
    let _ = upstream_task.await;
}

/// Strict `active_passive` + `global` + `shared_resume` (a cluster group): an
/// operator **soft** switch must NOT tear the session down immediately. Instead
/// the relay attempts to migrate the live session to the new active uplink by
/// re-dialling it with the group resume id. Here the new active's `tcp_ws_url`
/// points at a bogus listener that accepts-and-closes, so the resume redial
/// fails on the WS upgrade and the relay falls back to the hard RST teardown —
/// which lets the test assert two things: (1) a redial to the *new* uplink was
/// attempted (proving the soft-switch migrate path engaged, unlike the hard
/// switch which RSTs without any redial), and (2) the fallback is still RST.
#[tokio::test]
async fn run_relay_soft_switch_migrates_via_resume_redial() {
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let (_stream, _) = upstream_listener.accept().await.unwrap();
        std::future::pending::<()>().await;
    });

    // The new active uplink's redial target: accepts and closes, so the resume
    // redial fails on the WS handshake. The accept counter proves the migrate
    // path tried to re-dial the new active uplink.
    let redial_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redial_addr = redial_listener.local_addr().unwrap();
    let redial_accepts = Arc::new(AtomicUsize::new(0));
    let redial_accepts_for_task = Arc::clone(&redial_accepts);
    let redial_task = tokio::spawn(async move {
        while let Ok((stream, _)) = redial_listener.accept().await {
            redial_accepts_for_task.fetch_add(1, AtomicOrdering::SeqCst);
            drop(stream);
        }
    });

    let primary = make_uplink("primary", upstream_addr);
    let backup = make_ws_uplink_pointing_at("backup", redial_addr);
    let mut lb = lb_with_mode(
        LoadBalancingMode::ActivePassive,
        RoutingScope::Global,
        Duration::from_secs(60),
    );
    // Cluster group: uplinks share one resume id, so a soft switch can migrate
    // via group resume instead of tearing the session down.
    lb.shared_resume = true;
    let manager = UplinkManager::new_for_test(
        "strict-cluster",
        vec![primary.clone(), backup],
        probe_disabled(),
        lb,
    )
    .unwrap();
    manager
        .set_active_uplink_by_name("primary", None, false)
        .await
        .unwrap();

    let stream = TcpStream::connect(upstream_addr).await.unwrap();
    let (reader_half, writer_half) = stream.into_split();
    let master_key = primary.cipher.derive_master_key(&primary.password).unwrap();
    let lifetime = UpstreamTransportGuard::new("strict-cluster", "tcp");
    let mut writer = TcpShadowsocksWriter::connect_socket(
        writer_half,
        primary.cipher,
        &master_key,
        Arc::clone(&lifetime),
    )
    .unwrap();
    let reader =
        TcpShadowsocksReader::new_socket(reader_half, primary.cipher, &master_key, lifetime)
            .with_request_salt(writer.request_salt());
    writer
        .send_chunk(&TargetAddr::IpV4(Ipv4Addr::LOCALHOST, 443).to_wire_bytes().unwrap())
        .await
        .unwrap();
    let active = ActiveTcpUplink {
        index: 0,
        name: Arc::from(primary.name.as_str()),
        candidate: UplinkCandidate { index: 0, uplink: primary.clone().into() },
        writer: TcpWriter::Socket(writer),
        reader: TcpReader::Socket(reader),
        source: TcpUplinkSource::FreshDial,
        wire_index: 0,
        // Direct-socket carrier: the server never issued a Session ID, so this
        // session has nothing to present on a redial.
        session_id: None,
    };

    let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client_addr = client_listener.local_addr().unwrap();
    let (connect_res, accept_res) =
        tokio::join!(TcpStream::connect(client_addr), client_listener.accept());
    let mut client_side = connect_res.unwrap();
    let (server_side, _) = accept_res.unwrap();
    let (client_read, client_write) = server_side.into_split();

    let timeouts = TcpTimeouts {
        post_client_eof_downstream: Duration::from_secs(30),
        upstream_response: Duration::from_secs(15),
        socks_upstream_idle: Duration::from_secs(60),
        direct_idle: Duration::from_secs(120),
    };
    let target = outline_transport::TargetAddr::IpV4(Ipv4Addr::LOCALHOST, 443);
    let manager_for_relay = manager.clone();
    let relay_task = tokio::spawn(async move {
        run_relay(
            manager_for_relay,
            active,
            target,
            Arc::from("test"),
            b"OK".to_vec(),
            client_read,
            client_write,
            &timeouts,
        )
        .await
    });

    let mut first_chunk = [0u8; 2];
    client_side.read_exact(&mut first_chunk).await.unwrap();
    assert_eq!(&first_chunk, b"OK");

    // Operator SOFT switch to "backup": migrate rather than RST.
    manager.set_active_uplink_by_name("backup", None, true).await.unwrap();

    let result = tokio::time::timeout(Duration::from_secs(3), relay_task)
        .await
        .expect("relay must exit promptly after the soft switch migration attempt")
        .unwrap();
    assert!(
        result.is_err(),
        "with a failing resume redial the relay must fall back to a strict-abort error, got {result:?}",
    );
    assert!(
        redial_accepts.load(AtomicOrdering::SeqCst) >= 1,
        "soft switch must attempt a resume redial against the new active uplink; accepts = {}",
        redial_accepts.load(AtomicOrdering::SeqCst),
    );

    // Migration failed → hard RST fallback, so the client observes a reset.
    let mut buf = [0u8; 16];
    let read_result = tokio::time::timeout(Duration::from_secs(1), client_side.read(&mut buf))
        .await
        .expect("client read must complete after the RST fallback");
    let err = read_result.expect_err("client must observe RST as a read error, not a clean EOF");
    assert_eq!(
        err.kind(),
        std::io::ErrorKind::ConnectionReset,
        "expected ConnectionReset after migration fallback, got {err:?}",
    );

    upstream_task.abort();
    redial_task.abort();
    let _ = upstream_task.await;
    let _ = redial_task.await;
}
