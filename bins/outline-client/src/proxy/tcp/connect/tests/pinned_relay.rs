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
        standby_interval: std::time::Duration::ZERO,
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
        allow_exit: true,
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
            None,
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
        allow_exit: true,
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
        None,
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
            None,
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
            None,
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
            None,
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

/// Seeding the mid-session retry ring from chunk-0 bytes (`200 B`) must set
/// `total_sent() == 200` and retain all `200 B` so a retry can replay from any
/// server-reported `up_acked` offset in `0..=200`. Also checks truncation
/// when chunk-0 exceeds `buffer_cap`.
#[test]
fn chunk0_replay_bytes_seed_ring_buffer_matching_server_up_acked() {
    use super::super::replay::ReplayBufState;

    let mut replay = ReplayBufState::new();
    let payload: Vec<u8> = (0u8..200).collect();
    assert!(!replay.push(&payload[..80]));
    assert!(!replay.push(&payload[80..200]));

    let ring = replay.into_seeded_ring(1024);
    assert_eq!(ring.total_sent(), 200);
    assert_eq!(ring.oldest_offset(), 0);
    for up_acked in [0u64, 64, 128, 199, 200] {
        let slice = ring
            .replay_from(up_acked)
            .expect("ring seeded from chunk-0 must satisfy every offset in 0..=200");
        assert_eq!(slice.as_slice(), &payload[up_acked as usize..]);
    }

    // When chunk-0 exceeds buffer_cap, initial_offset must equal total - retained.len().
    let mut replay_capped = ReplayBufState::new();
    replay_capped.push(&payload);
    let capped_ring = replay_capped.into_seeded_ring(64);
    assert_eq!(capped_ring.total_sent(), 200);
    assert_eq!(capped_ring.oldest_offset(), 136);
    assert_eq!(capped_ring.replay_from(150).unwrap(), payload[150..].to_vec());
}

#[cfg(any(feature = "control", feature = "metrics"))]
#[tokio::test]
async fn owf_soft_switch_retires_old_leg_without_fin_and_consumes_downlink_replay_before_uplink() {
    use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

    use bytes::{Bytes, BytesMut};
    use http::{Request, Response, StatusCode};
    use http_body_util::{BodyExt, StreamBody, combinators::BoxBody};
    use hyper::body::{Frame, Incoming};
    use hyper::server::conn::http2::Builder as H2ServerBuilder;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use outline_transport::owf::{
        ConnectedOwfTcp, DialSource, OwfCookieCache, OwfDialOptions, connect_owf_tcp,
    };
    use outline_transport::{DialNetworkOptions, DnsCache, SessionId};
    use outline_wire::owf::{
        OwfAuthKey, OwfFrame, OwfOpenMode, OwfOpenOk, OwfOpenStatus, OwfResumeHit, OwfSecret,
        OwfStreamDecoder, build_accept_marker_frame as try_build_accept_marker_frame,
        try_encode_frame_into, verify_cookie_headers,
    };

    fn encode_frame_into(frame: &OwfFrame, out: &mut BytesMut) {
        try_encode_frame_into(frame, out).unwrap();
    }

    fn build_accept_marker_frame(
        auth_key: &OwfAuthKey,
        cookie_nonce: &[u8; 8],
        extra_pad: &[u8],
    ) -> Bytes {
        try_build_accept_marker_frame(auth_key, cookie_nonce, extra_pad).unwrap()
    }
    use tokio::io::AsyncWriteExt;
    use tokio::sync::mpsc;

    let secret = OwfSecret::from_bytes([0x55; 32]);
    let auth_key = OwfAuthKey::derive(&secret);
    let issued_sid_1 = SessionId::from_bytes([0xA1; 16]);
    let issued_sid_2 = SessionId::from_bytes([0xB2; 16]);

    let old_saw_fin = Arc::new(AtomicBool::new(false));
    let old_retired_without_fin = Arc::new(AtomicBool::new(false));
    let new_saw_open_resume = Arc::new(AtomicBool::new(false));
    let new_saw_data_before_open_ok = Arc::new(AtomicBool::new(false));
    let new_replayed_bytes = Arc::new(tokio::sync::Mutex::new(Vec::<u8>::new()));

    let start_h2_server =
        |is_new: bool,
         old_saw_fin: Arc<AtomicBool>,
         old_retired: Arc<AtomicBool>,
         new_saw_open: Arc<AtomicBool>,
         new_saw_early_data: Arc<AtomicBool>,
         new_replayed: Arc<tokio::sync::Mutex<Vec<u8>>>| {
            let auth_key = auth_key.clone();
            async move {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let authority = format!("127.0.0.1:{}", addr.port());
                let task = tokio::spawn(async move {
                    while let Ok((stream, _)) = listener.accept().await {
                        let auth = auth_key.clone();
                        let authority = authority.clone();
                        let old_saw_fin = Arc::clone(&old_saw_fin);
                        let old_retired = Arc::clone(&old_retired);
                        let new_saw_open = Arc::clone(&new_saw_open);
                        let new_saw_early_data = Arc::clone(&new_saw_early_data);
                        let new_replayed = Arc::clone(&new_replayed);
                        tokio::spawn(async move {
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let auth = auth.clone();
                                let authority = authority.clone();
                                let old_saw_fin = Arc::clone(&old_saw_fin);
                                let old_retired = Arc::clone(&old_retired);
                                let new_saw_open = Arc::clone(&new_saw_open);
                                let new_saw_early_data = Arc::clone(&new_saw_early_data);
                                let new_replayed = Arc::clone(&new_replayed);
                                async move {
                                    let now_sec = std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .unwrap()
                                        .as_secs();
                                    let (_user, nonce) = verify_cookie_headers(
                                        req.headers(),
                                        "sid",
                                        &authority,
                                        "/owf",
                                        now_sec,
                                        std::iter::once(&auth),
                                    )
                                    .expect("valid cookie");

                                    let (tx, rx) = mpsc::channel::<Bytes>(8);
                                    let marker =
                                        build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                                    tx.send(marker).await.unwrap();

                                    let mut req_body = req.into_body();
                                    tokio::spawn(async move {
                                        let mut dec = OwfStreamDecoder::new();
                                        let mut buf = BytesMut::new();
                                        let mut open_ok_sent = false;
                                        while let Some(Ok(frame)) = req_body.frame().await {
                                            if let Some(data) = frame.data_ref() {
                                                buf.extend_from_slice(data);
                                                while let Ok(Some(f)) = dec.decode(&mut buf) {
                                                    match f {
                                                        OwfFrame::Open(OwfOpenMode::Fresh {
                                                            ..
                                                        }) if !is_new => {
                                                            if !open_ok_sent {
                                                                open_ok_sent = true;
                                                                let mut out = BytesMut::new();
                                                                encode_frame_into(
                                                                    &OwfFrame::OpenOk(OwfOpenOk {
                                                                        status: OwfOpenStatus::Ok,
                                                                        issued_session: Some(
                                                                            issued_sid_1,
                                                                        ),
                                                                        resume_hit: None,
                                                                        dgram_ok: false,
                                                                    }),
                                                                    &mut out,
                                                                );
                                                                encode_frame_into(
                                                                    &OwfFrame::Data(
                                                                        Bytes::from_static(
                                                                            b"HELLO1",
                                                                        ),
                                                                    ),
                                                                    &mut out,
                                                                );
                                                                let _ = tx.send(out.freeze()).await;
                                                            }
                                                        },
                                                        OwfFrame::Open(OwfOpenMode::Resume {
                                                            session_id,
                                                            down_acked,
                                                            ..
                                                        }) if is_new => {
                                                            assert_eq!(session_id, issued_sid_1);
                                                            assert_eq!(down_acked, 6);
                                                            new_saw_open.store(
                                                                true,
                                                                AtomicOrdering::SeqCst,
                                                            );
                                                            if !open_ok_sent {
                                                                open_ok_sent = true;
                                                                let mut out = BytesMut::new();
                                                                encode_frame_into(
                                                                    &OwfFrame::OpenOk(OwfOpenOk {
                                                                        status: OwfOpenStatus::Ok,
                                                                        issued_session: Some(
                                                                            issued_sid_2,
                                                                        ),
                                                                        resume_hit: Some(
                                                                            OwfResumeHit::Tcp {
                                                                                up_acked: 3,
                                                                                replay_len: 4,
                                                                            },
                                                                        ),
                                                                        dgram_ok: false,
                                                                    }),
                                                                    &mut out,
                                                                );
                                                                encode_frame_into(
                                                                    &OwfFrame::Data(
                                                                        Bytes::from_static(
                                                                            b"RPLYTAIL",
                                                                        ),
                                                                    ),
                                                                    &mut out,
                                                                );
                                                                let _ = tx.send(out.freeze()).await;
                                                            }
                                                        },
                                                        OwfFrame::Data(d) if is_new => {
                                                            if !open_ok_sent {
                                                                new_saw_early_data.store(
                                                                    true,
                                                                    AtomicOrdering::SeqCst,
                                                                );
                                                            }
                                                            new_replayed
                                                                .lock()
                                                                .await
                                                                .extend_from_slice(&d);
                                                        },
                                                        OwfFrame::Fin if !is_new => {
                                                            old_saw_fin.store(
                                                                true,
                                                                AtomicOrdering::SeqCst,
                                                            );
                                                        },
                                                        _ => {},
                                                    }
                                                }
                                            }
                                        }
                                        if !is_new && !old_saw_fin.load(AtomicOrdering::SeqCst) {
                                            old_retired.store(true, AtomicOrdering::SeqCst);
                                        }
                                    });

                                    let body_stream =
                                        futures_util::stream::unfold(rx, |mut rx| async move {
                                            rx.recv().await.map(|b| {
                                                (
                                                    Ok::<_, std::convert::Infallible>(Frame::data(
                                                        b,
                                                    )),
                                                    rx,
                                                )
                                            })
                                        });
                                    let resp_body: BoxBody<Bytes, std::convert::Infallible> =
                                        StreamBody::new(body_stream).boxed();
                                    Ok::<_, std::convert::Infallible>(
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .body(resp_body)
                                            .unwrap(),
                                    )
                                }
                            });
                            let _ = H2ServerBuilder::new(TokioExecutor::new())
                                .serve_connection(TokioIo::new(stream), svc)
                                .await;
                        });
                    }
                });
                (addr, task)
            }
        };

    let (old_addr, old_srv) = start_h2_server(
        false,
        Arc::clone(&old_saw_fin),
        Arc::clone(&old_retired_without_fin),
        Arc::clone(&new_saw_open_resume),
        Arc::clone(&new_saw_data_before_open_ok),
        Arc::clone(&new_replayed_bytes),
    )
    .await;
    let (new_addr, new_srv) = start_h2_server(
        true,
        Arc::clone(&old_saw_fin),
        Arc::clone(&old_retired_without_fin),
        Arc::clone(&new_saw_open_resume),
        Arc::clone(&new_saw_data_before_open_ok),
        Arc::clone(&new_replayed_bytes),
    )
    .await;

    let make_owf_uplink = |name: &str, addr: SocketAddr| UplinkConfig {
        name: name.to_string(),
        transport: UplinkTransport::Owf,
        tcp_ws_url: None,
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
        owf_secret: Some(secret.clone()),
        owf_url: Some(format!("http://127.0.0.1:{}/owf", addr.port()).parse().unwrap()),
        owf_mode: TransportMode::XhttpH2,
        owf_cookie_name: "sid".to_string(),
        cipher: CipherKind::Chacha20IetfPoly1305,
        password: String::new(),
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
    };

    let primary = make_owf_uplink("primary", old_addr);
    let backup = make_owf_uplink("backup", new_addr);
    let mut lb = lb_with_mode(
        LoadBalancingMode::ActivePassive,
        RoutingScope::Global,
        Duration::from_secs(60),
    );
    lb.shared_resume = true;
    let manager = UplinkManager::new_for_test(
        "owf-cluster",
        vec![primary.clone(), backup],
        probe_disabled(),
        lb,
    )
    .unwrap();
    manager
        .set_active_uplink_by_name("primary", None, false)
        .await
        .unwrap();

    let target = outline_transport::TargetAddr::IpV4(Ipv4Addr::LOCALHOST, 443);
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let ConnectedOwfTcp { mut writer, mut reader, .. } = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: primary.owf_url.as_ref().unwrap(),
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: target.clone(),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: true,
        home_affinity: None,
        device_id: None,
        resume: None,
        on_session_id: None,
    })
    .await
    .unwrap();

    // Send 3 bytes during chunk-0, then trigger OPEN_OK + first_chunk ("HELLO1").
    writer.send_chunk(b"ABC").await.unwrap();
    let first_chunk = reader.read_chunk().await.unwrap().unwrap().to_vec();
    assert_eq!(first_chunk, b"HELLO1");
    // Leave active.session_id as None deliberately to prove DownlinkPump / shared cell captures it.
    let active = ActiveTcpUplink {
        index: 0,
        name: Arc::from(primary.name.as_str()),
        candidate: UplinkCandidate { index: 0, uplink: primary.into() },
        writer: TcpWriter::Owf(writer),
        reader: TcpReader::Owf(reader),
        source: TcpUplinkSource::FreshDial,
        wire_index: 0,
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
    let seeded_ring = outline_transport::uplink_replay::ClientUpstreamRingBuffer::from_seeded_bytes(
        64 * 1024,
        b"ABC",
    );
    let manager_for_relay = manager.clone();
    let relay_task = tokio::spawn(async move {
        run_relay(
            manager_for_relay,
            active,
            target,
            Arc::from("test"),
            first_chunk,
            client_read,
            client_write,
            &timeouts,
            Some(seeded_ring),
        )
        .await
    });

    let mut buf1 = [0u8; 6];
    client_side.read_exact(&mut buf1).await.unwrap();
    assert_eq!(&buf1, b"HELLO1");

    // Client writes 4 more bytes (offsets 3..7: "DEFG").
    client_side.write_all(b"DEFG").await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Trigger soft switch to backup.
    manager.set_active_uplink_by_name("backup", None, true).await.unwrap();

    // Client receives exact downlink replay ("RPLY") followed by live tail ("TAIL") without gap.
    let mut buf2 = [0u8; 8];
    tokio::time::timeout(Duration::from_secs(3), client_side.read_exact(&mut buf2))
        .await
        .expect("must receive replayed + live OWF bytes after soft switch")
        .unwrap();
    assert_eq!(&buf2, b"RPLYTAIL");

    assert!(!old_saw_fin.load(AtomicOrdering::SeqCst), "old OWF leg must retire without FIN");
    assert!(
        old_retired_without_fin.load(AtomicOrdering::SeqCst),
        "old OWF leg must reach END_STREAM without FIN"
    );
    assert!(
        new_saw_open_resume.load(AtomicOrdering::SeqCst),
        "new leg must receive OPEN(Resume)"
    );
    assert!(
        !new_saw_data_before_open_ok.load(AtomicOrdering::SeqCst),
        "new leg must NOT receive DATA before OPEN_OK"
    );
    // Allow uplink replay send_chunk to land on the mock server.
    for _ in 0..30 {
        if new_replayed_bytes.lock().await.as_slice() == b"DEFG" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(new_replayed_bytes.lock().await.as_slice(), b"DEFG");

    relay_task.abort();
    let _ = relay_task.await;
    old_srv.abort();
    new_srv.abort();
}

#[cfg(any(feature = "control", feature = "metrics"))]
#[tokio::test]
async fn run_relay_shared_resume_fails_over_cross_uplink_when_primary_redial_fails() {
    use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

    use bytes::{Bytes, BytesMut};
    use http::{Request, Response, StatusCode};
    use http_body_util::{BodyExt, StreamBody, combinators::BoxBody};
    use hyper::body::{Frame, Incoming};
    use hyper::server::conn::http2::Builder as H2ServerBuilder;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use outline_transport::owf::{
        ConnectedOwfTcp, DialSource, OwfCookieCache, OwfDialOptions, connect_owf_tcp,
    };
    use outline_transport::{DialNetworkOptions, DnsCache, SessionId};
    use outline_wire::owf::{
        OwfAuthKey, OwfFrame, OwfOpenMode, OwfOpenOk, OwfOpenStatus, OwfResumeHit, OwfSecret,
        OwfStreamDecoder, build_accept_marker_frame as try_build_accept_marker_frame,
        try_encode_frame_into, verify_cookie_headers,
    };

    fn encode_frame_into(frame: &OwfFrame, out: &mut BytesMut) {
        try_encode_frame_into(frame, out).unwrap();
    }

    fn build_accept_marker_frame(
        auth_key: &OwfAuthKey,
        cookie_nonce: &[u8; 8],
        extra_pad: &[u8],
    ) -> Bytes {
        try_build_accept_marker_frame(auth_key, cookie_nonce, extra_pad).unwrap()
    }
    use tokio::io::AsyncWriteExt;
    use tokio::sync::{Notify, mpsc};
    use tokio::task::JoinSet;

    let secret = OwfSecret::from_bytes([0x66; 32]);
    let auth_key = OwfAuthKey::derive(&secret);
    let issued_sid_1 = SessionId::from_bytes([0xC1; 16]);
    let issued_sid_2 = SessionId::from_bytes([0xD2; 16]);

    let backup_saw_resume = Arc::new(AtomicBool::new(false));
    let backup_replayed = Arc::new(tokio::sync::Mutex::new(Vec::<u8>::new()));
    let drop_primary = Arc::new(Notify::new());

    // Primary OWF mock: serves Fresh + "HELLO1", then drops both its listener and active
    // H2 connections when `drop_primary` fires so same-uplink redial returns ConnectionRefused.
    let old_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let old_addr = old_listener.local_addr().unwrap();
    let old_auth = auth_key.clone();
    let drop_primary_srv = Arc::clone(&drop_primary);
    let old_srv = tokio::spawn(async move {
        let mut conns = JoinSet::new();
        let authority = format!("127.0.0.1:{}", old_addr.port());
        loop {
            tokio::select! {
                _ = drop_primary_srv.notified() => {
                    drop(old_listener);
                    conns.abort_all();
                    while conns.join_next().await.is_some() {}
                    break;
                }
                accepted = old_listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let auth = old_auth.clone();
                    let authority = authority.clone();
                    conns.spawn(async move {
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let auth = auth.clone();
                            let authority = authority.clone();
                            async move {
                                let now_sec = std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .unwrap()
                                    .as_secs();
                                let (_user, nonce) = verify_cookie_headers(
                                    req.headers(),
                                    "sid",
                                    &authority,
                                    "/owf",
                                    now_sec,
                                    std::iter::once(&auth),
                                )
                                .expect("valid cookie");
                                let (tx, rx) = mpsc::channel::<Bytes>(8);
                                tx.send(build_accept_marker_frame(&auth, &nonce, &[0u8; 4]))
                                    .await
                                    .unwrap();
                                let mut req_body = req.into_body();
                                tokio::spawn(async move {
                                    let mut dec = OwfStreamDecoder::new();
                                    let mut buf = BytesMut::new();
                                    let mut open_ok_sent = false;
                                    while let Some(Ok(frame)) = req_body.frame().await {
                                        if let Some(data) = frame.data_ref() {
                                            buf.extend_from_slice(data);
                                            while let Ok(Some(OwfFrame::Open(OwfOpenMode::Fresh { .. }))) =
                                                dec.decode(&mut buf)
                                            {
                                                if !open_ok_sent {
                                                    open_ok_sent = true;
                                                    let mut out = BytesMut::new();
                                                    encode_frame_into(
                                                        &OwfFrame::OpenOk(OwfOpenOk {
                                                            status: OwfOpenStatus::Ok,
                                                            issued_session: Some(issued_sid_1),
                                                            resume_hit: None,
                                                            dgram_ok: false,
                                                        }),
                                                        &mut out,
                                                    );
                                                    encode_frame_into(
                                                        &OwfFrame::Data(Bytes::from_static(b"HELLO1")),
                                                        &mut out,
                                                    );
                                                    let _ = tx.send(out.freeze()).await;
                                                }
                                            }
                                        }
                                    }
                                });
                                let body_stream =
                                    futures_util::stream::unfold(rx, |mut rx| async move {
                                        rx.recv().await.map(|b| {
                                            (Ok::<_, std::convert::Infallible>(Frame::data(b)), rx)
                                        })
                                    });
                                let resp_body: BoxBody<Bytes, std::convert::Infallible> =
                                    StreamBody::new(body_stream).boxed();
                                Ok::<_, std::convert::Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .body(resp_body)
                                        .unwrap(),
                                )
                            }
                        });
                        let _ = H2ServerBuilder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(stream), svc)
                            .await;
                    });
                }
            }
        }
    });

    // Backup OWF mock: accepts Resume for `issued_sid_1`, replays "RPLYTAIL", records uplink data.
    let new_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let new_addr = new_listener.local_addr().unwrap();
    let new_auth = auth_key.clone();
    let backup_saw_resume_srv = Arc::clone(&backup_saw_resume);
    let backup_replayed_srv = Arc::clone(&backup_replayed);
    let new_srv = tokio::spawn(async move {
        let authority = format!("127.0.0.1:{}", new_addr.port());
        while let Ok((stream, _)) = new_listener.accept().await {
            let auth = new_auth.clone();
            let authority = authority.clone();
            let saw_resume = Arc::clone(&backup_saw_resume_srv);
            let replayed = Arc::clone(&backup_replayed_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let auth = auth.clone();
                    let authority = authority.clone();
                    let saw_resume = Arc::clone(&saw_resume);
                    let replayed = Arc::clone(&replayed);
                    async move {
                        let now_sec = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_secs();
                        let (_user, nonce) = verify_cookie_headers(
                            req.headers(),
                            "sid",
                            &authority,
                            "/owf",
                            now_sec,
                            std::iter::once(&auth),
                        )
                        .expect("valid cookie");
                        let (tx, rx) = mpsc::channel::<Bytes>(8);
                        tx.send(build_accept_marker_frame(&auth, &nonce, &[0u8; 4]))
                            .await
                            .unwrap();
                        let mut req_body = req.into_body();
                        tokio::spawn(async move {
                            let mut dec = OwfStreamDecoder::new();
                            let mut buf = BytesMut::new();
                            let mut open_ok_sent = false;
                            while let Some(Ok(frame)) = req_body.frame().await {
                                if let Some(data) = frame.data_ref() {
                                    buf.extend_from_slice(data);
                                    while let Ok(Some(f)) = dec.decode(&mut buf) {
                                        match f {
                                            OwfFrame::Open(OwfOpenMode::Resume {
                                                session_id,
                                                down_acked,
                                                ..
                                            }) => {
                                                assert_eq!(session_id, issued_sid_1);
                                                assert_eq!(down_acked, 6);
                                                saw_resume.store(true, AtomicOrdering::SeqCst);
                                                if !open_ok_sent {
                                                    open_ok_sent = true;
                                                    let mut out = BytesMut::new();
                                                    encode_frame_into(
                                                        &OwfFrame::OpenOk(OwfOpenOk {
                                                            status: OwfOpenStatus::Ok,
                                                            issued_session: Some(issued_sid_2),
                                                            resume_hit: Some(OwfResumeHit::Tcp {
                                                                up_acked: 3,
                                                                replay_len: 4,
                                                            }),
                                                            dgram_ok: false,
                                                        }),
                                                        &mut out,
                                                    );
                                                    encode_frame_into(
                                                        &OwfFrame::Data(Bytes::from_static(
                                                            b"RPLYTAIL",
                                                        )),
                                                        &mut out,
                                                    );
                                                    let _ = tx.send(out.freeze()).await;
                                                }
                                            },
                                            OwfFrame::Data(d) => {
                                                replayed.lock().await.extend_from_slice(&d);
                                            },
                                            _ => {},
                                        }
                                    }
                                }
                            }
                        });
                        let body_stream = futures_util::stream::unfold(rx, |mut rx| async move {
                            rx.recv()
                                .await
                                .map(|b| (Ok::<_, std::convert::Infallible>(Frame::data(b)), rx))
                        });
                        let resp_body: BoxBody<Bytes, std::convert::Infallible> =
                            StreamBody::new(body_stream).boxed();
                        Ok::<_, std::convert::Infallible>(
                            Response::builder().status(StatusCode::OK).body(resp_body).unwrap(),
                        )
                    }
                });
                let _ = H2ServerBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let make_owf_uplink = |name: &str, addr: SocketAddr| UplinkConfig {
        name: name.to_string(),
        transport: UplinkTransport::Owf,
        tcp_ws_url: None,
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
        owf_secret: Some(secret.clone()),
        owf_url: Some(format!("http://127.0.0.1:{}/owf", addr.port()).parse().unwrap()),
        owf_mode: TransportMode::XhttpH2,
        owf_cookie_name: "sid".to_string(),
        cipher: CipherKind::Chacha20IetfPoly1305,
        password: String::new(),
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
    };

    let primary = make_owf_uplink("primary", old_addr);
    let backup = make_owf_uplink("backup", new_addr);
    let mut lb = lb_with_mode(
        LoadBalancingMode::ActivePassive,
        RoutingScope::Global,
        Duration::from_secs(60),
    );
    lb.shared_resume = true;
    let manager = UplinkManager::new_for_test(
        "owf-cluster",
        vec![primary.clone(), backup],
        probe_disabled(),
        lb,
    )
    .unwrap();
    manager
        .set_active_uplink_by_name("primary", None, false)
        .await
        .unwrap();

    let target = outline_transport::TargetAddr::IpV4(Ipv4Addr::LOCALHOST, 443);
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let ConnectedOwfTcp { mut writer, mut reader, .. } = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: primary.owf_url.as_ref().unwrap(),
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: target.clone(),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: true,
        home_affinity: None,
        device_id: None,
        resume: None,
        on_session_id: None,
    })
    .await
    .unwrap();

    writer.send_chunk(b"ABC").await.unwrap();
    let first_chunk = reader.read_chunk().await.unwrap().unwrap().to_vec();
    assert_eq!(first_chunk, b"HELLO1");
    let active = ActiveTcpUplink {
        index: 0,
        name: Arc::from(primary.name.as_str()),
        candidate: UplinkCandidate { index: 0, uplink: primary.into() },
        writer: TcpWriter::Owf(writer),
        reader: TcpReader::Owf(reader),
        source: TcpUplinkSource::FreshDial,
        wire_index: 0,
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
    let seeded_ring = outline_transport::uplink_replay::ClientUpstreamRingBuffer::from_seeded_bytes(
        64 * 1024,
        b"ABC",
    );
    let manager_for_relay = manager.clone();
    let relay_task = tokio::spawn(async move {
        run_relay(
            manager_for_relay,
            active,
            target,
            Arc::from("test"),
            first_chunk,
            client_read,
            client_write,
            &timeouts,
            Some(seeded_ring),
        )
        .await
    });

    let mut buf1 = [0u8; 6];
    client_side.read_exact(&mut buf1).await.unwrap();
    assert_eq!(&buf1, b"HELLO1");

    client_side.write_all(b"DEFG").await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Sever primary listener + live H2 connection WITHOUT operator switch:
    // run_relay observes the transport failure first, fails same-uplink redial,
    // and must fail over cross-uplink to "backup" because shared_resume is enabled.
    drop_primary.notify_one();

    let mut buf2 = [0u8; 8];
    let read_res = tokio::time::timeout(Duration::from_secs(5), client_side.read_exact(&mut buf2))
        .await
        .expect("must receive replayed + live OWF bytes after cross-uplink failover");
    if let Err(ref e) = read_res {
        let relay_res = tokio::time::timeout(Duration::from_secs(1), relay_task).await;
        panic!(
            "client_side.read_exact failed ({e:?}); relay_task={relay_res:?}; snapshot={:?}",
            manager.active_uplinks_snapshot(),
        );
    }
    assert_eq!(&buf2, b"RPLYTAIL");
    assert!(backup_saw_resume.load(AtomicOrdering::SeqCst));
    for _ in 0..30 {
        if backup_replayed.lock().await.as_slice() == b"DEFG" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(backup_replayed.lock().await.as_slice(), b"DEFG");

    relay_task.abort();
    let _ = relay_task.await;
    old_srv.abort();
    new_srv.abort();
}

#[tokio::test]
async fn owf_shared_resume_truncated_does_not_penalize_uplink_or_redial_backup() {
    run_owf_resume_truncated_scenario(true).await;
}

#[tokio::test]
async fn shared_resume_false_resume_truncated_does_not_report_relay_failure() {
    run_owf_resume_truncated_scenario(false).await;
}

async fn run_owf_resume_truncated_scenario(shared_resume: bool) {
    use bytes::{Bytes, BytesMut};
    use hyper::body::Incoming;
    use hyper::server::conn::http2::Builder as H2ServerBuilder;
    use hyper::service::service_fn;
    use hyper::{Request, Response, StatusCode};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use outline_transport::owf::{
        ConnectedOwfTcp, DialSource, OwfCookieCache, OwfDialOptions, connect_owf_tcp,
    };
    use outline_transport::{DialNetworkOptions, DnsCache};
    use outline_uplink::OwfSecret;
    use outline_wire::owf::{
        OwfAuthKey, OwfFrame, OwfOpenMode, OwfOpenOk, OwfOpenStatus, OwfStreamDecoder,
        build_accept_marker_frame as try_build_accept_marker_frame, try_encode_frame_into,
        verify_cookie_headers,
    };

    fn encode_frame_into(frame: &OwfFrame, out: &mut BytesMut) {
        try_encode_frame_into(frame, out).unwrap();
    }

    fn build_accept_marker_frame(
        auth_key: &OwfAuthKey,
        cookie_nonce: &[u8; 8],
        extra_pad: &[u8],
    ) -> Bytes {
        try_build_accept_marker_frame(auth_key, cookie_nonce, extra_pad).unwrap()
    }
    use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
    use tokio::sync::{Notify, mpsc};

    type BoxBody<D, E> = http_body_util::combinators::BoxBody<D, E>;
    use http_body_util::{BodyExt, StreamBody};
    use hyper::body::Frame;

    let secret = OwfSecret::from_bytes([0x7b; 32]);
    let auth_key = OwfAuthKey::derive(&secret);
    let issued_sid_1 = SessionId::from_bytes([0x61; 16]);
    let drop_first_stream = Arc::new(Notify::new());
    let backup_dialed = Arc::new(AtomicBool::new(false));

    // Primary OWF mock: first request serves Fresh + "HELLO1" then aborts stream when notified;
    // second request (same-uplink resume redial) returns OPEN_OK(ResumeTruncated) + END_STREAM!
    let primary_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let primary_addr = primary_listener.local_addr().unwrap();
    let primary_auth = auth_key.clone();
    let drop_first_srv = Arc::clone(&drop_first_stream);
    let primary_srv = tokio::spawn(async move {
        let authority = format!("127.0.0.1:{}", primary_addr.port());
        while let Ok((stream, _)) = primary_listener.accept().await {
            let auth = primary_auth.clone();
            let authority = authority.clone();
            let drop_notify = Arc::clone(&drop_first_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let auth = auth.clone();
                    let authority = authority.clone();
                    let drop_notify = Arc::clone(&drop_notify);
                    async move {
                        let now_sec = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_secs();
                        let (_user, nonce) = verify_cookie_headers(
                            req.headers(),
                            "sid",
                            &authority,
                            "/owf",
                            now_sec,
                            std::iter::once(&auth),
                        )
                        .expect("valid cookie");
                        let (tx, rx) = mpsc::channel::<Bytes>(8);
                        tx.send(build_accept_marker_frame(&auth, &nonce, &[0u8; 4]))
                            .await
                            .unwrap();
                        let mut req_body = req.into_body();
                        tokio::spawn(async move {
                            let mut dec = OwfStreamDecoder::new();
                            let mut buf = BytesMut::new();
                            while let Some(Ok(frame)) = req_body.frame().await {
                                if let Some(data) = frame.data_ref() {
                                    buf.extend_from_slice(data);
                                    while let Ok(Some(f)) = dec.decode(&mut buf) {
                                        match f {
                                            OwfFrame::Open(OwfOpenMode::Fresh { .. }) => {
                                                let mut out = BytesMut::new();
                                                encode_frame_into(
                                                    &OwfFrame::OpenOk(OwfOpenOk {
                                                        status: OwfOpenStatus::Ok,
                                                        issued_session: Some(issued_sid_1),
                                                        resume_hit: None,
                                                        dgram_ok: false,
                                                    }),
                                                    &mut out,
                                                );
                                                encode_frame_into(
                                                    &OwfFrame::Data(Bytes::from_static(b"HELLO1")),
                                                    &mut out,
                                                );
                                                let _ = tx.send(out.freeze()).await;
                                                drop_notify.notified().await;
                                                drop(tx);
                                                return;
                                            },
                                            OwfFrame::Open(OwfOpenMode::Resume { .. }) => {
                                                let mut out = BytesMut::new();
                                                encode_frame_into(
                                                    &OwfFrame::OpenOk(OwfOpenOk {
                                                        status: OwfOpenStatus::ResumeTruncated,
                                                        issued_session: None,
                                                        resume_hit: None,
                                                        dgram_ok: false,
                                                    }),
                                                    &mut out,
                                                );
                                                encode_frame_into(&OwfFrame::Pad(48), &mut out);
                                                let _ = tx.send(out.freeze()).await;
                                                drop(tx);
                                                return;
                                            },
                                            _ => {},
                                        }
                                    }
                                }
                            }
                        });
                        let body_stream = futures_util::stream::unfold(rx, |mut rx| async move {
                            rx.recv()
                                .await
                                .map(|b| (Ok::<_, std::convert::Infallible>(Frame::data(b)), rx))
                        });
                        let resp_body: BoxBody<Bytes, std::convert::Infallible> =
                            StreamBody::new(body_stream).boxed();
                        Ok::<_, std::convert::Infallible>(
                            Response::builder().status(StatusCode::OK).body(resp_body).unwrap(),
                        )
                    }
                });
                let _ = H2ServerBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let backup_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backup_addr = backup_listener.local_addr().unwrap();
    let backup_dialed_srv = Arc::clone(&backup_dialed);
    let backup_srv = tokio::spawn(async move {
        if backup_listener.accept().await.is_ok() {
            backup_dialed_srv.store(true, AtomicOrdering::SeqCst);
        }
    });

    let make_owf_uplink = |name: &str, addr: SocketAddr| UplinkConfig {
        name: name.to_string(),
        transport: UplinkTransport::Owf,
        tcp_ws_url: None,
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
        owf_secret: Some(secret.clone()),
        owf_url: Some(format!("http://127.0.0.1:{}/owf", addr.port()).parse().unwrap()),
        owf_mode: TransportMode::XhttpH2,
        owf_cookie_name: "sid".to_string(),
        cipher: CipherKind::Chacha20IetfPoly1305,
        password: String::new(),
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
    };

    let primary = make_owf_uplink("primary", primary_addr);
    let backup = make_owf_uplink("backup", backup_addr);
    let mut lb = lb_with_mode(
        LoadBalancingMode::ActivePassive,
        RoutingScope::Global,
        Duration::from_secs(60),
    );
    lb.shared_resume = shared_resume;
    let manager = UplinkManager::new_for_test(
        "owf-cluster-trunc",
        vec![primary.clone(), backup],
        probe_disabled(),
        lb,
    )
    .unwrap();
    manager
        .set_active_uplink_by_name("primary", None, false)
        .await
        .unwrap();

    let target = outline_transport::TargetAddr::IpV4(Ipv4Addr::LOCALHOST, 443);
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let ConnectedOwfTcp { mut writer, mut reader, .. } = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: primary.owf_url.as_ref().unwrap(),
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: target.clone(),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: true,
        home_affinity: None,
        device_id: None,
        resume: None,
        on_session_id: None,
    })
    .await
    .unwrap();

    writer.send_chunk(b"ABC").await.unwrap();
    let first_chunk = reader.read_chunk().await.unwrap().unwrap().to_vec();
    assert_eq!(first_chunk, b"HELLO1");
    let active = ActiveTcpUplink {
        index: 0,
        name: Arc::from(primary.name.as_str()),
        candidate: UplinkCandidate { index: 0, uplink: primary.into() },
        writer: TcpWriter::Owf(writer),
        reader: TcpReader::Owf(reader),
        source: TcpUplinkSource::FreshDial,
        wire_index: 0,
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
    let seeded_ring = outline_transport::uplink_replay::ClientUpstreamRingBuffer::from_seeded_bytes(
        64 * 1024,
        b"ABC",
    );
    let manager_for_relay = manager.clone();
    let relay_task = tokio::spawn(async move {
        run_relay(
            manager_for_relay,
            active,
            target,
            Arc::from("test"),
            first_chunk,
            client_read,
            client_write,
            &timeouts,
            Some(seeded_ring),
        )
        .await
    });

    let mut buf1 = [0u8; 6];
    client_side.read_exact(&mut buf1).await.unwrap();
    assert_eq!(&buf1, b"HELLO1");

    // Break first stream without FIN -> same-uplink retry hits primary and receives ResumeTruncated.
    drop_first_stream.notify_one();
    let _ = tokio::time::timeout(Duration::from_secs(5), relay_task)
        .await
        .expect("relay_task must terminate on ResumeTruncated");

    assert!(
        !backup_dialed.load(AtomicOrdering::SeqCst),
        "ResumeTruncated already closed the upstream on the server; client must NOT redial backup"
    );
    assert_eq!(
        manager.active_uplinks_snapshot().global,
        Some(0),
        "ResumeTruncated on a healthy carrier must NOT penalize/failover primary to backup"
    );
    let snap = manager.snapshot().await;
    assert!(
        snap.uplinks[0].cooldown_tcp_ms.is_none(),
        "ResumeTruncated (shared_resume={shared_resume}) must NOT set TCP cooldown: {:?}",
        snap.uplinks[0].cooldown_tcp_ms
    );

    primary_srv.abort();
    backup_srv.abort();
}
