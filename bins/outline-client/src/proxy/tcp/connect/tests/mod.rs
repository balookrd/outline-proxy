use super::*;
use tokio::io::AsyncReadExt;

/// `reject_tcp_connection` must send a SOCKS5 REP=0x02 (not allowed) reply and
/// return `Ok(())` without forwarding any data.
#[tokio::test]
async fn reject_tcp_connection_sends_not_allowed_reply() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let connect_fut = tokio::net::TcpStream::connect(addr);
    let accept_fut = listener.accept();
    let (connect_res, accept_res) = tokio::join!(connect_fut, accept_fut);
    let mut client_side = connect_res.unwrap();
    let (server_side, _) = accept_res.unwrap();

    let target = TargetAddr::IpV4("1.2.3.4".parse().unwrap(), 80);
    reject_tcp_connection(server_side, &target).await.unwrap();

    // SOCKS5 reply: VER REP RSV ATYP(IPv4) ADDR(4) PORT(2) = 10 bytes
    let mut reply = [0u8; 10];
    client_side.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[0], 5, "VER must be 5");
    assert_eq!(reply[1], SOCKS_REP_NOT_ALLOWED, "REP must be 0x02 (not allowed)");
    assert_eq!(reply[2], 0, "RSV must be 0");
    assert_eq!(reply[3], 1, "ATYP must be 1 (IPv4)");
}

#[cfg(any(feature = "metrics", feature = "control"))]
mod owf_chunk0_tests {
    use std::collections::HashSet;
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use bytes::{Bytes, BytesMut};
    use http::{Request, Response, StatusCode};
    use http_body_util::combinators::BoxBody;
    use http_body_util::{BodyExt, StreamBody};
    use hyper::body::{Frame, Incoming};
    use hyper::server::conn::http2::Builder as H2ServerBuilder;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::mpsc;
    use url::Url;

    use outline_net::task::AbortOnDrop;
    use outline_transport::{TargetConnectRejected, find_typed};
    use outline_uplink::{
        CipherKind, LoadBalancingConfig, LoadBalancingMode, ProbeConfig, RoutingScope,
        TransportMode, UplinkCandidate, UplinkConfig, UplinkManager, UplinkTransport,
        VlessUdpMuxLimits, WsProbeConfig,
    };
    use outline_wire::owf::{
        OwfAuthKey, OwfFrame, OwfOpenOk, OwfOpenStatus, OwfSecret, OwfStreamDecoder,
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
    use socks5_proto::TargetAddr;

    use super::super::super::failover::{ActiveTcpUplink, connect_tcp_uplink};
    use super::super::chunk0_failover::{Chunk0FailoverParams, try_uplinks};
    use super::super::replay::ReplayBufState;
    use crate::proxy::TcpTimeouts;

    #[derive(Clone, Copy)]
    enum MockOwfBehavior {
        Refused,
        AbortAfterFirstData,
        AbortBeforeOpenOk,
        ServerFirstData(&'static [u8]),
        SilentAfterAccept,
    }

    fn test_owf_secret() -> OwfSecret {
        OwfSecret::from_bytes([0x42u8; 32])
    }

    fn test_timeouts() -> TcpTimeouts {
        TcpTimeouts {
            upstream_response: Duration::from_secs(30),
            post_client_eof_downstream: Duration::from_secs(10),
            socks_upstream_idle: Duration::from_secs(60),
            direct_idle: Duration::from_secs(60),
        }
    }

    fn test_probe_disabled() -> ProbeConfig {
        ProbeConfig {
            interval: Duration::from_secs(30),
            timeout: Duration::from_secs(5),
            max_concurrent: 1,
            max_dials: 1,
            min_failures: 1,
            attempts: 1,
            skip_when_active: true,
            liveness_interval: Duration::from_secs(300),
            standby_interval: Duration::ZERO,
            endpoint_check: false,
            endpoint_check_timeout: Duration::from_millis(2000),
            ws: WsProbeConfig { enabled: false },
            http: None,
            dns: None,
            tcp: None,
            tls: None,
        }
    }

    fn test_lb_active_passive() -> LoadBalancingConfig {
        LoadBalancingConfig {
            mode: LoadBalancingMode::ActivePassive,
            routing_scope: RoutingScope::PerFlow,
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
            mode_downgrade_max_duration: Duration::from_secs(900),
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
            tcp_symmetric_replay_enabled: false,
            tcp_symmetric_replay_max_bytes: 1_048_576,
            tun_suppress_icmp_reply_when_down: false,
            tun_icmp_liveness_window: None,
            bypass_when_down: false,
            reselect_at: Vec::new(),
            reselect_interval: None,
            reselect_sync: false,
        }
    }

    fn owf_uplink_cfg(name: &str, port: u16) -> UplinkConfig {
        UplinkConfig {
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
            owf_secret: Some(test_owf_secret()),
            owf_url: Some(Url::parse(&format!("http://127.0.0.1:{port}/owf")).unwrap()),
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
        }
    }

    async fn spawn_mock_owf_h2_server(
        behavior: MockOwfBehavior,
    ) -> (u16, Arc<AtomicUsize>, AbortOnDrop<()>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let req_count = Arc::new(AtomicUsize::new(0));
        let req_count_srv = Arc::clone(&req_count);
        let auth_key = OwfAuthKey::derive(&test_owf_secret());

        let task = AbortOnDrop::new(tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let req_count_conn = Arc::clone(&req_count_srv);
                let auth = auth_key.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        req_count_conn.fetch_add(1, Ordering::SeqCst);
                        let auth = auth.clone();
                        async move {
                            let authority = req.uri().authority().map(|a| a.as_str()).unwrap_or("");
                            let now_sec = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs();
                            let (_, nonce) = verify_cookie_headers(
                                req.headers(),
                                "sid",
                                authority,
                                req.uri().path(),
                                now_sec,
                                [&auth],
                            )
                            .expect("valid cookie");
                            let marker = build_accept_marker_frame(&auth, &nonce, b"pad");
                            let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(16);
                            tx.send(Ok(marker)).await.unwrap();

                            let mut body = req.into_body();
                            tokio::spawn(async move {
                                let mut dec = OwfStreamDecoder::new();
                                let mut buf = BytesMut::new();
                                match behavior {
                                    MockOwfBehavior::Refused => {
                                        while let Some(Ok(frame)) = body.frame().await {
                                            if let Some(d) = frame.data_ref() {
                                                buf.extend_from_slice(d);
                                                while let Ok(Some(f)) = dec.decode(&mut buf) {
                                                    if matches!(f, OwfFrame::Open(_)) {
                                                        let mut out = BytesMut::new();
                                                        encode_frame_into(
                                                            &OwfFrame::OpenOk(OwfOpenOk {
                                                                status:
                                                                    OwfOpenStatus::ConnectRefused,
                                                                issued_session: None,
                                                                resume_hit: None,
                                                                dgram_ok: false,
                                                            }),
                                                            &mut out,
                                                        );
                                                        encode_frame_into(&OwfFrame::Fin, &mut out);
                                                        let _ = tx.send(Ok(out.freeze())).await;
                                                        return;
                                                    }
                                                }
                                            }
                                        }
                                    },
                                    MockOwfBehavior::AbortBeforeOpenOk => {
                                        let _ = tx
                                            .send(Err(std::io::Error::new(
                                                std::io::ErrorKind::ConnectionReset,
                                                "aborted before OPEN_OK",
                                            )))
                                            .await;
                                    },
                                    MockOwfBehavior::AbortAfterFirstData => {
                                        while let Some(Ok(frame)) = body.frame().await {
                                            if let Some(d) = frame.data_ref() {
                                                buf.extend_from_slice(d);
                                                while let Ok(Some(f)) = dec.decode(&mut buf) {
                                                    if matches!(f, OwfFrame::Data(_)) {
                                                        let _ = tx
                                                            .send(Err(std::io::Error::new(
                                                                std::io::ErrorKind::ConnectionReset,
                                                                "aborted after client data",
                                                            )))
                                                            .await;
                                                        return;
                                                    }
                                                }
                                            }
                                        }
                                    },
                                    MockOwfBehavior::ServerFirstData(payload) => {
                                        while let Some(Ok(frame)) = body.frame().await {
                                            if let Some(d) = frame.data_ref() {
                                                buf.extend_from_slice(d);
                                                while let Ok(Some(f)) = dec.decode(&mut buf) {
                                                    if matches!(f, OwfFrame::Open(_)) {
                                                        let mut out = BytesMut::new();
                                                        encode_frame_into(
                                                            &OwfFrame::OpenOk(OwfOpenOk {
                                                                status: OwfOpenStatus::Ok,
                                                                issued_session: None,
                                                                resume_hit: None,
                                                                dgram_ok: false,
                                                            }),
                                                            &mut out,
                                                        );
                                                        encode_frame_into(
                                                            &OwfFrame::Data(Bytes::from_static(
                                                                payload,
                                                            )),
                                                            &mut out,
                                                        );
                                                        let _ = tx.send(Ok(out.freeze())).await;
                                                        tokio::time::sleep(Duration::from_secs(5))
                                                            .await;
                                                        return;
                                                    }
                                                }
                                            }
                                        }
                                    },
                                    MockOwfBehavior::SilentAfterAccept => {
                                        let _keep = tx;
                                        while body.frame().await.is_some() {}
                                    },
                                }
                            });

                            let body_stream =
                                futures_util::stream::unfold(rx, |mut rx| async move {
                                    rx.recv().await.map(|item| (item.map(Frame::data), rx))
                                });
                            let resp_body: BoxBody<Bytes, std::io::Error> =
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
        }));
        (port, req_count, task)
    }

    async fn connected_client_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (c, s) = tokio::join!(TcpStream::connect(addr), listener.accept());
        (c.unwrap(), s.unwrap().0)
    }

    #[tokio::test]
    async fn owf_target_connect_rejected_aborts_chunk0_without_failover_or_penalty() {
        let (p1, c1, _t1) = spawn_mock_owf_h2_server(MockOwfBehavior::Refused).await;
        let (p2, c2, _t2) =
            spawn_mock_owf_h2_server(MockOwfBehavior::ServerFirstData(b"unused")).await;

        let u1 = owf_uplink_cfg("owf-1", p1);
        let u2 = owf_uplink_cfg("owf-2", p2);
        let manager = UplinkManager::new_for_test(
            "g",
            vec![u1.clone(), u2],
            test_probe_disabled(),
            test_lb_active_passive(),
        )
        .unwrap();

        let target = TargetAddr::Domain("target.example".into(), 443);
        let cand1 = UplinkCandidate { index: 0, uplink: u1.into() };
        let conn1 = connect_tcp_uplink(&manager, &cand1, &target).await.expect("connect");
        let mut active = ActiveTcpUplink::new(cand1, conn1);

        let (_client_peer, proxy_client) = connected_client_pair().await;
        let (mut client_read, mut client_write) = proxy_client.into_split();
        let mut tried = HashSet::from([0usize]);
        let mut replay = ReplayBufState::new();
        let timeouts = test_timeouts();
        let params = Chunk0FailoverParams {
            uplinks: &manager,
            target: &target,
            client_id: None,
            strict_transport: true,
            chunk0_attempt_timeout: Duration::from_secs(10),
            timeouts: &timeouts,
        };

        let err = try_uplinks(
            &params,
            &mut active,
            &mut tried,
            &mut client_read,
            &mut client_write,
            &mut replay,
        )
        .await
        .expect_err("TargetConnectRejected must error out");

        assert!(
            find_typed::<TargetConnectRejected>(&err).is_some(),
            "must preserve TargetConnectRejected, got: {err:#}"
        );
        assert_eq!(c1.load(Ordering::SeqCst), 1);
        assert_eq!(
            c2.load(Ordering::SeqCst),
            0,
            "TargetConnectRejected must NOT fail over to up-2"
        );
        let snap = manager.snapshot().await;
        assert_ne!(snap.uplinks[0].tcp_healthy, Some(false), "must not penalise up-1");
        assert_ne!(snap.uplinks[1].tcp_healthy, Some(false), "must not touch up-2");
        assert_eq!(snap.uplinks[0].tcp_consecutive_failures, 0);
    }

    #[tokio::test]
    async fn owf_does_not_redial_or_failover_after_client_bytes_sent_but_fails_over_when_empty() {
        // Case A: client sends bytes -> up-1 aborts before OPEN_OK -> NO resend to up-1 or up-2.
        let (p1, c1, _t1) = spawn_mock_owf_h2_server(MockOwfBehavior::AbortAfterFirstData).await;
        let (p2, c2, _t2) =
            spawn_mock_owf_h2_server(MockOwfBehavior::ServerFirstData(b"should-not-happen")).await;
        let u1 = owf_uplink_cfg("owf-1", p1);
        let u2 = owf_uplink_cfg("owf-2", p2);
        let manager = UplinkManager::new_for_test(
            "g",
            vec![u1.clone(), u2],
            test_probe_disabled(),
            test_lb_active_passive(),
        )
        .unwrap();

        let target = TargetAddr::Domain("target.example".into(), 443);
        let cand1 = UplinkCandidate { index: 0, uplink: u1.into() };
        let conn1 = connect_tcp_uplink(&manager, &cand1, &target).await.expect("connect");
        let mut active = ActiveTcpUplink::new(cand1, conn1);

        let (mut client_peer, proxy_client) = connected_client_pair().await;
        client_peer.write_all(b"POST /charge 100").await.unwrap();
        let (mut client_read, mut client_write) = proxy_client.into_split();
        let mut tried = HashSet::from([0usize]);
        let mut replay = ReplayBufState::new();
        let timeouts = test_timeouts();
        let params = Chunk0FailoverParams {
            uplinks: &manager,
            target: &target,
            client_id: None,
            strict_transport: true,
            chunk0_attempt_timeout: Duration::from_secs(10),
            timeouts: &timeouts,
        };

        let _err = try_uplinks(
            &params,
            &mut active,
            &mut tried,
            &mut client_read,
            &mut client_write,
            &mut replay,
        )
        .await
        .expect_err("must return error when OWF fails after client bytes sent");

        assert_eq!(c1.load(Ordering::SeqCst), 1, "must NOT redial current uplink");
        assert_eq!(c2.load(Ordering::SeqCst), 0, "must NOT fail over and resend client bytes");

        // Case B: server-first (replay is empty) -> failover to up-2 succeeds.
        let (bp1, bc1, _bt1) = spawn_mock_owf_h2_server(MockOwfBehavior::AbortBeforeOpenOk).await;
        let (bp2, bc2, _bt2) =
            spawn_mock_owf_h2_server(MockOwfBehavior::ServerFirstData(b"220 ready\r\n")).await;
        let bu1 = owf_uplink_cfg("owf-b1", bp1);
        let bu2 = owf_uplink_cfg("owf-b2", bp2);
        let mgr_b = UplinkManager::new_for_test(
            "g2",
            vec![bu1.clone(), bu2],
            test_probe_disabled(),
            test_lb_active_passive(),
        )
        .unwrap();
        let bcand1 = UplinkCandidate { index: 0, uplink: bu1.into() };
        let bconn1 = connect_tcp_uplink(&mgr_b, &bcand1, &target).await.expect("connect");
        let mut bactive = ActiveTcpUplink::new(bcand1, bconn1);
        let (_bpeer, bproxy) = connected_client_pair().await;
        let (mut bread, mut bwrite) = bproxy.into_split();
        let mut btried = HashSet::from([0usize]);
        let mut breplay = ReplayBufState::new();
        let bparams = Chunk0FailoverParams {
            uplinks: &mgr_b,
            target: &target,
            client_id: None,
            strict_transport: true,
            chunk0_attempt_timeout: Duration::from_secs(10),
            timeouts: &timeouts,
        };
        let chunk =
            try_uplinks(&bparams, &mut bactive, &mut btried, &mut bread, &mut bwrite, &mut breplay)
                .await
                .expect("server-first empty-replay failover must succeed")
                .expect("must yield server greeting chunk");
        assert_eq!(chunk, b"220 ready\r\n");
        assert_eq!(bc1.load(Ordering::SeqCst), 1);
        assert_eq!(bc2.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn owf_chunk0_attempt_timeout_is_at_least_15s_when_failover_enabled() {
        let (p1, _c1, _t1) = spawn_mock_owf_h2_server(MockOwfBehavior::SilentAfterAccept).await;
        let u1 = owf_uplink_cfg("owf-1", p1);
        let u2 = owf_uplink_cfg("owf-2", p1);
        let manager = UplinkManager::new_for_test(
            "g3",
            vec![u1.clone(), u2],
            test_probe_disabled(),
            test_lb_active_passive(),
        )
        .unwrap();
        let target = TargetAddr::Domain("target.example".into(), 443);
        let cand1 = UplinkCandidate { index: 0, uplink: u1.into() };
        let conn1 = connect_tcp_uplink(&manager, &cand1, &target).await.expect("connect");
        let mut active = ActiveTcpUplink::new(cand1, conn1);

        assert!(!active.supports_unacked_data_replay());
        assert_eq!(active.min_chunk0_attempt_timeout(), Some(Duration::from_secs(15)));

        let (_peer, proxy_client) = connected_client_pair().await;
        let (mut client_read, mut client_write) = proxy_client.into_split();
        let mut tried = HashSet::from([0usize]);
        let mut replay = ReplayBufState::new();
        let timeouts = test_timeouts();
        let params = Chunk0FailoverParams {
            uplinks: &manager,
            target: &target,
            client_id: None,
            strict_transport: true,
            chunk0_attempt_timeout: Duration::from_secs(10),
            timeouts: &timeouts,
        };

        tokio::time::pause();
        let wait_res = tokio::time::timeout(
            Duration::from_secs(12),
            try_uplinks(
                &params,
                &mut active,
                &mut tried,
                &mut client_read,
                &mut client_write,
                &mut replay,
            ),
        )
        .await;
        tokio::time::resume();
        assert!(
            wait_res.is_err(),
            "with can_failover=true, OWF initial attempt timeout must be >= 15s (not 10s)"
        );
    }
}
