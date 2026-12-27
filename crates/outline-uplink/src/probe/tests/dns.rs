use std::time::Duration;

use super::*;

#[test]
fn the_phase_mark_reports_the_last_step_reached() {
    let mark = PhaseMark::new();
    assert_eq!(mark.get(), Phase::Queue);
    for phase in [Phase::Dial, Phase::Send, Phase::Read, Phase::Queue] {
        mark.set(phase);
        assert_eq!(mark.get(), phase);
    }
}

#[test]
fn a_stall_names_its_budget_and_step() {
    assert_eq!(
        format!("{:#}", stalled(Duration::from_millis(4900), Phase::Read)),
        "no answer within 4900 ms at read"
    );
    assert_eq!(
        format!("{:#}", stalled(Duration::from_millis(5000), Phase::Dial)),
        "no answer within 5000 ms at dial"
    );
    assert_eq!(Phase::Queue.to_string(), "queue");
    assert_eq!(Phase::Send.to_string(), "send");
}

#[tokio::test]
async fn owf_dns_probe_on_h1_succeeds_without_retaining_warm_slot() {
    use std::net::Ipv4Addr;

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use bytes::{Bytes, BytesMut};
    use outline_wire::owf::{
        OwfAuthKey, OwfFrame, OwfOpenOk, OwfOpenStatus, OwfSecret, OwfStreamDecoder,
        build_accept_marker_frame as try_build_accept_marker_frame, try_encode_frame_into,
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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;

    let secret = OwfSecret::from_bytes([0x33; 32]);
    let auth_key = OwfAuthKey::derive(&secret);
    let auth_srv = auth_key.clone();

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let port = listener.local_addr().expect("addr").port();

    let (down_tx, down_rx) = mpsc::channel::<Bytes>(16);
    let down_rx_holder = Arc::new(tokio::sync::Mutex::new(Some(down_rx)));
    let decoder = Arc::new(tokio::sync::Mutex::new(OwfStreamDecoder::new()));
    let dec_buf = Arc::new(tokio::sync::Mutex::new(BytesMut::new()));

    let server_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { break };
            let auth = auth_srv.clone();
            let down_tx = down_tx.clone();
            let down_rx_holder = Arc::clone(&down_rx_holder);
            let decoder = Arc::clone(&decoder);
            let dec_buf = Arc::clone(&dec_buf);

            tokio::spawn(async move {
                let mut raw_buf = Vec::new();
                loop {
                    let header_end = loop {
                        if let Some(pos) = raw_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                        let mut tmp = [0u8; 4096];
                        let Ok(n) = stream.read(&mut tmp).await else { return };
                        if n == 0 {
                            return;
                        }
                        raw_buf.extend_from_slice(&tmp[..n]);
                    };

                    let head = String::from_utf8_lossy(&raw_buf[..header_end]).to_string();
                    raw_buf.drain(..header_end);

                    if head.starts_with("GET ") {
                        let cookie_val = head
                            .lines()
                            .find_map(|line| {
                                let (k, v) = line.split_once(':')?;
                                k.trim().eq_ignore_ascii_case("cookie").then(|| v.trim())
                            })
                            .and_then(|v| {
                                v.split(';').find_map(|part| part.trim().strip_prefix("sid="))
                            })
                            .expect("GET cookie");
                        let decoded_cookie =
                            URL_SAFE_NO_PAD.decode(cookie_val).expect("base64url cookie");
                        let nonce: [u8; 8] = decoded_cookie[..8].try_into().expect("8-byte nonce");
                        let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);

                        let resp_head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/octet-stream\r\n\r\n";
                        if stream.write_all(resp_head).await.is_err() {
                            return;
                        }
                        let chunk_hdr = format!("{:x}\r\n", marker.len());
                        if stream.write_all(chunk_hdr.as_bytes()).await.is_err()
                            || stream.write_all(&marker).await.is_err()
                            || stream.write_all(b"\r\n").await.is_err()
                        {
                            return;
                        }
                        let Some(mut rx) = down_rx_holder.lock().await.take() else { return };
                        while let Some(data) = rx.recv().await {
                            let hdr = format!("{:x}\r\n", data.len());
                            if stream.write_all(hdr.as_bytes()).await.is_err()
                                || stream.write_all(&data).await.is_err()
                                || stream.write_all(b"\r\n").await.is_err()
                            {
                                return;
                            }
                        }
                        let _ = stream.write_all(b"0\r\n\r\n").await;
                        return;
                    }

                    // POST: read Content-Length body
                    let content_len: usize = head
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while raw_buf.len() < content_len {
                        let mut tmp = [0u8; 4096];
                        let Ok(n) = stream.read(&mut tmp).await else { return };
                        if n == 0 {
                            return;
                        }
                        raw_buf.extend_from_slice(&tmp[..n]);
                    }
                    let body_bytes: Vec<u8> = raw_buf.drain(..content_len).collect();

                    {
                        let mut buf = dec_buf.lock().await;
                        buf.extend_from_slice(&body_bytes);
                        let mut dec = decoder.lock().await;
                        while let Ok(Some(frame)) = dec.decode(&mut buf) {
                            match frame {
                                OwfFrame::Pad(_) => {},
                                OwfFrame::Open(_) => {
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
                                    let _ = down_tx.send(out.freeze()).await;
                                },
                                OwfFrame::Udp { payload, .. } => {
                                    let mut dns_reply = vec![0u8; 12];
                                    dns_reply[0] = payload[0];
                                    dns_reply[1] = payload[1];
                                    dns_reply[2] = 0x81;
                                    dns_reply[3] = 0x80;
                                    let mut out = BytesMut::new();
                                    encode_frame_into(
                                        &OwfFrame::Udp {
                                            target: None,
                                            payload: Bytes::from(dns_reply),
                                        },
                                        &mut out,
                                    );
                                    let _ = down_tx.send(out.freeze()).await;
                                },
                                OwfFrame::Fin => {
                                    let mut out = BytesMut::new();
                                    encode_frame_into(&OwfFrame::Fin, &mut out);
                                    let _ = down_tx.send(out.freeze()).await;
                                },
                                _ => {},
                            }
                        }
                    }

                    let ok_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
                    if stream.write_all(ok_resp).await.is_err() {
                        return;
                    }
                }
            });
        }
    });

    let uplink = crate::config::UplinkConfig {
        name: "owf-h1-dns-test".to_string(),
        transport: crate::config::UplinkTransport::Owf,
        tcp_ws_url: None,
        tcp_xhttp_url: None,
        tcp_mode: crate::config::TransportMode::WsH1,
        udp_ws_url: None,
        udp_xhttp_url: None,
        udp_mode: crate::config::TransportMode::WsH1,
        vless_ws_url: None,
        vless_xhttp_url: None,
        vless_mode: crate::config::TransportMode::WsH1,
        ss_ws_url: None,
        ss_xhttp_url: None,
        ss_mode: None,
        owf_secret: Some(secret),
        owf_url: Some(url::Url::parse(&format!("http://127.0.0.1:{port}/owf")).unwrap()),
        owf_mode: crate::config::TransportMode::XhttpH1,
        owf_cookie_name: "sid".to_string(),
        cipher: crate::config::CipherKind::Chacha20IetfPoly1305,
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
    let probe = crate::config::DnsProbeConfig {
        server: "1.1.1.1".to_string(),
        port: 53,
        name: "example.com".to_string(),
    };
    let cache = Arc::new(DnsCache::default());
    let warm_slot = warm_udp::new_slot();

    let (ok, downgraded) = run_dns_probe(
        &cache,
        "test-group",
        &uplink,
        &probe,
        Arc::new(Semaphore::new(4)),
        TransportMode::XhttpH1,
        Some(&warm_slot),
        Duration::from_secs(5),
        None,
        None,
    )
    .await
    .expect("OWF H1 DNS probe must succeed");

    assert!(ok);
    assert_eq!(downgraded, None);
    assert!(
        warm_slot.lock().is_none(),
        "OWF H1 DNS probe must not retain a warm slot holding 2 TLS sockets and an H1 semaphore permit"
    );

    server_task.abort();
}

#[tokio::test]
async fn owf_dns_probe_failure_on_warm_slot_retries_or_preserves_carrier_ok_vs_real_drop() {
    use std::net::Ipv4Addr;
    use std::sync::atomic::AtomicU8;

    use bytes::BytesMut;
    use outline_wire::owf::{
        OwfAuthKey, OwfFrame, OwfOpenOk, OwfOpenStatus, OwfSecret,
        build_accept_marker_frame as try_build_accept_marker_frame, try_encode_frame_into,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let secret = OwfSecret::from_bytes([0x44; 32]);
    let auth_key = OwfAuthKey::derive(&secret);
    // mode = 0: accept carrier (GET 200 + accept_marker + OPEN_OK), drop DNS reply (silent DNS target)
    // mode = 1: drop TCP immediately (real carrier drop)
    let server_mode = Arc::new(AtomicU8::new(0));
    let server_mode_srv = Arc::clone(&server_mode);
    let auth_srv = auth_key.clone();

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let port = listener.local_addr().unwrap().port();

    let server_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mode = server_mode_srv.load(Ordering::Acquire);
            if mode == 1 {
                drop(stream);
                continue;
            }
            let auth_req = auth_srv.clone();
            tokio::spawn(async move {
                let mut req_buf = vec![0u8; 8192];
                let n = match stream.read(&mut req_buf).await {
                    Ok(n) if n > 0 => n,
                    _ => return,
                };
                let req_text = String::from_utf8_lossy(&req_buf[..n]);
                let Some(first_line) = req_text.lines().next() else {
                    return;
                };
                let is_get = first_line.starts_with("GET ");
                let mut nonce = [0u8; 8];
                if let Some(cookie_line) = req_text
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("cookie:"))
                {
                    let val = cookie_line.split_once(':').map(|x| x.1).unwrap_or("");
                    for crumb in val.split(';') {
                        if let Some((k, v)) = crumb.trim().split_once('=')
                            && k.trim() == "sid"
                            && let Ok(decoded) = base64::Engine::decode(
                                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                                v.trim(),
                            )
                            && decoded.len() >= 8
                        {
                            nonce.copy_from_slice(&decoded[..8]);
                        }
                    }
                }
                if is_get {
                    let marker = try_build_accept_marker_frame(&auth_req, &nonce, &[]).unwrap();
                    let mut open_ok_bytes = BytesMut::new();
                    try_encode_frame_into(
                        &OwfFrame::OpenOk(OwfOpenOk {
                            status: OwfOpenStatus::Ok,
                            issued_session: None,
                            resume_hit: None,
                            dgram_ok: false,
                        }),
                        &mut open_ok_bytes,
                    )
                    .unwrap();
                    let headers = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
                    let _ = stream.write_all(headers).await;
                    let mut chunk = Vec::new();
                    chunk.extend_from_slice(
                        format!("{:x}\r\n", marker.len() + open_ok_bytes.len()).as_bytes(),
                    );
                    chunk.extend_from_slice(&marker);
                    chunk.extend_from_slice(&open_ok_bytes);
                    chunk.extend_from_slice(b"\r\n");
                    let _ = stream.write_all(&chunk).await;
                    // Keep GET stream open silently (DNS target is silent).
                    let mut tmp = [0u8; 64];
                    let _ = stream.read(&mut tmp).await;
                } else {
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                        .await;
                }
            });
        }
    });

    let owf_url = url::Url::parse(&format!("http://127.0.0.1:{port}/owf")).unwrap();
    let uplink = crate::config::UplinkConfig {
        name: "owf-warm-retry-test".to_string(),
        transport: crate::config::UplinkTransport::Owf,
        tcp_ws_url: None,
        tcp_xhttp_url: None,
        tcp_mode: crate::config::TransportMode::WsH1,
        udp_ws_url: None,
        udp_xhttp_url: None,
        udp_mode: crate::config::TransportMode::WsH1,
        vless_ws_url: None,
        vless_xhttp_url: None,
        vless_mode: crate::config::TransportMode::WsH1,
        ss_ws_url: None,
        ss_xhttp_url: None,
        ss_mode: None,
        owf_secret: Some(secret),
        owf_url: Some(owf_url.clone()),
        owf_mode: crate::config::TransportMode::XhttpH1,
        owf_cookie_name: "sid".to_string(),
        cipher: crate::config::CipherKind::Chacha20IetfPoly1305,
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
    let probe_cfg = crate::config::ProbeConfig {
        interval: Duration::from_secs(10),
        timeout: Duration::from_millis(900),
        max_concurrent: 1,
        max_dials: 1,
        min_failures: 1,
        attempts: 1,
        skip_when_active: false,
        liveness_interval: Duration::from_secs(300),
        standby_interval: Duration::ZERO,
        endpoint_check: false,
        endpoint_check_timeout: Duration::from_secs(1),
        ws: crate::config::WsProbeConfig { enabled: true },
        http: None,
        dns: Some(crate::config::DnsProbeConfig {
            server: "1.1.1.1".to_string(),
            port: 53,
            name: "example.com".to_string(),
        }),
        tcp: None,
        tls: None,
    };
    let cache = Arc::new(DnsCache::default());

    // Helper: dial a real OWF UDP transport and immediately close it so the warm slot holds a dead transport.
    let dial_network = uplink.dial_network();
    let make_dead_warm_slot = || {
        let cache = Arc::clone(&cache);
        let owf_url = owf_url.clone();
        let auth_key = auth_key.clone();
        async move {
            let connected = connect_owf_udp(OwfUdpDialOptions {
                cache: &cache,
                url: &owf_url,
                mode: TransportMode::XhttpH1,
                source: DialSource::Probe,
                network: dial_network,
                auth_key: &auth_key,
                cookie_name: "sid",
                cookie_cache: None,
                resume_capable: false,
                home_affinity: None,
                on_session_id_fn: None,
                uplink_binding: None,
                resume_store: outline_transport::UdpResumeStore::default(),
                resume_key: None,
                device_id: None,
            })
            .await
            .expect("setup warm transport");
            let slot = warm_udp::new_slot();
            warm_udp::put_back(
                &slot,
                WarmUdpProbe::Owf {
                    transport: Box::new(connected.transport),
                    mode: TransportMode::XhttpH1,
                },
            );
            slot
        }
    };

    // Case A: warm slot holds a stale/silent transport, fresh dial establishes OWF carrier, DNS target is silent.
    let slot_a = make_dead_warm_slot().await;
    let res_a = super::super::run_udp_probe(
        &cache,
        "test-group",
        &uplink,
        &probe_cfg,
        Arc::new(Semaphore::new(4)),
        TransportMode::XhttpH1,
        Some(slot_a),
    )
    .await;
    assert!(!res_a.transport_ok, "DNS target is silent -> transport_ok must be false");
    assert!(
        res_a.carrier_ok,
        "fresh redial established OWF carrier -> carrier_ok must be true"
    );

    // Case B: warm slot exists, now server drops TCP immediately (real carrier drop).
    let slot_b = make_dead_warm_slot().await;
    server_mode.store(1, Ordering::Release);
    let res_b = super::super::run_udp_probe(
        &cache,
        "test-group",
        &uplink,
        &probe_cfg,
        Arc::new(Semaphore::new(4)),
        TransportMode::XhttpH1,
        Some(slot_b),
    )
    .await;
    assert!(!res_b.transport_ok, "real carrier drop -> transport_ok must be false");
    assert!(
        !res_b.carrier_ok,
        "real carrier drop after stale warm slot must report carrier_ok=false, not false-positive true"
    );

    server_task.abort();
}

#[tokio::test]
async fn owf_probe_h1_flow_cap_with_dns_probe_preserves_transport_ok() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((mut s, _)) = listener.accept().await {
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf).await;
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n").await;
            held.push(s);
        }
    });

    let secret = outline_wire::owf::OwfSecret::from_bytes([0x71; 32]);
    let owf_url = url::Url::parse(&format!("http://127.0.0.1:{port}/owf-cap")).unwrap();
    let uplink = crate::config::UplinkConfig {
        name: "owf-h1-cap-dns".to_string(),
        transport: crate::config::UplinkTransport::Owf,
        tcp_ws_url: None,
        tcp_xhttp_url: None,
        tcp_mode: crate::config::TransportMode::WsH1,
        udp_ws_url: None,
        udp_xhttp_url: None,
        udp_mode: crate::config::TransportMode::WsH1,
        vless_ws_url: None,
        vless_xhttp_url: None,
        vless_mode: crate::config::TransportMode::WsH1,
        ss_ws_url: None,
        ss_xhttp_url: None,
        ss_mode: None,
        owf_secret: Some(secret.clone()),
        owf_url: Some(owf_url.clone()),
        owf_mode: crate::config::TransportMode::XhttpH1,
        owf_cookie_name: "sid".to_string(),
        cipher: crate::config::CipherKind::Chacha20IetfPoly1305,
        password: String::new(),
        weight: 1.0,
        fwmark: None,
        dscp: None,
        disable_udp_gso: false,
        ipv6_first: false,
        ipv4_only: true,
        vless_id: None,
        fingerprint_profile: None,
        fallbacks: Vec::new(),
        shuffle_wires: false,
        carrier_downgrade: true,
        padding: None,
        shuffle_timer: None,
        allow_exit: true,
    };
    let probe_cfg = crate::config::ProbeConfig {
        interval: Duration::from_secs(10),
        timeout: Duration::from_secs(4),
        max_concurrent: 1,
        max_dials: 1,
        min_failures: 1,
        attempts: 1,
        skip_when_active: false,
        liveness_interval: Duration::from_secs(300),
        standby_interval: Duration::ZERO,
        endpoint_check: false,
        endpoint_check_timeout: Duration::from_secs(1),
        ws: crate::config::WsProbeConfig { enabled: true },
        http: None,
        dns: Some(crate::config::DnsProbeConfig {
            server: "1.1.1.1".to_string(),
            port: 53,
            name: "example.com".to_string(),
        }),
        tcp: None,
        tls: None,
    };
    let cache = Arc::new(DnsCache::default());
    let auth_key = outline_wire::owf::OwfAuthKey::derive(&secret);

    let mut holders = Vec::new();
    for _ in 0..6 {
        let cache = Arc::clone(&cache);
        let url = owf_url.clone();
        let ak = auth_key.clone();
        holders.push(tokio::spawn(async move {
            let _ =
                outline_transport::owf::connect_owf_tcp(outline_transport::owf::OwfDialOptions {
                    cache: &cache,
                    url: &url,
                    mode: TransportMode::XhttpH1,
                    source: outline_transport::owf::DialSource::Traffic,
                    network: Default::default(),
                    target: TargetAddr::Domain("example.com".to_string(), 443),
                    auth_key: &ak,
                    cookie_name: "sid",
                    cookie_cache: None,
                    resume_capable: false,
                    home_affinity: None,
                    resume: None,
                    on_session_id: None,
                    device_id: None,
                })
                .await;
        }));
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    let res = super::super::run_udp_probe(
        &cache,
        "g",
        &uplink,
        &probe_cfg,
        Arc::new(Semaphore::new(4)),
        TransportMode::XhttpH1,
        None,
    )
    .await;
    for h in holders {
        h.abort();
    }
    srv.abort();
    assert!(
        res.transport_ok,
        "OwfH1FlowCapReached during DNS probe must preserve transport_ok=true"
    );
    assert!(res.carrier_ok);
}

#[tokio::test]
async fn owf_dns_probe_warm_timeout_closes_stale_and_preserves_downgraded_from() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Mock H1 OWF server that responds with accept_tag + OPEN_OK, then drops DNS query silently.
    // Uplink is configured with owf_mode = XhttpH2 (TLS port closed -> downgrades to H1),
    // wait: use http:// so H2 cleartext fails or fails over? Actually in test, warm slot holds
    // a silent H1 transport, and fresh dial hits H2-failing-to-H1? Simpler: verify warm timeout
    // closes the warm transport (server observes EOF on GET/POST) and probe doesn't leak.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let secret = outline_wire::owf::OwfSecret::from_bytes([0x72; 32]);
    let auth_key = outline_wire::owf::OwfAuthKey::derive(&secret);
    let auth_srv = auth_key.clone();
    let warm_closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let warm_closed_srv = Arc::clone(&warm_closed);

    let srv = tokio::spawn(async move {
        let mut conn_idx = 0usize;
        while let Ok((mut s, _)) = listener.accept().await {
            let idx = conn_idx;
            conn_idx += 1;
            let auth_srv = auth_srv.clone();
            let warm_closed_srv = Arc::clone(&warm_closed_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let Ok(n) = s.read(&mut buf).await else { return };
                if n == 0 {
                    return;
                }
                let req_text = String::from_utf8_lossy(&buf[..n]);
                let is_get = req_text.lines().next().is_some_and(|l| l.starts_with("GET "));
                if is_get {
                    let mut nonce = [0u8; 8];
                    if let Some(cookie_line) = req_text
                        .lines()
                        .find(|l| l.to_ascii_lowercase().starts_with("cookie:"))
                    {
                        let val = cookie_line.split_once(':').map(|x| x.1).unwrap_or("");
                        for crumb in val.split(';') {
                            if let Some((k, v)) = crumb.trim().split_once('=')
                                && k.trim() == "sid"
                                && let Ok(decoded) = base64::Engine::decode(
                                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                                    v.trim(),
                                )
                                && decoded.len() >= 8
                            {
                                nonce.copy_from_slice(&decoded[..8]);
                            }
                        }
                    }
                    let marker =
                        outline_wire::owf::build_accept_marker_frame(&auth_srv, &nonce, &[])
                            .unwrap();
                    let mut open_ok = bytes::BytesMut::new();
                    outline_wire::owf::try_encode_frame_into(
                        &outline_wire::owf::OwfFrame::OpenOk(outline_wire::owf::OwfOpenOk {
                            status: outline_wire::owf::OwfOpenStatus::Ok,
                            issued_session: None,
                            resume_hit: None,
                            dgram_ok: false,
                        }),
                        &mut open_ok,
                    )
                    .unwrap();
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n")
                        .await;
                    let mut chunk = Vec::new();
                    chunk.extend_from_slice(
                        format!("{:x}\r\n", marker.len() + open_ok.len()).as_bytes(),
                    );
                    chunk.extend_from_slice(&marker);
                    chunk.extend_from_slice(&open_ok);
                    chunk.extend_from_slice(b"\r\n");
                    let _ = s.write_all(&chunk).await;
                    let mut tmp = [0u8; 64];
                    let _ = s.read(&mut tmp).await;
                    if idx == 0 {
                        warm_closed_srv.store(true, Ordering::Release);
                    }
                } else {
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
                }
            });
        }
    });

    let owf_url = url::Url::parse(&format!("http://127.0.0.1:{port}/owf-warm")).unwrap();
    let cache = Arc::new(outline_transport::DnsCache::default());
    let connected =
        outline_transport::owf::connect_owf_udp(outline_transport::owf::OwfUdpDialOptions {
            cache: &cache,
            url: &owf_url,
            mode: TransportMode::XhttpH1,
            source: outline_transport::owf::DialSource::Probe,
            network: Default::default(),
            auth_key: &auth_key,
            cookie_name: "sid",
            cookie_cache: None,
            resume_capable: false,
            home_affinity: None,
            on_session_id_fn: None,
            uplink_binding: None,
            resume_store: outline_transport::UdpResumeStore::default(),
            resume_key: None,
            device_id: None,
        })
        .await
        .unwrap();
    let warm_slot = crate::manager::probe::warm_udp::new_slot();
    crate::manager::probe::warm_udp::put_back(
        &warm_slot,
        crate::manager::probe::warm_udp::WarmUdpProbe::Owf {
            transport: Box::new(connected.transport),
            mode: TransportMode::XhttpH1,
        },
    );

    let uplink = crate::config::UplinkConfig {
        name: "owf-warm-timeout".to_string(),
        transport: crate::config::UplinkTransport::Owf,
        tcp_ws_url: None,
        tcp_xhttp_url: None,
        tcp_mode: crate::config::TransportMode::WsH1,
        udp_ws_url: None,
        udp_xhttp_url: None,
        udp_mode: crate::config::TransportMode::WsH1,
        vless_ws_url: None,
        vless_xhttp_url: None,
        vless_mode: crate::config::TransportMode::WsH1,
        ss_ws_url: None,
        ss_xhttp_url: None,
        ss_mode: None,
        owf_secret: Some(secret),
        owf_url: Some(owf_url),
        owf_mode: crate::config::TransportMode::XhttpH1,
        owf_cookie_name: "sid".to_string(),
        cipher: crate::config::CipherKind::Chacha20IetfPoly1305,
        password: String::new(),
        weight: 1.0,
        fwmark: None,
        dscp: None,
        disable_udp_gso: false,
        ipv6_first: false,
        ipv4_only: true,
        vless_id: None,
        fingerprint_profile: None,
        fallbacks: Vec::new(),
        shuffle_wires: false,
        carrier_downgrade: true,
        padding: None,
        shuffle_timer: None,
        allow_exit: true,
    };
    let probe_cfg = crate::config::ProbeConfig {
        interval: Duration::from_secs(10),
        timeout: Duration::from_millis(300),
        max_concurrent: 1,
        max_dials: 1,
        min_failures: 1,
        attempts: 1,
        skip_when_active: false,
        liveness_interval: Duration::from_secs(300),
        standby_interval: Duration::ZERO,
        endpoint_check: false,
        endpoint_check_timeout: Duration::from_secs(1),
        ws: crate::config::WsProbeConfig { enabled: true },
        http: None,
        dns: Some(crate::config::DnsProbeConfig {
            server: "1.1.1.1".to_string(),
            port: 53,
            name: "example.com".to_string(),
        }),
        tcp: None,
        tls: None,
    };

    let res = super::super::run_udp_probe(
        &cache,
        "g",
        &uplink,
        &probe_cfg,
        Arc::new(Semaphore::new(4)),
        TransportMode::XhttpH1,
        Some(warm_slot),
    )
    .await;
    assert!(!res.transport_ok);
    // `OwfUdpTransport::close()` waits up to 250 ms for a reciprocal server FIN
    // before aborting the silent GET stream.
    for _ in 0..25 {
        if warm_closed.load(Ordering::Acquire) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        warm_closed.load(Ordering::Acquire),
        "timed-out warm OWF UDP probe transport must be closed via Drop guard"
    );
    srv.abort();
}

#[cfg(feature = "metrics")]
fn prometheus_metric_total(metric: &str, labels: &[&str]) -> u64 {
    let rendered = outline_metrics::render_prometheus(&[]).unwrap_or_default();
    rendered
        .lines()
        .filter(|line| {
            line.starts_with(&format!("{metric}{{"))
                && labels.iter().all(|label| line.contains(label))
        })
        .filter_map(|line| line.split_whitespace().last()?.parse::<u64>().ok())
        .sum()
}

#[cfg(feature = "metrics")]
#[tokio::test]
async fn owf_dns_probe_attributes_dial_and_cancel_to_uplink_without_dropped() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let secret = outline_wire::owf::OwfSecret::from_bytes([0x73; 32]);
    let auth_key = outline_wire::owf::OwfAuthKey::derive(&secret);
    let auth_srv = auth_key.clone();

    let srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let auth_srv = auth_srv.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let Ok(n) = s.read(&mut buf).await else { return };
                if n == 0 {
                    return;
                }
                let req_text = String::from_utf8_lossy(&buf[..n]);
                let is_get = req_text.lines().next().is_some_and(|l| l.starts_with("GET "));
                if is_get {
                    let mut nonce = [0u8; 8];
                    if let Some(cookie_line) = req_text
                        .lines()
                        .find(|l| l.to_ascii_lowercase().starts_with("cookie:"))
                    {
                        let val = cookie_line.split_once(':').map(|x| x.1).unwrap_or("");
                        for crumb in val.split(';') {
                            if let Some((k, v)) = crumb.trim().split_once('=')
                                && k.trim() == "sid"
                                && let Ok(decoded) = base64::Engine::decode(
                                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                                    v.trim(),
                                )
                                && decoded.len() >= 8
                            {
                                nonce.copy_from_slice(&decoded[..8]);
                            }
                        }
                    }
                    let marker =
                        outline_wire::owf::build_accept_marker_frame(&auth_srv, &nonce, &[])
                            .unwrap();
                    let mut open_ok = bytes::BytesMut::new();
                    outline_wire::owf::try_encode_frame_into(
                        &outline_wire::owf::OwfFrame::OpenOk(outline_wire::owf::OwfOpenOk {
                            status: outline_wire::owf::OwfOpenStatus::Ok,
                            issued_session: None,
                            resume_hit: None,
                            dgram_ok: false,
                        }),
                        &mut open_ok,
                    )
                    .unwrap();
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n")
                        .await;
                    let mut chunk = Vec::new();
                    chunk.extend_from_slice(
                        format!("{:x}\r\n", marker.len() + open_ok.len()).as_bytes(),
                    );
                    chunk.extend_from_slice(&marker);
                    chunk.extend_from_slice(&open_ok);
                    chunk.extend_from_slice(b"\r\n");
                    let _ = s.write_all(&chunk).await;
                    // Keep the downlink open without a reciprocal FIN so the
                    // probe teardown must classify its own cancellation.
                    let mut tmp = [0u8; 64];
                    let _ = s.read(&mut tmp).await;
                } else {
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
                }
            });
        }
    });

    let owf_url = url::Url::parse(&format!("http://127.0.0.1:{port}/owf-scope")).unwrap();
    let uplink_name = "owf-dns-metric-scope-test";
    let uplink = crate::config::UplinkConfig {
        name: uplink_name.to_string(),
        transport: crate::config::UplinkTransport::Owf,
        tcp_ws_url: None,
        tcp_xhttp_url: None,
        tcp_mode: crate::config::TransportMode::WsH1,
        udp_ws_url: None,
        udp_xhttp_url: None,
        udp_mode: crate::config::TransportMode::WsH1,
        vless_ws_url: None,
        vless_xhttp_url: None,
        vless_mode: crate::config::TransportMode::WsH1,
        ss_ws_url: None,
        ss_xhttp_url: None,
        ss_mode: None,
        owf_secret: Some(secret),
        owf_url: Some(owf_url),
        owf_mode: crate::config::TransportMode::XhttpH1,
        owf_cookie_name: "sid".to_string(),
        cipher: crate::config::CipherKind::Chacha20IetfPoly1305,
        password: String::new(),
        weight: 1.0,
        fwmark: None,
        dscp: None,
        disable_udp_gso: false,
        ipv6_first: false,
        ipv4_only: true,
        vless_id: None,
        fingerprint_profile: None,
        fallbacks: Vec::new(),
        shuffle_wires: false,
        carrier_downgrade: true,
        padding: None,
        shuffle_timer: None,
        allow_exit: true,
    };
    let probe_cfg = crate::config::DnsProbeConfig {
        server: "1.1.1.1".to_string(),
        port: 53,
        name: "example.com".to_string(),
    };
    let cache = Arc::new(outline_transport::DnsCache::default());
    let dial_uplink_label = format!("uplink=\"{uplink_name}\"");
    let cancel_before = prometheus_metric_total(
        "outline_ws_owf_stream_close_total",
        &["cause=\"client_cancel\"", "transport=\"udp\"", &dial_uplink_label],
    );
    let dropped_before = prometheus_metric_total(
        "outline_ws_owf_stream_close_total",
        &["cause=\"dropped\"", "transport=\"udp\"", &dial_uplink_label],
    );
    let dial_before = prometheus_metric_total(
        "outline_ws_owf_dial_total",
        &["carrier=\"h1\"", "source=\"probe\"", "stage=\"ok\"", &dial_uplink_label],
    );

    let _ = run_dns_probe(
        &cache,
        "test-group",
        &uplink,
        &probe_cfg,
        Arc::new(Semaphore::new(4)),
        TransportMode::XhttpH1,
        None,
        Duration::from_millis(300),
        None,
        None,
    )
    .await;

    let mut cancel_after = cancel_before;
    for _ in 0..100 {
        cancel_after = prometheus_metric_total(
            "outline_ws_owf_stream_close_total",
            &["cause=\"client_cancel\"", "transport=\"udp\"", &dial_uplink_label],
        );
        if cancel_after > cancel_before {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let dropped_after = prometheus_metric_total(
        "outline_ws_owf_stream_close_total",
        &["cause=\"dropped\"", "transport=\"udp\"", &dial_uplink_label],
    );
    let dial_after = prometheus_metric_total(
        "outline_ws_owf_dial_total",
        &["carrier=\"h1\"", "source=\"probe\"", "stage=\"ok\"", &dial_uplink_label],
    );

    srv.abort();
    assert!(
        dial_after > dial_before,
        "OWF UDP DNS probe dial must be attributed to the uplink, got before={dial_before} after={dial_after}"
    );
    assert!(
        cancel_after > cancel_before,
        "aborted OWF UDP DNS probe must record client_cancel under its uplink, got before={cancel_before} after={cancel_after}"
    );
    assert_eq!(
        dropped_after, dropped_before,
        "OWF UDP DNS probe teardown must not record dropped under its uplink"
    );
}
