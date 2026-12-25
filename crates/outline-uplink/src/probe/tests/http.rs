use super::*;
use crate::probe::tests::spawn_vless_loopback;

/// Regression for the "VLESS HTTP probe leaks SOCKS5 target_wire into
/// the upstream stream" bug: with `needs_socks5_target = false` the
/// fake VLESS server must see exactly the HTTP HEAD request — no atyp
/// / addr / port prefix. Equivalent to the live behavior on a VLESS
/// uplink (any transport mode), since target is already encoded in
/// the VLESS request header.
#[tokio::test]
async fn vless_http_probe_does_not_prefix_socks5_target() {
    let (mut writer, mut reader, server) =
        spawn_vless_loopback(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");

    let dummy_target = TargetAddr::Domain("example.com".to_string(), 80)
        .to_wire_bytes()
        .unwrap();
    let bytes = BytesRecorder {
        group: "g",
        uplink: "u",
        transport: "tcp",
        probe: "http",
    };
    let result = exchange_http_probe(
        &mut writer,
        &mut reader,
        "example.com",
        80,
        "/",
        &dummy_target,
        false, // VLESS path
        &bytes,
    )
    .await
    .expect("exchange_http_probe failed");
    assert!(result.status_ok, "fake server returned 200; probe should report status_ok");

    // Drop the writer so the server task observes a clean EOF and the
    // capture future resolves.
    writer.close().await.unwrap();
    let capture = server.await.unwrap().unwrap();

    let app = String::from_utf8(capture.app_stream).unwrap();
    assert!(
        app.starts_with("HEAD / HTTP/1.1\r\n"),
        "VLESS app stream should start with the HEAD request — got: {app:?}"
    );
    assert!(
        !app.contains("\x02example.com"),
        "VLESS app stream must not contain a SOCKS5 atyp/host prefix — got: {app:?}"
    );
}

/// Symmetric positive control: with `needs_socks5_target = true` (the
/// pre-fix behavior, still correct for SS-AEAD uplinks) the captured
/// server-side stream MUST contain the SOCKS5 atyp prefix ahead of
/// the HTTP request. Pinning this guards against accidentally
/// flipping the default for SS uplinks.
#[tokio::test]
async fn ss_style_http_probe_prefixes_socks5_target() {
    let (mut writer, mut reader, server) =
        spawn_vless_loopback(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");

    let target = TargetAddr::Domain("example.com".to_string(), 80);
    let target_wire = target.to_wire_bytes().unwrap();
    let bytes = BytesRecorder {
        group: "g",
        uplink: "u",
        transport: "tcp",
        probe: "http",
    };
    let _ = exchange_http_probe(
        &mut writer,
        &mut reader,
        "example.com",
        80,
        "/",
        &target_wire,
        true, // SS path
        &bytes,
    )
    .await
    .expect("exchange_http_probe failed");

    writer.close().await.unwrap();
    let capture = server.await.unwrap().unwrap();
    // With needs_socks5_target=true the captured app stream begins
    // with the SOCKS5 atyp/host/port wire form, not "HEAD".
    assert!(
        capture.app_stream.starts_with(&target_wire),
        "SS-style probe must prefix target_wire to the app stream"
    );
}

/// Carrier-only OWF probe (`[probe.ws] enabled = true` without an app probe)
/// must verify the carrier + accept marker WITHOUT flushing the pending `OPEN`
/// frame to an exit target. Flushing it opens a real upstream connect attempt
/// on the server (and `finish()` would then send a FIN after it), polluting
/// upstream-connect metrics and breaking home-affinity isolation checks.
#[tokio::test]
async fn owf_carrier_probe_does_not_flush_open_to_an_exit_target() {
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use base64::Engine;
    use outline_wire::owf::{
        OwfAuthKey, OwfSecret, build_accept_marker_frame as try_build_accept_marker_frame,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let secret = OwfSecret::from_bytes([0x44; 32]);
    let auth_key = OwfAuthKey::derive(&secret);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let port = listener.local_addr().unwrap().port();
    let posts = Arc::new(AtomicUsize::new(0));
    let posts_srv = Arc::clone(&posts);

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let auth = auth_key.clone();
            let posts = Arc::clone(&posts_srv);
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
                if first_line.starts_with("GET ") {
                    let mut nonce = [0u8; 8];
                    if let Some(cookie_line) = req_text
                        .lines()
                        .find(|l| l.to_ascii_lowercase().starts_with("cookie:"))
                    {
                        let val = cookie_line.split_once(':').map(|x| x.1).unwrap_or("");
                        for crumb in val.split(';') {
                            if let Some((k, v)) = crumb.trim().split_once('=')
                                && k.trim() == "sid"
                                && let Ok(decoded) =
                                    base64::engine::general_purpose::URL_SAFE_NO_PAD
                                        .decode(v.trim())
                                && decoded.len() >= 8
                            {
                                nonce.copy_from_slice(&decoded[..8]);
                            }
                        }
                    }
                    let marker = try_build_accept_marker_frame(&auth, &nonce, &[]).unwrap();
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
                        marker.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes()).await;
                    let _ = stream.write_all(&marker).await;
                    let _ = stream.write_all(b"\r\n0\r\n\r\n").await;
                } else if first_line.starts_with("POST ") {
                    posts.fetch_add(1, Ordering::SeqCst);
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                        .await;
                }
            });
        }
    });

    let uplink = make_test_owf_uplink(port, TransportMode::XhttpH1);
    let cache = DnsCache::default();
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        crate::probe::run_owf_carrier_probe(
            &cache,
            &uplink,
            TransportMode::XhttpH1,
            Arc::new(Semaphore::new(2)),
        ),
    )
    .await
    .expect("carrier probe timed out");
    assert!(result.is_ok(), "carrier probe must accept the marker: {result:?}");
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(
        posts.load(Ordering::SeqCst),
        0,
        "carrier-only OWF probe must not flush OPEN/POST to an exit target"
    );
    server.abort();
}

fn make_test_owf_uplink(port: u16, mode: TransportMode) -> UplinkConfig {
    let secret = outline_wire::owf::OwfSecret::from_bytes([0x44; 32]);
    let owf_url = Url::parse(&format!("http://127.0.0.1:{port}/owf")).unwrap();
    UplinkConfig {
        name: "owf-http-test".to_string(),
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
        owf_secret: Some(secret),
        owf_url: Some(owf_url),
        owf_mode: mode,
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
    }
}

#[tokio::test]
async fn owf_http_probe_reuses_and_retains_warm_tcp_slot_for_h2() {
    let (writer, reader, server) = spawn_vless_loopback(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
    );
    let slot = warm_tcp::new_slot();
    warm_tcp::put_back(
        &slot,
        WarmTcpProbe::Owf {
            writer,
            reader,
            mode: TransportMode::XhttpH2,
            target: ("example.com".to_string(), 80),
        },
    );

    let uplink = make_test_owf_uplink(1, TransportMode::XhttpH2);
    let url = Url::parse("http://example.com/").unwrap();
    let cache = DnsCache::default();
    let flag = Arc::new(AtomicBool::new(false));
    let (ok, downgraded) = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        run_http_probe(
            &cache,
            "g",
            &uplink,
            &url,
            Arc::new(Semaphore::new(2)),
            TransportMode::XhttpH2,
            std::time::Duration::from_secs(10),
            Some(&slot),
            Some(Arc::clone(&flag)),
            None,
        ),
    )
    .await
    .expect("run_http_probe timed out")
    .expect("run_http_probe on warm Owf slot");

    assert!(ok);
    assert!(downgraded.is_none());
    assert!(
        warm_tcp::peek_matches(&slot, TransportMode::XhttpH2, "example.com", 80),
        "warm Owf H2 slot must be retained after keep-alive 200 OK"
    );
    warm_tcp::clear(&slot);
    let _ = server.await;

    // Keepalive tick must also work on WarmTcpProbe::Owf and retain the slot.
    let (ka_writer, ka_reader, ka_server) = spawn_vless_loopback(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
    );
    warm_tcp::put_back(
        &slot,
        WarmTcpProbe::Owf {
            writer: ka_writer,
            reader: ka_reader,
            mode: TransportMode::XhttpH2,
            target: ("example.com".to_string(), 80),
        },
    );
    let raw_req = b"HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: keep-alive\r\n\r\n";
    let ka_rtt = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        warm_tcp::keepalive_tick(&slot, raw_req),
    )
    .await
    .expect("keepalive_tick timed out");
    assert!(ka_rtt.is_some(), "warm_tcp::keepalive_tick must succeed on Owf slot");
    assert!(warm_tcp::peek_matches(&slot, TransportMode::XhttpH2, "example.com", 80));

    warm_tcp::clear(&slot);
    let _ = ka_server.await;
}

#[tokio::test]
async fn owf_http_probe_stale_warm_slot_retries_fresh_dial_and_does_not_retain_h1() {
    use std::net::Ipv4Addr;

    use bytes::BytesMut;
    use outline_wire::owf::{
        OwfAuthKey, OwfFrame, OwfOpenOk, OwfOpenStatus, OwfSecret,
        build_accept_marker_frame as try_build_accept_marker_frame, try_encode_frame_into,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let secret = OwfSecret::from_bytes([0x44; 32]);
    let auth_key = OwfAuthKey::derive(&secret);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let port = listener.local_addr().unwrap().port();

    let server_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let auth_req = auth_key.clone();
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
                    let mut body = BytesMut::new();
                    body.extend_from_slice(&marker);
                    try_encode_frame_into(
                        &OwfFrame::OpenOk(OwfOpenOk {
                            status: OwfOpenStatus::Ok,
                            issued_session: None,
                            resume_hit: None,
                            dgram_ok: false,
                        }),
                        &mut body,
                    )
                    .unwrap();
                    try_encode_frame_into(
                        &OwfFrame::Data(bytes::Bytes::from_static(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
                        )),
                        &mut body,
                    )
                    .unwrap();
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.write_all(b"\r\n0\r\n\r\n").await;
                } else {
                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
            });
        }
    });

    // Put a dead transport (aborted server -> immediate EOF) into the warm slot.
    let (dead_writer, dead_reader, dead_server) = spawn_vless_loopback(b"");
    dead_server.abort();
    let _ = dead_server.await;
    let slot = warm_tcp::new_slot();
    warm_tcp::put_back(
        &slot,
        WarmTcpProbe::Owf {
            writer: dead_writer,
            reader: dead_reader,
            mode: TransportMode::XhttpH1,
            target: ("example.com".to_string(), 80),
        },
    );

    let uplink = make_test_owf_uplink(port, TransportMode::XhttpH1);
    let url = Url::parse("http://example.com/").unwrap();
    let cache = DnsCache::default();
    let flag = Arc::new(AtomicBool::new(false));
    let (ok, _downgraded) = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        run_http_probe(
            &cache,
            "g",
            &uplink,
            &url,
            Arc::new(Semaphore::new(2)),
            TransportMode::XhttpH1,
            std::time::Duration::from_secs(10),
            Some(&slot),
            Some(Arc::clone(&flag)),
            None,
        ),
    )
    .await
    .expect("run_http_probe timed out")
    .expect("stale warm slot must retry fresh dial and succeed");

    assert!(ok);
    assert!(flag.load(Ordering::Acquire), "fresh dial retry must confirm OWF carrier");
    assert!(
        !warm_tcp::peek_matches(&slot, TransportMode::XhttpH1, "example.com", 80),
        "OWF XhttpH1 must never retain a warm TCP slot"
    );

    server_task.abort();
}

#[tokio::test]
async fn owf_warm_tcp_probe_non_2xx_response_still_confirms_carrier() {
    let (writer, reader, server) =
        spawn_vless_loopback(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n");
    let slot = warm_tcp::new_slot();
    warm_tcp::put_back(
        &slot,
        WarmTcpProbe::Owf {
            writer,
            reader,
            mode: TransportMode::XhttpH2,
            target: ("example.com".to_string(), 80),
        },
    );

    let uplink = make_test_owf_uplink(1, TransportMode::XhttpH2);
    let url = Url::parse("http://example.com/").unwrap();
    let cache = DnsCache::default();
    let flag = Arc::new(AtomicBool::new(false));
    let (ok, downgraded) = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        run_http_probe(
            &cache,
            "g",
            &uplink,
            &url,
            Arc::new(Semaphore::new(2)),
            TransportMode::XhttpH2,
            std::time::Duration::from_secs(10),
            Some(&slot),
            Some(Arc::clone(&flag)),
            None,
        ),
    )
    .await
    .expect("run_http_probe timed out")
    .expect("warm non-2xx HTTP response should return Ok((false, None))");

    assert!(!ok, "HTTP 500 should report status_ok = false");
    assert!(downgraded.is_none());
    assert!(
        flag.load(Ordering::Acquire),
        "warm OWF pipe receiving a valid HTTP response must confirm carrier even on non-2xx"
    );

    warm_tcp::clear(&slot);
    let _ = server.await;
}

#[test]
fn warm_http_probe_budget_is_capped_and_leaves_headroom_for_fresh_redial() {
    use std::time::Duration;

    assert_eq!(warm_http_probe_budget(Duration::from_secs(10)), Duration::from_secs(2));
    assert_eq!(warm_http_probe_budget(Duration::from_secs(3)), Duration::from_secs(1));
}

#[tokio::test]
async fn warm_tcp_probe_rejects_mismatched_target_host_or_port() {
    let (writer, reader, server) = spawn_vless_loopback(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
    );
    let slot = warm_tcp::new_slot();
    warm_tcp::put_back(
        &slot,
        WarmTcpProbe::Owf {
            writer,
            reader,
            mode: TransportMode::XhttpH2,
            target: ("example.com".to_string(), 80),
        },
    );

    let uplink = make_test_owf_uplink(1, TransportMode::XhttpH2);
    // Different target host/port than what the warm pipe was dialed for:
    // must reject and drop the cached pipe instead of reusing it.
    let mismatched_url = Url::parse("http://other.example:8443/").unwrap();
    let cache = DnsCache::default();
    let res = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        run_http_probe(
            &cache,
            "g",
            &uplink,
            &mismatched_url,
            Arc::new(Semaphore::new(2)),
            TransportMode::XhttpH2,
            std::time::Duration::from_secs(2),
            Some(&slot),
            None,
            None,
        ),
    )
    .await
    .expect("run_http_probe timed out");

    assert!(
        res.is_err(),
        "mismatched probe target must not reuse cached warm pipe (expected fresh dial to closed port -> Err), got {res:?}"
    );
    assert!(slot.lock().is_none(), "mismatched warm slot must be cleared");
    drop(server);
}
