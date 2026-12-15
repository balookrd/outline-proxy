use super::{OWF_H3_CARRIER_CAP, OWF_H3_CARRIER_MAX, OWF_H3_CARRIER_MIN, OwfH3Key};
use crate::fingerprint_profile::TlsFingerprint;
use crate::h3::choose_slot;

fn loads(open: &[u64]) -> Vec<Option<u64>> {
    let mut slots: Vec<Option<u64>> = open.iter().copied().map(Some).collect();
    slots.resize(OWF_H3_CARRIER_MAX as usize, None);
    slots
}

fn pick(open: &[u64]) -> u8 {
    choose_slot(&loads(open), OWF_H3_CARRIER_MIN, OWF_H3_CARRIER_CAP)
}

#[test]
fn owf_h3_pool_spreads_to_min_then_packs_until_cap() {
    assert_eq!(pick(&[]), 0);
    assert_eq!(pick(&[1]), 1);
    assert_eq!(pick(&[5, 3]), 1);
    assert_eq!(pick(&[OWF_H3_CARRIER_CAP, OWF_H3_CARRIER_CAP]), 2);
}

#[test]
fn owf_h3_keys_isolate_browser_family_and_dscp() {
    let none = crate::SocketMark::default();
    let k1 = OwfH3Key::new("example.com", 443, false, none, false, 0, TlsFingerprint::Chromium);
    let k2 = OwfH3Key::new("example.com", 443, false, none, false, 0, TlsFingerprint::Firefox);
    let k3 = OwfH3Key::new(
        "example.com",
        443,
        false,
        crate::SocketMark::with_dscp(Some(46)),
        false,
        0,
        TlsFingerprint::Chromium,
    );
    let k4_v6 = OwfH3Key::new("example.com", 443, true, none, false, 0, TlsFingerprint::Chromium);
    assert_ne!(k1, k2);
    assert_ne!(k1, k3);
    assert_ne!(k1.pool(), k3.pool());
    assert_ne!(k1, k4_v6);
    assert_ne!(k1.pool(), k4_v6.pool());
}

#[cfg(feature = "h3")]
#[tokio::test]
async fn owf_h3_pool_redials_when_server_sends_goaway() {
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bytes::BytesMut;
    use http::{Response, StatusCode};
    use outline_wire::TargetAddr;
    use outline_wire::owf::{
        OwfFrame, OwfOpenOk, OwfOpenStatus, OwfStreamDecoder,
        build_accept_marker_frame as try_build_accept_marker_frame, try_encode_frame_into,
        verify_cookie_headers,
    };
    use url::Url;

    use crate::DnsCache;
    use crate::config::TransportMode;
    use crate::dial_plan::DialNetworkOptions;
    use crate::guards::AbortOnDrop;
    use crate::owf::{DialSource, OwfCookieCache, OwfDialOptions, connect_owf_tcp};

    let auth_key = crate::owf::tests::test_auth_key();
    let (cert_der, server_config) = crate::owf::tests::test_quic_server_config();
    crate::tls::install_test_tls_root(cert_der);

    let udp = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("udp bind");
    let port = udp.local_addr().unwrap().port();
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config),
        udp,
        Arc::new(quinn::TokioRuntime),
    )
    .expect("quinn server endpoint");

    let quic_accepts = Arc::new(AtomicUsize::new(0));
    let quic_accepts_srv = Arc::clone(&quic_accepts);
    let auth_srv = auth_key.clone();

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let conn_idx = quic_accepts_srv.fetch_add(1, Ordering::SeqCst);
            let auth = auth_srv.clone();
            tokio::spawn(async move {
                let conn = incoming.await.expect("quic accept");
                let mut h3_conn = h3::server::Connection::new(h3_quinn::Connection::new(conn))
                    .await
                    .expect("h3 conn");
                while let Ok(Some(resolver)) = h3_conn.accept().await {
                    let auth = auth.clone();
                    let (req, mut stream) = resolver.resolve_request().await.expect("resolve");
                    let now_sec = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs();
                    let (_user, nonce) = verify_cookie_headers(
                        req.headers(),
                        "sid",
                        &format!("localhost:{port}"),
                        "/owf-goaway",
                        now_sec,
                        std::iter::once(&auth),
                    )
                    .expect("valid cookie");
                    let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                    stream.send_response(resp).await.expect("send_response");
                    let marker = try_build_accept_marker_frame(&auth, &nonce, &[0u8; 4]).unwrap();
                    stream.send_data(marker).await.expect("send marker");

                    tokio::spawn(async move {
                        use bytes::Buf;
                        let mut dec = OwfStreamDecoder::new();
                        let mut buf = BytesMut::new();
                        while let Ok(Some(mut chunk)) = stream.recv_data().await {
                            let len = chunk.remaining();
                            buf.extend_from_slice(&chunk.copy_to_bytes(len));
                            while let Ok(Some(f)) = dec.decode(&mut buf) {
                                if matches!(f, OwfFrame::Open(_)) {
                                    let mut out = BytesMut::new();
                                    try_encode_frame_into(
                                        &OwfFrame::OpenOk(OwfOpenOk {
                                            status: OwfOpenStatus::Ok,
                                            issued_session: None,
                                            resume_hit: None,
                                            dgram_ok: false,
                                        }),
                                        &mut out,
                                    )
                                    .unwrap();
                                    let _ = stream.send_data(out.freeze()).await;
                                } else if matches!(f, OwfFrame::Fin) {
                                    let mut out = BytesMut::new();
                                    try_encode_frame_into(&OwfFrame::Fin, &mut out).unwrap();
                                    let _ = stream.send_data(out.freeze()).await;
                                    let _ = stream.finish().await;
                                    return;
                                }
                            }
                        }
                    });

                    if conn_idx == 0 {
                        // Send H3 GOAWAY(0) after first stream without closing QUIC immediately.
                        let _ = h3_conn.shutdown(0).await;
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                        break;
                    }
                }
            });
        }
    }));

    let url = Url::parse(&format!("https://localhost:{port}/owf-goaway")).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();

    let mut c1 = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH3,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: false,
        home_affinity: None,
        device_id: None,
        resume: None,
        on_session_id: None,
    })
    .await
    .expect("first H3 connect");
    c1.writer.flush_pending_open().await.unwrap();
    c1.writer.finish().await.unwrap();
    assert_eq!(c1.reader.read_chunk().await.unwrap(), None);

    // Give GOAWAY a moment to reach the client H3 driver.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let mut c2 = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH3,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: false,
        home_affinity: None,
        device_id: None,
        resume: None,
        on_session_id: None,
    })
    .await
    .expect("second H3 connect must redial H3 instead of failing or downgrading to H2");
    assert_eq!(c2.downgraded_from, None, "must stay on H3 via redial");
    assert!(quic_accepts.load(Ordering::SeqCst) >= 2, "must open a fresh QUIC connection");
    c2.writer.flush_pending_open().await.unwrap();
    c2.writer.finish().await.unwrap();
    assert_eq!(c2.reader.read_chunk().await.unwrap(), None);
}

#[tokio::test]
async fn owf_h2_pool_burst_spreads_across_min_slots_without_exceeding_cap() {
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bytes::Bytes;
    use http::{Request, Response, StatusCode};
    use http_body_util::{BodyExt, Empty, combinators::BoxBody};
    use hyper::body::Incoming;
    use hyper::server::conn::http2::Builder as H2ServerBuilder;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let tcp_accepts = Arc::new(AtomicUsize::new(0));
    let tcp_accepts_srv = Arc::clone(&tcp_accepts);

    let _srv = crate::guards::AbortOnDrop::new(tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tcp_accepts_srv.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    let body: BoxBody<Bytes, std::convert::Infallible> = Empty::new().boxed();
                    Ok::<_, std::convert::Infallible>(
                        Response::builder().status(StatusCode::OK).body(body).unwrap(),
                    )
                });
                let _ = H2ServerBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    }));

    let mut set = tokio::task::JoinSet::new();
    for _ in 0..40 {
        let host = format!("burst-test-{}", addr.port());
        set.spawn(async move {
            crate::owf::h2_pool::acquire(
                addr,
                &host,
                addr.port(),
                false,
                crate::SocketMark::default(),
            )
            .await
            .expect("acquire")
        });
    }
    let mut carriers = Vec::new();
    while let Some(res) = set.join_next().await {
        carriers.push(res.unwrap());
    }

    let mut counts = std::collections::HashMap::<u64, usize>::new();
    for acq in &carriers {
        *counts.entry(acq.carrier.id()).or_default() += 1;
    }
    assert_eq!(
        tcp_accepts.load(Ordering::SeqCst),
        2,
        "cold burst of 40 must spread across OWF_H2_CARRIER_MIN=2 connections, got {counts:?}"
    );
    for (&id, &cnt) in &counts {
        assert!(cnt <= 32, "carrier {id} exceeded cap 32 with {cnt} sessions");
    }
}

#[cfg(feature = "h3")]
#[tokio::test]
async fn owf_h3_pool_timeout_is_tagged_as_l4_connect_error() {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use crate::guards::AbortOnDrop;

    struct ResetDialTimeout;
    impl Drop for ResetDialTimeout {
        fn drop(&mut self) {
            crate::dial_timeouts::set_dial_timeout(None);
        }
    }

    crate::dial_timeouts::set_dial_timeout(Some(Duration::from_secs(2)));
    let _reset = ResetDialTimeout;

    let udp = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("udp bind");
    let addr = udp.local_addr().expect("addr");
    // Reply with a 1-byte non-QUIC datagram so rx_datagrams > 0 bypasses L4Watchdog
    // and exercises the outer fresh_connect_timeout() in h3_session_pool::dial.
    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((_, peer)) = udp.recv_from(&mut buf).await {
            let _ = udp.send_to(&[0u8; 1], peer).await;
        }
    }));

    let host = format!("h3-timeout-{}", addr.port());
    let err =
        match super::acquire(addr, &host, addr.port(), crate::SocketMark::default(), false).await {
            Ok(_) => panic!("expected h3 pool acquire to time out"),
            Err(err) => err,
        };
    assert!(
        crate::find_typed::<crate::L4ConnectError>(&err).is_some(),
        "expected L4ConnectError in error chain, got: {err:#}"
    );
}

#[cfg(feature = "h3")]
#[tokio::test]
async fn owf_h3_open_ok_timeout_does_not_panic_on_stop_sending() {
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::time::Duration;

    use http::{Response, StatusCode};
    use outline_wire::TargetAddr;
    use outline_wire::owf::{
        build_accept_marker_frame as try_build_accept_marker_frame, verify_cookie_headers,
    };
    use url::Url;

    use crate::DnsCache;
    use crate::config::TransportMode;
    use crate::dial_plan::DialNetworkOptions;
    use crate::guards::AbortOnDrop;
    use crate::owf::{DialSource, OwfCookieCache, OwfDialOptions, connect_owf_tcp};

    let auth_key = crate::owf::tests::test_auth_key();
    let (cert_der, server_config) = crate::owf::tests::test_quic_server_config();
    crate::tls::install_test_tls_root(cert_der);

    let udp = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("udp bind");
    let port = udp.local_addr().unwrap().port();
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config),
        udp,
        Arc::new(quinn::TokioRuntime),
    )
    .expect("quinn server endpoint");

    let auth_srv = auth_key.clone();
    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let auth = auth_srv.clone();
            tokio::spawn(async move {
                let conn = incoming.await.expect("quic accept");
                let mut h3_conn = h3::server::Connection::new(h3_quinn::Connection::new(conn))
                    .await
                    .expect("h3 conn");
                while let Ok(Some(resolver)) = h3_conn.accept().await {
                    let auth = auth.clone();
                    let (req, mut stream) = resolver.resolve_request().await.expect("resolve");
                    let now_sec = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs();
                    let (_user, nonce) = verify_cookie_headers(
                        req.headers(),
                        "sid",
                        &format!("localhost:{port}"),
                        "/owf-open-ok-timeout",
                        now_sec,
                        std::iter::once(&auth),
                    )
                    .expect("valid cookie");
                    let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                    stream.send_response(resp).await.expect("send_response");
                    let marker = try_build_accept_marker_frame(&auth, &nonce, &[0u8; 4]).unwrap();
                    stream.send_data(marker).await.expect("send marker");
                    // Keep the H3 stream open without sending OPEN_OK so the client's
                    // wait_for_open_ok_with_deadline cancels `recv_data()` while Pending.
                    tokio::spawn(async move {
                        let _keep_stream = stream;
                        tokio::time::sleep(Duration::from_secs(30)).await;
                    });
                }
            });
        }
    }));

    let url = Url::parse(&format!("https://localhost:{port}/owf-open-ok-timeout")).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let mut conn = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH3,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: true,
        home_affinity: None,
        device_id: None,
        resume: Some((outline_wire::SessionId::from_bytes([1u8; 16]), 0)),
        on_session_id: None,
    })
    .await
    .expect("connect_owf_tcp");
    conn.writer.flush_pending_open().await.expect("flush_pending_open");

    let err = conn
        .reader
        .consume_ack_prefix_with_timeout(Duration::from_millis(150))
        .await
        .expect_err("OPEN_OK must time out without panicking");
    let msg = format!("{err:#}");
    assert!(msg.contains("OPEN_OK timed out"), "expected OPEN_OK timeout error, got: {msg}");
}

#[cfg(feature = "h3")]
#[tokio::test]
async fn h3_quinn_recv_stream_stop_sending_and_id_while_poll_data_pending() {
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::task::{Context, Poll};
    use std::time::Duration;

    use crate::guards::AbortOnDrop;
    use bytes::Bytes;
    use h3::quic::{BidiStream as _, OpenStreams as _, RecvStream as _};

    let (cert_der, server_config) = crate::owf::tests::test_quic_server_config();
    crate::tls::install_test_tls_root(cert_der);

    let udp = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("udp bind");
    let addr = udp.local_addr().unwrap();
    let server_ep = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config),
        udp,
        Arc::new(quinn::TokioRuntime),
    )
    .expect("server endpoint");

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        if let Some(incoming) = server_ep.accept().await {
            let conn = incoming.await.expect("accept");
            if let Ok((_send, _recv)) = conn.accept_bi().await {
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        }
    }));

    let client_cfg = crate::quic::h3_quic_client_config();
    let mut client_ep =
        quinn::Endpoint::client((Ipv4Addr::LOCALHOST, 0).into()).expect("client endpoint");
    client_ep.set_default_client_config(client_cfg);
    let conn = client_ep
        .connect(addr, "localhost")
        .expect("connect")
        .await
        .expect("handshake");

    let mut opener = h3_quinn::Connection::new(conn);
    let bidi: h3_quinn::BidiStream<Bytes> = std::future::poll_fn(|cx| opener.poll_open_bidi(cx))
        .await
        .expect("open_bidi");
    let (_send, mut recv) = bidi.split();

    let waker = futures_util::task::noop_waker();
    let mut cx = Context::from_waker(&waker);
    // First poll_data moves the inner quinn::RecvStream into read_chunk_fut and returns Pending.
    assert!(matches!(recv.poll_data(&mut cx), Poll::Pending));

    // Must not panic while poll_data is Pending (h3-quinn 0.0.10 panicked on unwrap() here).
    let _id = recv.recv_id();
    recv.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED.value());
    // Subsequent poll_data after stop_sending must not hit unreachable!().
    assert!(matches!(recv.poll_data(&mut cx), Poll::Ready(Ok(None))));
}
