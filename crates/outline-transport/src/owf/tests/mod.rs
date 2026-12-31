mod carrier_reset;
mod client_cancel;
mod diagnostics;
mod pq;
mod udp;

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, StreamBody, combinators::BoxBody};
use hyper::body::{Frame, Incoming};
use hyper::server::conn::http2::Builder as H2ServerBuilder;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use outline_wire::owf::{
    OwfAuthKey, OwfFrame, OwfOpenOk, OwfOpenStatus, OwfResetCode, OwfSecret, OwfStreamDecoder,
    build_accept_marker_frame as try_build_accept_marker_frame, try_encode_frame_into,
    verify_cookie_headers,
};

pub(super) fn encode_frame_into(frame: &OwfFrame, out: &mut BytesMut) {
    try_encode_frame_into(frame, out).unwrap();
}

pub(super) fn build_accept_marker_frame(
    auth_key: &OwfAuthKey,
    cookie_nonce: &[u8; 8],
    extra_pad: &[u8],
) -> Bytes {
    try_build_accept_marker_frame(auth_key, cookie_nonce, extra_pad).unwrap()
}
use socks5_proto::TargetAddr;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use url::Url;

use crate::DnsCache;
use crate::config::TransportMode;
use crate::dial_plan::DialNetworkOptions;
use crate::guards::AbortOnDrop;
use crate::owf::{
    ConnectedOwfTcp, DialSource, OPEN_OK_TIMEOUT, OwfCookieCache, OwfDialOptions, connect_owf_tcp,
};
use crate::{OwfConfigRejected, find_typed};

pub(super) fn test_auth_key() -> OwfAuthKey {
    OwfAuthKey::derive(&OwfSecret::from_bytes([0x42; 32]))
}

#[test]
fn cookie_cache_reuses_identical_header_within_120s_bucket_and_rotates_on_next_bucket() {
    let cache = OwfCookieCache::new();
    let auth_key = test_auth_key();

    let (hdr1, nonce1) = cache
        .get_or_insert_with_now(&auth_key, "Example.COM", "/xh", "sid", 1200)
        .expect("cookie 1");
    let (hdr2, nonce2) = cache
        .get_or_insert_with_now(&auth_key, "example.com", "/xh", "sid", 1319)
        .expect("cookie 2 in same 120s bucket");

    assert_eq!(
        hdr1, hdr2,
        "cookie header must stay identical within 120s bucket for HPACK/QPACK"
    );
    assert_eq!(nonce1, nonce2, "cookie nonce must stay identical within 120s bucket");

    let (hdr3, nonce3) = cache
        .get_or_insert_with_now(&auth_key, "example.com", "/xh", "sid", 1320)
        .expect("cookie 3 in next 120s bucket");

    assert_ne!(hdr3, hdr1, "cookie header must rotate on next 120s bucket");
    assert_ne!(nonce3, nonce1, "cookie nonce must rotate on next 120s bucket");

    // Bounded LRU capacity (64 entries): inserting 65 distinct paths evicts the oldest.
    for i in 0..65 {
        let path = format!("/p/{i}");
        let _ = cache
            .get_or_insert_with_now(&auth_key, "example.com", &path, "sid", 1200)
            .expect("insert");
    }
    assert!(cache.len() <= 64, "cookie cache must be bounded to 64 entries");
}

#[test]
fn cookie_cache_quantizes_timestamp_to_120s_bucket_floor() {
    let cache = OwfCookieCache::new();
    let auth_key = test_auth_key();
    let now_unix_sec = 1_700_000_095u64;
    let expected_ts = ((now_unix_sec / 120) * 120) as u32;

    let (hdr, nonce) = cache
        .get_or_insert_with_now(&auth_key, "Example.COM", "/xh", "sid", now_unix_sec)
        .expect("cookie");
    let expected_token =
        outline_wire::owf::encode_cookie_token(&auth_key, nonce, expected_ts, "Example.COM", "/xh");
    assert_eq!(hdr.to_str().unwrap(), format!("sid={expected_token}"));
}

#[tokio::test]
async fn fallback_200_ok_html_empty_or_0x01_blob_aborts_before_sending_open_and_skips_h2_fallback()
{
    let auth_key = test_auth_key();

    // Case 1: H2 direct against 3 bogus 200 OK bodies (HTML, empty, 0x01 blob).
    for bogus_body in [
        Bytes::from_static(b"<html>ok</html>"),
        Bytes::new(),
        Bytes::from(vec![
            0x01, 20, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
        ]),
    ] {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let captured_body = Arc::new(tokio::sync::Mutex::new(Vec::<u8>::new()));
        let captured_clone = Arc::clone(&captured_body);
        let body_reply = bogus_body.clone();

        let _srv = AbortOnDrop::new(tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let svc = service_fn(move |req: Request<Incoming>| {
                let captured = Arc::clone(&captured_clone);
                let reply = body_reply.clone();
                async move {
                    let mut body = req.into_body();
                    tokio::spawn(async move {
                        while let Some(Ok(frame)) = body.frame().await {
                            if let Some(data) = frame.data_ref() {
                                captured.lock().await.extend_from_slice(data);
                            }
                        }
                    });
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(http::header::DATE, "Wed, 21 Oct 2015 07:28:00 GMT")
                            .body(Full::new(reply))
                            .unwrap(),
                    )
                }
            });
            let _ = H2ServerBuilder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(stream), svc)
                .await;
        }));

        let url = Url::parse(&format!("http://127.0.0.1:{}/owf", addr.port())).unwrap();
        let dns = DnsCache::default();
        let cache = OwfCookieCache::new();
        let err = match connect_owf_tcp(OwfDialOptions {
            cache: &dns,
            url: &url,
            mode: TransportMode::XhttpH2,
            source: DialSource::Traffic,
            network: DialNetworkOptions::default(),
            target: TargetAddr::Domain("example.com".into(), 443),
            auth_key: &auth_key,
            cookie_name: "sid",
            cookie_cache: Some(&cache),
            resume_capable: false,
            home_affinity: None,
            resume: None,
            on_session_id: None,
            device_id: None,
        })
        .await
        {
            Ok(_) => panic!("must reject bogus 200 OK body"),
            Err(e) => e,
        };

        assert!(
            find_typed::<OwfConfigRejected>(&err).is_some(),
            "error must carry OwfConfigRejected, got: {err:#}"
        );
        let req_bytes = captured_body.lock().await;
        assert!(
            req_bytes.is_empty(),
            "POST request body must stay empty before accept_tag verification, got {} bytes",
            req_bytes.len()
        );
    }

    // Case 2: Under feature "h3", H3 server returns bogus 200 OK; verify H2 fallback count == 0.
    #[cfg(feature = "h3")]
    {
        h3_fallback_rejection_skips_h2(&auth_key).await;
    }
}

#[cfg(feature = "h3")]
async fn bind_same_udp_tcp_port() -> (std::net::UdpSocket, TcpListener, u16) {
    for _ in 0..64 {
        let udp = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("udp bind");
        let port = udp.local_addr().unwrap().port();
        if let Ok(tcp) = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await {
            return (udp, tcp, port);
        }
    }
    panic!("failed to bind a loopback port free for both UDP and TCP");
}

#[cfg(feature = "h3")]
async fn h3_fallback_rejection_skips_h2(auth_key: &OwfAuthKey) {
    // Bind BOTH a UDP socket (for QUIC/H3) and a TCP listener (for H2) on the SAME port!
    let (udp, h2_listener, port) = bind_same_udp_tcp_port().await;
    let h2_hits = Arc::new(AtomicUsize::new(0));
    let h2_hits_srv = Arc::clone(&h2_hits);
    let _h2_guard = AbortOnDrop::new(tokio::spawn(async move {
        while let Ok((_s, _)) = h2_listener.accept().await {
            h2_hits_srv.fetch_add(1, Ordering::SeqCst);
        }
    }));

    let (cert_der, server_config) = test_quic_server_config();
    crate::tls::install_test_tls_root(cert_der.clone());
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config),
        udp,
        Arc::new(quinn::TokioRuntime),
    )
    .expect("quinn server endpoint");

    for bogus_body in [
        Bytes::from_static(b"<html>ok</html>"),
        Bytes::new(),
        Bytes::from(vec![
            0x01, 20, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
            0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
        ]),
    ] {
        let captured_body = Arc::new(tokio::sync::Mutex::new(Vec::<u8>::new()));
        let captured_clone = Arc::clone(&captured_body);
        let ep = endpoint.clone();
        let reply = bogus_body.clone();
        let _h3_task = AbortOnDrop::new(tokio::spawn(async move {
            if let Some(incoming) = ep.accept().await
                && let Ok(conn) = incoming.await
                && let Ok(mut h3_conn) =
                    h3::server::Connection::new(h3_quinn::Connection::new(conn)).await
                && let Ok(Some(resolver)) = h3_conn.accept().await
                && let Ok((_req, mut stream)) = resolver.resolve_request().await
            {
                let resp = Response::builder()
                    .status(StatusCode::OK)
                    .header(http::header::DATE, "Wed, 21 Oct 2015 07:28:00 GMT")
                    .body(())
                    .unwrap();
                let _ = stream.send_response(resp).await;
                if !reply.is_empty() {
                    let _ = stream.send_data(reply).await;
                }
                let _ = stream.finish().await;
                while let Ok(Some(mut chunk)) = stream.recv_data().await {
                    use bytes::Buf;
                    let len = chunk.remaining();
                    captured_clone
                        .lock()
                        .await
                        .extend_from_slice(&chunk.copy_to_bytes(len));
                }
            }
        }));

        let url = Url::parse(&format!("https://localhost:{port}/owf")).unwrap();
        let dns = DnsCache::default();
        let cache = OwfCookieCache::new();
        let err = match connect_owf_tcp(OwfDialOptions {
            cache: &dns,
            url: &url,
            mode: TransportMode::XhttpH3,
            source: DialSource::Traffic,
            network: DialNetworkOptions::default(),
            target: TargetAddr::Domain("example.com".into(), 443),
            auth_key,
            cookie_name: "sid",
            cookie_cache: Some(&cache),
            resume_capable: false,
            home_affinity: None,
            resume: None,
            on_session_id: None,
            device_id: None,
        })
        .await
        {
            Ok(_) => panic!("must reject bogus 200 OK body on H3"),
            Err(e) => e,
        };

        assert!(
            find_typed::<OwfConfigRejected>(&err).is_some(),
            "H3 error must carry OwfConfigRejected, got: {err:#}"
        );
        assert_eq!(
            h2_hits.load(Ordering::SeqCst),
            0,
            "must NOT fall back to H2 on OwfConfigRejected"
        );
        assert!(captured_body.lock().await.is_empty(), "POST body must stay empty");
    }
}

#[cfg(feature = "h3")]
#[tokio::test]
async fn slow_target_connect_4s_on_warm_h3_pool_does_not_trigger_stale_redial_or_duplicate_data() {
    let auth_key = test_auth_key();
    let (cert_der, server_config) = test_quic_server_config();
    crate::tls::install_test_tls_root(cert_der.clone());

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
    let client_payloads = Arc::new(tokio::sync::Mutex::new(Vec::<Bytes>::new()));
    let client_payloads_srv = Arc::clone(&client_payloads);
    let auth_srv = auth_key.clone();

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            quic_accepts_srv.fetch_add(1, Ordering::SeqCst);
            let payloads = Arc::clone(&client_payloads_srv);
            let auth = auth_srv.clone();
            tokio::spawn(async move {
                let conn = incoming.await.expect("quic accept");
                let mut h3_conn = h3::server::Connection::new(h3_quinn::Connection::new(conn))
                    .await
                    .expect("h3 conn");
                while let Ok(Some(resolver)) = h3_conn.accept().await {
                    let payloads = Arc::clone(&payloads);
                    let auth = auth.clone();
                    tokio::spawn(async move {
                        let (req, mut stream) = resolver.resolve_request().await.expect("resolve");
                        let now_sec = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_secs();
                        let (_user, nonce) = verify_cookie_headers(
                            req.headers(),
                            "sid",
                            &format!("localhost:{port}"),
                            "/owf",
                            now_sec,
                            std::iter::once(&auth),
                        )
                        .expect("valid cookie");
                        let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                        stream.send_response(resp).await.expect("send_response");
                        let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                        stream.send_data(marker).await.expect("send marker");

                        let mut dec = OwfStreamDecoder::new();
                        let mut buf = BytesMut::new();
                        let mut is_slow = false;
                        while let Ok(Some(mut chunk)) = stream.recv_data().await {
                            use bytes::Buf;
                            let len = chunk.remaining();
                            buf.extend_from_slice(&chunk.copy_to_bytes(len));
                            while let Ok(Some(frame)) = dec.decode(&mut buf) {
                                match frame {
                                    OwfFrame::Open(outline_wire::owf::OwfOpenMode::Fresh {
                                        target,
                                        ..
                                    }) => {
                                        is_slow = matches!(
                                            target,
                                            TargetAddr::Domain(ref h, _) if h == "slow.example.com"
                                        );
                                    },
                                    OwfFrame::Data(d) => {
                                        if is_slow {
                                            payloads.lock().await.push(d);
                                            tokio::time::sleep(Duration::from_secs(4)).await;
                                        }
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
                                            &OwfFrame::Data(Bytes::from_static(b"server-hello")),
                                            &mut out,
                                        );
                                        let _ = stream.send_data(out.freeze()).await;
                                        let _ = stream.finish().await;
                                        return;
                                    },
                                    _ => {},
                                }
                            }
                        }
                    });
                }
            });
        }
    }));

    let url = Url::parse(&format!("https://localhost:{port}/owf")).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();

    // 1. Warm up owf::h3_pool (OWF_H3_CARRIER_MIN = 2 slots).
    let ConnectedOwfTcp { writer: mut w1, reader: mut r1, .. } = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH3,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("warmup1.example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: false,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .expect("warm up dial 1");
    w1.send_chunk(b"warmup1").await.expect("warmup1 send");
    assert_eq!(
        r1.read_chunk().await.expect("warmup1 read").as_deref(),
        Some(b"server-hello".as_slice())
    );

    let ConnectedOwfTcp { writer: mut w2, reader: mut r2, .. } = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH3,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("warmup2.example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: false,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .expect("warm up dial 2");
    w2.send_chunk(b"warmup2").await.expect("warmup2 send");
    assert_eq!(
        r2.read_chunk().await.expect("warmup2 read").as_deref(),
        Some(b"server-hello".as_slice())
    );

    let warmed_accepts = quic_accepts.load(Ordering::SeqCst);

    // 2. Third dial uses warm h3_pool (reused = Some); target connect takes 4s (> reused_h3_open_budget).
    let ConnectedOwfTcp { writer: mut w3, reader: mut r3, .. } = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH3,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("slow.example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: false,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .expect("third dial on warm pool");
    w3.send_chunk(b"client-hello").await.expect("send client-hello");
    let reply = r3.read_chunk().await.expect("read server-hello");
    assert_eq!(reply.as_deref(), Some(b"server-hello".as_slice()));

    assert_eq!(
        quic_accepts.load(Ordering::SeqCst),
        warmed_accepts,
        "must reuse warm H3 connection without redial"
    );
    let seen = client_payloads.lock().await;
    assert_eq!(seen.len(), 1, "client data must arrive exactly once, got {}", seen.len());
    assert_eq!(seen[0].as_ref(), b"client-hello");
}

#[tokio::test]
async fn open_ok_timeout_aborts_without_resending_client_data() {
    let auth_key = test_auth_key();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    let open_count = Arc::new(AtomicUsize::new(0));
    let open_count_srv = Arc::clone(&open_count);
    let data_bytes = Arc::new(tokio::sync::Mutex::new(Vec::<u8>::new()));
    let data_bytes_srv = Arc::clone(&data_bytes);
    let auth_srv = auth_key.clone();

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let svc = service_fn(move |req: Request<Incoming>| {
            let open_count = Arc::clone(&open_count_srv);
            let data_bytes = Arc::clone(&data_bytes_srv);
            let auth = auth_srv.clone();
            async move {
                let now_sec = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let (_user, nonce) = verify_cookie_headers(
                    req.headers(),
                    "sid",
                    &format!("127.0.0.1:{}", addr.port()),
                    "/owf",
                    now_sec,
                    std::iter::once(&auth),
                )
                .expect("valid cookie");

                let (tx, rx) = mpsc::channel::<Bytes>(8);
                let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                tx.send(marker).await.unwrap();

                // Read client OPEN + DATA, but NEVER send OPEN_OK.
                let mut body = req.into_body();
                tokio::spawn(async move {
                    let _keep_tx_open = tx;
                    let mut dec = OwfStreamDecoder::new();
                    let mut buf = BytesMut::new();
                    while let Some(Ok(frame)) = body.frame().await {
                        if let Some(d) = frame.data_ref() {
                            buf.extend_from_slice(d);
                            while let Ok(Some(f)) = dec.decode(&mut buf) {
                                match f {
                                    OwfFrame::Open(_) => {
                                        open_count.fetch_add(1, Ordering::SeqCst);
                                    },
                                    OwfFrame::Data(payload) => {
                                        data_bytes.lock().await.extend_from_slice(&payload);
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
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{}/owf", addr.port())).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let ConnectedOwfTcp { mut writer, mut reader, .. } = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: false,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .expect("connect_owf_tcp");

    writer.send_chunk(b"client-hello").await.expect("send_chunk");
    // Give the H2 background task a moment to flush OPEN + DATA to the server,
    // then pause virtual time so the 14 s OPEN_OK_TIMEOUT fires immediately.
    tokio::time::sleep(Duration::from_millis(50)).await;
    tokio::time::pause();
    let err = reader
        .read_chunk()
        .await
        .expect_err("must time out waiting for OPEN_OK");
    assert!(
        err.to_string().contains("OPEN_OK") || err.to_string().contains("timed out"),
        "expected OPEN_OK timeout error, got: {err:#}"
    );
    assert_eq!(OPEN_OK_TIMEOUT, Duration::from_secs(14));
    assert_eq!(open_count.load(Ordering::SeqCst), 1, "OPEN must be sent only once");
    assert_eq!(
        data_bytes.lock().await.as_slice(),
        b"client-hello",
        "client data must not be resent"
    );
}

#[tokio::test]
async fn reader_treats_end_of_http_stream_without_fin_as_error() {
    let auth_key = test_auth_key();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let auth_srv = auth_key.clone();

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let svc = service_fn(move |req: Request<Incoming>| {
            let auth = auth_srv.clone();
            async move {
                let now_sec = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let (_user, nonce) = verify_cookie_headers(
                    req.headers(),
                    "sid",
                    &format!("127.0.0.1:{}", addr.port()),
                    "/owf",
                    now_sec,
                    std::iter::once(&auth),
                )
                .expect("valid cookie");

                let (tx, rx) = mpsc::channel::<Bytes>(8);
                let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                tx.send(marker).await.unwrap();

                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(20)).await;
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
                    encode_frame_into(&OwfFrame::Data(Bytes::from_static(b"part-1")), &mut out);
                    let _ = tx.send(out.freeze()).await;
                    // Close HTTP response body (END_STREAM) WITHOUT OwfFrame::Fin.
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
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{}/owf", addr.port())).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let ConnectedOwfTcp { mut writer, mut reader, .. } = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: false,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .expect("connect_owf_tcp");

    writer.send_chunk(b"hello").await.expect("send_chunk");
    assert_eq!(
        reader.read_chunk().await.expect("part-1").as_deref(),
        Some(b"part-1".as_slice())
    );
    let err = reader
        .read_chunk()
        .await
        .expect_err("END_STREAM without OwfFrame::Fin must return Err");
    assert!(err.to_string().contains("FIN"), "unexpected error: {err:#}");
    assert!(!reader.closed_cleanly(), "closed_cleanly must stay false without FIN");
}

#[tokio::test]
async fn open_ok_timeout_emits_reset_abort_and_resets_h2_stream() {
    let auth_key = test_auth_key();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let auth_srv = auth_key.clone();

    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<(bool, bool)>();
    let done_tx = Arc::new(tokio::sync::Mutex::new(Some(done_tx)));

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let svc = service_fn(move |req: Request<Incoming>| {
            let auth = auth_srv.clone();
            let done_tx = Arc::clone(&done_tx);
            async move {
                let now_sec = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let (_user, nonce) = verify_cookie_headers(
                    req.headers(),
                    "sid",
                    &format!("127.0.0.1:{}", addr.port()),
                    "/owf",
                    now_sec,
                    std::iter::once(&auth),
                )
                .expect("valid cookie");

                let (tx, rx) = mpsc::channel::<Bytes>(8);
                let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                tx.send(marker).await.unwrap();

                let mut body = req.into_body();
                tokio::spawn(async move {
                    let _keep_tx_open = tx;
                    let mut dec = OwfStreamDecoder::new();
                    let mut buf = BytesMut::new();
                    let mut saw_reset_abort = false;
                    let mut saw_stream_err = false;
                    loop {
                        match body.frame().await {
                            Some(Ok(frame)) => {
                                if let Some(d) = frame.data_ref() {
                                    buf.extend_from_slice(d);
                                    while let Ok(Some(f)) = dec.decode(&mut buf) {
                                        if matches!(f, OwfFrame::Reset(OwfResetCode::Abort)) {
                                            saw_reset_abort = true;
                                        }
                                    }
                                }
                            },
                            Some(Err(_)) => {
                                saw_stream_err = true;
                                break;
                            },
                            None => break,
                        }
                    }
                    if let Some(ch) = done_tx.lock().await.take() {
                        let _ = ch.send((saw_reset_abort, saw_stream_err));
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
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{}/owf", addr.port())).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let ConnectedOwfTcp { mut writer, mut reader, .. } = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: false,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .expect("connect_owf_tcp");

    writer.send_chunk(b"client-hello").await.expect("send_chunk");
    tokio::time::sleep(Duration::from_millis(50)).await;
    tokio::time::pause();
    let _ = reader
        .read_chunk()
        .await
        .expect_err("must time out waiting for OPEN_OK");
    tokio::time::resume();

    let (saw_reset_abort, saw_stream_err) = tokio::time::timeout(Duration::from_secs(2), done_rx)
        .await
        .expect("server must observe stream termination")
        .expect("done channel");
    assert!(saw_reset_abort, "client must send OwfFrame::Reset(Abort) on OPEN_OK timeout");
    assert!(saw_stream_err, "client must reset H2 stream (RST_STREAM), not clean END_STREAM");
}

#[tokio::test]
async fn owf_h2_multiplexes_concurrent_streams_over_pooled_connection() {
    let auth_key = test_auth_key();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let accept_count = Arc::new(AtomicUsize::new(0));
    let accept_count_srv = Arc::clone(&accept_count);
    let auth_srv = auth_key.clone();

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            accept_count_srv.fetch_add(1, Ordering::SeqCst);
            let auth = auth_srv.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let auth = auth.clone();
                    async move {
                        let now_sec = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_secs();
                        let (_user, nonce) = verify_cookie_headers(
                            req.headers(),
                            "sid",
                            &format!("127.0.0.1:{}", addr.port()),
                            "/owf",
                            now_sec,
                            std::iter::once(&auth),
                        )
                        .expect("valid cookie");
                        let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                        let (tx, rx) = mpsc::channel::<Bytes>(8);
                        tx.send(marker).await.unwrap();
                        tokio::spawn(async move {
                            let mut body = req.into_body();
                            while let Some(Ok(_)) = body.frame().await {}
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
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{}/owf", addr.port())).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();

    let mut handles = Vec::new();
    for i in 0..4 {
        let dns = &dns;
        let url = &url;
        let auth_key = &auth_key;
        let cookie_cache = &cache;
        handles.push(async move {
            connect_owf_tcp(OwfDialOptions {
                cache: dns,
                url,
                mode: TransportMode::XhttpH2,
                source: DialSource::Traffic,
                network: DialNetworkOptions::default(),
                target: TargetAddr::Domain(format!("t{i}.example.com"), 443),
                auth_key,
                cookie_name: "sid",
                cookie_cache: Some(cookie_cache),
                resume_capable: false,
                home_affinity: None,
                resume: None,
                on_session_id: None,
                device_id: None,
            })
            .await
        });
    }
    let conns = futures_util::future::join_all(handles).await;
    for res in conns {
        res.expect("concurrent connect_owf_tcp");
    }

    assert!(
        accept_count.load(Ordering::SeqCst) <= 2,
        "4 concurrent OWF H2 streams must multiplex over <= 2 pooled TCP connections, got {}",
        accept_count.load(Ordering::SeqCst)
    );
}

#[cfg(feature = "h3")]
pub(super) fn test_quic_server_config()
-> (rustls::pki_types::CertificateDer<'static>, quinn::ServerConfig) {
    let (cert_der, key_bytes) = crate::tls::shared_test_localhost_identity();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(key_bytes.clone().into());
    let mut tls_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .expect("server tls config");
    tls_cfg.alpn_protocols = vec![b"h3".to_vec()];
    let quic_tls =
        quinn::crypto::rustls::QuicServerConfig::try_from(tls_cfg).expect("quinn server tls");
    (cert_der.clone(), quinn::ServerConfig::with_crypto(Arc::new(quic_tls)))
}

#[tokio::test]
async fn connect_owf_tcp_binds_dial_profile_for_tls_and_h2_pool_key() {
    use crate::fingerprint_profile::{
        Strategy, TlsFingerprint, host_os, pool_for, select_with_strategy, with_strategy_override,
    };

    if !pool_for(host_os()).any(|p| p.tls == TlsFingerprint::Firefox) {
        return;
    }

    let mut chosen = None;
    for _ in 0..500 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let url = Url::parse(&format!("http://127.0.0.1:{port}/owf")).unwrap();
        if let Some(profile) = select_with_strategy(&url, Strategy::PerHostStable)
            && profile.tls == TlsFingerprint::Firefox
        {
            chosen = Some((listener, port, url, profile));
            break;
        }
    }
    let (listener, port, url, expected_profile) =
        chosen.expect("must find localhost port hashed to Firefox profile");

    let auth_key = test_auth_key();
    let auth_srv = auth_key.clone();
    let captured_ua = Arc::new(tokio::sync::Mutex::new(None::<String>));
    let captured_ua_srv = Arc::clone(&captured_ua);

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let svc = service_fn(move |req: Request<Incoming>| {
            let auth = auth_srv.clone();
            let ua_slot = Arc::clone(&captured_ua_srv);
            async move {
                let ua = req
                    .headers()
                    .get(http::header::USER_AGENT)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                *ua_slot.lock().await = ua;
                let now_sec = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let (_user, nonce) = verify_cookie_headers(
                    req.headers(),
                    "sid",
                    &format!("127.0.0.1:{port}"),
                    "/owf",
                    now_sec,
                    std::iter::once(&auth),
                )
                .expect("valid cookie");
                let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                let (tx, rx) = mpsc::channel::<Bytes>(4);
                tx.send(marker).await.unwrap();
                tokio::spawn(async move {
                    let _keep = tx;
                    let mut body = req.into_body();
                    while let Some(Ok(_)) = body.frame().await {}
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
    }));

    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let _connected = with_strategy_override(Strategy::PerHostStable, async {
        connect_owf_tcp(OwfDialOptions {
            cache: &dns,
            url: &url,
            mode: TransportMode::XhttpH2,
            source: DialSource::Traffic,
            network: DialNetworkOptions::default(),
            target: TargetAddr::Domain("example.com".into(), 443),
            auth_key: &auth_key,
            cookie_name: "sid",
            cookie_cache: Some(&cache),
            resume_capable: false,
            home_affinity: None,
            resume: None,
            on_session_id: None,
            device_id: None,
        })
        .await
    })
    .await
    .expect("connect_owf_tcp under Firefox profile");

    let ua = captured_ua.lock().await.clone();
    assert_eq!(
        ua.as_deref(),
        Some(expected_profile.user_agent),
        "HTTP User-Agent must match pinned Firefox profile"
    );

    let families = crate::owf::h2_pool::cached_tls_families("127.0.0.1", port).await;
    assert!(
        families.contains(&TlsFingerprint::Firefox),
        "owf::h2_pool must key connection under TlsFingerprint::Firefox, got {families:?}"
    );
    assert!(
        !families.contains(&TlsFingerprint::Chromium),
        "owf::h2_pool must not fall back to default TlsFingerprint::Chromium, got {families:?}"
    );
}

#[tokio::test]
async fn reader_drains_fragmented_trailing_pad_after_fin_cleanly() {
    let auth_key = test_auth_key();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let auth_srv = auth_key.clone();

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let svc = service_fn(move |req: Request<Incoming>| {
            let auth = auth_srv.clone();
            async move {
                let now_sec = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let (_user, nonce) = verify_cookie_headers(
                    req.headers(),
                    "sid",
                    &format!("127.0.0.1:{}", addr.port()),
                    "/owf",
                    now_sec,
                    std::iter::once(&auth),
                )
                .expect("valid cookie");

                let (tx, rx) = mpsc::channel::<Bytes>(8);
                let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                tx.send(marker).await.unwrap();

                let mut body = req.into_body();
                tokio::spawn(async move {
                    let mut dec = OwfStreamDecoder::new();
                    let mut buf = BytesMut::new();
                    while let Some(Ok(frame)) = body.frame().await {
                        if let Some(d) = frame.data_ref() {
                            buf.extend_from_slice(d);
                            while let Ok(Some(f)) = dec.decode(&mut buf) {
                                if matches!(f, OwfFrame::Open(_)) {
                                    let mut first_chunk = BytesMut::new();
                                    encode_frame_into(
                                        &OwfFrame::OpenOk(OwfOpenOk {
                                            status: OwfOpenStatus::Ok,
                                            issued_session: None,
                                            resume_hit: None,
                                            dgram_ok: false,
                                        }),
                                        &mut first_chunk,
                                    );
                                    encode_frame_into(
                                        &OwfFrame::Data(Bytes::from_static(b"ok")),
                                        &mut first_chunk,
                                    );
                                    encode_frame_into(&OwfFrame::Fin, &mut first_chunk);

                                    let mut pad_buf = BytesMut::new();
                                    encode_frame_into(&OwfFrame::Pad(120), &mut pad_buf);
                                    let pad_bytes = pad_buf.freeze();
                                    // Split trailing PAD across two HTTP/2 DATA frames:
                                    // frame header (3B) + first 10 bytes of PAD in the first frame.
                                    let split_at = 13;
                                    first_chunk.extend_from_slice(&pad_bytes[..split_at]);
                                    let _ = tx.send(first_chunk.freeze()).await;
                                    tokio::time::sleep(Duration::from_millis(20)).await;
                                    let _ = tx.send(pad_bytes.slice(split_at..)).await;
                                    return;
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
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{}/owf", addr.port())).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let ConnectedOwfTcp { mut writer, mut reader, .. } = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: false,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .expect("connect_owf_tcp");

    writer.send_chunk(b"hi").await.expect("send_chunk");
    assert_eq!(reader.read_chunk().await.expect("read ok").as_deref(), Some(b"ok".as_slice()));
    assert_eq!(
        reader
            .read_chunk()
            .await
            .expect("fragmented trailing PAD after FIN must drain cleanly"),
        None
    );
    assert!(
        reader.closed_cleanly(),
        "closed_cleanly must be true after clean FIN + trailing PAD"
    );
}

#[tokio::test]
async fn connect_owf_tcp_uses_xhttp_h1_from_cache_and_probe_bypasses_it() {
    use hyper::server::conn::http1::Builder as H1ServerBuilder;

    let auth_key = test_auth_key();

    #[cfg(feature = "h3")]
    {
        let (udp, tcp_listener, port) = bind_same_udp_tcp_port().await;

        let (cert_der, server_config) = test_quic_server_config();
        crate::tls::install_test_tls_root(cert_der.clone());

        let (_cert, key_bytes) = crate::tls::shared_test_localhost_identity();
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(key_bytes.clone().into());
        let mut tcp_tls_cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .expect("tcp tls config");
        tcp_tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let tls_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tcp_tls_cfg));

        let h3_hits = Arc::new(AtomicUsize::new(0));
        let h3_hits_srv = Arc::clone(&h3_hits);
        let h2_hits = Arc::new(AtomicUsize::new(0));
        let h2_hits_srv = Arc::clone(&h2_hits);
        let h1_hits = Arc::new(AtomicUsize::new(0));
        let h1_hits_srv = Arc::clone(&h1_hits);

        let endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(server_config),
            udp,
            Arc::new(quinn::TokioRuntime),
        )
        .expect("quinn endpoint");
        let auth_h3 = auth_key.clone();
        let _h3_srv = AbortOnDrop::new(tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let auth = auth_h3.clone();
                let hits = Arc::clone(&h3_hits_srv);
                tokio::spawn(async move {
                    let conn = incoming.await.expect("quic accept");
                    let mut h3_conn = h3::server::Connection::new(h3_quinn::Connection::new(conn))
                        .await
                        .expect("h3 conn");
                    while let Ok(Some(resolver)) = h3_conn.accept().await {
                        let (req, mut stream) = resolver.resolve_request().await.expect("resolve");
                        hits.fetch_add(1, Ordering::SeqCst);
                        let now_sec = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_secs();
                        let (_user, nonce) = verify_cookie_headers(
                            req.headers(),
                            "sid",
                            &format!("localhost:{port}"),
                            "/owf",
                            now_sec,
                            std::iter::once(&auth),
                        )
                        .expect("valid cookie");
                        let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                        let _ = stream.send_response(resp).await;
                        let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                        let _ = stream.send_data(marker).await;
                        while let Ok(Some(_)) = stream.recv_data().await {}
                    }
                });
            }
        }));

        let auth_tcp = auth_key.clone();
        let _tcp_srv = AbortOnDrop::new(tokio::spawn(async move {
            while let Ok((stream, _)) = tcp_listener.accept().await {
                let acceptor = tls_acceptor.clone();
                let auth = auth_tcp.clone();
                let h2_hits = Arc::clone(&h2_hits_srv);
                let h1_hits = Arc::clone(&h1_hits_srv);
                tokio::spawn(async move {
                    let tls_stream = acceptor.accept(stream).await.expect("tls accept");
                    let is_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
                    let hits = if is_h2 { h2_hits } else { h1_hits };
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let auth = auth.clone();
                        let hits = Arc::clone(&hits);
                        async move {
                            hits.fetch_add(1, Ordering::SeqCst);
                            let now_sec = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap()
                                .as_secs();
                            let (_user, nonce) = verify_cookie_headers(
                                req.headers(),
                                "sid",
                                &format!("localhost:{port}"),
                                "/owf",
                                now_sec,
                                std::iter::once(&auth),
                            )
                            .expect("valid cookie");
                            let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                            let (tx, rx) = mpsc::channel::<Bytes>(4);
                            tx.send(marker).await.unwrap();
                            tokio::spawn(async move {
                                let _keep = tx;
                                let mut body = req.into_body();
                                while let Some(Ok(_)) = body.frame().await {}
                            });
                            let body_stream =
                                futures_util::stream::unfold(rx, |mut rx| async move {
                                    rx.recv().await.map(|b| {
                                        (Ok::<_, std::convert::Infallible>(Frame::data(b)), rx)
                                    })
                                });
                            let resp_body: BoxBody<Bytes, std::convert::Infallible> =
                                BodyExt::boxed(StreamBody::new(body_stream));
                            Ok::<_, std::convert::Infallible>(
                                Response::builder().status(StatusCode::OK).body(resp_body).unwrap(),
                            )
                        }
                    });
                    if is_h2 {
                        let _ = H2ServerBuilder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(tls_stream), svc)
                            .await;
                    } else {
                        let _ = H1ServerBuilder::new()
                            .serve_connection(TokioIo::new(tls_stream), svc)
                            .await;
                    }
                });
            }
        }));

        let url = Url::parse(&format!("https://localhost:{port}/owf")).unwrap();
        crate::xhttp_mode_cache::record_failure_for(
            crate::xhttp_mode_cache::ModeNamespace::Owf,
            &url,
            TransportMode::XhttpH3,
        )
        .await;
        crate::xhttp_mode_cache::record_failure_for(
            crate::xhttp_mode_cache::ModeNamespace::Owf,
            &url,
            TransportMode::XhttpH2,
        )
        .await;

        let dns = DnsCache::default();
        let cache = OwfCookieCache::new();
        let traffic = connect_owf_tcp(OwfDialOptions {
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
            resume: None,
            on_session_id: None,
            device_id: None,
        })
        .await
        .expect("Traffic dial must reach XhttpH1 when mode cache failed H3 and H2");

        assert_eq!(traffic.downgraded_from, Some(TransportMode::XhttpH3));
        assert!(h1_hits.load(Ordering::SeqCst) >= 1, "Traffic dial must hit H1");
        assert_eq!(h2_hits.load(Ordering::SeqCst), 0);
        assert_eq!(h3_hits.load(Ordering::SeqCst), 0);

        let probe = connect_owf_tcp(OwfDialOptions {
            cache: &dns,
            url: &url,
            mode: TransportMode::XhttpH3,
            source: DialSource::Probe,
            network: DialNetworkOptions::default(),
            target: TargetAddr::Domain("example.com".into(), 443),
            auth_key: &auth_key,
            cookie_name: "sid",
            cookie_cache: Some(&cache),
            resume_capable: false,
            home_affinity: None,
            resume: None,
            on_session_id: None,
            device_id: None,
        })
        .await
        .expect("Probe dial must bypass mode cache and test XhttpH3");

        assert_eq!(probe.downgraded_from, None);
        assert_eq!(h3_hits.load(Ordering::SeqCst), 1);
    }

    #[cfg(not(feature = "h3"))]
    {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let auth_srv = auth_key.clone();
        let h2_hits = Arc::new(AtomicUsize::new(0));
        let h2_hits_srv = Arc::clone(&h2_hits);
        let h1_hits = Arc::new(AtomicUsize::new(0));
        let h1_hits_srv = Arc::clone(&h1_hits);

        let _srv = AbortOnDrop::new(tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let auth = auth_srv.clone();
                let h2_hits = Arc::clone(&h2_hits_srv);
                let h1_hits = Arc::clone(&h1_hits_srv);
                tokio::spawn(async move {
                    let mut peek_buf = [0u8; 14];
                    let n = stream.peek(&mut peek_buf).await.unwrap_or(0);
                    let is_h2 = peek_buf[..n].starts_with(b"PRI * HTTP/2");
                    let hits = if is_h2 { h2_hits } else { h1_hits };
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let auth = auth.clone();
                        let hits = Arc::clone(&hits);
                        async move {
                            hits.fetch_add(1, Ordering::SeqCst);
                            let now_sec = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap()
                                .as_secs();
                            let (_user, nonce) = verify_cookie_headers(
                                req.headers(),
                                "sid",
                                &format!("127.0.0.1:{}", addr.port()),
                                "/owf",
                                now_sec,
                                std::iter::once(&auth),
                            )
                            .expect("valid cookie");
                            let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                            let (tx, rx) = mpsc::channel::<Bytes>(4);
                            tx.send(marker).await.unwrap();
                            tokio::spawn(async move {
                                let _keep = tx;
                                let mut body = req.into_body();
                                while let Some(Ok(_)) = body.frame().await {}
                            });
                            let body_stream =
                                futures_util::stream::unfold(rx, |mut rx| async move {
                                    rx.recv().await.map(|b| {
                                        (Ok::<_, std::convert::Infallible>(Frame::data(b)), rx)
                                    })
                                });
                            let resp_body: BoxBody<Bytes, std::convert::Infallible> =
                                BodyExt::boxed(StreamBody::new(body_stream));
                            Ok::<_, std::convert::Infallible>(
                                Response::builder().status(StatusCode::OK).body(resp_body).unwrap(),
                            )
                        }
                    });
                    if is_h2 {
                        let _ = H2ServerBuilder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(stream), svc)
                            .await;
                    } else {
                        let _ = H1ServerBuilder::new()
                            .serve_connection(TokioIo::new(stream), svc)
                            .await;
                    }
                });
            }
        }));

        let url = Url::parse(&format!("http://127.0.0.1:{}/owf", addr.port())).unwrap();
        crate::xhttp_mode_cache::record_failure_for(
            crate::xhttp_mode_cache::ModeNamespace::Owf,
            &url,
            TransportMode::XhttpH2,
        )
        .await;

        let dns = DnsCache::default();
        let cache = OwfCookieCache::new();
        let traffic = connect_owf_tcp(OwfDialOptions {
            cache: &dns,
            url: &url,
            mode: TransportMode::XhttpH2,
            source: DialSource::Traffic,
            network: DialNetworkOptions::default(),
            target: TargetAddr::Domain("example.com".into(), 443),
            auth_key: &auth_key,
            cookie_name: "sid",
            cookie_cache: Some(&cache),
            resume_capable: false,
            home_affinity: None,
            resume: None,
            on_session_id: None,
            device_id: None,
        })
        .await
        .expect("Traffic dial must reach XhttpH1 when mode cache failed H2");

        assert_eq!(traffic.downgraded_from, Some(TransportMode::XhttpH2));
        assert!(h1_hits.load(Ordering::SeqCst) >= 1);

        let probe = connect_owf_tcp(OwfDialOptions {
            cache: &dns,
            url: &url,
            mode: TransportMode::XhttpH2,
            source: DialSource::Probe,
            network: DialNetworkOptions::default(),
            target: TargetAddr::Domain("example.com".into(), 443),
            auth_key: &auth_key,
            cookie_name: "sid",
            cookie_cache: Some(&cache),
            resume_capable: false,
            home_affinity: None,
            resume: None,
            on_session_id: None,
            device_id: None,
        })
        .await
        .expect("Probe dial must bypass mode cache");
        assert_eq!(probe.downgraded_from, None);
        assert_eq!(h2_hits.load(Ordering::SeqCst), 1);
    }
}

struct HeaderSpyIo {
    inner: tokio::net::TcpStream,
    captured: Arc<std::sync::Mutex<Vec<u8>>>,
    done: bool,
}

impl tokio::io::AsyncRead for HeaderSpyIo {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let poll = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if !self.done
            && let std::task::Poll::Ready(Ok(())) = &poll
        {
            let newly = &buf.filled()[before..];
            if !newly.is_empty() {
                let is_done = {
                    let mut guard = self.captured.lock().unwrap();
                    guard.extend_from_slice(newly);
                    guard.windows(4).any(|w| w == b"\r\n\r\n")
                };
                if is_done {
                    self.done = true;
                }
            }
        }
        poll
    }
}

impl tokio::io::AsyncWrite for HeaderSpyIo {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn parse_raw_header_names(raw: &[u8]) -> Vec<String> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(raw.len());
    let text = std::str::from_utf8(&raw[..end]).unwrap_or_default();
    text.split("\r\n")
        .skip(1)
        .filter_map(|line| line.split_once(':').map(|(name, _)| name.to_owned()))
        .collect()
}

#[tokio::test]
async fn owf_h1_tcp_streams_with_browser_header_case_and_single_initial_post() {
    use crate::fingerprint_profile::{Strategy, with_strategy_override};
    use futures_util::StreamExt as _;
    use hyper::server::conn::http1::Builder as H1ServerBuilder;
    use std::sync::atomic::AtomicBool;

    let auth_key = test_auth_key();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let base_path = "/api/v1/sync";
    let authority = format!("127.0.0.1:{}", addr.port());

    let accept_marker_sent = Arc::new(AtomicBool::new(false));
    let raw_requests: Arc<std::sync::Mutex<Vec<Vec<u8>>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let post0_bytes = Arc::new(tokio::sync::Mutex::new(Vec::<u8>::new()));
    let post_count = Arc::new(AtomicUsize::new(0));

    let marker_flag_srv = Arc::clone(&accept_marker_sent);
    let raw_srv = Arc::clone(&raw_requests);
    let post0_srv = Arc::clone(&post0_bytes);
    let post_count_srv = Arc::clone(&post_count);
    let auth_srv = auth_key.clone();
    let authority_srv = authority.clone();

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let (downlink_tx, downlink_rx) = mpsc::channel::<Bytes>(16);
        let downlink_tx = Arc::new(std::sync::Mutex::new(Some(downlink_tx)));
        let downlink_rx = Arc::new(tokio::sync::Mutex::new(Some(downlink_rx)));
        while let Ok((stream, _)) = listener.accept().await {
            let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
            raw_srv.lock().unwrap().push(Vec::new());
            let slot_idx = raw_srv.lock().unwrap().len() - 1;
            let raw_srv_inner = Arc::clone(&raw_srv);
            let spy = HeaderSpyIo {
                inner: stream,
                captured: Arc::clone(&captured),
                done: false,
            };

            let marker_flag = Arc::clone(&marker_flag_srv);
            let post0 = Arc::clone(&post0_srv);
            let post_cnt = Arc::clone(&post_count_srv);
            let auth = auth_srv.clone();
            let authority = authority_srv.clone();
            let dl_tx = Arc::clone(&downlink_tx);
            let dl_rx = Arc::clone(&downlink_rx);

            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let marker_flag = Arc::clone(&marker_flag);
                    let post0 = Arc::clone(&post0);
                    let post_cnt = Arc::clone(&post_cnt);
                    let auth = auth.clone();
                    let authority = authority.clone();
                    let dl_tx = Arc::clone(&dl_tx);
                    let dl_rx = Arc::clone(&dl_rx);
                    async move {
                        let now_sec = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_secs();
                        let (_idx, nonce) = verify_cookie_headers(
                            req.headers(),
                            "sid",
                            &authority,
                            base_path,
                            now_sec,
                            std::iter::once(&auth),
                        )
                        .expect("valid cookie on OWF H1");

                        if req.method() == http::Method::GET {
                            let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                            let rx = dl_rx.lock().await.take().expect("single GET");
                            marker_flag.store(true, Ordering::SeqCst);
                            let body_stream = futures_util::stream::once(std::future::ready(Ok::<
                                _,
                                std::convert::Infallible,
                            >(
                                Frame::data(marker),
                            )))
                            .chain(futures_util::stream::unfold(rx, |mut rx| async move {
                                rx.recv().await.map(|b| {
                                    (Ok::<_, std::convert::Infallible>(Frame::data(b)), rx)
                                })
                            }));
                            let resp_body: BoxBody<Bytes, std::convert::Infallible> =
                                BodyExt::boxed(StreamBody::new(body_stream));
                            return Ok::<_, std::convert::Infallible>(
                                Response::builder().status(StatusCode::OK).body(resp_body).unwrap(),
                            );
                        }

                        assert!(
                            marker_flag.load(Ordering::SeqCst),
                            "POST /0 must not be sent before accept_tag is verified on GET"
                        );
                        let seq_idx = post_cnt.fetch_add(1, Ordering::SeqCst);
                        let body_bytes = req.into_body().collect().await.unwrap().to_bytes();
                        if seq_idx == 0 {
                            *post0.lock().await = body_bytes.to_vec();
                            let mut resp_bytes = BytesMut::new();
                            encode_frame_into(
                                &OwfFrame::OpenOk(OwfOpenOk {
                                    status: OwfOpenStatus::Ok,
                                    issued_session: None,
                                    resume_hit: None,
                                    dgram_ok: false,
                                }),
                                &mut resp_bytes,
                            );
                            encode_frame_into(
                                &OwfFrame::Data(Bytes::from_static(b"pong-h1")),
                                &mut resp_bytes,
                            );
                            let tx = dl_tx.lock().unwrap().clone();
                            if let Some(tx) = tx {
                                tx.send(resp_bytes.freeze()).await.unwrap();
                            }
                        } else {
                            let mut fin = BytesMut::new();
                            encode_frame_into(&OwfFrame::Fin, &mut fin);
                            let tx = dl_tx.lock().unwrap().take();
                            if let Some(tx) = tx {
                                let _ = tx.send(fin.freeze()).await;
                            }
                        }
                        let resp_body: BoxBody<Bytes, std::convert::Infallible> =
                            Full::new(Bytes::new()).boxed();
                        Ok::<_, std::convert::Infallible>(
                            Response::builder().status(StatusCode::OK).body(resp_body).unwrap(),
                        )
                    }
                });
                let _ = H1ServerBuilder::new()
                    .preserve_header_case(true)
                    .serve_connection(TokioIo::new(spy), svc)
                    .await;
                let data = captured.lock().unwrap().clone();
                raw_srv_inner.lock().unwrap()[slot_idx] = data;
            });
        }
    }));

    let url = Url::parse(&format!("http://{authority}{base_path}")).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let ConnectedOwfTcp {
        mut writer, mut reader, downgraded_from, ..
    } = with_strategy_override(Strategy::PerHostStable, async {
        connect_owf_tcp(OwfDialOptions {
            cache: &dns,
            url: &url,
            mode: TransportMode::XhttpH1,
            source: DialSource::Traffic,
            network: DialNetworkOptions::default(),
            target: TargetAddr::Domain("example.com".into(), 443),
            auth_key: &auth_key,
            cookie_name: "sid",
            cookie_cache: Some(&cache),
            resume_capable: false,
            home_affinity: None,
            resume: None,
            on_session_id: None,
            device_id: None,
        })
        .await
    })
    .await
    .expect("connect_owf_tcp XhttpH1");
    assert_eq!(downgraded_from, None);

    let big_chunk = vec![0x55u8; 2000];
    writer.send_chunk(&big_chunk).await.expect("send 2000B chunk");
    assert_eq!(
        post_count.load(Ordering::SeqCst),
        1,
        "2000B initial chunk must go in a single POST /0 without EarlyShaper splitting"
    );

    let reply = reader.read_chunk().await.expect("read_chunk").expect("pong");
    assert_eq!(reply.as_ref(), b"pong-h1");
    writer.finish().await.expect("finish");
    assert_eq!(reader.read_chunk().await.expect("read fin"), None);
    drop(writer);
    drop(reader);
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Decode POST /0 frames: OPEN + 2000B DATA (no splitting).
    let p0 = post0_bytes.lock().await.clone();
    let mut p0_buf = BytesMut::from(&p0[..]);
    let mut dec = OwfStreamDecoder::new();
    let mut saw_open = false;
    let mut data_total = 0usize;
    while let Some(f) = dec.decode(&mut p0_buf).expect("decode post0") {
        match f {
            OwfFrame::Open(_) => saw_open = true,
            OwfFrame::Data(d) => data_total += d.len(),
            OwfFrame::Pad(_) => {},
            other => panic!("unexpected frame in POST /0: {other:?}"),
        }
    }
    assert!(saw_open);
    assert_eq!(data_total, 2000);

    // Inspect raw wire header casing and placement on both sockets.
    let raw_list = raw_requests.lock().unwrap().clone();
    assert!(raw_list.len() >= 2, "expected 2 H1 sockets (GET + POST)");
    for raw in &raw_list[..2] {
        let names = parse_raw_header_names(raw);
        assert!(
            names.iter().any(|n| n == "Host"),
            "Host header must use browser case: {names:?}"
        );
        assert!(
            names.iter().any(|n| n == "User-Agent"),
            "User-Agent must use browser case: {names:?}"
        );
        assert!(names.iter().any(|n| n == "Cookie"), "Cookie must use browser case: {names:?}");
        assert!(
            !names.iter().any(|n| n.eq_ignore_ascii_case("content-type")),
            "fetch POST/GET must not emit Content-Type: {names:?}"
        );
        assert!(
            !names.iter().any(|n| n.to_ascii_lowercase().starts_with("x-")),
            "OWF H1 must not emit any x-* header: {names:?}"
        );
    }
    let post_names = parse_raw_header_names(&raw_list[1]);
    assert!(
        post_names.iter().any(|n| n == "Content-Length"),
        "POST must emit Content-Length in browser case: {post_names:?}"
    );
}

#[tokio::test]
async fn owf_h1_wrong_accept_tag_rejects_before_sending_post_0() {
    use hyper::server::conn::http1::Builder as H1ServerBuilder;

    let auth_key = test_auth_key();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let post_hits = Arc::new(AtomicUsize::new(0));
    let post_hits_srv = Arc::clone(&post_hits);

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let hits = Arc::clone(&post_hits_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let hits = Arc::clone(&hits);
                    async move {
                        if req.method() == http::Method::POST {
                            hits.fetch_add(1, Ordering::SeqCst);
                        }
                        let body: BoxBody<Bytes, std::convert::Infallible> =
                            Full::new(Bytes::from_static(b"<html>fallback</html>")).boxed();
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(http::header::DATE, "Wed, 21 Oct 2015 07:28:00 GMT")
                                .body(body)
                                .unwrap(),
                        )
                    }
                });
                let _ = H1ServerBuilder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{}/api/v1/sync", addr.port())).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let err = match connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH1,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: false,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    {
        Ok(_) => panic!("must reject HTML fallback response on H1 GET"),
        Err(e) => e,
    };

    assert!(
        find_typed::<OwfConfigRejected>(&err).is_some(),
        "error must carry OwfConfigRejected, got: {err:#}"
    );
    assert_eq!(post_hits.load(Ordering::SeqCst), 0, "no POST must be sent after bad accept_tag");
}

async fn spawn_h1_cap_test_server(auth_key: &OwfAuthKey) -> (Url, Arc<AtomicUsize>, AbortOnDrop) {
    use futures_util::StreamExt as _;
    use hyper::server::conn::http1::Builder as H1ServerBuilder;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let authority = format!("127.0.0.1:{}", addr.port());
    let base_path = "/api/v1/sync";

    let tcp_accepts = Arc::new(AtomicUsize::new(0));
    let tcp_accepts_srv = Arc::clone(&tcp_accepts);
    let auth_srv = auth_key.clone();
    let authority_srv = authority.clone();

    let srv = AbortOnDrop::new(tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tcp_accepts_srv.fetch_add(1, Ordering::SeqCst);
            let auth = auth_srv.clone();
            let authority = authority_srv.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let auth = auth.clone();
                    let authority = authority.clone();
                    async move {
                        let now_sec = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_secs();
                        let (_idx, nonce) = verify_cookie_headers(
                            req.headers(),
                            "sid",
                            &authority,
                            base_path,
                            now_sec,
                            std::iter::once(&auth),
                        )
                        .expect("valid cookie");
                        if req.method() == http::Method::GET {
                            let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                            let (_tx, rx) = mpsc::channel::<Bytes>(4);
                            let body_stream = futures_util::stream::once(std::future::ready(Ok::<
                                _,
                                std::convert::Infallible,
                            >(
                                Frame::data(marker),
                            )))
                            .chain(futures_util::stream::unfold(rx, |mut rx| async move {
                                rx.recv().await.map(|b| {
                                    (Ok::<_, std::convert::Infallible>(Frame::data(b)), rx)
                                })
                            }));
                            let resp_body: BoxBody<Bytes, std::convert::Infallible> =
                                BodyExt::boxed(StreamBody::new(body_stream));
                            return Ok::<_, std::convert::Infallible>(
                                Response::builder().status(StatusCode::OK).body(resp_body).unwrap(),
                            );
                        }
                        let resp_body: BoxBody<Bytes, std::convert::Infallible> =
                            Full::new(Bytes::new()).boxed();
                        Ok::<_, std::convert::Infallible>(
                            Response::builder().status(StatusCode::OK).body(resp_body).unwrap(),
                        )
                    }
                });
                let _ = H1ServerBuilder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    }));

    let url = Url::parse(&format!("http://{authority}{base_path}")).unwrap();
    (url, tcp_accepts, srv)
}

async fn dial_h1_test_flow(
    url: &Url,
    auth_key: &OwfAuthKey,
    dns: &DnsCache,
    cache: &OwfCookieCache,
) -> anyhow::Result<ConnectedOwfTcp> {
    connect_owf_tcp(OwfDialOptions {
        cache: dns,
        url,
        mode: TransportMode::XhttpH1,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key,
        cookie_name: "sid",
        cookie_cache: Some(cache),
        resume_capable: false,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
}

async fn wait_until_h1_waiters(url: &Url, mark: crate::SocketMark, expected: usize) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while crate::owf::h1_waiters_in_use_for_test(url, mark) != Some(expected) {
        assert!(
            std::time::Instant::now() < deadline,
            "waiters never reached {expected}: {:?}",
            crate::owf::h1_waiters_in_use_for_test(url, mark)
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn h1_waiter_waits_and_acquires_after_slot_frees() {
    let auth_key = test_auth_key();
    let (url, _accepts, _srv) = spawn_h1_cap_test_server(&auth_key).await;
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let mark = DialNetworkOptions::default().socket_mark();
    assert_eq!(crate::owf::available_slots_for(&url, mark), 0);
    assert!(!crate::owf::is_server_saturated(&url, mark));

    let mut flows = Vec::new();
    for _ in 0..6 {
        flows.push(dial_h1_test_flow(&url, &auth_key, &dns, &cache).await.expect("flow"));
    }
    assert_eq!(crate::owf::available_slots_for(&url, mark), 0);
    assert!(crate::owf::is_server_saturated(&url, mark));

    let waiter = {
        let url = url.clone();
        let auth_key = auth_key.clone();
        tokio::spawn(async move {
            let dns = DnsCache::default();
            let cache = OwfCookieCache::new();
            dial_h1_test_flow(&url, &auth_key, &dns, &cache).await
        })
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!waiter.is_finished(), "7th flow must wait for a slot, not fail fast");

    drop(flows.remove(0));
    let acquired = tokio::time::timeout(Duration::from_secs(3), waiter)
        .await
        .expect("waiter must acquire the freed slot")
        .expect("waiter join")
        .expect("waiter dial");
    assert_eq!(crate::owf::available_slots_for(&url, mark), 0);

    drop(flows.remove(0));
    assert_eq!(crate::owf::available_slots_for(&url, mark), 1);
    assert!(!crate::owf::is_server_saturated(&url, mark));
    drop(acquired);
    drop(flows);
}

#[tokio::test]
async fn h1_wait_timeout_is_five_seconds() {
    let auth_key = test_auth_key();
    let (url, _accepts, _srv) = spawn_h1_cap_test_server(&auth_key).await;
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let mut flows = Vec::new();
    for _ in 0..6 {
        flows.push(dial_h1_test_flow(&url, &auth_key, &dns, &cache).await.expect("flow"));
    }

    let started = std::time::Instant::now();
    let err = match dial_h1_test_flow(&url, &auth_key, &dns, &cache).await {
        Ok(_) => panic!("7th flow must time out"),
        Err(e) => e,
    };
    let elapsed = started.elapsed();
    assert!(
        crate::is_owf_h1_flow_cap_reached(&err),
        "expected OwfH1FlowCapReached, got: {err:#}"
    );
    assert!(elapsed >= Duration::from_secs(4), "timed out too early: {elapsed:?}");
    assert!(elapsed < Duration::from_secs(7), "timed out too late: {elapsed:?}");
    drop(flows);
}

#[tokio::test]
async fn h1_waiter_limit_rejects_immediately() {
    let auth_key = test_auth_key();
    let (url, _accepts, _srv) = spawn_h1_cap_test_server(&auth_key).await;
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let mark = DialNetworkOptions::default().socket_mark();
    let mut flows = Vec::new();
    for _ in 0..6 {
        flows.push(dial_h1_test_flow(&url, &auth_key, &dns, &cache).await.expect("flow"));
    }

    let mut waiters = Vec::new();
    for _ in 0..64 {
        let url = url.clone();
        let auth_key = auth_key.clone();
        waiters.push(tokio::spawn(async move {
            let dns = DnsCache::default();
            let cache = OwfCookieCache::new();
            dial_h1_test_flow(&url, &auth_key, &dns, &cache).await
        }));
    }
    wait_until_h1_waiters(&url, mark, 64).await;

    let started = std::time::Instant::now();
    let err = match dial_h1_test_flow(&url, &auth_key, &dns, &cache).await {
        Ok(_) => panic!("65th waiter must be rejected"),
        Err(e) => e,
    };
    assert!(crate::is_owf_h1_flow_cap_reached(&err));
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "65th waiter must be rejected without waiting: {:?}",
        started.elapsed()
    );
    for waiter in waiters {
        waiter.abort();
    }
    drop(flows);
}

#[tokio::test]
async fn waiter_cancelled_releases_waiter_slot() {
    let auth_key = test_auth_key();
    let (url, _accepts, _srv) = spawn_h1_cap_test_server(&auth_key).await;
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let mark = DialNetworkOptions::default().socket_mark();
    let mut flows = Vec::new();
    for _ in 0..6 {
        flows.push(dial_h1_test_flow(&url, &auth_key, &dns, &cache).await.expect("flow"));
    }

    let mut waiters = Vec::new();
    for _ in 0..64 {
        let url = url.clone();
        let auth_key = auth_key.clone();
        waiters.push(tokio::spawn(async move {
            let dns = DnsCache::default();
            let cache = OwfCookieCache::new();
            dial_h1_test_flow(&url, &auth_key, &dns, &cache).await
        }));
    }
    wait_until_h1_waiters(&url, mark, 64).await;
    let started = std::time::Instant::now();
    let err = match dial_h1_test_flow(&url, &auth_key, &dns, &cache).await {
        Ok(_) => panic!("65th waiter must be rejected"),
        Err(e) => e,
    };
    assert!(crate::is_owf_h1_flow_cap_reached(&err));
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "65th waiter must be rejected without waiting: {:?}",
        started.elapsed()
    );

    for waiter in waiters {
        waiter.abort();
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while crate::owf::h1_waiters_in_use_for_test(&url, mark).unwrap_or(0) != 0 {
        assert!(std::time::Instant::now() < deadline, "cancelled waiters did not release slots");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let replacement = {
        let url = url.clone();
        let auth_key = auth_key.clone();
        tokio::spawn(async move {
            let dns = DnsCache::default();
            let cache = OwfCookieCache::new();
            dial_h1_test_flow(&url, &auth_key, &dns, &cache).await
        })
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        !replacement.is_finished(),
        "cancelled waiters must release waiter slots for a replacement"
    );

    drop(flows.remove(0));
    let acquired = tokio::time::timeout(Duration::from_secs(3), replacement)
        .await
        .expect("replacement waiter must acquire the freed slot")
        .expect("replacement join")
        .expect("replacement dial");
    drop(acquired);
    drop(flows);
}

#[tokio::test]
async fn owf_tcp_carrier_mode_reports_actual_mode() {
    let auth_key = test_auth_key();
    let (url, _accepts, _srv) = spawn_h1_cap_test_server(&auth_key).await;
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let connected = dial_h1_test_flow(&url, &auth_key, &dns, &cache)
        .await
        .expect("H1 flow");
    assert_eq!(connected.writer.carrier_mode(), TransportMode::XhttpH1);
    assert_eq!(connected.reader.carrier_mode(), TransportMode::XhttpH1);
    let writer = crate::TcpWriter::Owf(connected.writer);
    assert_eq!(writer.owf_carrier_mode(), Some(TransportMode::XhttpH1));
    let reader = crate::TcpReader::Owf(connected.reader);
    assert_eq!(reader.owf_carrier_mode(), Some(TransportMode::XhttpH1));
}

#[tokio::test]
async fn owf_h1_semaphore_caps_concurrent_flows_at_6_per_server_and_holds_until_reader_drops() {
    use futures_util::StreamExt as _;
    use hyper::server::conn::http1::Builder as H1ServerBuilder;

    let auth_key = test_auth_key();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let authority = format!("127.0.0.1:{}", addr.port());
    let base_path = "/api/v1/sync";

    let tcp_accepts = Arc::new(AtomicUsize::new(0));
    let tcp_accepts_srv = Arc::clone(&tcp_accepts);
    let auth_srv = auth_key.clone();
    let authority_srv = authority.clone();

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tcp_accepts_srv.fetch_add(1, Ordering::SeqCst);
            let auth = auth_srv.clone();
            let authority = authority_srv.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let auth = auth.clone();
                    let authority = authority.clone();
                    async move {
                        let now_sec = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_secs();
                        let (_idx, nonce) = verify_cookie_headers(
                            req.headers(),
                            "sid",
                            &authority,
                            base_path,
                            now_sec,
                            std::iter::once(&auth),
                        )
                        .expect("valid cookie");
                        if req.method() == http::Method::GET {
                            let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                            let (_tx, rx) = mpsc::channel::<Bytes>(4);
                            let body_stream = futures_util::stream::once(std::future::ready(Ok::<
                                _,
                                std::convert::Infallible,
                            >(
                                Frame::data(marker),
                            )))
                            .chain(futures_util::stream::unfold(rx, |mut rx| async move {
                                rx.recv().await.map(|b| {
                                    (Ok::<_, std::convert::Infallible>(Frame::data(b)), rx)
                                })
                            }));
                            let resp_body: BoxBody<Bytes, std::convert::Infallible> =
                                BodyExt::boxed(StreamBody::new(body_stream));
                            return Ok::<_, std::convert::Infallible>(
                                Response::builder().status(StatusCode::OK).body(resp_body).unwrap(),
                            );
                        }
                        let resp_body: BoxBody<Bytes, std::convert::Infallible> =
                            Full::new(Bytes::new()).boxed();
                        Ok::<_, std::convert::Infallible>(
                            Response::builder().status(StatusCode::OK).body(resp_body).unwrap(),
                        )
                    }
                });
                let _ = H1ServerBuilder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    }));

    let url = Url::parse(&format!("http://{authority}{base_path}")).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();

    let dial_one = || {
        connect_owf_tcp(OwfDialOptions {
            cache: &dns,
            url: &url,
            mode: TransportMode::XhttpH1,
            source: DialSource::Traffic,
            network: DialNetworkOptions::default(),
            target: TargetAddr::Domain("example.com".into(), 443),
            auth_key: &auth_key,
            cookie_name: "sid",
            cookie_cache: Some(&cache),
            resume_capable: false,
            home_affinity: None,
            resume: None,
            on_session_id: None,
            device_id: None,
        })
    };

    let mut flows = Vec::new();
    for _ in 0..6 {
        flows.push(dial_one().await.expect("first 6 H1 flows must succeed"));
    }
    assert!(
        tcp_accepts.load(Ordering::SeqCst) <= 12,
        "6 H1 flows must use <= 12 TCP connections, got {}",
        tcp_accepts.load(Ordering::SeqCst)
    );

    // 7th parallel flow must fail with OwfH1FlowCapReached within the 5s wait budget.
    let t0 = std::time::Instant::now();
    let err7 = match dial_one().await {
        Ok(_) => panic!("7th H1 flow must fail when 6 slots are held"),
        Err(e) => e,
    };
    assert!(
        crate::is_owf_h1_flow_cap_reached(&err7),
        "expected OwfH1FlowCapReached, got: {err7:#}"
    );
    assert!(
        t0.elapsed() <= Duration::from_secs(6),
        "cap wait exceeded 5s budget: {:?}",
        t0.elapsed()
    );

    // Half-close (drop writer only) must keep holding the semaphore slot while reader is alive.
    let flow0 = flows.remove(0);
    let reader0 = flow0.reader;
    drop(flow0.writer);
    let err_half_closed = match dial_one().await {
        Ok(_) => panic!("slot must stay held while reader is alive"),
        Err(e) => e,
    };
    assert!(crate::is_owf_h1_flow_cap_reached(&err_half_closed));

    // Dropping reader releases the slot immediately.
    drop(reader0);
    let flow_new = dial_one().await.expect("new flow must succeed once reader drops");
    drop(flow_new);
    drop(flows);
}

#[tokio::test]
async fn owf_client_resume_sends_open_without_data_and_preserves_live_tail_after_replay() {
    use outline_wire::owf::{OwfOpenMode, OwfResumeHit};

    use crate::downlink_replay::DownlinkReplayOutcome;
    use crate::resumption::SessionId;

    let auth_key = test_auth_key();
    let sid = SessionId::from_bytes([0x7Au8; 16]);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let auth_srv = auth_key.clone();

    let first_frames = Arc::new(tokio::sync::Mutex::new(Vec::<OwfFrame>::new()));
    let first_frames_srv = Arc::clone(&first_frames);
    let first_chunk_saw_data = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let first_chunk_saw_data_srv = Arc::clone(&first_chunk_saw_data);

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let svc = service_fn(move |req: Request<Incoming>| {
            let auth = auth_srv.clone();
            let first_frames = Arc::clone(&first_frames_srv);
            let saw_data = Arc::clone(&first_chunk_saw_data_srv);
            async move {
                let now_sec = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let (_user, nonce) = verify_cookie_headers(
                    req.headers(),
                    "sid",
                    &format!("127.0.0.1:{}", addr.port()),
                    "/owf",
                    now_sec,
                    std::iter::once(&auth),
                )
                .expect("valid cookie");

                let (tx, rx) = mpsc::channel::<Bytes>(8);
                let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                tx.send(marker).await.unwrap();

                let mut req_body = req.into_body();
                tokio::spawn(async move {
                    let mut dec = OwfStreamDecoder::new();
                    let mut buf = BytesMut::new();
                    let mut replied = false;
                    while let Some(Ok(frame)) = req_body.frame().await {
                        if let Some(data) = frame.data_ref() {
                            buf.extend_from_slice(data);
                            while let Ok(Some(f)) = dec.decode(&mut buf) {
                                if !replied && matches!(f, OwfFrame::Data(_)) {
                                    saw_data.store(true, Ordering::SeqCst);
                                }
                                let is_open = matches!(f, OwfFrame::Open(_));
                                first_frames.lock().await.push(f);
                                if is_open && !replied {
                                    replied = true;
                                    // Send OPEN_OK(RESUME_HIT) + DATA(replay + live tail) + PAD in one chunk.
                                    let mut out = BytesMut::new();
                                    encode_frame_into(
                                        &OwfFrame::OpenOk(OwfOpenOk {
                                            status: OwfOpenStatus::Ok,
                                            issued_session: Some(SessionId::from_bytes(
                                                [0x8Bu8; 16],
                                            )),
                                            resume_hit: Some(OwfResumeHit::Tcp {
                                                up_acked: 64,
                                                replay_len: 5,
                                            }),
                                            dgram_ok: false,
                                        }),
                                        &mut out,
                                    );
                                    encode_frame_into(
                                        &OwfFrame::Data(Bytes::from_static(b"12345LIVE!")),
                                        &mut out,
                                    );
                                    encode_frame_into(&OwfFrame::Pad(12), &mut out);
                                    let _ = tx.send(out.freeze()).await;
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
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{}/owf", addr.port())).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let ConnectedOwfTcp { mut writer, mut reader, .. } = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: true,
        home_affinity: None,
        resume: Some((sid, 128)),
        on_session_id: None,
        device_id: None,
    })
    .await
    .expect("connect_owf_tcp resume");

    // Coalescing DATA with unflushed OPEN(Resume) must be rejected.
    let err = writer
        .send_chunk(b"forbidden-early-data")
        .await
        .expect_err("must reject DATA before flushing OPEN(Resume)");
    assert!(
        err.to_string().contains("OPEN") && err.to_string().contains("DATA"),
        "unexpected error: {err:#}"
    );

    writer.flush_pending_open().await.expect("flush_pending_open");

    let up_acked = reader
        .consume_ack_prefix_with_timeout(Duration::from_secs(2))
        .await
        .expect("consume_ack_prefix_with_timeout");
    assert_eq!(up_acked, Some(64));
    assert_eq!(reader.upstream_acked_offset(), Some(64));
    assert_eq!(reader.issued_session_id(), Some(SessionId::from_bytes([0x8Bu8; 16])));

    let replay = reader
        .consume_downlink_replay_with_timeout(Duration::from_secs(2), 1024)
        .await
        .expect("consume_downlink_replay_with_timeout");
    assert_eq!(replay, Some(DownlinkReplayOutcome::Replay(b"12345".to_vec())));

    let live = reader.read_chunk().await.expect("read_chunk live tail");
    assert_eq!(live, Some(Bytes::from_static(b"LIVE!")));

    assert!(
        !first_chunk_saw_data.load(Ordering::SeqCst),
        "OPEN(Resume) must not include DATA"
    );
    let frames = first_frames.lock().await;
    assert!(
        frames.iter().any(|f| matches!(
            f,
            OwfFrame::Open(OwfOpenMode::Resume {
                is_udp: false,
                dgram_capable: false,
                session_id,
                down_acked: 128,
                device_id: None,
            }) if *session_id == sid
        )),
        "expected OPEN(Resume) with down_acked=128, got: {frames:?}"
    );
    assert!(
        !frames.iter().any(|f| matches!(f, OwfFrame::Data(_))),
        "first request frames must contain only [PAD]+OPEN+[PAD] without DATA: {frames:?}"
    );
}

#[tokio::test]
async fn owf_client_retire_for_migration_closes_stream_without_sending_fin_frame() {
    let auth_key = test_auth_key();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let auth_srv = auth_key.clone();

    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<Vec<OwfFrame>>();
    let done_tx = Arc::new(tokio::sync::Mutex::new(Some(done_tx)));

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let svc = service_fn(move |req: Request<Incoming>| {
            let auth = auth_srv.clone();
            let done_tx = Arc::clone(&done_tx);
            async move {
                let now_sec = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let (_user, nonce) = verify_cookie_headers(
                    req.headers(),
                    "sid",
                    &format!("127.0.0.1:{}", addr.port()),
                    "/owf",
                    now_sec,
                    std::iter::once(&auth),
                )
                .expect("valid cookie");

                let (tx, rx) = mpsc::channel::<Bytes>(8);
                let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                tx.send(marker).await.unwrap();

                let mut req_body = req.into_body();
                tokio::spawn(async move {
                    let mut dec = OwfStreamDecoder::new();
                    let mut buf = BytesMut::new();
                    let mut received = Vec::new();
                    let mut sent_ok = false;
                    while let Some(Ok(frame)) = req_body.frame().await {
                        if let Some(data) = frame.data_ref() {
                            buf.extend_from_slice(data);
                            while let Ok(Some(f)) = dec.decode(&mut buf) {
                                let is_open = matches!(f, OwfFrame::Open(_));
                                received.push(f);
                                if is_open && !sent_ok {
                                    sent_ok = true;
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
                                        &OwfFrame::Data(Bytes::from_static(b"pong")),
                                        &mut out,
                                    );
                                    let _ = tx.send(out.freeze()).await;
                                }
                            }
                        }
                    }
                    if let Some(tx_done) = done_tx.lock().await.take() {
                        let _ = tx_done.send(received);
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
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{}/owf", addr.port())).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let ConnectedOwfTcp { mut writer, mut reader, .. } = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: true,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .expect("connect_owf_tcp");

    writer.send_chunk(b"ping").await.expect("send ping");
    assert_eq!(reader.read_chunk().await.expect("read pong"), Some(Bytes::from_static(b"pong")));

    writer.retire_for_migration().await.expect("retire_for_migration");
    drop(reader);

    let frames = tokio::time::timeout(Duration::from_secs(3), done_rx)
        .await
        .expect("server must observe END_STREAM after retire_for_migration + reader drop")
        .expect("oneshot");
    assert!(
        frames
            .iter()
            .any(|f| matches!(f, OwfFrame::Data(d) if d.as_ref() == b"ping")),
        "expected ping DATA frame, got: {frames:?}"
    );
    assert!(
        !frames.iter().any(|f| matches!(f, OwfFrame::Fin)),
        "retire_for_migration must NOT send OwfFrame::Fin (0x04), got: {frames:?}"
    );
}

#[tokio::test]
async fn owf_client_resume_truncated_surfaces_downlink_replay_truncated_outcome() {
    use crate::downlink_replay::DownlinkReplayOutcome;
    use crate::resumption::SessionId;

    let auth_key = test_auth_key();
    let sid = SessionId::from_bytes([0x9Cu8; 16]);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let auth_srv = auth_key.clone();

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let svc = service_fn(move |req: Request<Incoming>| {
            let auth = auth_srv.clone();
            async move {
                let now_sec = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let (_user, nonce) = verify_cookie_headers(
                    req.headers(),
                    "sid",
                    &format!("127.0.0.1:{}", addr.port()),
                    "/owf",
                    now_sec,
                    std::iter::once(&auth),
                )
                .expect("valid cookie");

                let (tx, rx) = mpsc::channel::<Bytes>(8);
                let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                tx.send(marker).await.unwrap();

                let mut req_body = req.into_body();
                tokio::spawn(async move {
                    let mut dec = OwfStreamDecoder::new();
                    let mut buf = BytesMut::new();
                    while let Some(Ok(frame)) = req_body.frame().await {
                        if let Some(data) = frame.data_ref() {
                            buf.extend_from_slice(data);
                            if let Ok(Some(OwfFrame::Open(_))) = dec.decode(&mut buf) {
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
                                encode_frame_into(&OwfFrame::Pad(8), &mut out);
                                let _ = tx.send(out.freeze()).await;
                                break;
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
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{}/owf", addr.port())).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let ConnectedOwfTcp { mut writer, mut reader, .. } = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: true,
        home_affinity: None,
        resume: Some((sid, 42)),
        on_session_id: None,
        device_id: None,
    })
    .await
    .expect("connect_owf_tcp resume");

    writer.flush_pending_open().await.expect("flush_pending_open");
    let _ = reader
        .consume_ack_prefix_with_timeout(Duration::from_secs(2))
        .await
        .expect("consume_ack_prefix must not fail on ResumeTruncated");
    let outcome = reader
        .consume_downlink_replay_with_timeout(Duration::from_secs(2), 1024)
        .await
        .expect("consume_downlink_replay_with_timeout");
    assert_eq!(outcome, Some(DownlinkReplayOutcome::Truncated));
}

#[tokio::test]
async fn owf_h1_retire_for_migration_aborts_sockets_without_sending_fin_and_releases_slot() {
    use futures_util::StreamExt as _;
    use hyper::server::conn::http1::Builder as H1ServerBuilder;

    let auth_key = test_auth_key();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let authority = format!("127.0.0.1:{}", addr.port());
    let base_path = "/api/v1/retire";
    let auth_srv = auth_key.clone();
    let authority_srv = authority.clone();

    let saw_fin = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_fin_srv = Arc::clone(&saw_fin);
    let post_frames = Arc::new(tokio::sync::Mutex::new(Vec::<OwfFrame>::new()));
    let post_frames_srv = Arc::clone(&post_frames);
    let get_closed_tx = Arc::new(tokio::sync::Mutex::new(None::<tokio::sync::oneshot::Sender<()>>));
    let (tx_closed, rx_closed) = tokio::sync::oneshot::channel::<()>();
    *get_closed_tx.lock().await = Some(tx_closed);

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let auth = auth_srv.clone();
            let authority = authority_srv.clone();
            let saw_fin = Arc::clone(&saw_fin_srv);
            let post_frames = Arc::clone(&post_frames_srv);
            let get_closed_tx_conn = Arc::clone(&get_closed_tx);
            tokio::spawn(async move {
                let get_closed_tx_after = Arc::clone(&get_closed_tx_conn);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let auth = auth.clone();
                    let authority = authority.clone();
                    let saw_fin = Arc::clone(&saw_fin);
                    let post_frames = Arc::clone(&post_frames);
                    let get_closed_tx = Arc::clone(&get_closed_tx_conn);
                    async move {
                        let now_sec = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_secs();
                        let (_user, nonce) = verify_cookie_headers(
                            req.headers(),
                            "sid",
                            &authority,
                            base_path,
                            now_sec,
                            std::iter::once(&auth),
                        )
                        .expect("valid cookie");
                        if req.method() == http::Method::GET {
                            let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                            let mut open_ok = BytesMut::new();
                            encode_frame_into(
                                &OwfFrame::OpenOk(OwfOpenOk {
                                    status: OwfOpenStatus::Ok,
                                    issued_session: None,
                                    resume_hit: None,
                                    dgram_ok: false,
                                }),
                                &mut open_ok,
                            );
                            encode_frame_into(
                                &OwfFrame::Data(Bytes::from_static(b"h1-pong")),
                                &mut open_ok,
                            );
                            let (_tx, rx) = mpsc::channel::<Bytes>(4);
                            let body_stream = futures_util::stream::iter(vec![
                                Ok::<_, std::convert::Infallible>(Frame::data(marker)),
                                Ok::<_, std::convert::Infallible>(Frame::data(open_ok.freeze())),
                            ])
                            .chain(futures_util::stream::unfold(rx, |mut rx| async move {
                                rx.recv().await.map(|b| {
                                    (Ok::<_, std::convert::Infallible>(Frame::data(b)), rx)
                                })
                            }));
                            let resp_body: BoxBody<Bytes, std::convert::Infallible> =
                                BodyExt::boxed(StreamBody::new(body_stream));
                            return Ok::<_, std::convert::Infallible>(
                                Response::builder().status(StatusCode::OK).body(resp_body).unwrap(),
                            );
                        }
                        let body = req.into_body().collect().await.expect("collect").to_bytes();
                        let mut dec = OwfStreamDecoder::new();
                        let mut buf = BytesMut::from(body.as_ref());
                        while let Ok(Some(f)) = dec.decode(&mut buf) {
                            if matches!(f, OwfFrame::Fin) {
                                saw_fin.store(true, Ordering::SeqCst);
                            }
                            post_frames.lock().await.push(f);
                        }
                        let _ = get_closed_tx;
                        let resp_body: BoxBody<Bytes, std::convert::Infallible> =
                            Full::new(Bytes::new()).boxed();
                        Ok::<_, std::convert::Infallible>(
                            Response::builder().status(StatusCode::OK).body(resp_body).unwrap(),
                        )
                    }
                });
                let _ = H1ServerBuilder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
                if let Some(tx) = get_closed_tx_after.lock().await.take() {
                    let _ = tx.send(());
                }
            });
        }
    }));

    let url = Url::parse(&format!("http://{authority}{base_path}")).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let ConnectedOwfTcp { mut writer, mut reader, .. } = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH1,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: true,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .expect("connect_owf_tcp H1");

    writer.send_chunk(b"h1-ping").await.expect("send h1-ping");
    assert_eq!(
        reader.read_chunk().await.expect("read h1-pong"),
        Some(Bytes::from_static(b"h1-pong"))
    );

    writer.retire_for_migration().await.expect("H1 retire_for_migration");
    tokio::time::timeout(Duration::from_secs(3), rx_closed)
        .await
        .expect("H1 connection must close immediately on abort_for_migration")
        .expect("oneshot");
    drop(reader);

    assert!(
        !saw_fin.load(Ordering::SeqCst),
        "H1 retire_for_migration must NOT send OwfFrame::Fin"
    );
    let frames = post_frames.lock().await;
    assert!(
        frames
            .iter()
            .any(|f| matches!(f, OwfFrame::Data(d) if d.as_ref() == b"h1-ping")),
        "expected h1-ping DATA frame, got: {frames:?}"
    );
}

#[cfg(feature = "h3")]
#[tokio::test]
async fn owf_h3_retire_for_migration_finishes_stream_without_fin_and_preserves_h3_pool() {
    let auth_key = test_auth_key();
    let (cert_der, server_config) = test_quic_server_config();
    crate::tls::install_test_tls_root(cert_der.clone());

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
    let stream1_frames = Arc::new(tokio::sync::Mutex::new(Vec::<OwfFrame>::new()));
    let stream1_frames_srv = Arc::clone(&stream1_frames);
    let (stream1_done_tx, stream1_done_rx) = tokio::sync::oneshot::channel::<()>();
    let stream1_done_tx = Arc::new(tokio::sync::Mutex::new(Some(stream1_done_tx)));
    let stream_counter = Arc::new(AtomicUsize::new(0));
    let auth_srv = auth_key.clone();

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            quic_accepts_srv.fetch_add(1, Ordering::SeqCst);
            let auth = auth_srv.clone();
            let stream1_frames = Arc::clone(&stream1_frames_srv);
            let stream1_done_tx = Arc::clone(&stream1_done_tx);
            let stream_counter = Arc::clone(&stream_counter);
            tokio::spawn(async move {
                let conn = incoming.await.expect("quic accept");
                let mut h3_conn = h3::server::Connection::new(h3_quinn::Connection::new(conn))
                    .await
                    .expect("h3 conn");
                while let Ok(Some(resolver)) = h3_conn.accept().await {
                    let auth = auth.clone();
                    let stream1_frames = Arc::clone(&stream1_frames);
                    let stream1_done_tx = Arc::clone(&stream1_done_tx);
                    let idx = stream_counter.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        use bytes::Buf;
                        let (req, mut stream) = resolver.resolve_request().await.expect("resolve");
                        let now_sec = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_secs();
                        let (_user, nonce) = verify_cookie_headers(
                            req.headers(),
                            "sid",
                            &format!("localhost:{port}"),
                            "/owf",
                            now_sec,
                            std::iter::once(&auth),
                        )
                        .expect("valid cookie");
                        let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                        stream.send_response(resp).await.expect("send_response");
                        let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                        stream.send_data(marker).await.expect("send marker");

                        let mut dec = OwfStreamDecoder::new();
                        let mut buf = BytesMut::new();
                        let mut sent_ok = false;
                        while let Ok(Some(mut chunk)) = stream.recv_data().await {
                            let len = chunk.remaining();
                            buf.extend_from_slice(&chunk.copy_to_bytes(len));
                            while let Ok(Some(frame)) = dec.decode(&mut buf) {
                                let is_data = matches!(frame, OwfFrame::Data(_));
                                if idx == 0 {
                                    stream1_frames.lock().await.push(frame);
                                }
                                if is_data && !sent_ok {
                                    sent_ok = true;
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
                                    let reply = if idx == 0 {
                                        b"h3-pong-1".as_slice()
                                    } else {
                                        b"h3-pong-2".as_slice()
                                    };
                                    encode_frame_into(
                                        &OwfFrame::Data(Bytes::copy_from_slice(reply)),
                                        &mut out,
                                    );
                                    let _ = stream.send_data(out.freeze()).await;
                                }
                            }
                        }
                        if idx == 0
                            && let Some(tx) = stream1_done_tx.lock().await.take()
                        {
                            let _ = tx.send(());
                        }
                    });
                }
            });
        }
    }));

    let url = Url::parse(&format!("https://localhost:{port}/owf")).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();

    let ConnectedOwfTcp { mut writer, mut reader, .. } = connect_owf_tcp(OwfDialOptions {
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
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .expect("connect_owf_tcp H3 #1");

    writer.send_chunk(b"h3-ping-1").await.expect("send h3-ping-1");
    assert_eq!(
        reader.read_chunk().await.expect("read h3-pong-1"),
        Some(Bytes::from_static(b"h3-pong-1"))
    );

    writer.retire_for_migration().await.expect("H3 retire_for_migration");
    drop(reader);

    tokio::time::timeout(Duration::from_secs(3), stream1_done_rx)
        .await
        .expect("server must observe END_STREAM on H3 stream #1 after retire_for_migration")
        .expect("oneshot");

    let frames = stream1_frames.lock().await;
    assert!(
        frames
            .iter()
            .any(|f| matches!(f, OwfFrame::Data(d) if d.as_ref() == b"h3-ping-1")),
        "expected h3-ping-1 DATA frame, got: {frames:?}"
    );
    assert!(
        !frames.iter().any(|f| matches!(f, OwfFrame::Fin)),
        "H3 retire_for_migration must NOT send OwfFrame::Fin, got: {frames:?}"
    );

    // Ensure the shared H3 connection pool remains healthy and can open another stream.
    let ConnectedOwfTcp { writer: mut w2, reader: mut r2, .. } = connect_owf_tcp(OwfDialOptions {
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
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .expect("connect_owf_tcp H3 #2 on pooled carrier");

    w2.send_chunk(b"h3-ping-2").await.expect("send h3-ping-2");
    assert_eq!(
        r2.read_chunk().await.expect("read h3-pong-2"),
        Some(Bytes::from_static(b"h3-pong-2"))
    );
    w2.finish().await.expect("finish #2");
}

#[tokio::test]
async fn owf_udp_client_resumes_immediately_and_receives_buffered_packets_before_sending() {
    use outline_wire::owf::{OwfOpenMode, OwfResumeHit};

    use crate::owf::{OwfUdpDialOptions, connect_owf_udp_resume_only};
    use crate::resumption::{OwfUdpResumeEntry, SessionId, UdpResumeStore};

    let auth_key = test_auth_key();
    let sid1 = SessionId::from_bytes([0x31u8; 16]);
    let sid2 = SessionId::from_bytes([0x32u8; 16]);
    let default_target = TargetAddr::IpV4(Ipv4Addr::new(9, 9, 9, 9), 5353);
    let expected_target = default_target.clone();

    let store = UdpResumeStore::private();
    let resume_key = "cluster:udp-test#owf-udp";
    store.owf().store_owf_udp(
        resume_key,
        OwfUdpResumeEntry {
            session_id: sid1,
            default_target: default_target.clone(),
        },
    );

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let auth_srv = auth_key.clone();

    let saw_open = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_open_srv = Arc::clone(&saw_open);
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<Vec<OwfFrame>>();
    let done_tx = Arc::new(tokio::sync::Mutex::new(Some(done_tx)));

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let svc = service_fn(move |req: Request<Incoming>| {
            let auth = auth_srv.clone();
            let saw_open = Arc::clone(&saw_open_srv);
            let done_tx = Arc::clone(&done_tx);
            async move {
                let now_sec = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let (_user, nonce) = verify_cookie_headers(
                    req.headers(),
                    "sid",
                    &format!("127.0.0.1:{}", addr.port()),
                    "/owf",
                    now_sec,
                    std::iter::once(&auth),
                )
                .expect("valid cookie");

                let (tx, rx) = mpsc::channel::<Bytes>(8);
                let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                tx.send(marker).await.unwrap();

                let mut req_body = req.into_body();
                tokio::spawn(async move {
                    let mut dec = OwfStreamDecoder::new();
                    let mut buf = BytesMut::new();
                    let mut received = Vec::new();
                    let mut replied = false;
                    while let Some(Ok(frame)) = req_body.frame().await {
                        if let Some(data) = frame.data_ref() {
                            buf.extend_from_slice(data);
                            while let Ok(Some(f)) = dec.decode(&mut buf) {
                                let is_resume_open = matches!(
                                    f,
                                    OwfFrame::Open(OwfOpenMode::Resume {
                                        is_udp: true,
                                        session_id,
                                        ..
                                    }) if session_id == sid1
                                );
                                received.push(f);
                                if is_resume_open && !replied {
                                    replied = true;
                                    saw_open.store(true, Ordering::SeqCst);
                                    let mut out = BytesMut::new();
                                    encode_frame_into(
                                        &OwfFrame::OpenOk(OwfOpenOk {
                                            status: OwfOpenStatus::Ok,
                                            issued_session: Some(sid2),
                                            resume_hit: Some(OwfResumeHit::Udp),
                                            dgram_ok: false,
                                        }),
                                        &mut out,
                                    );
                                    encode_frame_into(
                                        &OwfFrame::Udp {
                                            target: None,
                                            payload: Bytes::from_static(b"parked-reply"),
                                        },
                                        &mut out,
                                    );
                                    encode_frame_into(&OwfFrame::Pad(9), &mut out);
                                    let _ = tx.send(out.freeze()).await;
                                }
                            }
                        }
                    }
                    if let Some(tx_done) = done_tx.lock().await.take() {
                        let _ = tx_done.send(received);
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
    }));

    let observed_ids =
        Arc::new(tokio::sync::Mutex::new(Vec::<(Option<SessionId>, Option<SessionId>)>::new()));
    let observed_ids_cb = Arc::clone(&observed_ids);
    let url = Url::parse(&format!("http://127.0.0.1:{}/owf", addr.port())).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let connected = connect_owf_udp_resume_only(OwfUdpDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: true,
        home_affinity: None,
        on_session_id_fn: Some(Arc::new(move |sent, issued| {
            let observed = Arc::clone(&observed_ids_cb);
            if let Ok(mut guard) = observed.try_lock() {
                guard.push((sent, issued));
            }
        })),
        uplink_binding: None,
        resume_store: store.clone(),
        resume_key: Some(resume_key.to_owned()),
        device_id: None,
    })
    .await
    .expect("connect_owf_udp resume");
    assert_eq!(connected.transport.carrier_mode(), Some(TransportMode::XhttpH2));

    assert!(
        saw_open.load(Ordering::SeqCst),
        "connect_owf_udp must send OPEN(Resume) immediately without waiting for send_packet"
    );
    assert_eq!(
        store.owf().load_owf_udp(resume_key),
        Some(OwfUdpResumeEntry {
            session_id: sid2,
            default_target: expected_target.clone(),
        }),
        "store must update session_id to sid2 while preserving default_target"
    );
    assert_eq!(
        *observed_ids.lock().await,
        vec![(None, Some(sid2))],
        "on_session_id_fn must observe (None, Some(sid2)) since resume dials do not send home_affinity"
    );

    // Must receive parked-reply immediately before any send_packet(), with restored default_target.
    let pkt = tokio::time::timeout(Duration::from_secs(2), connected.transport.read_packet())
        .await
        .expect("read parked packet before send_packet")
        .expect("read_packet ok");
    let (decoded_target, consumed) = TargetAddr::from_wire_bytes(&pkt).expect("SOCKS5 header");
    assert_eq!(decoded_target, expected_target);
    assert_eq!(&pkt[consumed..], b"parked-reply");

    // Subsequent send_packet to the same default_target must omit TargetAddr on the wire.
    let mut up_pkt = expected_target.to_wire_bytes().unwrap();
    up_pkt.extend_from_slice(b"after-resume");
    connected
        .transport
        .send_packet(&up_pkt)
        .await
        .expect("send_packet after resume");

    // Retire for migration must close H2 stream cleanly with END_STREAM and WITHOUT OwfFrame::Fin.
    connected
        .transport
        .retire_for_migration()
        .await
        .expect("retire_for_migration");

    let frames = tokio::time::timeout(Duration::from_secs(3), done_rx)
        .await
        .expect("server must observe END_STREAM after retire_for_migration")
        .expect("oneshot");
    assert!(
        frames.iter().any(|f| matches!(
            f,
            OwfFrame::Udp { target: None, payload } if payload.as_ref() == b"after-resume"
        )),
        "expected UDP frame with omitted default target, got: {frames:?}"
    );
    assert!(
        !frames.iter().any(|f| matches!(f, OwfFrame::Fin)),
        "retire_for_migration must NOT send OwfFrame::Fin, got: {frames:?}"
    );
}

#[tokio::test]
async fn owf_udp_client_falls_back_transparently_on_resume_miss() {
    use outline_wire::owf::OwfOpenMode;

    use crate::owf::{OwfUdpDialOptions, connect_owf_udp};
    use crate::resumption::{OwfUdpResumeEntry, SessionId, UdpResumeStore};

    let auth_key = test_auth_key();
    let sid_expired = SessionId::from_bytes([0x41u8; 16]);
    let sid_fresh = SessionId::from_bytes([0x42u8; 16]);
    let old_target = TargetAddr::IpV4(Ipv4Addr::new(1, 1, 1, 1), 53);
    let fresh_target = TargetAddr::IpV4(Ipv4Addr::new(8, 8, 4, 4), 53);

    let store = UdpResumeStore::private();
    let resume_key = "cluster:udp-miss#owf-udp";
    store.owf().store_owf_udp(
        resume_key,
        OwfUdpResumeEntry {
            session_id: sid_expired,
            default_target: old_target,
        },
    );

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let auth_srv = auth_key.clone();
    let stream_idx = Arc::new(AtomicUsize::new(0));
    let observed_modes = Arc::new(tokio::sync::Mutex::new(Vec::<OwfOpenMode>::new()));
    let observed_modes_srv = Arc::clone(&observed_modes);

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let auth_srv = auth_srv.clone();
            let stream_idx = Arc::clone(&stream_idx);
            let observed_modes_srv = Arc::clone(&observed_modes_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let auth = auth_srv.clone();
                    let idx = stream_idx.fetch_add(1, Ordering::SeqCst);
                    let observed_modes = Arc::clone(&observed_modes_srv);
                    async move {
                        let now_sec = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_secs();
                        let (_user, nonce) = verify_cookie_headers(
                            req.headers(),
                            "sid",
                            &format!("127.0.0.1:{}", addr.port()),
                            "/owf",
                            now_sec,
                            std::iter::once(&auth),
                        )
                        .expect("valid cookie");

                        let (tx, rx) = mpsc::channel::<Bytes>(8);
                        let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                        tx.send(marker).await.unwrap();

                        let mut req_body = req.into_body();
                        tokio::spawn(async move {
                            let mut dec = OwfStreamDecoder::new();
                            let mut buf = BytesMut::new();
                            let mut replied = false;
                            while let Some(Ok(frame)) = req_body.frame().await {
                                if let Some(data) = frame.data_ref() {
                                    buf.extend_from_slice(data);
                                    while let Ok(Some(f)) = dec.decode(&mut buf) {
                                        if let OwfFrame::Open(mode) = f {
                                            observed_modes.lock().await.push(mode);
                                            if !replied {
                                                replied = true;
                                                let mut out = BytesMut::new();
                                                if idx == 0 {
                                                    encode_frame_into(
                                                        &OwfFrame::OpenOk(OwfOpenOk {
                                                            status: OwfOpenStatus::ResumeMiss,
                                                            issued_session: None,
                                                            resume_hit: None,
                                                            dgram_ok: false,
                                                        }),
                                                        &mut out,
                                                    );
                                                    encode_frame_into(&OwfFrame::Pad(6), &mut out);
                                                    let _ = tx.send(out.freeze()).await;
                                                    drop(tx);
                                                    return;
                                                }
                                                encode_frame_into(
                                                    &OwfFrame::OpenOk(OwfOpenOk {
                                                        status: OwfOpenStatus::Ok,
                                                        issued_session: Some(sid_fresh),
                                                        resume_hit: None,
                                                        dgram_ok: false,
                                                    }),
                                                    &mut out,
                                                );
                                                encode_frame_into(
                                                    &OwfFrame::Udp {
                                                        target: None,
                                                        payload: Bytes::from_static(b"fresh-pong"),
                                                    },
                                                    &mut out,
                                                );
                                                let _ = tx.send(out.freeze()).await;
                                            }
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
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{}/owf", addr.port())).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let connected = connect_owf_udp(OwfUdpDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: true,
        home_affinity: None,
        on_session_id_fn: None,
        uplink_binding: None,
        resume_store: store.clone(),
        resume_key: Some(resume_key.to_owned()),
        device_id: None,
    })
    .await
    .expect("connect_owf_udp must fall back to fresh stream on ResumeMiss");

    assert!(
        store.owf().load_owf_udp(resume_key).is_none(),
        "stale resume entry must be forgotten immediately after ResumeMiss"
    );

    let mut pkt = fresh_target.to_wire_bytes().unwrap();
    pkt.extend_from_slice(b"fresh-ping");
    connected
        .transport
        .send_packet(&pkt)
        .await
        .expect("send_packet on fallback fresh stream");

    let reply = tokio::time::timeout(Duration::from_secs(2), connected.transport.read_packet())
        .await
        .expect("read_packet on fresh stream")
        .expect("read_packet ok");
    let (decoded_target, consumed) = TargetAddr::from_wire_bytes(&reply).expect("SOCKS5 header");
    assert_eq!(decoded_target, fresh_target);
    assert_eq!(&reply[consumed..], b"fresh-pong");

    assert_eq!(
        store.owf().load_owf_udp(resume_key),
        Some(OwfUdpResumeEntry {
            session_id: sid_fresh,
            default_target: fresh_target.clone(),
        }),
        "fresh stream OPEN_OK must store sid_fresh and fresh_target in resume_store"
    );

    let modes = observed_modes.lock().await;
    assert_eq!(modes.len(), 2);
    assert!(matches!(
        modes[0],
        OwfOpenMode::Resume { is_udp: true, session_id, .. } if session_id == sid_expired
    ));
    assert!(matches!(
        &modes[1],
        OwfOpenMode::Fresh { is_udp: true, resume_capable: true, target, .. } if *target == fresh_target
    ));
}

#[tokio::test]
async fn owf_udp_h1_retire_for_migration_closes_without_fin_and_resumes() {
    use std::collections::HashMap;

    use futures_util::StreamExt as _;
    use hyper::server::conn::http1::Builder as H1ServerBuilder;
    use outline_wire::owf::{OwfOpenMode, OwfResumeHit};

    use crate::owf::{OwfUdpDialOptions, connect_owf_udp};
    use crate::resumption::{OwfUdpResumeEntry, SessionId, UdpResumeStore};

    struct H1StreamState {
        down_tx: mpsc::Sender<Bytes>,
        decoder: OwfStreamDecoder,
        buf: BytesMut,
    }

    let auth_key = test_auth_key();
    let sid1 = SessionId::from_bytes([0x51u8; 16]);
    let sid2 = SessionId::from_bytes([0x52u8; 16]);
    let target = TargetAddr::IpV4(Ipv4Addr::new(9, 9, 9, 9), 53);
    let expected_target = target.clone();

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let authority = format!("127.0.0.1:{}", addr.port());
    let base_path = "/h1udp";

    let streams: Arc<tokio::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<H1StreamState>>>>> =
        Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let saw_fin = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let get_closed_tx = Arc::new(tokio::sync::Mutex::new(None::<tokio::sync::oneshot::Sender<()>>));
    let (tx_first_closed, rx_first_closed) = tokio::sync::oneshot::channel::<()>();
    *get_closed_tx.lock().await = Some(tx_first_closed);

    let auth_srv = auth_key.clone();
    let authority_srv = authority.clone();
    let streams_srv = Arc::clone(&streams);
    let saw_fin_srv = Arc::clone(&saw_fin);
    let get_closed_srv = Arc::clone(&get_closed_tx);

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let auth = auth_srv.clone();
            let authority = authority_srv.clone();
            let streams = Arc::clone(&streams_srv);
            let saw_fin = Arc::clone(&saw_fin_srv);
            let get_closed_conn = Arc::clone(&get_closed_srv);
            tokio::spawn(async move {
                let is_first_get = Arc::new(std::sync::atomic::AtomicBool::new(false));
                let is_first_get_svc = Arc::clone(&is_first_get);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let auth = auth.clone();
                    let authority = authority.clone();
                    let streams = Arc::clone(&streams);
                    let saw_fin = Arc::clone(&saw_fin);
                    let is_first_get = Arc::clone(&is_first_get_svc);
                    async move {
                        let now_sec = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_secs();
                        let (_uid, nonce) = verify_cookie_headers(
                            req.headers(),
                            "sid",
                            &authority,
                            base_path,
                            now_sec,
                            std::iter::once(&auth),
                        )
                        .expect("valid H1 cookie");
                        let rel = req
                            .uri()
                            .path()
                            .strip_prefix(base_path)
                            .unwrap_or("")
                            .trim_start_matches('/');
                        let stream_id = rel.split('/').next().unwrap_or("").to_owned();

                        if req.method() == http::Method::GET {
                            if streams.lock().await.is_empty() {
                                is_first_get.store(true, Ordering::SeqCst);
                            }
                            let (down_tx, down_rx) = mpsc::channel::<Bytes>(16);
                            let entry = Arc::new(tokio::sync::Mutex::new(H1StreamState {
                                down_tx,
                                decoder: OwfStreamDecoder::new(),
                                buf: BytesMut::new(),
                            }));
                            streams.lock().await.insert(stream_id, entry);
                            let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                            let body_stream = futures_util::stream::once(std::future::ready(Ok::<
                                _,
                                std::convert::Infallible,
                            >(
                                Frame::data(marker),
                            )))
                            .chain(futures_util::stream::unfold(down_rx, |mut rx| async move {
                                rx.recv().await.map(|b| {
                                    (Ok::<_, std::convert::Infallible>(Frame::data(b)), rx)
                                })
                            }));
                            return Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(BodyExt::boxed(StreamBody::new(body_stream)))
                                    .unwrap(),
                            );
                        }

                        let body = req.into_body().collect().await.expect("collect").to_bytes();
                        let entry = streams
                            .lock()
                            .await
                            .get(&stream_id)
                            .cloned()
                            .expect("H1 stream entry");
                        let mut st = entry.lock().await;
                        st.buf.extend_from_slice(&body);
                        let mut out = BytesMut::new();
                        let StParts { ref mut decoder, ref mut buf, .. } =
                            StParts::from_state(&mut st);
                        while let Ok(Some(frame)) = decoder.decode(buf) {
                            match frame {
                                OwfFrame::Pad(_) => {},
                                OwfFrame::Open(OwfOpenMode::Fresh { is_udp: true, .. }) => {
                                    encode_frame_into(
                                        &OwfFrame::OpenOk(OwfOpenOk {
                                            status: OwfOpenStatus::Ok,
                                            issued_session: Some(sid1),
                                            resume_hit: None,
                                            dgram_ok: false,
                                        }),
                                        &mut out,
                                    );
                                },
                                OwfFrame::Open(OwfOpenMode::Resume {
                                    is_udp: true,
                                    session_id,
                                    ..
                                }) => {
                                    assert_eq!(session_id, sid1);
                                    encode_frame_into(
                                        &OwfFrame::OpenOk(OwfOpenOk {
                                            status: OwfOpenStatus::Ok,
                                            issued_session: Some(sid2),
                                            resume_hit: Some(OwfResumeHit::Udp),
                                            dgram_ok: false,
                                        }),
                                        &mut out,
                                    );
                                    encode_frame_into(
                                        &OwfFrame::Udp {
                                            target: None,
                                            payload: Bytes::from_static(b"h1-parked"),
                                        },
                                        &mut out,
                                    );
                                },
                                OwfFrame::Udp { payload, .. } => {
                                    if payload.as_ref() == b"h1-q1" {
                                        encode_frame_into(
                                            &OwfFrame::Udp {
                                                target: None,
                                                payload: Bytes::from_static(b"h1-a1"),
                                            },
                                            &mut out,
                                        );
                                    }
                                },
                                OwfFrame::Fin => {
                                    saw_fin.store(true, Ordering::SeqCst);
                                },
                                _ => {},
                            }
                        }
                        if !out.is_empty() {
                            let _ = st.down_tx.send(out.freeze()).await;
                        }
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::new()).boxed())
                                .unwrap(),
                        )
                    }
                });
                let _ = H1ServerBuilder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
                if is_first_get.load(Ordering::SeqCst)
                    && let Some(tx) = get_closed_conn.lock().await.take()
                {
                    let _ = tx.send(());
                }
            });
        }
    }));

    struct StParts<'a> {
        decoder: &'a mut OwfStreamDecoder,
        buf: &'a mut BytesMut,
    }
    impl<'a> StParts<'a> {
        fn from_state(st: &'a mut H1StreamState) -> Self {
            Self {
                decoder: &mut st.decoder,
                buf: &mut st.buf,
            }
        }
    }

    let store = UdpResumeStore::private();
    let resume_key = "uplink:h1-test#owf-udp";
    let url = Url::parse(&format!("http://{authority}{base_path}")).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();

    // Stream 1: fresh H1 dial, send + receive, then retire_for_migration without Fin.
    let conn1 = connect_owf_udp(OwfUdpDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH1,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: true,
        home_affinity: None,
        on_session_id_fn: None,
        uplink_binding: None,
        resume_store: store.clone(),
        resume_key: Some(resume_key.to_owned()),
        device_id: None,
    })
    .await
    .expect("H1 fresh connect");
    let conn1_transport = crate::UdpSessionTransport::Owf(conn1.transport);
    assert_eq!(conn1_transport.owf_carrier_mode(), Some(TransportMode::XhttpH1));

    let mut pkt = target.to_wire_bytes().unwrap();
    pkt.extend_from_slice(b"h1-q1");
    conn1_transport.send_packet(&pkt).await.expect("H1 send q1");
    let reply1 = tokio::time::timeout(Duration::from_secs(2), conn1_transport.read_packet())
        .await
        .expect("H1 read a1")
        .expect("H1 a1 ok");
    let (_, consumed1) = TargetAddr::from_wire_bytes(&reply1).unwrap();
    assert_eq!(&reply1[consumed1..], b"h1-a1");
    assert_eq!(
        store.owf().load_owf_udp(resume_key),
        Some(OwfUdpResumeEntry {
            session_id: sid1,
            default_target: expected_target.clone(),
        })
    );

    conn1_transport
        .retire_for_migration()
        .await
        .expect("H1 retire_for_migration");
    tokio::time::timeout(Duration::from_secs(3), rx_first_closed)
        .await
        .expect("H1 GET connection must close immediately on retire_for_migration")
        .expect("oneshot");
    assert!(!saw_fin.load(Ordering::SeqCst), "H1 retire_for_migration must not send Fin");

    // Stream 2: resume on H1 and read buffered reply before sending.
    let conn2 = connect_owf_udp(OwfUdpDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH1,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: true,
        home_affinity: None,
        on_session_id_fn: None,
        uplink_binding: None,
        resume_store: store.clone(),
        resume_key: Some(resume_key.to_owned()),
        device_id: None,
    })
    .await
    .expect("H1 resume connect");

    let parked = tokio::time::timeout(Duration::from_secs(2), conn2.transport.read_packet())
        .await
        .expect("H1 read parked")
        .expect("H1 parked ok");
    let (decoded_target, consumed2) = TargetAddr::from_wire_bytes(&parked).unwrap();
    assert_eq!(decoded_target, expected_target);
    assert_eq!(&parked[consumed2..], b"h1-parked");
    assert_eq!(
        store.owf().load_owf_udp(resume_key),
        Some(OwfUdpResumeEntry {
            session_id: sid2,
            default_target: expected_target,
        })
    );
}

#[cfg(feature = "h3")]
#[tokio::test]
async fn owf_udp_h3_resume_arms_dgram_gate_and_retires_without_fin() {
    use outline_wire::h3_datagram::DatagramDemux;
    use outline_wire::owf::{
        OwfOpenMode, OwfResumeHit, decode_owf_h3_datagram_body, encode_owf_h3_datagram,
    };

    use crate::owf::{OwfUdpDialOptions, connect_owf_udp};
    use crate::resumption::{OwfUdpResumeEntry, SessionId, UdpResumeStore};

    let auth_key = test_auth_key();
    let sid1 = SessionId::from_bytes([0x61u8; 16]);
    let sid2 = SessionId::from_bytes([0x62u8; 16]);
    let target = TargetAddr::IpV4(Ipv4Addr::new(1, 0, 0, 1), 53);
    let expected_target = target.clone();

    let (cert_der, key_bytes) = crate::tls::shared_test_localhost_identity();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(key_bytes.clone().into());
    let mut tls_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .expect("server tls config");
    tls_cfg.alpn_protocols = vec![b"h3".to_vec()];
    let quic_tls =
        quinn::crypto::rustls::QuicServerConfig::try_from(tls_cfg).expect("quinn server tls");
    let mut srv_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_tls));
    let mut tp = quinn::TransportConfig::default();
    tp.datagram_receive_buffer_size(Some(256 * 1024))
        .datagram_send_buffer_size(256 * 1024);
    srv_cfg.transport_config(Arc::new(tp));
    crate::tls::install_test_tls_root(cert_der.clone());

    let udp = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("udp bind");
    let port = udp.local_addr().unwrap().port();
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(srv_cfg),
        udp,
        Arc::new(quinn::TokioRuntime),
    )
    .expect("endpoint");

    let saw_fin = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_fin_srv = Arc::clone(&saw_fin);
    let dgram_after_resume = Arc::new(AtomicUsize::new(0));
    let dgram_after_resume_srv = Arc::clone(&dgram_after_resume);
    let (stream1_done_tx, stream1_done_rx) = tokio::sync::oneshot::channel::<()>();
    let stream1_done_tx = Arc::new(tokio::sync::Mutex::new(Some(stream1_done_tx)));
    let stream_counter = Arc::new(AtomicUsize::new(0));
    let auth_srv = auth_key.clone();

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let auth = auth_srv.clone();
            let saw_fin = Arc::clone(&saw_fin_srv);
            let dgram_after_resume = Arc::clone(&dgram_after_resume_srv);
            let stream1_done_tx = Arc::clone(&stream1_done_tx);
            let stream_counter = Arc::clone(&stream_counter);
            tokio::spawn(async move {
                let conn = incoming.await.expect("quic accept");
                let demux = DatagramDemux::spawn(conn.clone(), Arc::new(|_| {}));
                let mut h3_builder = h3::server::builder();
                h3_builder.enable_datagram(true);
                let mut h3_conn = h3_builder
                    .build(h3_quinn::Connection::new(conn.clone()))
                    .await
                    .expect("h3 conn");
                while let Ok(Some(resolver)) = h3_conn.accept().await {
                    let auth = auth.clone();
                    let conn = conn.clone();
                    let demux = Arc::clone(&demux);
                    let saw_fin = Arc::clone(&saw_fin);
                    let dgram_after_resume = Arc::clone(&dgram_after_resume);
                    let stream1_done_tx = Arc::clone(&stream1_done_tx);
                    let idx = stream_counter.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        use bytes::Buf;
                        let (req, mut stream) = resolver.resolve_request().await.expect("resolve");
                        let qsid = stream.id().index();
                        let mut dgram_reg = demux.register(qsid);
                        let now_sec = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_secs();
                        let (_user, nonce) = verify_cookie_headers(
                            req.headers(),
                            "sid",
                            &format!("localhost:{port}"),
                            "/owf",
                            now_sec,
                            std::iter::once(&auth),
                        )
                        .expect("valid cookie");
                        let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                        stream.send_response(resp).await.expect("send_response");
                        let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                        stream.send_data(marker).await.expect("send marker");

                        let (mut send_half, mut recv_half) = stream.split();
                        let mut dec = OwfStreamDecoder::new();
                        let mut buf = BytesMut::new();
                        let mut replied = false;
                        loop {
                            tokio::select! {
                                recv_res = recv_half.recv_data() => {
                                    let Ok(Some(mut chunk)) = recv_res else { break; };
                                    let len = chunk.remaining();
                                    buf.extend_from_slice(&chunk.copy_to_bytes(len));
                                    while let Ok(Some(frame)) = dec.decode(&mut buf) {
                                        match frame {
                                            OwfFrame::Open(OwfOpenMode::Fresh {
                                                is_udp: true,
                                                dgram_capable: true,
                                                ..
                                            }) if !replied => {
                                                replied = true;
                                                let mut out = BytesMut::new();
                                                encode_frame_into(
                                                    &OwfFrame::OpenOk(OwfOpenOk {
                                                        status: OwfOpenStatus::Ok,
                                                        issued_session: Some(sid1),
                                                        resume_hit: None,
                                                        dgram_ok: true,
                                                    }),
                                                    &mut out,
                                                );
                                                encode_frame_into(
                                                    &OwfFrame::Udp {
                                                        target: None,
                                                        payload: Bytes::from_static(b"h3-a1"),
                                                    },
                                                    &mut out,
                                                );
                                                let _ = send_half.send_data(out.freeze()).await;
                                            },
                                            OwfFrame::Open(OwfOpenMode::Resume {
                                                is_udp: true,
                                                dgram_capable: true,
                                                session_id,
                                                ..
                                            }) if session_id == sid1 && !replied => {
                                                replied = true;
                                                let mut out = BytesMut::new();
                                                encode_frame_into(
                                                    &OwfFrame::OpenOk(OwfOpenOk {
                                                        status: OwfOpenStatus::Ok,
                                                        issued_session: Some(sid2),
                                                        resume_hit: Some(OwfResumeHit::Udp),
                                                        dgram_ok: true,
                                                    }),
                                                    &mut out,
                                                );
                                                encode_frame_into(
                                                    &OwfFrame::Udp {
                                                        target: None,
                                                        payload: Bytes::from_static(b"h3-parked"),
                                                    },
                                                    &mut out,
                                                );
                                                let _ = send_half.send_data(out.freeze()).await;
                                            },
                                            OwfFrame::Fin => {
                                                saw_fin.store(true, Ordering::SeqCst);
                                            },
                                            _ => {},
                                        }
                                    }
                                }
                                Some(raw) = dgram_reg.recv() => {
                                    if let Ok(dec_dgram) = decode_owf_h3_datagram_body(qsid, raw)
                                        && dec_dgram.payload.as_ref() == b"h3-resume-up"
                                    {
                                        dgram_after_resume.fetch_add(1, Ordering::SeqCst);
                                        let mut out = Vec::new();
                                        encode_owf_h3_datagram(
                                            qsid,
                                            None,
                                            b"h3-resume-down",
                                            (0, 0),
                                            conn.max_datagram_size().unwrap_or(1200),
                                            &mut out,
                                        )
                                        .unwrap();
                                        let _ = conn.send_datagram(Bytes::from(out));
                                    }
                                }
                            }
                        }
                        if idx == 0
                            && let Some(tx) = stream1_done_tx.lock().await.take()
                        {
                            let _ = tx.send(());
                        }
                    });
                }
            });
        }
    }));

    let store = UdpResumeStore::private();
    let resume_key = "cluster:h3-test#owf-udp";
    let url = Url::parse(&format!("https://localhost:{port}/owf")).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();

    // Stream 1: fresh dial -> send + read -> retire_for_migration without Fin.
    let conn1 = connect_owf_udp(OwfUdpDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH3,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: true,
        home_affinity: None,
        on_session_id_fn: None,
        uplink_binding: None,
        resume_store: store.clone(),
        resume_key: Some(resume_key.to_owned()),
        device_id: None,
    })
    .await
    .expect("H3 fresh connect");

    let mut pkt1 = target.to_wire_bytes().unwrap();
    pkt1.extend_from_slice(b"h3-q1");
    conn1.transport.send_packet(&pkt1).await.expect("H3 send q1");
    let reply1 = tokio::time::timeout(Duration::from_secs(2), conn1.transport.read_packet())
        .await
        .expect("H3 read a1")
        .expect("H3 a1 ok");
    let (_, consumed1) = TargetAddr::from_wire_bytes(&reply1).unwrap();
    assert_eq!(&reply1[consumed1..], b"h3-a1");

    conn1
        .transport
        .retire_for_migration()
        .await
        .expect("H3 retire_for_migration");
    tokio::time::timeout(Duration::from_secs(3), stream1_done_rx)
        .await
        .expect("H3 stream #1 must finish without Fin")
        .expect("oneshot");
    assert!(!saw_fin.load(Ordering::SeqCst), "H3 retire_for_migration must not send Fin");

    // Stream 2: resume on H3 -> receive parked packet immediately -> send over armed H3 DATAGRAM.
    let conn2 = connect_owf_udp(OwfUdpDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH3,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: true,
        home_affinity: None,
        on_session_id_fn: None,
        uplink_binding: None,
        resume_store: store.clone(),
        resume_key: Some(resume_key.to_owned()),
        device_id: None,
    })
    .await
    .expect("H3 resume connect");

    let parked = tokio::time::timeout(Duration::from_secs(2), conn2.transport.read_packet())
        .await
        .expect("H3 read parked")
        .expect("H3 parked ok");
    let (decoded_target, consumed2) = TargetAddr::from_wire_bytes(&parked).unwrap();
    assert_eq!(decoded_target, expected_target);
    assert_eq!(&parked[consumed2..], b"h3-parked");
    assert_eq!(
        store.owf().load_owf_udp(resume_key),
        Some(OwfUdpResumeEntry {
            session_id: sid2,
            default_target: expected_target,
        })
    );

    let mut pkt2 = target.to_wire_bytes().unwrap();
    pkt2.extend_from_slice(b"h3-resume-up");
    conn2
        .transport
        .send_packet(&pkt2)
        .await
        .expect("H3 send via armed datagram gate");
    let reply2 = tokio::time::timeout(Duration::from_secs(2), conn2.transport.read_packet())
        .await
        .expect("H3 read datagram reply")
        .expect("H3 datagram reply ok");
    let (_, consumed3) = TargetAddr::from_wire_bytes(&reply2).unwrap();
    assert_eq!(&reply2[consumed3..], b"h3-resume-down");
    assert_eq!(
        dgram_after_resume.load(Ordering::SeqCst),
        1,
        "resumed H3 session must send UDP packets over H3 DATAGRAM once dgram_ok = true"
    );

    conn2
        .transport
        .retire_for_migration()
        .await
        .expect("H3 #2 retire_for_migration");
    assert!(!saw_fin.load(Ordering::SeqCst));
}

#[tokio::test]
async fn owf_tcp_resume_open_ok_without_resume_hit_does_not_invoke_on_session_id() {
    use crate::resumption::SessionId;

    let auth_key = test_auth_key();
    let sid = SessionId::from_bytes([0x5Au8; 16]);
    let bogus_issued = SessionId::from_bytes([0x6Bu8; 16]);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let auth_srv = auth_key.clone();

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let svc = service_fn(move |req: Request<Incoming>| {
            let auth = auth_srv.clone();
            async move {
                let now_sec = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let (_user, nonce) = verify_cookie_headers(
                    req.headers(),
                    "sid",
                    &format!("127.0.0.1:{}", addr.port()),
                    "/owf",
                    now_sec,
                    std::iter::once(&auth),
                )
                .expect("valid cookie");

                let (tx, rx) = mpsc::channel::<Bytes>(8);
                let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                tx.send(marker).await.unwrap();

                let mut req_body = req.into_body();
                tokio::spawn(async move {
                    let mut dec = OwfStreamDecoder::new();
                    let mut buf = BytesMut::new();
                    while let Some(Ok(frame)) = req_body.frame().await {
                        if let Some(data) = frame.data_ref() {
                            buf.extend_from_slice(data);
                            if let Ok(Some(OwfFrame::Open(_))) = dec.decode(&mut buf) {
                                // Malicious/buggy server: OPEN_OK(Ok) with issued_session,
                                // but WITHOUT RESUME_HIT on a resume dial.
                                let mut out = BytesMut::new();
                                encode_frame_into(
                                    &OwfFrame::OpenOk(OwfOpenOk {
                                        status: OwfOpenStatus::Ok,
                                        issued_session: Some(bogus_issued),
                                        resume_hit: None,
                                        dgram_ok: false,
                                    }),
                                    &mut out,
                                );
                                let _ = tx.send(out.freeze()).await;
                                break;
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
    }));

    let observed_ids = Arc::new(tokio::sync::Mutex::new(Vec::<SessionId>::new()));
    let observed_ids_cb = Arc::clone(&observed_ids);

    let url = Url::parse(&format!("http://127.0.0.1:{}/owf", addr.port())).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let ConnectedOwfTcp { mut writer, mut reader, .. } = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: true,
        home_affinity: None,
        resume: Some((sid, 128)),
        on_session_id: Some(Arc::new(move |id| {
            if let Ok(mut guard) = observed_ids_cb.try_lock() {
                guard.push(id);
            }
        })),
        device_id: None,
    })
    .await
    .expect("connect_owf_tcp resume");

    writer.flush_pending_open().await.expect("flush_pending_open");
    let err = reader
        .consume_ack_prefix_with_timeout(Duration::from_secs(2))
        .await
        .expect_err("OPEN_OK(Ok) without RESUME_HIT must fail");
    assert!(
        err.to_string().contains("RESUME_HIT"),
        "expected RESUME_HIT mismatch error, got: {err:#}"
    );
    assert!(
        observed_ids.lock().await.is_empty(),
        "on_session_id must NOT be invoked when RESUME_HIT validation fails"
    );
    assert_eq!(
        reader.issued_session_id(),
        None,
        "issued_session must NOT be stored when RESUME_HIT validation fails"
    );
}

#[tokio::test]
async fn owf_udp_eof_before_fin_returns_owf_carrier_broken() {
    use crate::OwfCarrierBroken;
    use crate::owf::{OwfUdpDialOptions, connect_owf_udp};
    use crate::resumption::{SessionId, UdpResumeStore};

    let auth_key = test_auth_key();
    let sid1 = SessionId::from_bytes([0x7Eu8; 16]);
    let target = TargetAddr::IpV4(Ipv4Addr::new(8, 8, 8, 8), 53);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let auth_srv = auth_key.clone();

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let svc = service_fn(move |req: Request<Incoming>| {
            let auth = auth_srv.clone();
            async move {
                let now_sec = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let (_user, nonce) = verify_cookie_headers(
                    req.headers(),
                    "sid",
                    &format!("127.0.0.1:{}", addr.port()),
                    "/owf",
                    now_sec,
                    std::iter::once(&auth),
                )
                .expect("valid cookie");

                let (tx, rx) = mpsc::channel::<Bytes>(8);
                let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                tx.send(marker).await.unwrap();

                let mut req_body = req.into_body();
                tokio::spawn(async move {
                    let mut dec = OwfStreamDecoder::new();
                    let mut buf = BytesMut::new();
                    while let Some(Ok(frame)) = req_body.frame().await {
                        if let Some(data) = frame.data_ref() {
                            buf.extend_from_slice(data);
                            if let Ok(Some(OwfFrame::Open(_))) = dec.decode(&mut buf) {
                                let mut out = BytesMut::new();
                                encode_frame_into(
                                    &OwfFrame::OpenOk(OwfOpenOk {
                                        status: OwfOpenStatus::Ok,
                                        issued_session: Some(sid1),
                                        resume_hit: None,
                                        dgram_ok: false,
                                    }),
                                    &mut out,
                                );
                                let _ = tx.send(out.freeze()).await;
                                // Close response stream immediately WITHOUT sending OwfFrame::Fin.
                                drop(tx);
                                break;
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
    }));

    let store = UdpResumeStore::private();
    let url = Url::parse(&format!("http://127.0.0.1:{}/owf", addr.port())).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let connected = connect_owf_udp(OwfUdpDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: true,
        home_affinity: None,
        on_session_id_fn: None,
        uplink_binding: None,
        resume_store: store,
        resume_key: Some("cluster:eof-test#owf-udp".to_owned()),
        device_id: None,
    })
    .await
    .expect("connect_owf_udp");

    let mut pkt = target.to_wire_bytes().unwrap();
    pkt.extend_from_slice(b"hello");
    connected.transport.send_packet(&pkt).await.expect("send_packet");

    let err = tokio::time::timeout(Duration::from_secs(2), connected.transport.read_packet())
        .await
        .expect("read_packet timeout")
        .expect_err("EOF before FIN must return an error");
    assert_eq!(
        find_typed::<crate::OwfCarrierFailure>(&err).map(|failure| failure.mode),
        Some(TransportMode::XhttpH2),
        "the failed session must retain its actual carrier: {err:#}"
    );
    assert!(
        find_typed::<OwfCarrierBroken>(&err).is_some(),
        "EOF before FIN on OWF UDP stream must be tagged with OwfCarrierBroken, got: {err:#}"
    );
}

#[tokio::test]
async fn reader_returns_eof_on_server_fin_while_response_body_stays_open_for_half_close() {
    let auth_key = test_auth_key();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let auth_srv = auth_key.clone();
    let (client_upload_tx, client_upload_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let upload_tx = Arc::new(tokio::sync::Mutex::new(Some(client_upload_tx)));
        let svc = service_fn(move |req: Request<Incoming>| {
            let auth = auth_srv.clone();
            let upload_tx = Arc::clone(&upload_tx);
            async move {
                let now_sec = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let (_user, nonce) = verify_cookie_headers(
                    req.headers(),
                    "sid",
                    &format!("127.0.0.1:{}", addr.port()),
                    "/owf",
                    now_sec,
                    std::iter::once(&auth),
                )
                .expect("valid cookie");

                let (tx, rx) = mpsc::channel::<Bytes>(8);
                tx.send(build_accept_marker_frame(&auth, &nonce, &[0u8; 4]))
                    .await
                    .unwrap();

                let mut body = req.into_body();
                tokio::spawn(async move {
                    let mut dec = OwfStreamDecoder::new();
                    let mut buf = BytesMut::new();
                    let mut uploaded = Vec::new();
                    while let Some(Ok(frame)) = body.frame().await {
                        if let Some(d) = frame.data_ref() {
                            buf.extend_from_slice(d);
                            while let Ok(Some(f)) = dec.decode(&mut buf) {
                                match f {
                                    OwfFrame::Open(_) => {
                                        // Server sends OPEN_OK + FIN + PAD immediately (s->c half-close),
                                        // while keeping `tx` (HTTP response body) OPEN until client sends FIN!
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
                                        encode_frame_into(&OwfFrame::Fin, &mut out);
                                        encode_frame_into(&OwfFrame::Pad(48), &mut out);
                                        let _ = tx.send(out.freeze()).await;
                                    },
                                    OwfFrame::Data(chunk) => uploaded.extend_from_slice(&chunk),
                                    OwfFrame::Fin => {
                                        if let Some(done) = upload_tx.lock().await.take() {
                                            let _ = done.send(uploaded.clone());
                                        }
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
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{}/owf", addr.port())).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let ConnectedOwfTcp { mut writer, mut reader, .. } = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: false,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .expect("connect_owf_tcp");

    writer.send_chunk(b"part1-").await.expect("send part1");
    let eof = tokio::time::timeout(Duration::from_millis(500), reader.read_chunk())
        .await
        .expect("read_chunk must not deadlock waiting for HTTP END_STREAM on server-first FIN")
        .expect("read_chunk result");
    assert_eq!(eof, None);
    assert!(reader.closed_cleanly());

    writer.send_chunk(b"part2").await.expect("send part2 after s->c FIN");
    writer.finish().await.expect("client FIN");
    let got = tokio::time::timeout(Duration::from_secs(2), client_upload_rx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, b"part1-part2");
}

#[tokio::test]
async fn owf_url_fp_pin_chrome_sends_chrome_headers_and_strips_fp_from_request_target() {
    let auth_key = test_auth_key();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let auth_srv = auth_key.clone();

    let (seen_tx, seen_rx) = tokio::sync::oneshot::channel::<(String, Option<String>)>();
    let seen_tx = Arc::new(tokio::sync::Mutex::new(Some(seen_tx)));

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let svc = service_fn(move |req: Request<Incoming>| {
            let auth = auth_srv.clone();
            let seen_tx = Arc::clone(&seen_tx);
            async move {
                let target = req
                    .uri()
                    .path_and_query()
                    .map(|pq| pq.as_str().to_owned())
                    .unwrap_or_else(|| req.uri().path().to_owned());
                let ua = req
                    .headers()
                    .get(http::header::USER_AGENT)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                if let Some(tx) = seen_tx.lock().await.take() {
                    let _ = tx.send((target, ua));
                }

                let now_sec = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let (_user, nonce) = verify_cookie_headers(
                    req.headers(),
                    "sid",
                    &format!("127.0.0.1:{}", addr.port()),
                    "/api/v1/sync",
                    now_sec,
                    std::iter::once(&auth),
                )
                .expect("valid cookie");

                let (tx, rx) = mpsc::channel::<Bytes>(4);
                let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                tx.send(marker).await.unwrap();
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
    }));

    let url =
        Url::parse(&format!("http://127.0.0.1:{}/api/v1/sync?fp=chrome", addr.port())).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let _conn = crate::fingerprint_profile::with_strategy_override(
        crate::fingerprint_profile::Strategy::None,
        connect_owf_tcp(OwfDialOptions {
            cache: &dns,
            url: &url,
            mode: TransportMode::XhttpH2,
            source: DialSource::Traffic,
            network: DialNetworkOptions::default(),
            target: TargetAddr::Domain("example.com".into(), 443),
            auth_key: &auth_key,
            cookie_name: "sid",
            cookie_cache: Some(&cache),
            resume_capable: false,
            home_affinity: None,
            resume: None,
            on_session_id: None,
            device_id: None,
        }),
    )
    .await
    .expect("connect_owf_tcp with ?fp=chrome");

    let (target, ua) = tokio::time::timeout(Duration::from_secs(2), seen_rx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(target, "/api/v1/sync", "request target must not include ?fp=chrome");
    let expected_chrome_ua = crate::fingerprint_profile::resolve_pin("chrome")
        .expect("chrome profile on host OS")
        .user_agent;
    assert_eq!(
        ua.as_deref(),
        Some(expected_chrome_ua),
        "Chrome User-Agent must be sent even under Strategy::None"
    );

    let bad_url =
        Url::parse(&format!("http://127.0.0.1:{}/api/v1/sync?fp=edge", addr.port())).unwrap();
    let err = match connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &bad_url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: false,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    {
        Ok(_) => panic!("unsupported ?fp=edge must fail"),
        Err(e) => e,
    };
    assert!(err.to_string().contains("fp"), "unexpected error: {err:#}");

    let plain_h3_url =
        Url::parse(&format!("http://127.0.0.1:{}/api/v1/sync", addr.port())).unwrap();
    let plain_h3_err = match tokio::time::timeout(
        Duration::from_secs(1),
        connect_owf_tcp(OwfDialOptions {
            cache: &dns,
            url: &plain_h3_url,
            mode: TransportMode::XhttpH3,
            source: DialSource::Probe,
            network: DialNetworkOptions::default(),
            target: TargetAddr::Domain("example.com".into(), 443),
            auth_key: &auth_key,
            cookie_name: "sid",
            cookie_cache: Some(&cache),
            resume_capable: false,
            home_affinity: None,
            resume: None,
            on_session_id: None,
            device_id: None,
        }),
    )
    .await
    .expect("cleartext XhttpH3 dial must fail immediately without QUIC timeout")
    {
        Ok(_) => panic!("cleartext http:// with XhttpH3 must be rejected"),
        Err(e) => e,
    };
    assert!(
        plain_h3_err.to_string().contains("https"),
        "unexpected cleartext H3 error: {plain_h3_err:#}"
    );
}

#[tokio::test]
async fn owf_terminal_state_classifies_writer_errors_without_carrier_broken() {
    use crate::owf::tcp::{OwfTerminalCause, OwfTerminalState};
    use crate::{
        CarrierClosed, OwfCarrierBroken, OwfServerReset, OwfUpstreamReset, TargetConnectRejected,
    };

    let clean = OwfTerminalState::default();
    clean.set(OwfTerminalCause::CleanFin);
    let clean_err = clean.writer_error("OWF H3 writer sink closed", None);
    assert!(find_typed::<CarrierClosed>(&clean_err).is_some());
    assert!(find_typed::<OwfCarrierBroken>(&clean_err).is_none());

    let reset = OwfTerminalState::default();
    reset.set(OwfTerminalCause::UpstreamReset);
    let reset_err =
        reset.writer_error("OWF H3 send_data failed", Some(anyhow::anyhow!("stream reset")));
    assert!(find_typed::<OwfUpstreamReset>(&reset_err).is_some());
    assert!(find_typed::<OwfCarrierBroken>(&reset_err).is_none());

    let abort = OwfTerminalState::default();
    abort.set(OwfTerminalCause::ServerReset(OwfResetCode::ResourceLimit));
    let abort_err = abort.writer_error("OWF H2 request body closed", None);
    assert_eq!(
        find_typed::<OwfServerReset>(&abort_err).map(|r| r.0),
        Some(OwfResetCode::ResourceLimit)
    );
    assert!(find_typed::<OwfCarrierBroken>(&abort_err).is_none());

    let rejected = OwfTerminalState::default();
    rejected.set(OwfTerminalCause::TargetRejected(OwfOpenStatus::ConnectRefused));
    let rejected_err = rejected.writer_error("OWF H3 writer sink closed", None);
    assert_eq!(
        find_typed::<TargetConnectRejected>(&rejected_err).map(|r| r.0),
        Some(OwfOpenStatus::ConnectRefused)
    );
    assert!(find_typed::<OwfCarrierBroken>(&rejected_err).is_none());

    let broken = OwfTerminalState::default();
    let broken_err = broken.writer_error("OWF H3 writer sink closed", None);
    assert!(find_typed::<OwfCarrierBroken>(&broken_err).is_some());
}

#[cfg(feature = "h3")]
#[tokio::test]
async fn owf_h3_writer_transport_failure_marks_carrier_broken_terminal_cause() {
    use crate::OwfCarrierBroken;
    use crate::owf::tcp::OwfTerminalCause;

    let auth_key = test_auth_key();
    let (cert_der, server_config) = test_quic_server_config();
    crate::tls::install_test_tls_root(cert_der.clone());

    let udp = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("udp bind");
    let port = udp.local_addr().unwrap().port();
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config),
        udp,
        Arc::new(quinn::TokioRuntime),
    )
    .expect("quinn server endpoint");

    let (close_tx, close_rx) = tokio::sync::oneshot::channel::<()>();
    let close_rx = Arc::new(tokio::sync::Mutex::new(Some(close_rx)));
    let auth_srv = auth_key.clone();
    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let auth = auth_srv.clone();
            let close_rx = Arc::clone(&close_rx);
            tokio::spawn(async move {
                let conn = incoming.await.expect("quic accept");
                let close_handle = conn.clone();
                let mut h3_conn = h3::server::Connection::new(h3_quinn::Connection::new(conn))
                    .await
                    .expect("h3 conn");
                let Ok(Some(resolver)) = h3_conn.accept().await else {
                    return;
                };
                let (req, mut stream) = resolver.resolve_request().await.expect("resolve");
                let now_sec = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let (_user, nonce) = verify_cookie_headers(
                    req.headers(),
                    "sid",
                    &format!("localhost:{port}"),
                    "/owf",
                    now_sec,
                    std::iter::once(&auth),
                )
                .expect("valid cookie");
                let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                stream.send_response(resp).await.expect("send_response");
                let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                stream.send_data(marker).await.expect("send marker");

                let mut dec = OwfStreamDecoder::new();
                let mut buf = BytesMut::new();
                let mut sent_ok = false;
                while let Ok(Some(mut chunk)) = stream.recv_data().await {
                    use bytes::Buf;
                    let len = chunk.remaining();
                    buf.extend_from_slice(&chunk.copy_to_bytes(len));
                    while let Ok(Some(frame)) = dec.decode(&mut buf) {
                        if matches!(frame, OwfFrame::Open(_)) && !sent_ok {
                            sent_ok = true;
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
                                &OwfFrame::Data(Bytes::from_static(b"pong")),
                                &mut out,
                            );
                            let _ = stream.send_data(out.freeze()).await;
                            if let Some(rx) = close_rx.lock().await.take() {
                                let close_handle = close_handle.clone();
                                tokio::spawn(async move {
                                    let _ = rx.await;
                                    close_handle.close(0u32.into(), b"test carrier close");
                                });
                            }
                        }
                    }
                }
            });
        }
    }));

    let url = Url::parse(&format!("https://localhost:{port}/owf")).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let ConnectedOwfTcp { mut writer, mut reader, .. } = connect_owf_tcp(OwfDialOptions {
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
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .expect("connect_owf_tcp H3");

    writer.send_chunk(b"ping").await.expect("send ping");
    assert_eq!(reader.read_chunk().await.expect("read pong"), Some(Bytes::from_static(b"pong")));

    let _ = close_tx.send(());
    let err = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match writer.send_chunk(b"after-close").await {
                Ok(()) => tokio::time::sleep(Duration::from_millis(20)).await,
                Err(err) => break err,
            }
        }
    })
    .await
    .expect("writer send must fail after the carrier closed");
    assert!(
        find_typed::<OwfCarrierBroken>(&err).is_some(),
        "writer transport error must stay classified as OwfCarrierBroken: {err:#}"
    );
    assert_eq!(
        writer.shared_terminal().get(),
        Some(OwfTerminalCause::CarrierBroken),
        "a writer transport failure must mark the shared terminal cause so dropping the reader \
         records carrier_broken instead of dropped"
    );
}

#[cfg(feature = "h3")]
#[tokio::test]
async fn owf_h3_pool_does_not_share_connections_with_xhttp_h3_pool() {
    let (cert_der, server_config) = test_quic_server_config();
    crate::tls::install_test_tls_root(cert_der);

    let udp = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("udp bind");
    let addr = udp.local_addr().unwrap();
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config),
        udp,
        Arc::new(quinn::TokioRuntime),
    )
    .expect("quinn server endpoint");

    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_srv = Arc::clone(&accepts);
    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let mut conns = Vec::new();
        while let Some(incoming) = endpoint.accept().await {
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            let conn = incoming.await.expect("quic accept");
            let h3_conn: h3::server::Connection<h3_quinn::Connection, Bytes> =
                h3::server::Connection::new(h3_quinn::Connection::new(conn))
                    .await
                    .expect("h3 conn");
            conns.push(h3_conn);
        }
    }));

    let mark = crate::SocketMark::default();
    let owf_acq = super::h3_pool::acquire(addr, "localhost", addr.port(), mark, false)
        .await
        .expect("owf h3 acquire");
    assert!(owf_acq.reused.is_none());
    assert_eq!(accepts.load(Ordering::SeqCst), 1);

    let xhttp_acq = crate::xhttp::h3_pool::acquire(addr, "localhost", addr.port(), mark, false)
        .await
        .expect("xhttp h3 acquire");
    assert!(
        xhttp_acq.reused.is_none(),
        "xhttp::h3_pool must not reuse a QUIC carrier opened by owf::h3_pool"
    );
    assert_eq!(accepts.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn tcp_reader_owf_eof_returns_ws_closed_instead_of_empty_chunk() {
    let auth_key = test_auth_key();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let auth_srv = auth_key.clone();

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let svc = service_fn(move |req: Request<Incoming>| {
            let auth = auth_srv.clone();
            async move {
                let now_sec = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let (_user, nonce) = verify_cookie_headers(
                    req.headers(),
                    "sid",
                    &format!("127.0.0.1:{}", addr.port()),
                    "/owf",
                    now_sec,
                    std::iter::once(&auth),
                )
                .expect("valid cookie");

                let (tx, rx) = mpsc::channel::<Bytes>(8);
                tx.send(build_accept_marker_frame(&auth, &nonce, &[0u8; 4]))
                    .await
                    .unwrap();

                let mut body = req.into_body();
                tokio::spawn(async move {
                    let mut dec = OwfStreamDecoder::new();
                    let mut buf = BytesMut::new();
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
                                        &OwfFrame::Data(Bytes::from_static(b"hello")),
                                        &mut out,
                                    );
                                    encode_frame_into(&OwfFrame::Fin, &mut out);
                                    let _ = tx.send(out.freeze()).await;
                                    drop(tx);
                                    return;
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
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{}/owf", addr.port())).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let ConnectedOwfTcp { mut writer, reader, .. } = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: false,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .expect("connect_owf_tcp");

    writer.send_chunk(b"ping").await.expect("send_chunk");
    let mut tcp_reader = crate::TcpReader::Owf(reader);
    let first = tcp_reader.read_chunk().await.expect("first chunk");
    assert_eq!(first, Bytes::from_static(b"hello"));

    for attempt in 0..2 {
        let err = tcp_reader.read_chunk().await.expect_err(&format!(
            "attempt {attempt}: EOF must return CarrierClosed error, not empty Ok"
        ));
        assert!(
            find_typed::<crate::CarrierClosed>(&err).is_some(),
            "attempt {attempt}: expected CarrierClosed in error chain, got: {err:#}"
        );
        assert!(tcp_reader.closed_cleanly());
    }
}

#[tokio::test]
async fn owf_h1_post_rejects_oversized_response_body_without_oom() {
    use hyper::server::conn::http1::Builder as H1ServerBuilder;

    let auth_key = test_auth_key();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let auth_srv = auth_key.clone();

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let auth = auth_srv.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let auth = auth.clone();
                    async move {
                        if req.method() == http::Method::GET {
                            let now_sec = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap()
                                .as_secs();
                            let (_user, nonce) = verify_cookie_headers(
                                req.headers(),
                                "sid",
                                &format!("127.0.0.1:{}", addr.port()),
                                "/api/v1/sync",
                                now_sec,
                                std::iter::once(&auth),
                            )
                            .expect("valid cookie");
                            let (tx, rx) = mpsc::channel::<Bytes>(4);
                            tx.send(build_accept_marker_frame(&auth, &nonce, &[0u8; 4]))
                                .await
                                .unwrap();
                            let body_stream =
                                futures_util::stream::unfold(rx, |mut rx| async move {
                                    rx.recv().await.map(|b| {
                                        (Ok::<_, std::convert::Infallible>(Frame::data(b)), rx)
                                    })
                                });
                            let body: BoxBody<Bytes, std::convert::Infallible> =
                                StreamBody::new(body_stream).boxed();
                            return Ok::<_, std::convert::Infallible>(
                                Response::builder().status(StatusCode::OK).body(body).unwrap(),
                            );
                        }
                        // POST: return 200 OK with 128 KiB streaming body (> H1_MAX_POST_RESPONSE_BYTES = 16 KiB).
                        let big_stream = futures_util::stream::iter((0..32).map(|_| {
                            Ok::<_, std::convert::Infallible>(Frame::data(Bytes::from(vec![
                                0x55u8;
                                4096
                            ])))
                        }));
                        let body: BoxBody<Bytes, std::convert::Infallible> =
                            StreamBody::new(big_stream).boxed();
                        Ok::<_, std::convert::Infallible>(
                            Response::builder().status(StatusCode::OK).body(body).unwrap(),
                        )
                    }
                });
                let _ = H1ServerBuilder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{}/api/v1/sync", addr.port())).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let ConnectedOwfTcp { mut writer, .. } = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH1,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: false,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .expect("connect_owf_tcp");

    let err = writer
        .send_chunk(b"hello")
        .await
        .expect_err("oversized POST response body must be rejected");
    assert!(
        format!("{err:#}").contains("response body") || format!("{err:#}").contains("length"),
        "unexpected error for oversized POST response: {err:#}"
    );
}

#[cfg(feature = "h3")]
#[tokio::test]
async fn owf_h3_cancelled_send_data_does_not_trigger_connection_internal_error() {
    let auth_key = test_auth_key();
    let (cert_der, server_config) = test_quic_server_config();
    crate::tls::install_test_tls_root(cert_der.clone());

    let udp = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("udp bind");
    let port = udp.local_addr().unwrap().port();
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config),
        udp,
        Arc::new(quinn::TokioRuntime),
    )
    .expect("quinn server endpoint");

    let stream_counter = Arc::new(AtomicUsize::new(0));
    let auth_srv = auth_key.clone();

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let auth = auth_srv.clone();
            let stream_counter = Arc::clone(&stream_counter);
            tokio::spawn(async move {
                let conn = incoming.await.expect("quic accept");
                let mut h3_conn = h3::server::Connection::new(h3_quinn::Connection::new(conn))
                    .await
                    .expect("h3 conn");
                while let Ok(Some(resolver)) = h3_conn.accept().await {
                    let auth = auth.clone();
                    let idx = stream_counter.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        use bytes::Buf;
                        let (req, mut stream) = resolver.resolve_request().await.expect("resolve");
                        let now_sec = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_secs();
                        let (_user, nonce) = verify_cookie_headers(
                            req.headers(),
                            "sid",
                            &format!("localhost:{port}"),
                            "/owf",
                            now_sec,
                            std::iter::once(&auth),
                        )
                        .expect("valid cookie");
                        let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                        stream.send_response(resp).await.expect("send_response");
                        let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                        stream.send_data(marker).await.expect("send marker");

                        if idx == 0 {
                            // Stream 0: intentionally stall reading request body so client's
                            // send_data hits QUIC stream flow-control and gets cancelled.
                            tokio::time::sleep(Duration::from_secs(5)).await;
                            return;
                        }

                        // Stream 1: normal echo.
                        let mut dec = OwfStreamDecoder::new();
                        let mut buf = BytesMut::new();
                        let mut sent_ok = false;
                        while let Ok(Some(mut chunk)) = stream.recv_data().await {
                            let len = chunk.remaining();
                            buf.extend_from_slice(&chunk.copy_to_bytes(len));
                            while let Ok(Some(f)) = dec.decode(&mut buf) {
                                match f {
                                    OwfFrame::Open(_) if !sent_ok => {
                                        sent_ok = true;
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
                                        let _ = stream.send_data(out.freeze()).await;
                                    },
                                    OwfFrame::Data(d) => {
                                        let mut out = BytesMut::new();
                                        encode_frame_into(&OwfFrame::Data(d), &mut out);
                                        let _ = stream.send_data(out.freeze()).await;
                                    },
                                    OwfFrame::Fin => {
                                        let mut out = BytesMut::new();
                                        encode_frame_into(&OwfFrame::Fin, &mut out);
                                        let _ = stream.send_data(out.freeze()).await;
                                        let _ = stream.finish().await;
                                        return;
                                    },
                                    _ => {},
                                }
                            }
                        }
                    });
                }
            });
        }
    }));

    let url = Url::parse(&format!("https://localhost:{port}/owf")).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();

    let ConnectedOwfTcp { mut writer, mut reader, .. } = connect_owf_tcp(OwfDialOptions {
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
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .expect("stream 0 connect");

    // Fill QUIC stream flow-control window and cancel `send_chunk` mid-flight.
    let big = vec![0xab; 512 * 1024];
    for _ in 0..8 {
        match tokio::time::timeout(Duration::from_millis(80), writer.send_chunk(&big)).await {
            Ok(Ok(())) => continue,
            _ => break,
        }
    }
    // Now retire/abort stream 0; without guard.take(), finish/abort would panic or trigger
    // H3_INTERNAL_ERROR on the shared QUIC connection.
    let _ = writer.retire_for_migration().await;
    drop(writer);
    let _ = reader.read_chunk().await;
    drop(reader);

    // Stream 1 on the same pooled H3 connection must still work.
    let ConnectedOwfTcp { mut writer, mut reader, .. } = connect_owf_tcp(OwfDialOptions {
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
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .expect("stream 1 connect on shared H3 connection");
    writer.send_chunk(b"ping").await.expect("stream 1 send");
    let got = reader.read_chunk().await.expect("stream 1 echo");
    assert_eq!(got, Some(Bytes::from_static(b"ping")));
    writer.finish().await.expect("stream 1 finish");
}

#[tokio::test]
async fn owf_h2_half_close_sends_end_stream_while_reader_remains_open() {
    let auth_key = test_auth_key();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let auth_srv = auth_key.clone();

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let svc = service_fn(move |req: Request<Incoming>| {
            let auth = auth_srv.clone();
            async move {
                let now_sec = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let (_user, nonce) = verify_cookie_headers(
                    req.headers(),
                    "sid",
                    &format!("127.0.0.1:{port}"),
                    "/owf-half-close",
                    now_sec,
                    std::iter::once(&auth),
                )
                .expect("valid cookie");
                let (tx, rx) = mpsc::channel::<Bytes>(8);
                tx.send(build_accept_marker_frame(&auth, &nonce, &[0u8; 4]))
                    .await
                    .unwrap();

                let mut body = req.into_body();
                tokio::spawn(async move {
                    let mut dec = OwfStreamDecoder::new();
                    let mut buf = BytesMut::new();
                    while let Some(Ok(frame)) = body.frame().await {
                        if let Ok(data) = frame.into_data() {
                            buf.extend_from_slice(&data);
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
                                    let _ = tx.send(out.freeze()).await;
                                }
                            }
                        }
                    }
                    // Send response data ONLY AFTER request stream hits END_STREAM!
                    let mut out = BytesMut::new();
                    encode_frame_into(
                        &OwfFrame::Data(Bytes::from_static(b"after-end-stream")),
                        &mut out,
                    );
                    encode_frame_into(&OwfFrame::Fin, &mut out);
                    let _ = tx.send(out.freeze()).await;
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
            .serve_connection(TokioIo::new(tcp), svc)
            .await;
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{port}/owf-half-close")).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let ConnectedOwfTcp { mut writer, mut reader, .. } = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: false,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .expect("connect_owf_tcp");

    writer.send_chunk(b"hi").await.expect("send_chunk");
    writer.finish().await.expect("finish");

    // Reader remains open; server must have observed END_STREAM and sent response.
    let chunk = tokio::time::timeout(Duration::from_secs(2), reader.read_chunk())
        .await
        .expect("server must observe END_STREAM immediately after writer.finish()")
        .expect("read_chunk");
    assert_eq!(chunk, Some(Bytes::from_static(b"after-end-stream")));
}

#[tokio::test]
async fn owf_h2_abort_unblocks_full_send_queue() {
    let auth_key = test_auth_key();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let auth_srv = auth_key.clone();

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let svc = service_fn(move |req: Request<Incoming>| {
            let auth = auth_srv.clone();
            async move {
                let now_sec = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let (_user, nonce) = verify_cookie_headers(
                    req.headers(),
                    "sid",
                    &format!("127.0.0.1:{port}"),
                    "/owf-abort",
                    now_sec,
                    std::iter::once(&auth),
                )
                .expect("valid cookie");
                let (tx, rx) = mpsc::channel::<Bytes>(8);
                tx.send(build_accept_marker_frame(&auth, &nonce, &[0u8; 4]))
                    .await
                    .unwrap();
                let mut open_ok = BytesMut::new();
                encode_frame_into(
                    &OwfFrame::OpenOk(OwfOpenOk {
                        status: OwfOpenStatus::Ok,
                        issued_session: None,
                        resume_hit: None,
                        dgram_ok: false,
                    }),
                    &mut open_ok,
                );
                // Send invalid TLV frame type 0xff right after OPEN_OK to trigger client abort_stream_with_reset.
                open_ok.extend_from_slice(&[0xff, 0x00]);
                tx.send(open_ok.freeze()).await.unwrap();

                // Hold req body without reading so H2 flow-control + frame_tx fill up!
                let _held_body = req.into_body();
                tokio::spawn(async move {
                    let _held = _held_body;
                    tokio::time::sleep(Duration::from_secs(10)).await;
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
            .serve_connection(TokioIo::new(tcp), svc)
            .await;
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{port}/owf-abort")).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let ConnectedOwfTcp { mut writer, mut reader, .. } = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: false,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .expect("connect_owf_tcp");

    // Fill H2 send queue / flow control window so frame_tx is saturated.
    let big = vec![0xab; 16 * 1024];
    for _ in 0..300 {
        match tokio::time::timeout(Duration::from_millis(20), writer.send_chunk(&big)).await {
            Ok(Ok(())) => continue,
            _ => break,
        }
    }

    // Reader receives OPEN_OK then invalid 0xff -> abort_stream_with_reset must finish promptly.
    let res = tokio::time::timeout(Duration::from_secs(1), async {
        while reader.read_chunk().await?.is_some() {}
        Ok::<_, anyhow::Error>(())
    })
    .await
    .expect("abort_stream_with_reset must not stall on full send queue");
    assert!(res.is_err());
}

#[tokio::test]
async fn owf_drain_post_fin_times_out_if_peer_keeps_stream_open() {
    let auth_key = test_auth_key();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let auth_srv = auth_key.clone();

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let svc = service_fn(move |req: Request<Incoming>| {
            let auth = auth_srv.clone();
            async move {
                let now_sec = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let (_user, nonce) = verify_cookie_headers(
                    req.headers(),
                    "sid",
                    &format!("127.0.0.1:{port}"),
                    "/owf-fin-stall",
                    now_sec,
                    std::iter::once(&auth),
                )
                .expect("valid cookie");
                let (tx, rx) = mpsc::channel::<Bytes>(8);
                tx.send(build_accept_marker_frame(&auth, &nonce, &[0u8; 4]))
                    .await
                    .unwrap();

                let mut body = req.into_body();
                tokio::spawn(async move {
                    let _tx_hold = tx.clone();
                    let mut dec = OwfStreamDecoder::new();
                    let mut buf = BytesMut::new();
                    while let Some(Ok(frame)) = body.frame().await {
                        if let Ok(data) = frame.into_data() {
                            buf.extend_from_slice(&data);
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
                                    encode_frame_into(&OwfFrame::Fin, &mut out);
                                    let _ = tx.send(out.freeze()).await;
                                    // Deliberately keep `tx` alive so HTTP body never closes!
                                    tokio::time::sleep(Duration::from_secs(30)).await;
                                    return;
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
            .serve_connection(TokioIo::new(tcp), svc)
            .await;
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{port}/owf-fin-stall")).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let ConnectedOwfTcp { mut writer, mut reader, .. } = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: false,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .expect("connect_owf_tcp");

    writer.send_chunk(b"hi").await.expect("send_chunk");
    let res = tokio::time::timeout(Duration::from_secs(4), reader.read_chunk())
        .await
        .expect("drain_post_fin must time out instead of hanging forever")
        .expect("read_chunk after FIN");
    assert_eq!(res, None);
}

#[tokio::test]
async fn owf_h1_and_cleartext_never_reuse_cookie_nonce_across_streams() {
    use hyper::server::conn::http1::Builder as H1ServerBuilder;

    let auth_key = test_auth_key();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let auth_srv = auth_key.clone();
    let nonces = Arc::new(parking_lot::Mutex::new(Vec::<[u8; 8]>::new()));
    let nonces_srv = Arc::clone(&nonces);

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let auth = auth_srv.clone();
            let nonces = Arc::clone(&nonces_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let auth = auth.clone();
                    let nonces = Arc::clone(&nonces);
                    async move {
                        let now_sec = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_secs();
                        let (_user, nonce) = verify_cookie_headers(
                            req.headers(),
                            "sid",
                            &format!("127.0.0.1:{port}"),
                            "/owf-nonce",
                            now_sec,
                            std::iter::once(&auth),
                        )
                        .expect("valid cookie");
                        nonces.lock().push(nonce);
                        let (tx, rx) = mpsc::channel::<Bytes>(4);
                        tx.send(build_accept_marker_frame(&auth, &nonce, &[0u8; 4]))
                            .await
                            .unwrap();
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
                let _ = H1ServerBuilder::new().serve_connection(TokioIo::new(tcp), svc).await;
            });
        }
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{port}/owf-nonce")).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();

    for _ in 0..2 {
        let conn = connect_owf_tcp(OwfDialOptions {
            cache: &dns,
            url: &url,
            mode: TransportMode::XhttpH1,
            source: DialSource::Traffic,
            network: DialNetworkOptions::default(),
            target: TargetAddr::Domain("example.com".into(), 443),
            auth_key: &auth_key,
            cookie_name: "sid",
            cookie_cache: Some(&cache),
            resume_capable: false,
            home_affinity: None,
            resume: None,
            on_session_id: None,
            device_id: None,
        })
        .await
        .expect("H1 connect");
        drop(conn);
    }

    let recorded = nonces.lock().clone();
    assert_eq!(recorded.len(), 2);
    assert_ne!(
        recorded[0], recorded[1],
        "H1 streams must never reuse cached cookie_nonce across streams"
    );
}

#[tokio::test]
async fn owf_h2_reused_stream_error_does_not_evict_live_carrier_with_active_streams() {
    let auth_key = test_auth_key();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let tcp_accepts = Arc::new(AtomicUsize::new(0));
    let tcp_accepts_srv = Arc::clone(&tcp_accepts);
    let stream_idx = Arc::new(AtomicUsize::new(0));
    let stream_idx_srv = Arc::clone(&stream_idx);
    let auth_srv = auth_key.clone();

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tcp_accepts_srv.fetch_add(1, Ordering::SeqCst);
            let auth = auth_srv.clone();
            let stream_idx = Arc::clone(&stream_idx_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let auth = auth.clone();
                    let idx = stream_idx.fetch_add(1, Ordering::SeqCst);
                    async move {
                        let now_sec = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_secs();
                        let (_user, nonce) = verify_cookie_headers(
                            req.headers(),
                            "sid",
                            &format!("127.0.0.1:{port}"),
                            "/owf-live",
                            now_sec,
                            std::iter::once(&auth),
                        )
                        .expect("valid cookie");
                        let (tx, rx) = mpsc::channel::<Bytes>(8);
                        if idx == 2 {
                            // Stream 2: fail mid-accept_tag (transport stream error without killing H2 conn).
                            drop(tx);
                        } else {
                            tx.send(build_accept_marker_frame(&auth, &nonce, &[0u8; 4]))
                                .await
                                .unwrap();
                            let mut body = req.into_body();
                            tokio::spawn(async move {
                                let mut dec = OwfStreamDecoder::new();
                                let mut buf = BytesMut::new();
                                while let Some(Ok(frame)) = body.frame().await {
                                    if let Ok(data) = frame.into_data() {
                                        buf.extend_from_slice(&data);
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
                                                let _ = tx.send(out.freeze()).await;
                                            } else if matches!(f, OwfFrame::Fin) {
                                                let mut out = BytesMut::new();
                                                encode_frame_into(&OwfFrame::Fin, &mut out);
                                                let _ = tx.send(out.freeze()).await;
                                                return;
                                            }
                                        }
                                    }
                                }
                            });
                        }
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
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{port}/owf-live")).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();

    // Fill both OWF_H2_CARRIER_MIN=2 slots with live streams s0 and s1.
    let mut s0 = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: false,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .expect("stream 0 connect");
    s0.writer.flush_pending_open().await.unwrap();

    let mut s1 = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: false,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .expect("stream 1 connect");
    s1.writer.flush_pending_open().await.unwrap();
    assert_eq!(tcp_accepts.load(Ordering::SeqCst), 2);

    // Stream 2 fails before accept_tag while the reused H2 connection is still alive!
    let err = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: false,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .err()
    .expect("stream 2 must fail");
    assert!(find_typed::<OwfConfigRejected>(&err).is_some());

    // Live H2 carriers must NOT be evicted; stream 3 reuses one of the 2 existing connections!
    let mut s3 = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: false,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .expect("stream 3 must reuse live H2 carrier");
    assert_eq!(tcp_accepts.load(Ordering::SeqCst), 2, "live H2 carrier must not be evicted");
    s0.writer.finish().await.unwrap();
    assert_eq!(s0.reader.read_chunk().await.unwrap(), None);
    s1.writer.finish().await.unwrap();
    assert_eq!(s1.reader.read_chunk().await.unwrap(), None);
    s3.writer.finish().await.unwrap();
    assert_eq!(s3.reader.read_chunk().await.unwrap(), None);
}

#[tokio::test]
async fn owf_dial_falls_back_across_dual_stack_addresses_and_tags_endpoint_unreachable() {
    use hyper::server::conn::http1::Builder as H1ServerBuilder;
    use std::net::{IpAddr, Ipv6Addr, SocketAddr};

    let auth_key = test_auth_key();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let auth_srv = auth_key.clone();

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let auth = auth_srv.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let auth = auth.clone();
                    async move {
                        let now_sec = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_secs();
                        let (_user, nonce) = verify_cookie_headers(
                            req.headers(),
                            "sid",
                            &format!("localhost:{port}"),
                            "/owf-ds",
                            now_sec,
                            std::iter::once(&auth),
                        )
                        .expect("valid cookie");
                        let (tx, rx) = mpsc::channel::<Bytes>(4);
                        tx.send(build_accept_marker_frame(&auth, &nonce, &[0u8; 4]))
                            .await
                            .unwrap();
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
                let _ = H1ServerBuilder::new().serve_connection(TokioIo::new(tcp), svc).await;
            });
        }
    }));

    // Insert [::1 (dead on `port`), 127.0.0.1 (live on `port`)] into DnsCache.
    let dns = DnsCache::default();
    dns.insert(
        "localhost",
        port,
        false,
        Arc::from([
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        ]),
    );

    let url = Url::parse(&format!("http://localhost:{port}/owf-ds")).unwrap();
    let cache = OwfCookieCache::new();
    let conn = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH1,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: false,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .expect("must fall back from dead [::1] to live 127.0.0.1");
    drop(conn);

    // When all addresses are unreachable, error must be tagged EndpointUnreachable.
    let dead_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let dead_port = dead_listener.local_addr().expect("addr").port();
    drop(dead_listener);
    dns.insert(
        "localhost",
        dead_port,
        false,
        Arc::from([
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), dead_port),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), dead_port),
        ]),
    );
    let dead_url = Url::parse(&format!("http://localhost:{dead_port}/owf-ds")).unwrap();
    let err = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &dead_url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: false,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .err()
    .expect("dead endpoint must fail");
    assert!(
        find_typed::<crate::EndpointUnreachable>(&err).is_some(),
        "expected EndpointUnreachable tag, got: {err:#}"
    );
}

#[tokio::test]
async fn owf_h1_separates_semaphores_by_dscp_and_gc_cleans_dead_entries() {
    let s1 = crate::owf::h1::semaphore_for_server(
        "gc-dscp.test",
        443,
        crate::SocketMark::with_dscp(Some(46)),
    );
    let s2 = crate::owf::h1::semaphore_for_server(
        "gc-dscp.test",
        443,
        crate::SocketMark::with_dscp(Some(10)),
    );
    assert!(!Arc::ptr_eq(&s1, &s2), "distinct DSCP values must have separate H1 semaphores");
    drop(s1);
    drop(s2);
    crate::gc_shared_connections().await;
    // Re-acquiring after GC yields a fresh Semaphore instance.
    let s3 = crate::owf::h1::semaphore_for_server(
        "gc-dscp.test",
        443,
        crate::SocketMark::with_dscp(Some(46)),
    );
    assert_eq!(Arc::strong_count(&s3), 1);
}

#[tokio::test]
async fn owf_reader_releases_idle_read_buf_after_grace() {
    use outline_net::{RELAY_BUF_IDLE_GRACE, RelayReadBuf};

    let auth_key = test_auth_key();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let auth_srv = auth_key.clone();

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let svc = service_fn(move |req: Request<Incoming>| {
            let auth = auth_srv.clone();
            async move {
                let now_sec = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let (_user, nonce) = verify_cookie_headers(
                    req.headers(),
                    "sid",
                    &format!("127.0.0.1:{}", addr.port()),
                    "/owf",
                    now_sec,
                    std::iter::once(&auth),
                )
                .expect("valid cookie");

                let (tx, rx) = mpsc::channel::<Bytes>(32);
                let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                tx.send(marker).await.unwrap();

                let mut req_body = req.into_body();
                tokio::spawn(async move {
                    let mut dec = OwfStreamDecoder::new();
                    let mut buf = BytesMut::new();
                    while let Some(Ok(frame)) = req_body.frame().await {
                        if let Some(data) = frame.data_ref() {
                            buf.extend_from_slice(data);
                            if let Ok(Some(OwfFrame::Open(_))) = dec.decode(&mut buf) {
                                let mut open_ok = BytesMut::new();
                                encode_frame_into(
                                    &OwfFrame::OpenOk(OwfOpenOk {
                                        status: OwfOpenStatus::Ok,
                                        issued_session: None,
                                        resume_hit: None,
                                        dgram_ok: false,
                                    }),
                                    &mut open_ok,
                                );
                                let _ = tx.send(open_ok.freeze()).await;

                                // Send a large burst (> 64 KiB) in one chunk so read_buf grows > 64 KiB.
                                let mut burst = BytesMut::new();
                                for _ in 0..8 {
                                    encode_frame_into(
                                        &OwfFrame::Data(Bytes::from(vec![0x42u8; 16_000])),
                                        &mut burst,
                                    );
                                }
                                let _ = tx.send(burst.freeze()).await;
                                break;
                            }
                        }
                    }
                    // Keep stream open briefly, then drop tx cleanly.
                    tokio::time::sleep(Duration::from_millis(200)).await;
                });

                let body_stream = futures_util::stream::unfold(rx, |mut rx| async move {
                    rx.recv()
                        .await
                        .map(|b| (Ok::<_, std::convert::Infallible>(Frame::data(b)), rx))
                });
                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(BodyExt::boxed(StreamBody::new(body_stream)))
                        .unwrap(),
                )
            }
        });
        let _ = H2ServerBuilder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(stream), svc)
            .await;
    }));

    let dns = DnsCache::default();
    let url = Url::parse(&format!("http://127.0.0.1:{}/owf", addr.port())).unwrap();
    let conn = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: None,
        resume_capable: false,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .expect("connect");

    let (mut writer, mut reader) = (conn.writer, conn.reader);
    writer.send_chunk(b"hi").await.expect("send");

    let mut total = 0usize;
    while total < 8 * 16_000 {
        let chunk = reader.read_chunk().await.expect("read").expect("data");
        total += chunk.len();
    }
    assert!(
        reader.read_buf_capacity() <= 64 * 1024,
        "OwfTcpReader must shrink/release oversized read_buf (> 64 KiB) once drained, got {}",
        reader.read_buf_capacity()
    );

    // Also verify RelayReadBuf shrinks back to 0 after idle grace.
    tokio::time::pause();
    let mut relay_buf = RelayReadBuf::adaptive(16_384, 65_536);
    relay_buf.ready().extend_from_slice(&[1u8; 16_384]);
    assert!(relay_buf.allocated() >= 16_384);
    let _ = relay_buf
        .park::<(), (), _>(async {
            tokio::time::sleep(RELAY_BUF_IDLE_GRACE + Duration::from_secs(1)).await;
            Ok(())
        })
        .await;
    assert_eq!(
        relay_buf.allocated(),
        0,
        "RelayReadBuf must release allocation after idle grace"
    );
}

#[tokio::test]
async fn owf_send_chunks_coalesces_large_batches_for_h1_without_16k_splitting() {
    use futures_util::StreamExt;
    use http::Method;
    let auth_key = test_auth_key();
    let base_path = "/owf-h1-batch";
    let post_count = Arc::new(AtomicUsize::new(0));
    let post_count_srv = Arc::clone(&post_count);

    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let authority = format!("127.0.0.1:{}", addr.port());

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let auth_key = auth_key.clone();
            let authority = authority.clone();
            let post_count = Arc::clone(&post_count_srv);
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                    let auth_key = auth_key.clone();
                    let authority = authority.clone();
                    let post_count = Arc::clone(&post_count);
                    async move {
                        let now_sec = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_secs();
                        let (_uid, nonce) = verify_cookie_headers(
                            req.headers(),
                            "sid",
                            &authority,
                            base_path,
                            now_sec,
                            std::iter::once(&auth_key),
                        )
                        .unwrap();
                        if req.method() == Method::GET {
                            let marker = build_accept_marker_frame(&auth_key, &nonce, &[0u8; 4]);
                            let mut open_ok = BytesMut::new();
                            encode_frame_into(
                                &OwfFrame::OpenOk(OwfOpenOk {
                                    status: OwfOpenStatus::Ok,
                                    dgram_ok: false,
                                    issued_session: None,
                                    resume_hit: None,
                                }),
                                &mut open_ok,
                            );
                            let payload = [marker.as_ref(), open_ok.as_ref()].concat();
                            let s = futures_util::stream::once(std::future::ready(Ok::<
                                _,
                                std::convert::Infallible,
                            >(
                                Frame::data(Bytes::from(payload)),
                            )))
                            .chain(futures_util::stream::pending());
                            return Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(BodyExt::boxed(StreamBody::new(s)))
                                    .unwrap(),
                            );
                        }
                        post_count.fetch_add(1, Ordering::SeqCst);
                        let _ = req.into_body().collect().await;
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(BodyExt::boxed(http_body_util::Empty::<Bytes>::new()))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{}{}", addr.port(), base_path)).unwrap();
    let dns = DnsCache::default();
    let ConnectedOwfTcp { mut writer, .. } = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH1,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &test_auth_key(),
        cookie_name: "sid",
        cookie_cache: None,
        resume_capable: false,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .expect("connect_owf_tcp XhttpH1");

    let chunks = vec![Bytes::from(vec![0x11u8; 16_000]); 4];
    writer.send_chunks(&chunks).await.expect("send_chunks");
    assert_eq!(
        post_count.load(Ordering::SeqCst),
        1,
        "4 x 16 KiB chunks on H1 must coalesce into 1 POST without 16 KiB splitting"
    );
}

#[test]
fn owf_cookie_cache_separates_h2_and_h3_carrier_ids() {
    use super::cookie_cache::{OwfCookieCache, OwfCookieCarrierKind};

    let cache = OwfCookieCache::new();
    let auth_key = test_auth_key();
    let (_, nonce_h2) = cache
        .get_or_insert_with_now_for_carrier_kind(
            &auth_key,
            "example.com:443",
            "/owf",
            "sid",
            OwfCookieCarrierKind::H2,
            1,
            1_700_000_000,
        )
        .unwrap();
    let (_, nonce_h3) = cache
        .get_or_insert_with_now_for_carrier_kind(
            &auth_key,
            "example.com:443",
            "/owf",
            "sid",
            OwfCookieCarrierKind::H3,
            1,
            1_700_000_000,
        )
        .unwrap();
    assert_ne!(
        nonce_h2, nonce_h3,
        "H2 and H3 carriers with the same numeric id=1 must not share a cookie_nonce"
    );
}

#[tokio::test]
async fn owf_h2_pool_timeout_is_tagged_as_l4_connect_error() {
    struct ResetDialTimeout;
    impl Drop for ResetDialTimeout {
        fn drop(&mut self) {
            crate::dial_timeouts::set_dial_timeout(None);
        }
    }

    crate::dial_timeouts::set_dial_timeout(Some(Duration::from_secs(2)));
    let _reset = ResetDialTimeout;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let mut accepted = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            // Keep stream open without sending HTTP/2 or TLS handshake bytes.
            accepted.push(stream);
        }
    }));

    let host = format!("h2-timeout-{}", addr.port());
    let err =
        match super::h2_pool::acquire(addr, &host, addr.port(), true, crate::SocketMark::default())
            .await
        {
            Ok(_) => panic!("expected h2 pool acquire to time out"),
            Err(err) => err,
        };
    assert!(
        find_typed::<crate::L4ConnectError>(&err).is_some(),
        "expected L4ConnectError in error chain, got: {err:#}"
    );
}

#[test]
fn dual_stack_dial_budget_scales_for_multiple_addresses() {
    let per_addr = Duration::from_secs(10);
    assert_eq!(super::dual_stack_dial_budget(per_addr, 0), per_addr);
    assert_eq!(super::dual_stack_dial_budget(per_addr, 1), per_addr);
    assert_eq!(super::dual_stack_dial_budget(per_addr, 2), per_addr * 2);
    assert_eq!(super::dual_stack_dial_budget(per_addr, 4), per_addr * 4);
    assert_eq!(super::dual_stack_dial_budget(per_addr, 8), per_addr * 4);
    assert_eq!(
        super::dual_stack_outer_budget(per_addr, 1),
        per_addr + super::OWF_DIAL_OPEN_HEADROOM
    );
    assert_eq!(
        super::dual_stack_outer_budget(per_addr, 2),
        per_addr * 2 + super::OWF_DIAL_OPEN_HEADROOM
    );
}

#[tokio::test]
async fn owf_h2_stalled_post_falls_back_to_h1_instead_of_l4_error() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::AsyncWriteExt;

    struct ResetDialTimeout;
    impl Drop for ResetDialTimeout {
        fn drop(&mut self) {
            crate::dial_timeouts::set_dial_timeout(None);
        }
    }

    crate::dial_timeouts::set_dial_timeout(Some(Duration::from_millis(200)));
    let _reset = ResetDialTimeout;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let h1_hits = Arc::new(AtomicUsize::new(0));
    let h1_hits_srv = Arc::clone(&h1_hits);

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let h1_hits_conn = Arc::clone(&h1_hits_srv);
            tokio::spawn(async move {
                let mut prefix = [0u8; 4];
                if stream.peek(&mut prefix).await.unwrap_or(0) == 4 && &prefix == b"PRI " {
                    let svc = hyper::service::service_fn(|_req| async {
                        tokio::time::sleep(Duration::from_secs(30)).await;
                        Ok::<_, std::convert::Infallible>(hyper::Response::new(
                            http_body_util::Full::new(Bytes::new()),
                        ))
                    });
                    let _ = H2ServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                } else {
                    h1_hits_conn.fetch_add(1, Ordering::SeqCst);
                    let _ = stream
                        .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                        .await;
                }
            });
        }
    }));

    let auth_key = OwfAuthKey::derive(&OwfSecret::from_bytes([0x42; 32]));
    let url = Url::parse(&format!("http://127.0.0.1:{}/owf", addr.port())).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let res = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: false,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await;

    let err = match res {
        Ok(_) => panic!("expected 403 from H1 fallback"),
        Err(err) => err,
    };
    assert!(
        find_typed::<crate::OwfConfigRejected>(&err).is_some(),
        "expected H2 stalled POST to fall back to H1 (yielding OwfConfigRejected from 403), got: {err:#}"
    );
    assert!(
        h1_hits.load(Ordering::SeqCst) >= 1,
        "expected H1 fallback to be attempted after H2 outer timeout"
    );
}

#[tokio::test]
async fn owf_reader_illegal_frame_after_fin_is_not_clean_eof() {
    use tokio::sync::mpsc;

    let auth_key = OwfAuthKey::derive(&OwfSecret::from_bytes([0x33; 32]));
    let base_path = "/owf";
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let key_srv = auth_key.clone();

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            let svc = service_fn(move |req: Request<Incoming>| {
                let key_req = key_srv.clone();
                async move {
                    let now_sec = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs();
                    let (_user, nonce) = verify_cookie_headers(
                        req.headers(),
                        "sid",
                        &format!("127.0.0.1:{}", addr.port()),
                        base_path,
                        now_sec,
                        std::iter::once(&key_req),
                    )
                    .expect("valid cookie");
                    let marker = build_accept_marker_frame(&key_req, &nonce, &[]);
                    let (tx, rx) =
                        mpsc::channel::<Result<Frame<Bytes>, std::convert::Infallible>>(8);
                    tokio::spawn(async move {
                        let _ = tx.send(Ok(Frame::data(marker))).await;
                        let mut body = req.into_body();
                        while let Some(Ok(_)) = body.frame().await {}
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
                        encode_frame_into(&OwfFrame::Data(Bytes::from_static(b"hi")), &mut out);
                        encode_frame_into(&OwfFrame::Fin, &mut out);
                        // Illegal DATA frame after FIN:
                        encode_frame_into(&OwfFrame::Data(Bytes::from_static(b"bad")), &mut out);
                        let _ = tx.send(Ok(Frame::data(out.freeze()))).await;
                    });
                    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
                        rx.recv().await.map(|item| (item, rx))
                    });
                    Ok::<_, std::convert::Infallible>(Response::new(StreamBody::new(stream)))
                }
            });
            let _ = H2ServerBuilder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(stream), svc)
                .await;
        }
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{}{}", addr.port(), base_path)).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let ConnectedOwfTcp { mut writer, mut reader, .. } = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: false,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .expect("connect_owf_tcp");

    writer.send_chunk(b"hello").await.expect("send_chunk");
    writer.finish().await.expect("finish");
    assert_eq!(reader.read_chunk().await.expect("data").as_deref(), Some(b"hi".as_slice()));
    let err = reader
        .read_chunk()
        .await
        .expect_err("illegal frame after FIN must fail");
    assert!(
        !reader.closed_cleanly(),
        "closed_cleanly must remain false when drain_post_fin fails: {err:#}"
    );
}

#[test]
fn owf_goaway_and_refused_stream_error_matchers() {
    assert!(super::error::is_h2_goaway(&anyhow::anyhow!("stream refused stream by peer")));
    assert!(super::error::is_h2_goaway(&anyhow::anyhow!(
        "connection closed before message completed"
    )));
    assert!(super::error::is_h2_goaway(&anyhow::anyhow!("not a result of an error")));
    #[cfg(feature = "h3")]
    assert!(super::error::is_h3_goaway_or_closing(&anyhow::anyhow!(
        "H3_REQUEST_REJECTED: request rejected"
    )));
}

#[tokio::test]
async fn owf_cancel_during_open_unblocks_wait_open_sent() {
    use hyper::server::conn::http1::Builder as H1ServerBuilder;

    let auth_key = test_auth_key();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let auth_srv = auth_key.clone();

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let auth = auth_srv.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let auth = auth.clone();
                    async move {
                        if req.method() == http::Method::POST {
                            // Hold the POST without replying so client send_chunk (with OPEN) blocks.
                            tokio::time::sleep(Duration::from_secs(10)).await;
                            return Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(
                                        http_body_util::Empty::<Bytes>::new()
                                            .map_err(|never| match never {})
                                            .boxed(),
                                    )
                                    .unwrap(),
                            );
                        }
                        let now_sec = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_secs();
                        let (_user, nonce) = verify_cookie_headers(
                            req.headers(),
                            "sid",
                            &format!("127.0.0.1:{port}"),
                            "/owf-cancel-open",
                            now_sec,
                            std::iter::once(&auth),
                        )
                        .expect("valid cookie");
                        let (tx, rx) = mpsc::channel::<Bytes>(4);
                        let mut first = BytesMut::from(
                            build_accept_marker_frame(&auth, &nonce, &[0u8; 4]).as_ref(),
                        );
                        encode_frame_into(
                            &OwfFrame::OpenOk(OwfOpenOk {
                                status: OwfOpenStatus::Ok,
                                issued_session: Some(crate::resumption::SessionId::from_bytes(
                                    [7; 16],
                                )),
                                resume_hit: None,
                                dgram_ok: false,
                            }),
                            &mut first,
                        );
                        encode_frame_into(
                            &OwfFrame::Data(Bytes::from_static(b"hello-down")),
                            &mut first,
                        );
                        tx.send(first.freeze()).await.unwrap();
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
                let _ = H1ServerBuilder::new().serve_connection(TokioIo::new(tcp), svc).await;
            });
        }
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{port}/owf-cancel-open")).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let ConnectedOwfTcp { mut writer, mut reader, .. } = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH1,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: false,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .expect("connect_owf_tcp");

    // Cancel send_chunk while OPEN is in-flight over H1 POST.
    let cancel_res =
        tokio::time::timeout(Duration::from_millis(30), writer.send_chunk(b"up")).await;
    assert!(cancel_res.is_err(), "send_chunk must block on stalled POST and be cancelled");

    // Reader must not hang forever in wait_open_sent().
    let down = tokio::time::timeout(Duration::from_millis(200), reader.read_chunk())
        .await
        .expect("wait_open_sent must be unblocked after cancelled OPEN")
        .expect("read_chunk");
    assert_eq!(down.as_deref(), Some(b"hello-down".as_slice()));

    // Writer must remain closed after cancelled OPEN.
    assert!(writer.send_chunk(b"more").await.is_err());
}

#[tokio::test]
async fn owf_h2_cancel_after_partial_record_marks_writer_finished() {
    let auth_key = test_auth_key();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let auth_srv = auth_key.clone();
    let (drain_one_tx, drain_one_rx) = mpsc::channel::<tokio::sync::oneshot::Sender<()>>(1);
    let (drain_all_tx, drain_all_rx) = mpsc::channel::<tokio::sync::oneshot::Sender<()>>(1);

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let drain_one_rx = Arc::new(tokio::sync::Mutex::new(Some(drain_one_rx)));
        let drain_all_rx = Arc::new(tokio::sync::Mutex::new(Some(drain_all_rx)));
        let svc = service_fn(move |req: Request<Incoming>| {
            let auth = auth_srv.clone();
            let drain_one_rx = Arc::clone(&drain_one_rx);
            let drain_all_rx = Arc::clone(&drain_all_rx);
            async move {
                let now_sec = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let (_user, nonce) = verify_cookie_headers(
                    req.headers(),
                    "sid",
                    &format!("127.0.0.1:{port}"),
                    "/owf-partial",
                    now_sec,
                    std::iter::once(&auth),
                )
                .expect("valid cookie");
                let (tx, rx) = mpsc::channel::<Bytes>(4);
                let mut open_ok =
                    BytesMut::from(build_accept_marker_frame(&auth, &nonce, &[0u8; 4]).as_ref());
                encode_frame_into(
                    &OwfFrame::OpenOk(OwfOpenOk {
                        status: OwfOpenStatus::Ok,
                        issued_session: Some(crate::resumption::SessionId::from_bytes([8; 16])),
                        resume_hit: None,
                        dgram_ok: false,
                    }),
                    &mut open_ok,
                );
                tx.send(open_ok.freeze()).await.unwrap();

                let mut req_body = req.into_body();
                let mut rx_one = drain_one_rx.lock().await.take().unwrap();
                let mut rx_all = drain_all_rx.lock().await.take().unwrap();
                tokio::spawn(async move {
                    if let Some(ack) = rx_one.recv().await {
                        // Read 8 frames to free 8 slots in carrier_queue (less than 16 records of 256 KiB).
                        for _ in 0..8 {
                            let _ = req_body.frame().await;
                        }
                        let _ = ack.send(());
                    }
                    if let Some(ack) = rx_all.recv().await {
                        let _ = ack.send(());
                        while req_body.frame().await.is_some() {}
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
            .serve_connection(TokioIo::new(tcp), svc)
            .await;
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{port}/owf-partial")).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let ConnectedOwfTcp { mut writer, .. } = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: false,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .expect("connect_owf_tcp");

    // Send OPEN first so had_open is false for subsequent sends.
    writer.send_chunk(b"init").await.expect("init");

    // Fill H2 window + carrier_queue completely with small 1-record chunks.
    let one_rec = vec![0xab; 4096];
    for _ in 0..500 {
        if tokio::time::timeout(Duration::from_millis(15), writer.send_chunk(&one_rec))
            .await
            .is_err()
        {
            break;
        }
    }

    // Drain a small amount on server so first records of the 256 KiB write fit, then subsequent blocks.
    let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
    drain_one_tx.send(ack_tx).await.unwrap();
    ack_rx.await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;

    let multi_rec = vec![0xcd; 256 * 1024];
    let cancelled =
        tokio::time::timeout(Duration::from_millis(30), writer.send_chunk(&multi_rec)).await;
    assert!(
        cancelled.is_err(),
        "multi-record write must block after partial enqueue and cancel"
    );

    // Drain everything on server so the queue is completely free again.
    let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
    drain_all_tx.send(ack_tx).await.unwrap();
    ack_rx.await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let after = tokio::time::timeout(Duration::from_secs(2), writer.send_chunk(b"after"))
        .await
        .expect("send_chunk after drain must not hang");
    assert!(
        after.is_err(),
        "writer must be marked finished after partial record cancellation, got Ok"
    );
}

#[tokio::test]
async fn owf_h1_cancel_send_post_at_ready_preserves_seq() {
    use hyper::server::conn::http1::Builder as H1ServerBuilder;

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (send_req, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_io))
        .await
        .unwrap();
    let _conn_task = AbortOnDrop::new(tokio::spawn(async move {
        let _ = conn.await;
    }));

    let (unblock_get_tx, unblock_get_rx) = tokio::sync::oneshot::channel::<()>();
    let unblock_get_rx = Arc::new(tokio::sync::Mutex::new(Some(unblock_get_rx)));
    let seen_uris = Arc::new(parking_lot::Mutex::new(Vec::<String>::new()));
    let seen_uris_srv = Arc::clone(&seen_uris);

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let svc = service_fn(move |req: Request<Incoming>| {
            let unblock_get_rx = Arc::clone(&unblock_get_rx);
            let seen_uris = Arc::clone(&seen_uris_srv);
            async move {
                seen_uris.lock().push(req.uri().path().to_owned());
                if req.uri().path() == "/owf/stall"
                    && let Some(rx) = unblock_get_rx.lock().await.take()
                {
                    let _ = rx.await;
                }
                let _ = req.into_body().collect().await;
                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(
                            http_body_util::Empty::<Bytes>::new()
                                .map_err(|never| match never {})
                                .boxed(),
                        )
                        .unwrap(),
                )
            }
        });
        let _ = H1ServerBuilder::new()
            .serve_connection(TokioIo::new(server_io), svc)
            .await;
    }));

    let mut sender = super::h1::OwfH1UplinkSender::new_for_test(send_req, test_auth_key());
    let resp_fut = sender.send_raw_get_for_test().await.unwrap();
    let inflight = tokio::spawn(resp_fut);

    // Let the server receive /owf/stall so send.ready() is blocked on the in-flight request.
    tokio::time::sleep(Duration::from_millis(20)).await;
    let cancelled = tokio::time::timeout(
        Duration::from_millis(30),
        sender.send_post_for_test(Bytes::from_static(b"a")),
    )
    .await;
    assert!(
        cancelled.is_err(),
        "send_post must block at send.ready() while GET is in-flight"
    );

    // Unblock the in-flight request and drain it, then send a real POST.
    let _ = unblock_get_tx.send(());
    let _ = inflight.await;
    sender.send_post_for_test(Bytes::from_static(b"b")).await.unwrap();

    let uris = seen_uris.lock().clone();
    assert_eq!(
        uris,
        vec!["/owf/stall".to_owned(), "/owf/stream/0".to_owned()],
        "cancelled send_post at ready() must not consume seq=0"
    );
}

#[tokio::test]
async fn owf_h1_abort_for_migration_releases_semaphore_permit_immediately() {
    let sem = Arc::new(tokio::sync::Semaphore::new(1));
    let permit = Arc::clone(&sem).try_acquire_owned().expect("initial permit");
    let (client_io, _server_io) = tokio::io::duplex(64);
    let (send_req, conn) = hyper::client::conn::http1::handshake(TokioIo::new(client_io))
        .await
        .unwrap();
    let _conn_task = AbortOnDrop::new(tokio::spawn(async move {
        let _ = conn.await;
    }));

    let flow = Arc::new(super::h1::OwfH1FlowLifetime::new_flow_for_test(
        permit,
        send_req,
        test_auth_key(),
    ));
    assert!(
        Arc::clone(&sem).try_acquire_owned().is_err(),
        "permit must be held before abort_for_migration"
    );

    flow.abort_for_migration();
    assert!(
        Arc::clone(&sem).try_acquire_owned().is_ok(),
        "abort_for_migration must release semaphore permit immediately while flow Arc is still alive"
    );
    drop(flow);
}

#[tokio::test]
async fn owf_h2_reset_then_abort_drains_queued_open_before_reset() {
    use futures_util::StreamExt;

    let (frame_tx, frame_rx) =
        crate::carrier_queue::channel::<Result<Frame<Bytes>, std::io::Error>>();
    let (abort_tx, abort_rx) =
        tokio::sync::watch::channel(super::codec_io::H2StreamControl::Active);

    let open_bytes = Bytes::from_static(b"OPEN_FRAME");
    let reset_bytes = Bytes::from_static(b"RESET_FRAME");
    frame_tx
        .send(Ok(Frame::data(open_bytes.clone())), open_bytes.len())
        .await
        .unwrap();
    abort_tx
        .send(super::codec_io::H2StreamControl::ResetThenAbort(reset_bytes.clone()))
        .unwrap();

    let mut stream = Box::pin(super::h2_dialer::build_h2_body_stream(frame_rx, abort_rx));
    let first = stream.next().await.expect("first frame").expect("first frame Ok");
    assert_eq!(
        first.into_data().unwrap(),
        open_bytes,
        "ResetThenAbort must drain already-queued OPEN before sending Reset"
    );
    let second = stream.next().await.expect("second frame").expect("second frame Ok");
    assert_eq!(second.into_data().unwrap(), reset_bytes);
}

#[tokio::test]
async fn owf_tcp_drain_post_fin_timeout_is_clean_eof() {
    let auth_key = test_auth_key();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let auth_srv = auth_key.clone();

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let svc = service_fn(move |req: Request<Incoming>| {
            let auth = auth_srv.clone();
            async move {
                let now_sec = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let (_user, nonce) = verify_cookie_headers(
                    req.headers(),
                    "sid",
                    &format!("127.0.0.1:{port}"),
                    "/owf-fin-pad-timeout",
                    now_sec,
                    std::iter::once(&auth),
                )
                .expect("valid cookie");
                let (tx, rx) = mpsc::channel::<Bytes>(4);
                let mut payload =
                    BytesMut::from(build_accept_marker_frame(&auth, &nonce, &[0u8; 4]).as_ref());
                encode_frame_into(
                    &OwfFrame::OpenOk(OwfOpenOk {
                        status: OwfOpenStatus::Ok,
                        issued_session: None,
                        resume_hit: None,
                        dgram_ok: false,
                    }),
                    &mut payload,
                );
                encode_frame_into(&OwfFrame::Data(Bytes::from_static(b"hi")), &mut payload);
                encode_frame_into(&OwfFrame::Fin, &mut payload);
                // Partial trailing Pad(16) header without payload, then stall past drain_post_fin timeout.
                let before_pad = payload.len();
                encode_frame_into(&OwfFrame::Pad(16), &mut payload);
                payload.truncate(before_pad + 3);
                tx.send(payload.freeze()).await.unwrap();
                tokio::spawn(async move {
                    let _keep = tx;
                    tokio::time::sleep(Duration::from_secs(10)).await;
                });

                let _req_body = req.into_body();
                let body_stream = futures_util::stream::unfold(rx, |mut rx| async move {
                    rx.recv()
                        .await
                        .map(|b| (Ok::<_, std::convert::Infallible>(Frame::data(b)), rx))
                });
                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(StreamBody::new(body_stream).boxed())
                        .unwrap(),
                )
            }
        });
        let _ = H2ServerBuilder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(tcp), svc)
            .await;
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{port}/owf-fin-pad-timeout")).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let ConnectedOwfTcp { mut writer, mut reader, .. } = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: false,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .expect("connect_owf_tcp");

    writer.send_chunk(b"hi").await.expect("send_chunk");
    assert_eq!(reader.read_chunk().await.expect("data").as_deref(), Some(b"hi".as_slice()));
    let res = tokio::time::timeout(Duration::from_secs(4), reader.read_chunk())
        .await
        .expect("drain_post_fin must time out cleanly")
        .expect("post-FIN timeout must yield clean Ok(None), not Err");
    assert_eq!(res, None);
    assert!(
        reader.closed_cleanly(),
        "post-FIN timeout must preserve closed_cleanly() == true"
    );
}

#[tokio::test]
async fn owf_probe_dial_does_not_mutate_xhttp_mode_cache() {
    use hyper::server::conn::http1::Builder as H1ServerBuilder;

    let auth_key = test_auth_key();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let auth_srv = auth_key.clone();

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let auth = auth_srv.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let auth = auth.clone();
                    async move {
                        let now_sec = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_secs();
                        let (_user, nonce) = verify_cookie_headers(
                            req.headers(),
                            "sid",
                            &format!("127.0.0.1:{port}"),
                            "/owf-probe-cache",
                            now_sec,
                            std::iter::once(&auth),
                        )
                        .expect("valid cookie");
                        let (tx, rx) = mpsc::channel::<Bytes>(4);
                        let mut buf = BytesMut::from(
                            build_accept_marker_frame(&auth, &nonce, &[0u8; 4]).as_ref(),
                        );
                        encode_frame_into(
                            &OwfFrame::OpenOk(OwfOpenOk {
                                status: OwfOpenStatus::Ok,
                                issued_session: None,
                                resume_hit: None,
                                dgram_ok: false,
                            }),
                            &mut buf,
                        );
                        tx.send(buf.freeze()).await.unwrap();
                        let body_stream = futures_util::stream::unfold(rx, |mut rx| async move {
                            rx.recv()
                                .await
                                .map(|b| (Ok::<_, std::convert::Infallible>(Frame::data(b)), rx))
                        });
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(StreamBody::new(body_stream).boxed())
                                .unwrap(),
                        )
                    }
                });
                let _ = H1ServerBuilder::new().serve_connection(TokioIo::new(tcp), svc).await;
            });
        }
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{port}/owf-probe-cache")).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let net = DialNetworkOptions::default();

    // Probe dial requested with XhttpH2 falls back to XhttpH1 on H1-only server,
    // and must NOT cache XhttpH1 downgrade for Traffic dials.
    let _conn = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Probe,
        network: net,
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: false,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .expect("probe dial falls back to H1");

    let effective = crate::xhttp_mode_cache::effective_mode_for_mark(
        crate::xhttp_mode_cache::ModeNamespace::Owf,
        &url,
        net.socket_mark(),
        TransportMode::XhttpH2,
    )
    .await;
    assert_eq!(
        effective,
        TransportMode::XhttpH2,
        "DialSource::Probe must not mutate xhttp_mode_cache"
    );
}

#[tokio::test]
async fn owf_h2_pool_separates_ipv4_and_ipv6_for_same_host_and_port() {
    use std::net::{Ipv6Addr, SocketAddr};

    let l4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind v4");
    let port = l4.local_addr().unwrap().port();
    let l6 = TcpListener::bind((Ipv6Addr::LOCALHOST, port)).await.expect("bind v6");

    let serve_h2 = |listener: TcpListener| {
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let svc = service_fn(|_req: Request<Incoming>| async move {
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(
                                    http_body_util::Empty::<Bytes>::new()
                                        .map_err(|never| match never {})
                                        .boxed(),
                                )
                                .unwrap(),
                        )
                    });
                    let _ = H2ServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tcp), svc)
                        .await;
                });
            }
        })
    };
    let _s4 = AbortOnDrop::new(serve_h2(l4));
    let _s6 = AbortOnDrop::new(serve_h2(l6));

    let v4_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let v6_addr = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
    let mark = crate::SocketMark::default();

    let c4_0 = super::h2_pool::acquire(v4_addr, "localhost-pool-sep", port, false, mark)
        .await
        .expect("acquire v4 #0");
    let c4_1 = super::h2_pool::acquire(v4_addr, "localhost-pool-sep", port, false, mark)
        .await
        .expect("acquire v4 #1");
    let c6 = super::h2_pool::acquire(v6_addr, "localhost-pool-sep", port, false, mark)
        .await
        .expect("acquire v6");
    assert_ne!(
        c6.carrier.id(),
        c4_0.carrier.id(),
        "IPv6 dial must not reuse IPv4 carrier slot 0 for the same (host, port)"
    );
    assert_ne!(
        c6.carrier.id(),
        c4_1.carrier.id(),
        "IPv6 dial must not reuse IPv4 carrier slot 1 for the same (host, port)"
    );
}

#[test]
fn owf_invalid_url_and_fp_tagged_config_rejected() {
    let bad_fp_url = Url::parse("https://example.com/owf?fp=opera").unwrap();
    let fp_err = super::tcp::resolve_owf_url_fp_pin(&bad_fp_url).unwrap_err();
    assert!(
        find_typed::<OwfConfigRejected>(&fp_err).is_some(),
        "invalid ?fp= must be tagged OwfConfigRejected: {fp_err:#}"
    );

    let bad_path_url = Url::parse("https://example.com/").unwrap();
    let path_err = super::tcp::parse_owf_url(&bad_path_url)
        .err()
        .expect("empty path must fail");
    assert!(
        find_typed::<OwfConfigRejected>(&path_err).is_some(),
        "empty OWF path must be tagged OwfConfigRejected: {path_err:#}"
    );
}

#[test]
fn is_l4_io_error_accepts_network_down_and_eafnosupport() {
    let net_down = std::io::Error::from(std::io::ErrorKind::NetworkDown);
    assert!(
        crate::is_l4_io_error(&net_down),
        "NetworkDown must be classified as L4 IO error"
    );

    #[cfg(unix)]
    {
        let eafnosupport = std::io::Error::from_raw_os_error(libc::EAFNOSUPPORT);
        assert!(
            crate::is_l4_io_error(&eafnosupport),
            "EAFNOSUPPORT must be classified as L4 IO error"
        );
    }
}

#[tokio::test]
async fn owf_h2_send_chunks_cancel_between_batches_marks_writer_finished() {
    use http_body_util::{BodyExt, StreamBody};
    use hyper::body::{Frame, Incoming};
    use hyper::server::conn::http2::Builder as Http2ServerBuilder;
    use hyper::service::service_fn;
    use hyper::{Request, Response};
    use hyper_util::rt::{TokioExecutor, TokioIo};

    let secret = OwfSecret::from_bytes([0x5a; 32]);
    let auth_key = OwfAuthKey::derive(&secret);
    let base_path = "/owf-h2-send-chunks-cancel";

    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (drain_one_tx, drain_one_rx) = mpsc::channel::<tokio::sync::oneshot::Sender<()>>(4);
    let (drain_all_tx, drain_all_rx) = mpsc::channel::<tokio::sync::oneshot::Sender<()>>(4);
    let drain_one_rx = Arc::new(tokio::sync::Mutex::new(Some(drain_one_rx)));
    let drain_all_rx = Arc::new(tokio::sync::Mutex::new(Some(drain_all_rx)));
    let auth_srv = auth_key.clone();

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let io = TokioIo::new(stream);
        let svc = service_fn(move |req: Request<Incoming>| {
            let auth = auth_srv.clone();
            let drain_one_rx = Arc::clone(&drain_one_rx);
            let drain_all_rx = Arc::clone(&drain_all_rx);
            async move {
                let now_sec = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let (_user, nonce) = verify_cookie_headers(
                    req.headers(),
                    "sid",
                    &format!("127.0.0.1:{port}"),
                    base_path,
                    now_sec,
                    std::iter::once(&auth),
                )
                .expect("valid cookie");
                let (tx, rx) = mpsc::channel::<Bytes>(4);
                let mut open_ok =
                    BytesMut::from(build_accept_marker_frame(&auth, &nonce, &[0u8; 4]).as_ref());
                encode_frame_into(
                    &OwfFrame::OpenOk(OwfOpenOk {
                        status: OwfOpenStatus::Ok,
                        issued_session: Some(crate::resumption::SessionId::from_bytes([9; 16])),
                        resume_hit: None,
                        dgram_ok: false,
                    }),
                    &mut open_ok,
                );
                tx.send(open_ok.freeze()).await.unwrap();

                let mut req_body = req.into_body();
                let mut rx_one = drain_one_rx.lock().await.take().unwrap();
                let mut rx_all = drain_all_rx.lock().await.take().unwrap();
                tokio::spawn(async move {
                    if let Some(ack) = rx_one.recv().await {
                        // Drain >= 32 KiB so hyper emits WINDOW_UPDATE and the writer task drains
                        // at least one item from its internal queue before send_chunks runs.
                        let mut drained = 0usize;
                        while drained < 32_768 {
                            match req_body.frame().await {
                                Some(Ok(frame)) => {
                                    if let Some(data) = frame.data_ref() {
                                        drained += data.len();
                                    }
                                },
                                _ => break,
                            }
                        }
                        let _ = ack.send(());
                    }
                    if let Some(ack) = rx_all.recv().await {
                        let _ = ack.send(());
                        while req_body.frame().await.is_some() {}
                    }
                });

                let body_stream = futures_util::stream::unfold(rx, |mut rx| async move {
                    rx.recv()
                        .await
                        .map(|b| (Ok::<_, std::convert::Infallible>(Frame::data(b)), rx))
                });
                Ok::<_, std::convert::Infallible>(Response::new(StreamBody::new(Box::pin(
                    body_stream,
                ))))
            }
        });
        let _ = Http2ServerBuilder::new(TokioExecutor::new())
            .initial_stream_window_size(65_535)
            .initial_connection_window_size(65_535)
            .serve_connection(io, svc)
            .await;
    }));

    let dns = DnsCache::default();
    let url = Url::parse(&format!("http://127.0.0.1:{port}{base_path}")).unwrap();
    let mut writer = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: None,
        target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, 80),
        resume_capable: false,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .expect("connect_owf_tcp")
    .writer;

    writer.send_chunk(b"init").await.expect("init");
    let one_rec = vec![0xab; 15_000];
    for _ in 0..500 {
        if tokio::time::timeout(Duration::from_millis(15), writer.send_chunk(&one_rec))
            .await
            .is_err()
        {
            break;
        }
    }

    let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
    drain_one_tx.send(ack_tx).await.unwrap();
    ack_rx.await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    let batches: Vec<Bytes> = (0..12u8).map(|i| Bytes::from(vec![0x10 + i; 14_000])).collect();
    let cancelled =
        tokio::time::timeout(Duration::from_millis(50), writer.send_chunks(&batches)).await;
    assert!(cancelled.is_err(), "send_chunks must block on later batch and cancel");

    let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
    drain_all_tx.send(ack_tx).await.unwrap();
    ack_rx.await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let after = tokio::time::timeout(Duration::from_secs(2), writer.send_chunk(b"after"))
        .await
        .expect("send_chunk after drain must not hang");
    assert!(
        after.is_err(),
        "writer must be marked finished after send_chunks cancelled mid-batch, got Ok"
    );
}

#[test]
fn owf_resume_miss_marker_is_detected() {
    let err = anyhow::anyhow!("miss").context(crate::OwfResumeMiss);
    assert!(crate::is_owf_resume_miss(&err));
    assert!(!crate::is_owf_h1_flow_cap_reached(&err));
    let other = anyhow::anyhow!("other");
    assert!(!crate::is_owf_resume_miss(&other));
}

#[tokio::test]
async fn owf_udp_resume_only_miss_restores_entry_and_errors() {
    use outline_wire::owf::OwfOpenMode;

    use crate::owf::{OwfUdpDialOptions, connect_owf_udp_resume_only};
    use crate::resumption::{OwfUdpResumeEntry, SessionId, UdpResumeStore};

    let auth_key = test_auth_key();
    let sid_old = SessionId::from_bytes([0x51u8; 16]);
    let sid_fresh = SessionId::from_bytes([0x52u8; 16]);
    let old_target = TargetAddr::IpV4(Ipv4Addr::new(1, 1, 1, 1), 53);
    let fresh_target = TargetAddr::IpV4(Ipv4Addr::new(8, 8, 4, 4), 53);

    let store = UdpResumeStore::private();
    let resume_key = "cluster:udp-resume-only#owf-udp";
    store.owf().store_owf_udp(
        resume_key,
        OwfUdpResumeEntry {
            session_id: sid_old,
            default_target: old_target.clone(),
        },
    );

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let auth_srv = auth_key.clone();
    let stream_idx = Arc::new(AtomicUsize::new(0));
    let stream_idx_srv = Arc::clone(&stream_idx);

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let auth_srv = auth_srv.clone();
            let stream_idx = Arc::clone(&stream_idx_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let auth = auth_srv.clone();
                    let _idx = stream_idx.fetch_add(1, Ordering::SeqCst);
                    async move {
                        let now_sec = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_secs();
                        let (_user, nonce) = verify_cookie_headers(
                            req.headers(),
                            "sid",
                            &format!("127.0.0.1:{}", addr.port()),
                            "/owf",
                            now_sec,
                            std::iter::once(&auth),
                        )
                        .expect("valid cookie");
                        let (tx, rx) = mpsc::channel::<Bytes>(8);
                        let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                        tx.send(marker).await.unwrap();
                        let mut req_body = req.into_body();
                        tokio::spawn(async move {
                            let mut dec = OwfStreamDecoder::new();
                            let mut buf = BytesMut::new();
                            let mut replied = false;
                            while let Some(Ok(frame)) = req_body.frame().await {
                                if let Some(data) = frame.data_ref() {
                                    buf.extend_from_slice(data);
                                    while let Ok(Some(f)) = dec.decode(&mut buf) {
                                        if matches!(f, OwfFrame::Open(OwfOpenMode::Resume { .. }))
                                            && !replied
                                        {
                                            replied = true;
                                            let mut out = BytesMut::new();
                                            // A miss that returns a fresh session: resume_only
                                            // must treat this as a miss and not commit it.
                                            encode_frame_into(
                                                &OwfFrame::OpenOk(OwfOpenOk {
                                                    status: OwfOpenStatus::Ok,
                                                    issued_session: Some(sid_fresh),
                                                    resume_hit: None,
                                                    dgram_ok: false,
                                                }),
                                                &mut out,
                                            );
                                            encode_frame_into(
                                                &OwfFrame::Udp {
                                                    target: None,
                                                    payload: Bytes::from_static(b"fresh-pong"),
                                                },
                                                &mut out,
                                            );
                                            let _ = tx.send(out.freeze()).await;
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
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{}/owf", addr.port())).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let err = connect_owf_udp_resume_only(OwfUdpDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: true,
        home_affinity: None,
        on_session_id_fn: None,
        uplink_binding: None,
        resume_store: store.clone(),
        resume_key: Some(resume_key.to_owned()),
        device_id: None,
    })
    .await
    .err()
    .expect("resume-only miss must error");
    assert!(crate::is_owf_resume_miss(&err), "expected OwfResumeMiss, got: {err:#}");
    assert_eq!(
        store.owf().load_owf_udp(resume_key),
        Some(OwfUdpResumeEntry {
            session_id: sid_old,
            default_target: old_target.clone()
        }),
        "old resume entry must be restored after resume-only miss"
    );
    let _ = fresh_target;
    assert_eq!(
        stream_idx.load(Ordering::SeqCst),
        1,
        "resume-only must not fall back to a fresh dial stream"
    );
}

#[tokio::test]
async fn h1_probe_source_fast_fails_with_cap_when_slots_full() {
    let auth_key = test_auth_key();
    let (url, _accepts, _srv) = spawn_h1_cap_test_server(&auth_key).await;
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let mut flows = Vec::new();
    for _ in 0..6 {
        flows.push(dial_h1_test_flow(&url, &auth_key, &dns, &cache).await.expect("flow"));
    }
    let started = std::time::Instant::now();
    let err = match connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH1,
        source: DialSource::Probe,
        network: DialNetworkOptions::default(),
        target: TargetAddr::Domain("example.com".into(), 443),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: false,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    {
        Ok(_) => panic!("probe source must fast-fail on a full H1 slot pool"),
        Err(err) => err,
    };
    assert!(crate::is_owf_h1_flow_cap_reached(&err), "got: {err:#}");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "probe dial must not wait for a slot: {:?}",
        started.elapsed()
    );
    drop(flows);
}

#[tokio::test]
async fn owf_udp_resume_only_without_cached_entry_is_miss() {
    use crate::owf::{OwfUdpDialOptions, connect_owf_udp_resume_only};
    use crate::resumption::UdpResumeStore;

    let auth_key = test_auth_key();
    let store = UdpResumeStore::private();
    let url = Url::parse("http://127.0.0.1:1/owf").unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let err = connect_owf_udp_resume_only(OwfUdpDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&cache),
        resume_capable: true,
        home_affinity: None,
        on_session_id_fn: None,
        uplink_binding: None,
        resume_store: store,
        resume_key: Some("cluster:none#owf-udp".to_owned()),
        device_id: None,
    })
    .await
    .err()
    .expect("resume-only without a cached entry must error");
    assert!(crate::is_owf_resume_miss(&err), "got: {err:#}");
}

#[tokio::test]
async fn plaintext_owf_rejects_non_loopback_domain_names() {
    let auth_key = OwfAuthKey::from_bytes([7u8; 32]);
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    for raw in [
        "http://example.com:8080/owf",
        "http://dual.test:8080/owf",
        "ws://example.com:8080/owf",
        "http://192.0.2.1:8080/owf",
        "ftp://example.com:8080/owf",
    ] {
        let url = Url::parse(raw).unwrap();
        let err = connect_owf_tcp(OwfDialOptions {
            cache: &dns,
            url: &url,
            mode: TransportMode::XhttpH1,
            source: DialSource::Traffic,
            network: DialNetworkOptions::default(),
            target: TargetAddr::Domain("target.example".into(), 443),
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
        .err()
        .unwrap_or_else(|| panic!("expected rejection for {raw}"));
        assert!(
            err.downcast_ref::<OwfConfigRejected>().is_some(),
            "expected OwfConfigRejected for {raw}, got: {err:#}"
        );
    }
}

#[test]
fn plaintext_owf_loopback_host_policy_accepts_only_loopback() {
    for ok_url in [
        "http://127.0.0.1:8080/owf",
        "http://[::1]:8080/owf",
        "http://localhost:8080/owf",
        "http://LOCALHOST.:8080/owf",
    ] {
        let url = Url::parse(ok_url).unwrap();
        assert!(super::tcp::is_plaintext_loopback_allowed(&url), "must allow {ok_url}");
    }
    for bad_url in [
        "http://example.com:8080/owf",
        "http://dual.test:8080/owf",
        "http://localhost.example.com:8080/owf",
        "http://192.0.2.1:8080/owf",
    ] {
        let url = Url::parse(bad_url).unwrap();
        assert!(!super::tcp::is_plaintext_loopback_allowed(&url), "must reject {bad_url}");
    }
}
