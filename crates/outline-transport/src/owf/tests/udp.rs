use std::net::Ipv4Addr;
use std::sync::Arc;
#[cfg(feature = "h3")]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use futures_util::StreamExt;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::server::conn::http1::Builder as H1ServerBuilder;
use hyper::server::conn::http2::Builder as H2ServerBuilder;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
#[cfg(feature = "h3")]
use outline_wire::h3_datagram::DatagramDemux;
use outline_wire::owf::{
    OwfFrame, OwfOpenMode, OwfOpenOk, OwfOpenStatus, OwfResetCode, OwfStreamDecoder,
    verify_cookie_headers,
};
#[cfg(feature = "h3")]
use outline_wire::owf::{decode_owf_h3_datagram_body, encode_owf_h3_datagram};
use socks5_proto::TargetAddr;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use url::Url;

use crate::DnsCache;
use crate::UdpSessionTransport;
use crate::config::TransportMode;
use crate::dial_plan::DialNetworkOptions;
use crate::guards::AbortOnDrop;
use crate::owf::{DialSource, OwfCookieCache, OwfUdpDialOptions, OwfUdpTransport, connect_owf_udp};

use super::{build_accept_marker_frame, encode_frame_into};

fn socks5_udp_pack(target: &TargetAddr, payload: &[u8]) -> Bytes {
    let mut out = target.to_wire_bytes().expect("valid TargetAddr");
    out.extend_from_slice(payload);
    Bytes::from(out)
}

fn socks5_udp_unpack(buf: &[u8]) -> (TargetAddr, &[u8]) {
    let (target, consumed) = TargetAddr::from_wire_bytes(buf).expect("valid TargetAddr prefix");
    (target, &buf[consumed..])
}

#[cfg(feature = "metrics")]
fn owf_stream_close_count(carrier: &str, cause: &str, uplink: &str) -> u64 {
    let text = outline_metrics::render_prometheus(&[]).unwrap_or_default();
    text.lines()
        .find(|l| {
            l.starts_with("outline_ws_owf_stream_close_total{")
                && l.contains(&format!("carrier=\"{carrier}\""))
                && l.contains(&format!("cause=\"{cause}\""))
                && l.contains("transport=\"udp\"")
                && l.contains(&format!("uplink=\"{uplink}\""))
        })
        .and_then(|l| l.split_whitespace().last())
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0)
}

const CANCEL_METRIC_TEST_UPLINK: &str = "owf-udp-cancel-metric-test";

#[tokio::test]
async fn owf_udp_cancel_local_close_sends_reset_abort_without_fin() {
    let auth_key = super::test_auth_key();
    let auth_srv = auth_key.clone();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let base_path = "/owf";
    let (opened_tx, mut opened_rx) = mpsc::channel::<()>(1);
    let (frame_tx, mut frame_rx) = mpsc::channel::<String>(16);

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let svc = service_fn(move |req: Request<Incoming>| {
            let auth = auth_srv.clone();
            let authority = format!("127.0.0.1:{port}");
            let opened_tx = opened_tx.clone();
            let frame_tx = frame_tx.clone();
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
                .expect("valid cookie");

                let (down_tx, down_rx) = mpsc::channel::<Bytes>(16);
                down_tx
                    .send(build_accept_marker_frame(&auth, &nonce, &[0u8; 4]))
                    .await
                    .unwrap();

                let mut body = req.into_body();
                tokio::spawn(async move {
                    let mut dec = OwfStreamDecoder::new();
                    let mut buf = BytesMut::new();
                    let mut opened = false;
                    let mut reset_seen = false;
                    while let Some(frame_res) = body.frame().await {
                        let Ok(frame) = frame_res else { break };
                        let Ok(data) = frame.into_data() else { continue };
                        buf.extend_from_slice(&data);
                        while let Ok(Some(f)) = dec.decode(&mut buf) {
                            match f {
                                OwfFrame::Pad(_) => {},
                                OwfFrame::Open(OwfOpenMode::Fresh {
                                    is_udp: true,
                                    dgram_capable: false,
                                    ..
                                }) => {
                                    opened = true;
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
                                    down_tx.send(out.freeze()).await.unwrap();
                                    let _ = opened_tx.send(()).await;
                                },
                                OwfFrame::Reset(code) => {
                                    reset_seen = true;
                                    let _ = frame_tx.send(format!("reset:{code:?}")).await;
                                    let mut out = BytesMut::new();
                                    encode_frame_into(&OwfFrame::Fin, &mut out);
                                    let _ = down_tx.send(out.freeze()).await;
                                },
                                OwfFrame::Udp { .. } => {},
                                OwfFrame::Fin => {
                                    let _ = frame_tx.send("fin".to_owned()).await;
                                    let mut out = BytesMut::new();
                                    encode_frame_into(&OwfFrame::Fin, &mut out);
                                    let _ = down_tx.send(out.freeze()).await;
                                },
                                other => {
                                    let _ = frame_tx.send(format!("unexpected:{other:?}")).await;
                                },
                            }
                        }
                    }
                    let _ = (opened, reset_seen);
                });

                let body_stream = futures_util::stream::unfold(down_rx, |mut rx| async move {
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
            .serve_connection(TokioIo::new(tcp), svc)
            .await;
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{port}{base_path}")).unwrap();
    let transport = OwfUdpTransport::new(
        Arc::new(DnsCache::default()),
        url,
        TransportMode::XhttpH2,
        DialNetworkOptions::default(),
        auth_key,
        "sid".to_owned(),
        Some(OwfCookieCache::new()),
        DialSource::Traffic,
    );
    let session = UdpSessionTransport::Owf(transport);
    crate::with_dial_uplink_scope(
        CANCEL_METRIC_TEST_UPLINK,
        session
            .send_packet(&socks5_udp_pack(&TargetAddr::IpV4(Ipv4Addr::new(1, 1, 1, 1), 53), b"q")),
    )
    .await
    .expect("send q");

    tokio::time::timeout(Duration::from_secs(5), opened_rx.recv())
        .await
        .expect("OPEN timeout")
        .expect("OPEN channel");

    #[cfg(feature = "metrics")]
    let cancel_before = owf_stream_close_count("h2", "client_cancel", CANCEL_METRIC_TEST_UPLINK);

    session.cancel_local_close().await.expect("cancel_local_close");
    let frame = tokio::time::timeout(Duration::from_secs(5), frame_rx.recv())
        .await
        .expect("Reset frame timeout")
        .expect("frame channel");
    assert!(frame.starts_with("reset:"), "expected Reset(Abort) on the wire, got {frame}");

    // A repeated cancel must not overwrite the terminal cause or send anything else.
    session.cancel_local_close().await.expect("second cancel_local_close");
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut extra_frames = Vec::new();
    while let Ok(frame) = frame_rx.try_recv() {
        extra_frames.push(frame);
    }
    assert!(
        !extra_frames.iter().any(|f| f == "fin" || f.starts_with("reset:")),
        "second cancel must not send Fin or a second Reset, got {extra_frames:?}"
    );

    #[cfg(feature = "metrics")]
    {
        assert_eq!(
            owf_stream_close_count("h2", "client_cancel", CANCEL_METRIC_TEST_UPLINK),
            cancel_before + 1,
            "local UDP cancel must record client_cancel once"
        );
    }
}

#[tokio::test]
async fn owf_udp_close_before_first_send_unblocks_pending_read() {
    let transport = OwfUdpTransport::new(
        Arc::new(DnsCache::default()),
        Url::parse("https://127.0.0.1:443/owf").unwrap(),
        TransportMode::XhttpH2,
        DialNetworkOptions::default(),
        super::test_auth_key(),
        "sid".to_owned(),
        None,
        DialSource::Traffic,
    );
    let session = Arc::new(UdpSessionTransport::Owf(transport));
    let reader_session = Arc::clone(&session);
    let reader_task = tokio::spawn(async move { reader_session.read_packet().await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    session.close().await.expect("close before first send succeeds");
    let err = tokio::time::timeout(Duration::from_secs(2), reader_task)
        .await
        .expect("read_packet unblocked on close")
        .expect("join")
        .expect_err("read_packet after close must return Err");
    assert!(
        err.chain()
            .any(|e| e.downcast_ref::<crate::CarrierClosed>().is_some()),
        "expected CarrierClosed in error chain, got: {err:#}"
    );
    assert_eq!(
        session
            .try_read_packet()
            .expect("try_read_packet after close must return Ok(None)"),
        None
    );
}

#[tokio::test]
async fn owf_udp_h2_multi_target_and_omitted_default_addr() {
    let auth_key = super::test_auth_key();
    let auth_srv = auth_key.clone();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let base_path = "/owf";

    let target_a = TargetAddr::IpV4(Ipv4Addr::new(1, 1, 1, 1), 53);
    let target_b = TargetAddr::IpV4(Ipv4Addr::new(8, 8, 8, 8), 53);
    let expected_a = target_a.clone();
    let expected_b = target_b.clone();

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let auth = auth_srv.clone();
        let target_a = expected_a.clone();
        let target_b = expected_b.clone();
        let svc = service_fn(move |req: Request<Incoming>| {
            let auth = auth.clone();
            let target_a = target_a.clone();
            let target_b = target_b.clone();
            async move {
                let authority = format!("127.0.0.1:{port}");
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
                .expect("valid cookie");

                let (down_tx, down_rx) = mpsc::channel::<Bytes>(16);
                let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                down_tx.send(marker).await.unwrap();

                let mut body = req.into_body();
                tokio::spawn(async move {
                    let mut dec = OwfStreamDecoder::new();
                    let mut buf = BytesMut::new();
                    let mut opened = false;
                    while let Some(frame_res) = body.frame().await {
                        let Ok(frame) = frame_res else { break };
                        let Ok(data) = frame.into_data() else { continue };
                        buf.extend_from_slice(&data);
                        while let Ok(Some(f)) = dec.decode(&mut buf) {
                            match f {
                                OwfFrame::Pad(_) => {},
                                OwfFrame::Open(OwfOpenMode::Fresh {
                                    is_udp: true,
                                    dgram_capable: false,
                                    target,
                                    ..
                                }) => {
                                    assert_eq!(target, target_a);
                                    opened = true;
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
                                    down_tx.send(out.freeze()).await.unwrap();
                                },
                                OwfFrame::Udp { target, payload } => {
                                    assert!(opened);
                                    let mut out = BytesMut::new();
                                    if payload.as_ref() == b"q1" {
                                        assert_eq!(target, None);
                                        encode_frame_into(
                                            &OwfFrame::Udp {
                                                target: None,
                                                payload: Bytes::from_static(b"a1"),
                                            },
                                            &mut out,
                                        );
                                    } else if payload.as_ref() == b"q2" {
                                        assert_eq!(target.as_ref(), Some(&target_b));
                                        encode_frame_into(
                                            &OwfFrame::Udp {
                                                target: Some(target_b.clone()),
                                                payload: Bytes::from_static(b"a2"),
                                            },
                                            &mut out,
                                        );
                                    } else {
                                        panic!("unexpected payload: {payload:?}");
                                    }
                                    down_tx.send(out.freeze()).await.unwrap();
                                },
                                OwfFrame::Fin => {
                                    let mut out = BytesMut::new();
                                    encode_frame_into(&OwfFrame::Fin, &mut out);
                                    let _ = down_tx.send(out.freeze()).await;
                                    return;
                                },
                                other => panic!("unexpected frame: {other:?}"),
                            }
                        }
                    }
                });

                let body_stream = futures_util::stream::unfold(down_rx, |mut rx| async move {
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
            .serve_connection(TokioIo::new(tcp), svc)
            .await;
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{port}{base_path}")).unwrap();
    let transport = OwfUdpTransport::new(
        Arc::new(DnsCache::default()),
        url,
        TransportMode::XhttpH2,
        DialNetworkOptions::default(),
        auth_key,
        "sid".to_owned(),
        Some(OwfCookieCache::new()),
        DialSource::Traffic,
    );
    let session = UdpSessionTransport::Owf(transport);

    session
        .send_packet(&socks5_udp_pack(&target_a, b"q1"))
        .await
        .expect("send q1");
    let pkt1 = tokio::time::timeout(Duration::from_secs(5), session.read_packet())
        .await
        .expect("read a1 timeout")
        .expect("read a1");
    assert_eq!(socks5_udp_unpack(&pkt1), (target_a.clone(), b"a1".as_slice()));

    session
        .send_packet(&socks5_udp_pack(&target_b, b"q2"))
        .await
        .expect("send q2");
    let pkt2 = tokio::time::timeout(Duration::from_secs(5), session.read_packet())
        .await
        .expect("read a2 timeout")
        .expect("read a2");
    assert_eq!(socks5_udp_unpack(&pkt2), (target_b, b"a2".as_slice()));

    session.close().await.expect("close");
}

#[tokio::test]
async fn owf_udp_h1_packet_up_multi_target() {
    let auth_key = super::test_auth_key();
    let auth_srv = auth_key.clone();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let base_path = "/owf";
    let authority = format!("127.0.0.1:{port}");

    let target_a = TargetAddr::IpV4(Ipv4Addr::new(9, 9, 9, 9), 53);
    let target_b = TargetAddr::IpV4(Ipv4Addr::new(8, 8, 4, 4), 53);

    let (down_tx, down_rx) = mpsc::channel::<Bytes>(16);
    let down_rx_holder = Arc::new(tokio::sync::Mutex::new(Some(down_rx)));
    let decoder = Arc::new(tokio::sync::Mutex::new(OwfStreamDecoder::new()));
    let dec_buf = Arc::new(tokio::sync::Mutex::new(BytesMut::new()));

    let auth_clone = auth_srv.clone();
    let authority_clone = authority.clone();
    let target_a_clone = target_a.clone();
    let target_b_clone = target_b.clone();

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else { break };
            let auth = auth_clone.clone();
            let authority = authority_clone.clone();
            let down_tx = down_tx.clone();
            let down_rx_holder = Arc::clone(&down_rx_holder);
            let decoder = Arc::clone(&decoder);
            let dec_buf = Arc::clone(&dec_buf);
            let target_a = target_a_clone.clone();
            let target_b = target_b_clone.clone();

            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let auth = auth.clone();
                    let authority = authority.clone();
                    let down_tx = down_tx.clone();
                    let down_rx_holder = Arc::clone(&down_rx_holder);
                    let decoder = Arc::clone(&decoder);
                    let dec_buf = Arc::clone(&dec_buf);
                    let target_a = target_a.clone();
                    let target_b = target_b.clone();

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

                        if req.method() == http::Method::GET {
                            let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                            let rx = down_rx_holder.lock().await.take().expect("single GET");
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
                            return Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(BodyExt::boxed(StreamBody::new(body_stream)))
                                    .unwrap(),
                            );
                        }

                        let body_bytes = req.into_body().collect().await.unwrap().to_bytes();
                        let mut buf = dec_buf.lock().await;
                        buf.extend_from_slice(&body_bytes);
                        let mut dec = decoder.lock().await;
                        while let Ok(Some(frame)) = dec.decode(&mut buf) {
                            match frame {
                                OwfFrame::Pad(_) => {},
                                OwfFrame::Open(OwfOpenMode::Fresh {
                                    is_udp: true, target, ..
                                }) => {
                                    assert_eq!(target, target_a);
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
                                OwfFrame::Udp { target, payload } => {
                                    let mut out = BytesMut::new();
                                    if payload.as_ref() == b"h1-q1" {
                                        assert_eq!(target, None);
                                        encode_frame_into(
                                            &OwfFrame::Udp {
                                                target: None,
                                                payload: Bytes::from_static(b"h1-a1"),
                                            },
                                            &mut out,
                                        );
                                    } else if payload.as_ref() == b"h1-q2" {
                                        assert_eq!(target.as_ref(), Some(&target_b));
                                        encode_frame_into(
                                            &OwfFrame::Udp {
                                                target: Some(target_b.clone()),
                                                payload: Bytes::from_static(b"h1-a2"),
                                            },
                                            &mut out,
                                        );
                                    }
                                    let _ = down_tx.send(out.freeze()).await;
                                },
                                OwfFrame::Fin => {
                                    let mut out = BytesMut::new();
                                    encode_frame_into(&OwfFrame::Fin, &mut out);
                                    let _ = down_tx.send(out.freeze()).await;
                                },
                                other => panic!("unexpected H1 frame: {other:?}"),
                            }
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
            });
        }
    }));

    let url = Url::parse(&format!("http://{authority}{base_path}")).unwrap();
    let transport = OwfUdpTransport::new(
        Arc::new(DnsCache::default()),
        url,
        TransportMode::XhttpH1,
        DialNetworkOptions::default(),
        auth_key,
        "sid".to_owned(),
        Some(OwfCookieCache::new()),
        DialSource::Traffic,
    );
    let session = UdpSessionTransport::Owf(transport);

    session
        .send_packet(&socks5_udp_pack(&target_a, b"h1-q1"))
        .await
        .expect("h1 send q1");
    let pkt1 = tokio::time::timeout(Duration::from_secs(5), session.read_packet())
        .await
        .expect("h1 a1 timeout")
        .expect("h1 read a1");
    assert_eq!(socks5_udp_unpack(&pkt1), (target_a.clone(), b"h1-a1".as_slice()));

    session
        .send_packet(&socks5_udp_pack(&target_b, b"h1-q2"))
        .await
        .expect("h1 send q2");
    let pkt2 = tokio::time::timeout(Duration::from_secs(5), session.read_packet())
        .await
        .expect("h1 a2 timeout")
        .expect("h1 read a2");
    assert_eq!(socks5_udp_unpack(&pkt2), (target_b, b"h1-a2".as_slice()));

    session.close().await.expect("h1 close");
}

#[cfg(feature = "h3")]
#[tokio::test]
async fn owf_udp_h3_datagram_and_stream_fallback() {
    let auth_key = super::test_auth_key();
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

    let dgram_hits = Arc::new(AtomicUsize::new(0));
    let stream_udp_hits = Arc::new(AtomicUsize::new(0));
    let dgram_hits_srv = Arc::clone(&dgram_hits);
    let stream_udp_hits_srv = Arc::clone(&stream_udp_hits);
    let auth_srv = auth_key.clone();

    let target_a = TargetAddr::IpV4(Ipv4Addr::new(1, 0, 0, 1), 53);
    let expected_target = target_a.clone();

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let Some(incoming) = endpoint.accept().await else { return };
        let conn = incoming.await.expect("quic accept");
        let demux = DatagramDemux::spawn(conn.clone(), Arc::new(|_| {}));
        let mut h3_builder = h3::server::builder();
        h3_builder.enable_datagram(true);
        let mut h3_conn = h3_builder
            .build(h3_quinn::Connection::new(conn.clone()))
            .await
            .expect("h3 conn");
        let Some(resolver) = h3_conn.accept().await.expect("h3 accept") else { return };
        let (req, mut stream) = resolver.resolve_request().await.expect("resolve");
        let qsid = stream.id().index();
        let mut reg = demux.register(qsid);

        let now_sec = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let authority = format!("localhost:{port}");
        let (_uid, nonce) = verify_cookie_headers(
            req.headers(),
            "sid",
            &authority,
            "/owf",
            now_sec,
            std::iter::once(&auth_srv),
        )
        .expect("valid H3 cookie");

        let resp = Response::builder()
            .status(StatusCode::OK)
            .header(http::header::DATE, "Wed, 21 Oct 2015 07:28:00 GMT")
            .body(())
            .unwrap();
        stream.send_response(resp).await.unwrap();
        stream
            .send_data(build_accept_marker_frame(&auth_srv, &nonce, &[0u8; 4]))
            .await
            .unwrap();

        let (mut send_half, mut recv_half) = stream.split();
        let mut dec = OwfStreamDecoder::new();
        let mut buf = BytesMut::new();

        loop {
            tokio::select! {
                dgram_opt = reg.recv() => {
                    let Some(raw) = dgram_opt else { break };
                    let dec_dgram = decode_owf_h3_datagram_body(qsid, raw).expect("valid H3 datagram");
                    dgram_hits_srv.fetch_add(1, Ordering::SeqCst);
                    assert_eq!(dec_dgram.target, None);
                    assert_eq!(dec_dgram.payload.as_ref(), b"via-dgram");

                    let max_dg = conn.max_datagram_size().unwrap_or(1200);
                    let mut out = Vec::new();
                    encode_owf_h3_datagram(qsid, None, b"reply-dgram", (0, 0), max_dg, &mut out).unwrap();
                    conn.send_datagram(Bytes::from(out)).unwrap();
                }
                chunk_res = recv_half.recv_data() => {
                    let Ok(Some(mut chunk)) = chunk_res else { break };
                    use bytes::Buf;
                    let len = chunk.remaining();
                    buf.extend_from_slice(&chunk.copy_to_bytes(len));
                    while let Ok(Some(frame)) = dec.decode(&mut buf) {
                        match frame {
                            OwfFrame::Pad(_) => {},
                            OwfFrame::Open(OwfOpenMode::Fresh {
                                is_udp: true,
                                dgram_capable: true,
                                target,
                                ..
                            }) => {
                                assert_eq!(target, expected_target);
                                let mut out = BytesMut::new();
                                encode_frame_into(
                                    &OwfFrame::OpenOk(OwfOpenOk {
                                        status: OwfOpenStatus::Ok,
                                        issued_session: None,
                                        resume_hit: None,
                                        dgram_ok: true,
                                    }),
                                    &mut out,
                                );
                                send_half.send_data(out.freeze()).await.unwrap();
                            },
                            OwfFrame::Udp { target, payload } => {
                                stream_udp_hits_srv.fetch_add(1, Ordering::SeqCst);
                                let mut out = BytesMut::new();
                                encode_frame_into(&OwfFrame::Udp { target, payload }, &mut out);
                                send_half.send_data(out.freeze()).await.unwrap();
                            },
                            OwfFrame::Fin => {
                                let mut out = BytesMut::new();
                                encode_frame_into(&OwfFrame::Fin, &mut out);
                                let _ = send_half.send_data(out.freeze()).await;
                                let _ = send_half.finish().await;
                                return;
                            },
                            other => panic!("unexpected H3 frame: {other:?}"),
                        }
                    }
                }
            }
        }
    }));

    let url = Url::parse(&format!("https://localhost:{port}/owf")).unwrap();
    let transport = OwfUdpTransport::new(
        Arc::new(DnsCache::default()),
        url,
        TransportMode::XhttpH3,
        DialNetworkOptions::default(),
        auth_key,
        "sid".to_owned(),
        Some(OwfCookieCache::new()),
        DialSource::Traffic,
    );
    let session = UdpSessionTransport::Owf(transport);

    // 1. Small packet -> goes via RFC 9297 H3 DATAGRAM (after OPEN handshake completes)
    session
        .send_packet(&socks5_udp_pack(&target_a, b"small-init"))
        .await
        .expect("send init");
    let init_reply = tokio::time::timeout(Duration::from_secs(5), session.read_packet())
        .await
        .expect("init reply timeout")
        .expect("init reply");
    assert_eq!(socks5_udp_unpack(&init_reply), (target_a.clone(), b"small-init".as_slice()));

    session
        .send_packet(&socks5_udp_pack(&target_a, b"via-dgram"))
        .await
        .expect("send via-dgram");
    let dgram_reply = tokio::time::timeout(Duration::from_secs(5), session.read_packet())
        .await
        .expect("dgram reply timeout")
        .expect("dgram reply");
    assert_eq!(socks5_udp_unpack(&dgram_reply), (target_a.clone(), b"reply-dgram".as_slice()));
    assert_eq!(dgram_hits.load(Ordering::SeqCst), 1);

    // 2. Oversized packet (> max_datagram_size) -> falls back to stream 0x06 UDP
    let big = vec![0x7eu8; 3000];
    session
        .send_packet(&socks5_udp_pack(&target_a, &big))
        .await
        .expect("send big");
    let big_reply = tokio::time::timeout(Duration::from_secs(5), session.read_packet())
        .await
        .expect("big reply timeout")
        .expect("big reply");
    assert_eq!(socks5_udp_unpack(&big_reply), (target_a, big.as_slice()));
    assert!(stream_udp_hits.load(Ordering::SeqCst) >= 2);

    session.close().await.expect("h3 close");
}

fn is_clean_carrier_close_chain(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.downcast_ref::<crate::CarrierClosed>().is_some())
        || error.to_string().to_ascii_lowercase().contains("h3_no_error")
}

#[derive(Clone, Copy)]
enum UdpDownlinkCloseMode {
    AbruptEof,
    ResetUpstream,
    CleanFinWithTrailingPad,
}

async fn run_owf_udp_close_scenario(mode: UdpDownlinkCloseMode) -> anyhow::Error {
    let auth_key = super::test_auth_key();
    let auth_srv = auth_key.clone();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let base_path = "/owf";
    let target_a = TargetAddr::IpV4(Ipv4Addr::new(1, 1, 1, 1), 53);

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let auth = auth_srv.clone();
        let svc = service_fn(move |req: Request<Incoming>| {
            let auth = auth.clone();
            async move {
                let authority = format!("127.0.0.1:{port}");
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
                .expect("valid cookie");

                let (down_tx, down_rx) = mpsc::channel::<Bytes>(16);
                let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                down_tx.send(marker).await.unwrap();

                let mut body = req.into_body();
                tokio::spawn(async move {
                    let mut dec = OwfStreamDecoder::new();
                    let mut buf = BytesMut::new();
                    while let Some(frame_res) = body.frame().await {
                        let Ok(frame) = frame_res else { break };
                        let Ok(data) = frame.into_data() else { continue };
                        buf.extend_from_slice(&data);
                        while let Ok(Some(f)) = dec.decode(&mut buf) {
                            match f {
                                OwfFrame::Pad(_) => {},
                                OwfFrame::Open(OwfOpenMode::Fresh { is_udp: true, .. }) => {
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
                                    match mode {
                                        UdpDownlinkCloseMode::AbruptEof => {},
                                        UdpDownlinkCloseMode::ResetUpstream => {
                                            encode_frame_into(
                                                &OwfFrame::Reset(OwfResetCode::UpstreamReset),
                                                &mut out,
                                            );
                                        },
                                        UdpDownlinkCloseMode::CleanFinWithTrailingPad => {
                                            encode_frame_into(&OwfFrame::Fin, &mut out);
                                            encode_frame_into(&OwfFrame::Pad(12), &mut out);
                                        },
                                    }
                                    let _ = down_tx.send(out.freeze()).await;
                                    drop(down_tx);
                                    return;
                                },
                                OwfFrame::Udp { .. } => {},
                                _ => {},
                            }
                        }
                    }
                });

                let body_stream = futures_util::stream::unfold(down_rx, |mut rx| async move {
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
            .serve_connection(TokioIo::new(tcp), svc)
            .await;
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{port}{base_path}")).unwrap();
    let transport = OwfUdpTransport::new(
        Arc::new(DnsCache::default()),
        url,
        TransportMode::XhttpH2,
        DialNetworkOptions::default(),
        auth_key,
        "sid".to_owned(),
        Some(OwfCookieCache::new()),
        DialSource::Traffic,
    );
    transport
        .send_packet(&socks5_udp_pack(&target_a, b"ping"))
        .await
        .expect("send_packet");

    tokio::time::timeout(Duration::from_secs(5), transport.read_packet())
        .await
        .expect("read_packet timeout")
        .expect_err("expected terminal error")
}

#[tokio::test]
async fn owf_udp_abrupt_stream_eof_or_reset_surfaces_non_clean_error_without_ws_closed() {
    let eof_err = run_owf_udp_close_scenario(UdpDownlinkCloseMode::AbruptEof).await;
    assert!(
        !is_clean_carrier_close_chain(&eof_err),
        "abrupt EOF without FIN must NOT carry CarrierClosed, got: {eof_err:#}"
    );

    let reset_err = run_owf_udp_close_scenario(UdpDownlinkCloseMode::ResetUpstream).await;
    assert!(
        !is_clean_carrier_close_chain(&reset_err),
        "UpstreamReset must NOT carry CarrierClosed, got: {reset_err:#}"
    );

    let fin_err = run_owf_udp_close_scenario(UdpDownlinkCloseMode::CleanFinWithTrailingPad).await;
    assert!(
        is_clean_carrier_close_chain(&fin_err),
        "clean FIN must carry CarrierClosed, got: {fin_err:#}"
    );
}

#[tokio::test]
async fn owf_udp_try_read_packet_returns_ok_none_on_fin_so_uso_batch_is_not_dropped() {
    let auth_key = super::test_auth_key();
    let auth_srv = auth_key.clone();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let base_path = "/owf";
    let target_a = TargetAddr::IpV4(Ipv4Addr::new(1, 1, 1, 1), 53);

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let auth = auth_srv.clone();
        let svc = service_fn(move |req: Request<Incoming>| {
            let auth = auth.clone();
            async move {
                let authority = format!("127.0.0.1:{port}");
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
                .expect("valid cookie");

                let (down_tx, down_rx) = mpsc::channel::<Bytes>(16);
                let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                down_tx.send(marker).await.unwrap();

                let mut body = req.into_body();
                tokio::spawn(async move {
                    let mut dec = OwfStreamDecoder::new();
                    let mut buf = BytesMut::new();
                    while let Some(frame_res) = body.frame().await {
                        let Ok(frame) = frame_res else { break };
                        let Ok(data) = frame.into_data() else { continue };
                        buf.extend_from_slice(&data);
                        while let Ok(Some(f)) = dec.decode(&mut buf) {
                            if let OwfFrame::Open(OwfOpenMode::Fresh { is_udp: true, .. }) = f {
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
                                    &OwfFrame::Udp {
                                        target: None,
                                        payload: Bytes::from_static(b"pkt1"),
                                    },
                                    &mut out,
                                );
                                encode_frame_into(
                                    &OwfFrame::Udp {
                                        target: None,
                                        payload: Bytes::from_static(b"pkt2"),
                                    },
                                    &mut out,
                                );
                                encode_frame_into(&OwfFrame::Fin, &mut out);
                                let _ = down_tx.send(out.freeze()).await;
                                drop(down_tx);
                                return;
                            }
                        }
                    }
                });

                let body_stream = futures_util::stream::unfold(down_rx, |mut rx| async move {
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
            .serve_connection(TokioIo::new(tcp), svc)
            .await;
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{port}{base_path}")).unwrap();
    let transport = OwfUdpTransport::new(
        Arc::new(DnsCache::default()),
        url,
        TransportMode::XhttpH2,
        DialNetworkOptions::default(),
        auth_key,
        "sid".to_owned(),
        Some(OwfCookieCache::new()),
        DialSource::Traffic,
    );
    transport
        .send_packet(&socks5_udp_pack(&target_a, b"burst"))
        .await
        .expect("send_packet");

    let pkt1 = tokio::time::timeout(Duration::from_secs(5), transport.read_packet())
        .await
        .expect("pkt1 timeout")
        .expect("pkt1");
    assert_eq!(socks5_udp_unpack(&pkt1), (target_a.clone(), b"pkt1".as_slice()));

    // Give the reader task a brief moment to push pkt2 and CarrierClosed into down_rx.
    tokio::time::sleep(Duration::from_millis(30)).await;

    let pkt2 = transport
        .try_read_packet()
        .expect("try_read_packet pkt2 must not fail")
        .expect("pkt2 must be queued");
    assert_eq!(socks5_udp_unpack(&pkt2), (target_a, b"pkt2".as_slice()));

    let tail = transport
        .try_read_packet()
        .expect("try_read_packet on FIN must return Ok(None) so USO batch is not dropped");
    assert_eq!(tail, None);

    let err = tokio::time::timeout(Duration::from_secs(2), transport.read_packet())
        .await
        .expect("read_packet after FIN timeout")
        .expect_err("next read_packet must surface CarrierClosed");
    assert!(is_clean_carrier_close_chain(&err), "expected CarrierClosed, got: {err:#}");
}

#[tokio::test]
async fn owf_udp_sends_initial_packet_burst_to_stream_without_waiting_for_open_ok_rtt() {
    let auth_key = super::test_auth_key();
    let auth_srv = auth_key.clone();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let base_path = "/owf";
    let target_a = TargetAddr::IpV4(Ipv4Addr::new(1, 1, 1, 1), 53);

    let seen_before_open_ok = Arc::new(tokio::sync::Mutex::new(Vec::<Vec<u8>>::new()));
    let seen_srv = Arc::clone(&seen_before_open_ok);
    let both_received = Arc::new(tokio::sync::Notify::new());
    let both_received_srv = Arc::clone(&both_received);

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let auth = auth_srv.clone();
        let seen = Arc::clone(&seen_srv);
        let both = Arc::clone(&both_received_srv);
        let svc = service_fn(move |req: Request<Incoming>| {
            let auth = auth.clone();
            let seen = Arc::clone(&seen);
            let both = Arc::clone(&both);
            async move {
                let authority = format!("127.0.0.1:{port}");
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
                .expect("valid cookie");

                let (down_tx, down_rx) = mpsc::channel::<Bytes>(16);
                let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                down_tx.send(marker).await.unwrap();

                let mut body = req.into_body();
                tokio::spawn(async move {
                    let mut dec = OwfStreamDecoder::new();
                    let mut buf = BytesMut::new();
                    let open_ok_delay = tokio::time::sleep(Duration::from_millis(200));
                    tokio::pin!(open_ok_delay);
                    let mut open_ok_sent = false;
                    loop {
                        tokio::select! {
                            _ = &mut open_ok_delay, if !open_ok_sent => {
                                open_ok_sent = true;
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
                            }
                            frame_opt = body.frame() => {
                                let Some(Ok(frame)) = frame_opt else { break };
                                let Ok(data) = frame.into_data() else { continue };
                                buf.extend_from_slice(&data);
                                while let Ok(Some(f)) = dec.decode(&mut buf) {
                                    match f {
                                        OwfFrame::Pad(_) | OwfFrame::Open(_) => {},
                                        OwfFrame::Udp { payload, .. } => {
                                            if !open_ok_sent {
                                                let mut guard = seen.lock().await;
                                                guard.push(payload.to_vec());
                                                if guard.len() == 2 {
                                                    both.notify_one();
                                                }
                                            }
                                        },
                                        OwfFrame::Fin => {
                                            let mut out = BytesMut::new();
                                            encode_frame_into(&OwfFrame::Fin, &mut out);
                                            let _ = down_tx.send(out.freeze()).await;
                                            return;
                                        },
                                        _ => {},
                                    }
                                }
                            }
                        }
                    }
                });

                let body_stream = futures_util::stream::unfold(down_rx, |mut rx| async move {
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
            .serve_connection(TokioIo::new(tcp), svc)
            .await;
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{port}{base_path}")).unwrap();
    let transport = OwfUdpTransport::new(
        Arc::new(DnsCache::default()),
        url,
        TransportMode::XhttpH2,
        DialNetworkOptions::default(),
        auth_key,
        "sid".to_owned(),
        Some(OwfCookieCache::new()),
        DialSource::Traffic,
    );

    let start = std::time::Instant::now();
    transport
        .send_packet(&socks5_udp_pack(&target_a, b"burst-1"))
        .await
        .expect("send pkt1");
    transport
        .send_packet(&socks5_udp_pack(&target_a, b"burst-2"))
        .await
        .expect("send pkt2");
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_millis(80),
        "initial packet burst must not block on OPEN_OK RTT (took {elapsed:?})"
    );

    tokio::time::timeout(Duration::from_millis(150), both_received.notified())
        .await
        .expect("server must receive both packets before sending OPEN_OK");
    let received = seen_before_open_ok.lock().await.clone();
    assert_eq!(received, vec![b"burst-1".to_vec(), b"burst-2".to_vec()]);

    transport.close().await.expect("close");
}

#[tokio::test]
async fn owf_udp_eager_connect_defers_open_until_first_packet_or_aborts_cleanly() {
    let auth_key = super::test_auth_key();
    let auth_srv = auth_key.clone();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let base_path = "/owf";
    let saw_open = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_open_srv = Arc::clone(&saw_open);

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let auth = auth_srv.clone();
        let saw_open_srv = Arc::clone(&saw_open_srv);
        let svc = service_fn(move |req: Request<Incoming>| {
            let auth = auth.clone();
            let saw_open_srv = Arc::clone(&saw_open_srv);
            async move {
                let authority = format!("127.0.0.1:{port}");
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
                .expect("valid cookie");

                let (down_tx, down_rx) = mpsc::channel::<Bytes>(4);
                let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                down_tx.send(marker).await.unwrap();

                let mut body = req.into_body();
                tokio::spawn(async move {
                    let _keep = down_tx;
                    let mut dec = OwfStreamDecoder::new();
                    let mut buf = BytesMut::new();
                    while let Some(Ok(frame)) = body.frame().await {
                        if let Ok(data) = frame.into_data() {
                            buf.extend_from_slice(&data);
                            while let Ok(Some(f)) = dec.decode(&mut buf) {
                                if matches!(f, OwfFrame::Open(_)) {
                                    saw_open_srv.store(true, std::sync::atomic::Ordering::SeqCst);
                                }
                            }
                        }
                    }
                });

                let body_stream = futures_util::stream::unfold(down_rx, |mut rx| async move {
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
            .serve_connection(TokioIo::new(tcp), svc)
            .await;
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{port}{base_path}")).unwrap();
    let connected = connect_owf_udp(OwfUdpDialOptions {
        cache: &DnsCache::default(),
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&OwfCookieCache::new()),
        resume_capable: false,
        home_affinity: None,
        on_session_id_fn: None,
        uplink_binding: None,
        resume_store: crate::UdpResumeStore::default(),
        resume_key: None,
        device_id: None,
    })
    .await
    .expect("eager connect succeeds");

    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        !saw_open.load(std::sync::atomic::Ordering::SeqCst),
        "connect_owf_udp must not send OPEN before first send_packet"
    );

    connected.transport.close().await.expect("close without send");
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        !saw_open.load(std::sync::atomic::Ordering::SeqCst),
        "close before first send_packet must not emit placeholder OPEN"
    );
}

#[tokio::test]
async fn owf_udp_resume_hit_reports_none_sent_home_affinity_to_session_callback() {
    use crate::resumption::{SessionId, UdpResumeStore};
    use hyper::server::conn::http2::Builder as H2ServerBuilder;

    let auth_key = super::test_auth_key();
    let auth_srv = auth_key.clone();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let base_path = "/owf";
    let old_sid = SessionId::from_bytes([0x41; 16]);
    let new_sid = SessionId::from_bytes([0x42; 16]);
    let default_target = TargetAddr::IpV4(Ipv4Addr::new(1, 1, 1, 1), 53);

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let authority = format!("127.0.0.1:{port}");
        let svc = service_fn(move |req: Request<Incoming>| {
            let auth = auth_srv.clone();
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
                    base_path,
                    now_sec,
                    std::iter::once(&auth),
                )
                .expect("valid cookie");

                let (down_tx, down_rx) = mpsc::channel::<Bytes>(4);
                down_tx
                    .send(build_accept_marker_frame(&auth, &nonce, &[0u8; 4]))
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
                                if let OwfFrame::Open(OwfOpenMode::Resume {
                                    is_udp: true,
                                    session_id,
                                    ..
                                }) = f
                                {
                                    assert_eq!(session_id, old_sid);
                                    let mut out = BytesMut::new();
                                    encode_frame_into(
                                        &OwfFrame::OpenOk(OwfOpenOk {
                                            status: OwfOpenStatus::Ok,
                                            issued_session: Some(new_sid),
                                            resume_hit: Some(outline_wire::owf::OwfResumeHit::Udp),
                                            dgram_ok: false,
                                        }),
                                        &mut out,
                                    );
                                    let _ = down_tx.send(out.freeze()).await;
                                }
                            }
                        }
                    }
                });

                let body_stream = futures_util::stream::unfold(down_rx, |mut rx| async move {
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
            .serve_connection(TokioIo::new(tcp), svc)
            .await;
    }));

    let store = UdpResumeStore::private();
    store.owf().store_owf_udp(
        "uplink:test#owf-udp",
        crate::OwfUdpResumeEntry { session_id: old_sid, default_target },
    );
    let recorded = Arc::new(parking_lot::Mutex::new(None));
    let recorded_cb = Arc::clone(&recorded);
    let url = Url::parse(&format!("http://127.0.0.1:{port}{base_path}")).unwrap();
    let connected = connect_owf_udp(OwfUdpDialOptions {
        cache: &DnsCache::default(),
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&OwfCookieCache::new()),
        resume_capable: true,
        home_affinity: None,
        on_session_id_fn: Some(Arc::new(move |sent_affinity, issued| {
            *recorded_cb.lock() = Some((sent_affinity, issued));
        })),
        uplink_binding: None,
        resume_store: store,
        resume_key: Some("uplink:test#owf-udp".to_owned()),
        device_id: None,
    })
    .await
    .expect("resume connect succeeds");

    assert_eq!(
        *recorded.lock(),
        Some((None, Some(new_sid))),
        "UDP RESUME_HIT dial did not send home_affinity and must pass None as first callback argument"
    );
    connected.transport.close().await.ok();
}

#[tokio::test]
async fn owf_udp_oversized_datagram_drops_single_packet_without_killing_shared_session() {
    let auth_key = crate::owf::tests::test_auth_key();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let base_path = "/owf-udp-oversize";
    let auth_srv = auth_key.clone();

    let _srv = crate::guards::AbortOnDrop::new(tokio::spawn(async move {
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
                    base_path,
                    now_sec,
                    std::iter::once(&auth),
                )
                .expect("valid cookie");
                let (down_tx, down_rx) = mpsc::channel::<Bytes>(16);
                down_tx
                    .send(build_accept_marker_frame(&auth, &nonce, &[0u8; 4]))
                    .await
                    .unwrap();

                let mut body = req.into_body();
                tokio::spawn(async move {
                    let mut dec = OwfStreamDecoder::new();
                    let mut buf = BytesMut::new();
                    let mut default_target: Option<TargetAddr> = None;
                    while let Some(Ok(frame)) = body.frame().await {
                        if let Ok(data) = frame.into_data() {
                            buf.extend_from_slice(&data);
                            while let Ok(Some(f)) = dec.decode(&mut buf) {
                                match f {
                                    OwfFrame::Open(OwfOpenMode::Fresh {
                                        is_udp: true,
                                        target,
                                        ..
                                    }) => {
                                        default_target = Some(target);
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
                                    OwfFrame::Udp { target, payload } => {
                                        let echo_target = target.or_else(|| default_target.clone());
                                        let mut out = BytesMut::new();
                                        encode_frame_into(
                                            &OwfFrame::Udp { target: echo_target, payload },
                                            &mut out,
                                        );
                                        let _ = down_tx.send(out.freeze()).await;
                                    },
                                    _ => {},
                                }
                            }
                        }
                    }
                });

                let body_stream = futures_util::stream::unfold(down_rx, |mut rx| async move {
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
            .serve_connection(TokioIo::new(tcp), svc)
            .await;
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{port}{base_path}")).unwrap();
    let target = TargetAddr::IpV4(Ipv4Addr::new(8, 8, 8, 8), 53);

    // Case A: normal packet, then oversized packet, then normal packet on the same session.
    let connected = connect_owf_udp(OwfUdpDialOptions {
        cache: &DnsCache::default(),
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: Some(&OwfCookieCache::new()),
        resume_capable: false,
        home_affinity: None,
        on_session_id_fn: None,
        uplink_binding: None,
        resume_store: crate::UdpResumeStore::private(),
        resume_key: None,
        device_id: None,
    })
    .await
    .expect("connect_owf_udp");

    connected
        .transport
        .send_packet(&socks5_udp_pack(&target, b"ping1"))
        .await
        .expect("ping1 send");
    let pkt1 = connected.transport.read_packet().await.expect("ping1 echo");
    assert_eq!(socks5_udp_unpack(&pkt1).1, b"ping1");

    let big = vec![0xaa; 17_000];
    let err = connected
        .transport
        .send_packet(&socks5_udp_pack(&target, &big))
        .await
        .expect_err("17_000-byte UDP packet must be rejected");
    assert!(
        crate::is_dropped_oversized_udp_error(&err),
        "expected OversizedUdpDatagram, got: {err:#}"
    );

    connected
        .transport
        .send_packet(&socks5_udp_pack(&target, b"ping3"))
        .await
        .expect("ping3 send must succeed on same session");
    let pkt3 = connected.transport.read_packet().await.expect("ping3 echo");
    assert_eq!(socks5_udp_unpack(&pkt3).1, b"ping3");
    connected.transport.close().await.ok();
}

#[tokio::test]
async fn owf_udp_concurrent_dials_do_not_reuse_same_resume_session_id() {
    use outline_wire::SessionId;

    let auth_key = crate::owf::tests::test_auth_key();
    let old_sid = SessionId::from_bytes([0x41; 16]);
    let new_sid = SessionId::from_bytes([0x42; 16]);
    let default_target = TargetAddr::IpV4(Ipv4Addr::new(1, 1, 1, 1), 53);

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let base_path = "/owf-udp-race";
    let auth_srv = auth_key.clone();
    let seen_modes = Arc::new(parking_lot::Mutex::new(Vec::<bool>::new()));
    let seen_modes_srv = Arc::clone(&seen_modes);

    let _srv = crate::guards::AbortOnDrop::new(tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let auth = auth_srv.clone();
            let seen_modes = Arc::clone(&seen_modes_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let auth = auth.clone();
                    let seen_modes = Arc::clone(&seen_modes);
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
                        let (down_tx, down_rx) = mpsc::channel::<Bytes>(8);
                        down_tx
                            .send(build_accept_marker_frame(&auth, &nonce, &[0u8; 4]))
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
                                        if let OwfFrame::Open(mode) = f {
                                            let is_resume =
                                                matches!(mode, OwfOpenMode::Resume { .. });
                                            seen_modes.lock().push(is_resume);
                                            if is_resume {
                                                // Delay OPEN_OK slightly to widen the race window.
                                                tokio::time::sleep(Duration::from_millis(80)).await;
                                                let mut out = BytesMut::new();
                                                encode_frame_into(
                                                    &OwfFrame::OpenOk(OwfOpenOk {
                                                        status: OwfOpenStatus::Ok,
                                                        issued_session: Some(new_sid),
                                                        resume_hit: Some(
                                                            outline_wire::owf::OwfResumeHit::Udp,
                                                        ),
                                                        dgram_ok: false,
                                                    }),
                                                    &mut out,
                                                );
                                                let _ = down_tx.send(out.freeze()).await;
                                            }
                                        }
                                    }
                                }
                            }
                        });

                        let body_stream =
                            futures_util::stream::unfold(down_rx, |mut rx| async move {
                                rx.recv().await.map(|b| {
                                    (Ok::<_, std::convert::Infallible>(Frame::data(b)), rx)
                                })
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
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    }));

    let store = crate::UdpResumeStore::private();
    store.owf().store_owf_udp(
        "uplink:test#owf-udp",
        crate::OwfUdpResumeEntry { session_id: old_sid, default_target },
    );
    let url = Url::parse(&format!("http://127.0.0.1:{port}{base_path}")).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();

    let dial = |store: crate::UdpResumeStore| {
        let url = &url;
        let dns = &dns;
        let cache = &cache;
        let auth_key = &auth_key;
        async move {
            connect_owf_udp(OwfUdpDialOptions {
                cache: dns,
                url,
                mode: TransportMode::XhttpH2,
                source: DialSource::Traffic,
                network: DialNetworkOptions::default(),
                auth_key,
                cookie_name: "sid",
                cookie_cache: Some(cache),
                resume_capable: true,
                home_affinity: None,
                on_session_id_fn: None,
                uplink_binding: None,
                resume_store: store,
                resume_key: Some("uplink:test#owf-udp".to_owned()),
                device_id: None,
            })
            .await
        }
    };

    let (r1, r2) = tokio::join!(dial(store.clone()), dial(store));
    let c1 = r1.expect("dial 1");
    let c2 = r2.expect("dial 2");
    // Send a packet on the Fresh dial so OPEN is flushed.
    let _ = c1
        .transport
        .send_packet(&socks5_udp_pack(&TargetAddr::IpV4(Ipv4Addr::new(1, 1, 1, 1), 53), b"p"))
        .await;
    let _ = c2
        .transport
        .send_packet(&socks5_udp_pack(&TargetAddr::IpV4(Ipv4Addr::new(1, 1, 1, 1), 53), b"p"))
        .await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    let modes = seen_modes.lock().clone();
    let resume_count = modes.iter().filter(|&&r| r).count();
    assert_eq!(
        resume_count, 1,
        "only one concurrent dial may claim the cached resume session_id, got modes={modes:?}"
    );
    c1.transport.close().await.ok();
    c2.transport.close().await.ok();
}

#[tokio::test]
async fn owf_h2_and_udp_queues_enforce_carrier_queue_bytes_budget() {
    use crate::carrier_queue::CARRIER_QUEUE_BYTES;

    let (tx, mut rx) = crate::carrier_queue::channel::<Bytes>();
    // 70 messages of 64 KiB = 4.375 MiB (> CARRIER_QUEUE_BYTES = 4 MiB, < CARRIER_QUEUE_SLOTS = 256).
    let chunk = Bytes::from(vec![0x7au8; 64 * 1024]);
    let mut sent = 0usize;
    for _ in 0..70 {
        match tokio::time::timeout(Duration::from_millis(20), tx.send(chunk.clone(), chunk.len()))
            .await
        {
            Ok(Ok(())) => sent += 1,
            Ok(Err(_)) => panic!("unexpected closed queue"),
            Err(_) => break,
        }
    }
    let queued_bytes = sent * chunk.len();
    assert!(
        queued_bytes <= CARRIER_QUEUE_BYTES,
        "queue exceeded CARRIER_QUEUE_BYTES ({queued_bytes} > {CARRIER_QUEUE_BYTES})"
    );
    assert!(sent < 70, "queue must apply backpressure before 70 x 64 KiB");

    // Draining releases byte permits for further sends.
    let _ = rx.recv().await.unwrap();
    tokio::time::timeout(Duration::from_millis(50), tx.send(chunk.clone(), chunk.len()))
        .await
        .expect("draining one 64 KiB chunk frees permits")
        .unwrap();

    // Also verify OwfUdpTransport downlink uses BudgetedSender (byte-bounded queue).
    let transport = OwfUdpTransport::new(
        Arc::new(DnsCache::default()),
        Url::parse("http://127.0.0.1:1/owf").unwrap(),
        TransportMode::XhttpH2,
        DialNetworkOptions::default(),
        crate::owf::tests::test_auth_key(),
        "sid".to_owned(),
        None,
        DialSource::Traffic,
    );
    let down_tx = transport.test_clone_down_tx().expect("down_tx present");
    let mut udp_sent = 0usize;
    for _ in 0..70 {
        match tokio::time::timeout(
            Duration::from_millis(10),
            down_tx.send(Ok(chunk.clone()), chunk.len()),
        )
        .await
        {
            Ok(Ok(())) => udp_sent += 1,
            _ => break,
        }
    }
    assert!(
        udp_sent < 70 && udp_sent * chunk.len() <= CARRIER_QUEUE_BYTES,
        "OwfUdpTransport down_tx must enforce CARRIER_QUEUE_BYTES, sent={udp_sent}"
    );
}

#[tokio::test]
async fn owf_udp_lazy_second_packet_error_closes_downlink_rx() {
    use outline_wire::owf::{OwfFrame, OwfOpenOk, OwfOpenStatus, OwfStreamDecoder};

    let auth_key = crate::owf::tests::test_auth_key();
    let base_path = "/owf";
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (conn_handle_tx, conn_handle_rx) = tokio::sync::oneshot::channel::<()>();
    let conn_handle_tx = Arc::new(std::sync::Mutex::new(Some(conn_handle_tx)));
    let srv_auth = auth_key.clone();
    let srv = AbortOnDrop::new(tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            let svc =
                hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let auth = srv_auth.clone();
                    let conn_handle_tx = Arc::clone(&conn_handle_tx);
                    async move {
                        let authority = format!("127.0.0.1:{}", addr.port());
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
                        .expect("valid cookie");
                        let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                        let (down_tx, down_rx) = mpsc::channel::<Bytes>(8);
                        down_tx.send(marker).await.unwrap();
                        let mut body = req.into_body();
                        tokio::spawn(async move {
                            let mut dec = OwfStreamDecoder::new();
                            let mut buf = BytesMut::new();
                            while let Some(Ok(frame)) = body.frame().await {
                                if let Ok(data) = frame.into_data() {
                                    buf.extend_from_slice(&data);
                                    if let Ok(Some(OwfFrame::Open(_))) = dec.decode(&mut buf) {
                                        let mut ok = BytesMut::new();
                                        encode_frame_into(
                                            &OwfFrame::OpenOk(OwfOpenOk {
                                                status: OwfOpenStatus::Ok,
                                                dgram_ok: false,
                                                issued_session: None,
                                                resume_hit: None,
                                            }),
                                            &mut ok,
                                        );
                                        let _ = down_tx.send(ok.freeze()).await;
                                        if let Some(tx) = conn_handle_tx.lock().unwrap().take() {
                                            let _ = tx.send(());
                                        }
                                        break;
                                    }
                                }
                            }
                            // Drop down_tx shortly after OPEN_OK so H2 stream ends.
                            tokio::time::sleep(Duration::from_millis(40)).await;
                        });
                        let s = futures_util::stream::unfold(down_rx, |mut rx| async move {
                            rx.recv()
                                .await
                                .map(|b| (Ok::<_, std::convert::Infallible>(Frame::data(b)), rx))
                        });
                        Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .status(http::StatusCode::OK)
                                .body(BodyExt::boxed(StreamBody::new(s)))
                                .unwrap(),
                        )
                    }
                });
            let _ = H2ServerBuilder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tcp), svc)
                .await;
        }
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{}{}", addr.port(), base_path)).unwrap();
    let transport = OwfUdpTransport::new(
        Arc::new(DnsCache::default()),
        url,
        TransportMode::XhttpH2,
        DialNetworkOptions::default(),
        auth_key,
        "sid".to_owned(),
        None,
        DialSource::Traffic,
    );

    let pkt1 = socks5_udp_pack(&TargetAddr::IpV4(Ipv4Addr::new(1, 1, 1, 1), 53), b"hello");
    transport.send_packet(&pkt1).await.expect("first packet must succeed");
    let _ = conn_handle_rx.await;

    // Shut down the mock server and wait for the H2 carrier to drop, then force a second send error
    // without calling transport.close() (simulates lazy second-packet send failure).
    drop(srv);
    tokio::time::sleep(Duration::from_millis(80)).await;
    let pkt2 = socks5_udp_pack(&TargetAddr::IpV4(Ipv4Addr::new(1, 1, 1, 1), 53), b"second");
    let _ = transport.send_packet(&pkt2).await;

    // Even if reader hasn't drained or if second packet errored on writer, read_packet must not hang.
    let read_res = tokio::time::timeout(Duration::from_millis(500), transport.read_packet())
        .await
        .expect("read_packet must unblock promptly after lazy second-packet error");
    assert!(read_res.is_err(), "expected error after carrier drop, got {read_res:?}");
}

#[tokio::test]
async fn owf_udp_transient_resume_dial_error_preserves_resume_entry() {
    let auth_key = crate::owf::tests::test_auth_key();
    let closed_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let closed_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);

    let url = Url::parse(&format!("http://127.0.0.1:{closed_port}/owf")).unwrap();
    let store = crate::UdpResumeStore::private();
    let key = "uplink:transient#owf-udp";
    let entry = crate::OwfUdpResumeEntry {
        session_id: crate::SessionId::from_bytes([0x44; 16]),
        default_target: TargetAddr::IpV4(Ipv4Addr::new(1, 1, 1, 1), 53),
    };
    store.owf().store_owf_udp(key, entry.clone());

    let dns = DnsCache::default();
    let res = connect_owf_udp(OwfUdpDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: None,
        resume_capable: true,
        home_affinity: None,
        on_session_id_fn: None,
        uplink_binding: None,
        resume_store: store.clone(),
        resume_key: Some(key.to_owned()),
        device_id: None,
    })
    .await;
    assert!(res.is_err(), "dial to closed port must fail");
    assert_eq!(
        store.owf().load_owf_udp(key),
        Some(entry),
        "transient dial error before OPEN_OK must restore OwfUdpResumeEntry"
    );
}

#[tokio::test]
async fn owf_udp_post_fin_error_during_h3_dgram_select_does_not_abort_inside_select() {
    use futures_util::StreamExt;
    use outline_wire::owf::{OwfFrame, OwfOpenOk, OwfOpenStatus};

    let auth_key = crate::owf::tests::test_auth_key();
    let (down_tx, down_rx) = mpsc::channel::<Bytes>(8);
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (abort_seen_tx, abort_seen_rx) = tokio::sync::oneshot::channel::<()>();
    let abort_seen_tx = Arc::new(std::sync::Mutex::new(Some(abort_seen_tx)));
    let down_rx = Arc::new(tokio::sync::Mutex::new(Some(down_rx)));
    let _srv = outline_net::task::AbortOnDrop::new(tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            let down_rx = Arc::clone(&down_rx);
            let abort_seen_tx = Arc::clone(&abort_seen_tx);
            let auth_key = auth_key.clone();
            let svc =
                hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let down_rx = Arc::clone(&down_rx);
                    let abort_seen_tx = Arc::clone(&abort_seen_tx);
                    let auth_key = auth_key.clone();
                    async move {
                        let authority = format!("127.0.0.1:{}", addr.port());
                        let now_sec = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_secs();
                        let (_uid, nonce) = verify_cookie_headers(
                            req.headers(),
                            "sid",
                            &authority,
                            "/owf",
                            now_sec,
                            std::iter::once(&auth_key),
                        )
                        .expect("valid cookie");
                        let marker = build_accept_marker_frame(&auth_key, &nonce, &[0u8; 4]);
                        let mut body = req.into_body();
                        tokio::spawn(async move {
                            use http_body_util::BodyExt;
                            let mut dec = outline_wire::owf::OwfStreamDecoder::new_for_request();
                            let mut buf = BytesMut::new();
                            while let Some(Ok(frame)) = body.frame().await {
                                if let Ok(data) = frame.into_data() {
                                    buf.extend_from_slice(&data);
                                    while let Ok(Some(f)) = dec.decode(&mut buf) {
                                        if matches!(f, OwfFrame::Reset(_))
                                            && let Some(tx) = abort_seen_tx.lock().unwrap().take()
                                        {
                                            let _ = tx.send(());
                                        }
                                    }
                                }
                            }
                        });
                        let rx = down_rx.lock().await.take().unwrap();
                        let s = futures_util::stream::once(std::future::ready(Ok::<
                            _,
                            std::convert::Infallible,
                        >(
                            Frame::data(marker),
                        )))
                        .chain(futures_util::stream::unfold(
                            rx,
                            |mut rx| async move {
                                rx.recv().await.map(|b| {
                                    (Ok::<_, std::convert::Infallible>(Frame::data(b)), rx)
                                })
                            },
                        ));
                        Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .status(http::StatusCode::OK)
                                .body(http_body_util::BodyExt::boxed(
                                    http_body_util::StreamBody::new(s),
                                ))
                                .unwrap(),
                        )
                    }
                });
            let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                .serve_connection(hyper_util::rt::TokioIo::new(tcp), svc)
                .await;
        }
    }));
    let _ = &abort_seen_rx;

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
    // Send Fin followed immediately by an illegal Data frame after FIN.
    encode_frame_into(&OwfFrame::Fin, &mut open_ok);
    encode_frame_into(&OwfFrame::Data(Bytes::from_static(b"illegal")), &mut open_ok);
    down_tx.send(open_ok.freeze()).await.unwrap();

    let dns = DnsCache::default();
    let url = Url::parse(&format!("http://127.0.0.1:{}/owf", addr.port())).unwrap();
    let mut conn = super::super::tcp::connect_owf_tcp(crate::owf::OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, 53),
        auth_key: &crate::owf::tests::test_auth_key(),
        cookie_name: "sid",
        cookie_cache: None,
        resume_capable: false,
        home_affinity: None,
        resume: None,
        on_session_id: None,
        device_id: None,
    })
    .await
    .unwrap();
    conn.writer.send_chunk(b"x").await.unwrap();
    conn.reader.await_udp_open_ok().await.unwrap();

    let err = conn.reader.read_next_udp_frame_no_abort().await.unwrap_err();
    // Before finish_udp_read_error is called, no Reset may be sent on the wire!
    assert!(
        tokio::time::timeout(Duration::from_millis(50), abort_seen_rx)
            .await
            .is_err(),
        "read_next_udp_frame_no_abort must NOT send Reset inside cancellable select! branch"
    );
    let _ = conn.reader.finish_udp_read_error(err).await;
}

#[tokio::test]
async fn owf_udp_close_during_lazy_dial_does_not_leak_session() {
    let auth_key = crate::owf::tests::test_auth_key();
    let base_path = "/owf";
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();

    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let entered_tx = Arc::new(std::sync::Mutex::new(Some(entered_tx)));
    let release_rx = Arc::new(tokio::sync::Mutex::new(Some(release_rx)));
    let srv_auth = auth_key.clone();

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            let svc =
                hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let auth = srv_auth.clone();
                    let entered_tx = Arc::clone(&entered_tx);
                    let release_rx = Arc::clone(&release_rx);
                    async move {
                        let authority = format!("127.0.0.1:{}", addr.port());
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
                        .expect("valid cookie");

                        if let Some(tx) = entered_tx.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                        if let Some(rx) = release_rx.lock().await.take() {
                            let _ = rx.await;
                        }

                        let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                        let (down_tx, down_rx) = mpsc::channel::<Bytes>(8);
                        let _ = down_tx.send(marker).await;
                        tokio::spawn(async move {
                            let _keep_tx = down_tx;
                            tokio::time::sleep(Duration::from_secs(5)).await;
                        });
                        let s = futures_util::stream::unfold(down_rx, |mut rx| async move {
                            rx.recv()
                                .await
                                .map(|b| (Ok::<_, std::convert::Infallible>(Frame::data(b)), rx))
                        });
                        Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .status(http::StatusCode::OK)
                                .body(BodyExt::boxed(StreamBody::new(s)))
                                .unwrap(),
                        )
                    }
                });
            let _ = H2ServerBuilder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tcp), svc)
                .await;
        }
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{}{}", addr.port(), base_path)).unwrap();
    let transport = Arc::new(OwfUdpTransport::new(
        Arc::new(DnsCache::default()),
        url,
        TransportMode::XhttpH2,
        DialNetworkOptions::default(),
        auth_key,
        "sid".to_owned(),
        None,
        DialSource::Traffic,
    ));

    let pkt = socks5_udp_pack(&TargetAddr::IpV4(Ipv4Addr::new(1, 1, 1, 1), 53), b"hello");
    let send_transport = Arc::clone(&transport);
    let send_task = tokio::spawn(async move { send_transport.send_packet(&pkt).await });

    entered_rx.await.expect("server received lazy dial request");
    transport.close().await.expect("close while dial_lazy in flight");
    let _ = release_tx.send(());

    let send_err = tokio::time::timeout(Duration::from_secs(2), send_task)
        .await
        .expect("send_packet finished")
        .expect("join")
        .expect_err("send_packet raced with close must fail");
    assert!(
        send_err
            .chain()
            .any(|e| e.downcast_ref::<crate::CarrierClosed>().is_some()),
        "expected CarrierClosed in error chain, got: {send_err:#}"
    );
    assert!(
        !transport.test_has_active_session(),
        "session must not remain populated after close raced with lazy dial"
    );
}

#[tokio::test]
async fn owf_udp_terminal_send_drops_down_tx_for_reader_eof() {
    use outline_wire::owf::{OwfFrame, OwfOpenOk, OwfOpenStatus, OwfStreamDecoder};

    let auth_key = crate::owf::tests::test_auth_key();
    let base_path = "/owf";
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (open_ok_tx, open_ok_rx) = tokio::sync::oneshot::channel::<()>();
    let open_ok_tx = Arc::new(std::sync::Mutex::new(Some(open_ok_tx)));
    let srv_auth = auth_key.clone();
    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            let svc =
                hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let auth = srv_auth.clone();
                    let open_ok_tx = Arc::clone(&open_ok_tx);
                    async move {
                        let authority = format!("127.0.0.1:{}", addr.port());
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
                        .expect("valid cookie");
                        let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]);
                        let (down_tx, down_rx) = mpsc::channel::<Bytes>(8);
                        down_tx.send(marker).await.unwrap();
                        let mut body = req.into_body();
                        tokio::spawn(async move {
                            let mut dec = OwfStreamDecoder::new();
                            let mut buf = BytesMut::new();
                            while let Some(Ok(frame)) = body.frame().await {
                                if let Ok(data) = frame.into_data() {
                                    buf.extend_from_slice(&data);
                                    if let Ok(Some(OwfFrame::Open(_))) = dec.decode(&mut buf) {
                                        let mut ok = BytesMut::new();
                                        encode_frame_into(
                                            &OwfFrame::OpenOk(OwfOpenOk {
                                                status: OwfOpenStatus::Ok,
                                                dgram_ok: false,
                                                issued_session: None,
                                                resume_hit: None,
                                            }),
                                            &mut ok,
                                        );
                                        let _ = down_tx.send(ok.freeze()).await;
                                        if let Some(tx) = open_ok_tx.lock().unwrap().take() {
                                            let _ = tx.send(());
                                        }
                                        break;
                                    }
                                }
                            }
                            tokio::time::sleep(Duration::from_secs(5)).await;
                        });
                        let s = futures_util::stream::unfold(down_rx, |mut rx| async move {
                            rx.recv()
                                .await
                                .map(|b| (Ok::<_, std::convert::Infallible>(Frame::data(b)), rx))
                        });
                        Ok::<_, std::convert::Infallible>(
                            hyper::Response::builder()
                                .status(http::StatusCode::OK)
                                .body(BodyExt::boxed(StreamBody::new(s)))
                                .unwrap(),
                        )
                    }
                });
            let _ = H2ServerBuilder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tcp), svc)
                .await;
        }
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{}{}", addr.port(), base_path)).unwrap();
    let transport = OwfUdpTransport::new(
        Arc::new(DnsCache::default()),
        url,
        TransportMode::XhttpH2,
        DialNetworkOptions::default(),
        auth_key,
        "sid".to_owned(),
        None,
        DialSource::Traffic,
    );

    let pkt1 = socks5_udp_pack(&TargetAddr::IpV4(Ipv4Addr::new(1, 1, 1, 1), 53), b"hello");
    transport.send_packet(&pkt1).await.expect("first packet succeeds");
    open_ok_rx.await.expect("OPEN_OK sent");

    transport.test_set_terminal_and_stop_reader().await;

    let pkt2 = socks5_udp_pack(&TargetAddr::IpV4(Ipv4Addr::new(1, 1, 1, 1), 53), b"second");
    let err = transport
        .send_packet(&pkt2)
        .await
        .expect_err("send_packet after terminal state must fail");
    let _ = err;

    assert!(
        transport.test_clone_down_tx().is_none(),
        "terminal send must drop down_tx so downlink reader observes EOF"
    );
    let read_res = tokio::time::timeout(Duration::from_millis(200), transport.read_packet())
        .await
        .expect("read_packet must return EOF immediately without hanging");
    let read_err = read_res.expect_err("read_packet must return EOF error");
    assert!(
        read_err
            .chain()
            .any(|e| e.downcast_ref::<crate::CarrierClosed>().is_some()),
        "expected CarrierClosed EOF in error chain, got: {read_err:#}"
    );
}

#[tokio::test]
async fn owf_udp_lazy_dial_drops_down_tx_so_reader_exit_unblocks_read_packet() {
    let auth_key = super::test_auth_key();
    let base_path = "/owf";
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let key_srv = auth_key.clone();
    let (open_ok_tx, open_ok_rx) = tokio::sync::oneshot::channel::<()>();
    let open_ok_tx = Arc::new(parking_lot::Mutex::new(Some(open_ok_tx)));

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            let open_ok_tx = Arc::clone(&open_ok_tx);
            let svc = service_fn(move |req: Request<Incoming>| {
                let key_req = key_srv.clone();
                let open_ok_tx = Arc::clone(&open_ok_tx);
                async move {
                    let now_sec = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs();
                    let (_uid, nonce) = verify_cookie_headers(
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
                        if let Some(Ok(_)) = body.frame().await {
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
                            let _ = tx.send(Ok(Frame::data(out.freeze()))).await;
                            if let Some(done) = open_ok_tx.lock().take() {
                                let _ = done.send(());
                            }
                        }
                        while let Some(Ok(_)) = body.frame().await {}
                    });
                    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
                        rx.recv().await.map(|item| (item, rx))
                    });
                    Ok::<_, std::convert::Infallible>(Response::new(StreamBody::new(stream)))
                }
            });
            let _ = H2ServerBuilder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tcp), svc)
                .await;
        }
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{}{}", addr.port(), base_path)).unwrap();
    let transport = OwfUdpTransport::new(
        Arc::new(DnsCache::default()),
        url,
        TransportMode::XhttpH2,
        DialNetworkOptions::default(),
        auth_key,
        "sid".to_owned(),
        None,
        DialSource::Traffic,
    );

    let pkt1 = socks5_udp_pack(&TargetAddr::IpV4(Ipv4Addr::new(1, 1, 1, 1), 53), b"hello");
    transport.send_packet(&pkt1).await.expect("first packet succeeds");
    open_ok_rx.await.expect("OPEN_OK sent");

    // Stop the reader task WITHOUT calling send_packet() again:
    // dial_lazy must already have cleared self.down_tx.
    transport.test_set_terminal_and_stop_reader().await;
    assert!(
        transport.test_clone_down_tx().is_none(),
        "dial_lazy must clear self.down_tx after spawning reader_task"
    );
    let read_res = tokio::time::timeout(Duration::from_millis(200), transport.read_packet())
        .await
        .expect("read_packet must not hang when reader_task exits");
    assert!(read_res.is_err(), "expected EOF error");
}

#[tokio::test]
async fn owf_udp_resume_protocol_rejection_does_not_restore_resume_entry() {
    use outline_wire::owf::{OwfFrame, OwfOpenOk, OwfOpenStatus};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let auth_key = crate::owf::tests::test_auth_key();
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let auth_srv = auth_key.clone();
    let req_idx = Arc::new(AtomicUsize::new(0));
    let req_idx_srv = Arc::clone(&req_idx);

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let auth_srv = auth_srv.clone();
            let req_idx_srv = Arc::clone(&req_idx_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let auth = auth_srv.clone();
                    let req_idx = Arc::clone(&req_idx_srv);
                    async move {
                        let idx = req_idx.fetch_add(1, Ordering::SeqCst);
                        let now_sec = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_secs();
                        let (_user, nonce) = verify_cookie_headers(
                            req.headers(),
                            "sid",
                            &format!("127.0.0.1:{port}"),
                            "/owf-rej",
                            now_sec,
                            std::iter::once(&auth),
                        )
                        .expect("valid cookie");
                        let (tx, rx) = mpsc::channel::<Bytes>(4);
                        let mut frame = BytesMut::from(
                            super::build_accept_marker_frame(&auth, &nonce, &[0u8; 4]).as_ref(),
                        );
                        let open_ok = match idx {
                            // Request 0: protocol rejection (TargetDeniedOrUnreachable)
                            0 => OwfOpenOk {
                                status: OwfOpenStatus::TargetDeniedOrUnreachable,
                                issued_session: None,
                                resume_hit: None,
                                dgram_ok: false,
                            },
                            // Request 1 (Resume attempt) & 2 (Fresh fallback): Ok without resume_hit
                            _ => OwfOpenOk {
                                status: OwfOpenStatus::Ok,
                                issued_session: Some(crate::SessionId::from_bytes([0x55; 16])),
                                resume_hit: None,
                                dgram_ok: false,
                            },
                        };
                        super::encode_frame_into(&OwfFrame::OpenOk(open_ok), &mut frame);
                        tx.send(frame.freeze()).await.unwrap();
                        let _body = req.into_body();
                        tokio::spawn(async move {
                            let _keep = _body;
                            tokio::time::sleep(Duration::from_secs(5)).await;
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
                    .serve_connection(TokioIo::new(tcp), svc)
                    .await;
            });
        }
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{port}/owf-rej")).unwrap();
    let store = crate::UdpResumeStore::private();
    let key = "uplink:proto-rej#owf-udp";
    let old_entry = crate::OwfUdpResumeEntry {
        session_id: crate::SessionId::from_bytes([0x44; 16]),
        default_target: TargetAddr::IpV4(Ipv4Addr::new(1, 1, 1, 1), 53),
    };
    store.owf().store_owf_udp(key, old_entry.clone());

    let dns = DnsCache::default();
    let res = connect_owf_udp(OwfUdpDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: None,
        resume_capable: true,
        home_affinity: None,
        on_session_id_fn: None,
        uplink_binding: None,
        resume_store: store.clone(),
        resume_key: Some(key.to_owned()),
        device_id: None,
    })
    .await;
    assert!(res.is_err(), "AccessDenied must fail");
    assert_eq!(
        store.owf().load_owf_udp(key),
        None,
        "protocol rejection (AccessDenied) must not restore OwfUdpResumeEntry"
    );

    // Case 2: OPEN_OK(Ok, resume_hit: None) must drop stale entry and fall back to Fresh.
    store.owf().store_owf_udp(key, old_entry);
    let fresh_res = connect_owf_udp(OwfUdpDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: None,
        resume_capable: true,
        home_affinity: None,
        on_session_id_fn: None,
        uplink_binding: None,
        resume_store: store.clone(),
        resume_key: Some(key.to_owned()),
        device_id: None,
    })
    .await;
    assert!(
        fresh_res.is_ok(),
        "OPEN_OK(Ok, resume_hit: None) must fall back to Fresh instead of failing: {:?}",
        fresh_res.err()
    );
    assert_eq!(store.owf().load_owf_udp(key), None);
}

#[cfg(all(feature = "h3", feature = "metrics"))]
#[tokio::test]
async fn owf_udp_resumed_h3_dgram_declined_records_metric() {
    use outline_wire::owf::{OwfFrame, OwfOpenOk, OwfOpenStatus, OwfResumeHit};

    fn declined_count() -> u64 {
        let text = outline_metrics::render_prometheus(&[]).unwrap_or_default();
        text.lines()
            .find(|l| {
                l.starts_with("outline_ws_udp_h3_datagram_sessions_total{")
                    && l.contains("transport=\"owf_h3\"")
                    && l.contains("state=\"declined\"")
            })
            .and_then(|l| l.split_whitespace().last())
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
    }

    let before = declined_count();
    let auth_key = super::test_auth_key();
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

    let auth_srv = auth_key.clone();
    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let Some(incoming) = endpoint.accept().await else { return };
        let conn = incoming.await.expect("quic accept");
        let mut h3_builder = h3::server::builder();
        h3_builder.enable_datagram(true);
        let mut h3_conn = h3_builder
            .build(h3_quinn::Connection::new(conn.clone()))
            .await
            .expect("h3 accept");
        if let Ok(Some(resolver)) = h3_conn.accept().await
            && let Ok((req, mut stream)) = resolver.resolve_request().await
        {
            let now_sec = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let (_user, nonce) = verify_cookie_headers(
                req.headers(),
                "sid",
                &format!("localhost:{port}"),
                "/owf-res-declined",
                now_sec,
                std::iter::once(&auth_srv),
            )
            .expect("valid cookie");
            let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
            stream.send_response(resp).await.unwrap();
            let mut buf = BytesMut::from(
                super::build_accept_marker_frame(&auth_srv, &nonce, &[0u8; 4]).as_ref(),
            );
            super::encode_frame_into(
                &OwfFrame::OpenOk(OwfOpenOk {
                    status: OwfOpenStatus::Ok,
                    issued_session: Some(crate::SessionId::from_bytes([0x66; 16])),
                    resume_hit: Some(OwfResumeHit::Udp),
                    dgram_ok: false,
                }),
                &mut buf,
            );
            stream.send_data(buf.freeze()).await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }));

    let url = Url::parse(&format!("https://localhost:{port}/owf-res-declined")).unwrap();
    let store = crate::UdpResumeStore::private();
    let key = "uplink:res-declined#owf-udp";
    store.owf().store_owf_udp(
        key,
        crate::OwfUdpResumeEntry {
            session_id: crate::SessionId::from_bytes([0x77; 16]),
            default_target: TargetAddr::IpV4(Ipv4Addr::new(1, 1, 1, 1), 53),
        },
    );

    let dns = DnsCache::default();
    let _transport = connect_owf_udp(OwfUdpDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH3,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: None,
        resume_capable: true,
        home_affinity: None,
        on_session_id_fn: None,
        uplink_binding: None,
        resume_store: store,
        resume_key: Some(key.to_owned()),
        device_id: None,
    })
    .await
    .expect("resumed H3 dial with dgram_ok=false must succeed");

    assert_eq!(
        declined_count(),
        before + 1,
        "resumed H3 session with dgram_ok=false must record declined metric"
    );
}

#[tokio::test]
async fn owf_udp_close_clears_matching_resume_entry() {
    let secret = outline_wire::owf::OwfSecret::from_bytes([0x4c; 32]);
    let auth_key = outline_wire::owf::OwfAuthKey::derive(&secret);
    let auth_srv = auth_key.clone();
    let base_path = "/owf-udp-close-forget";
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let sid = crate::SessionId::from_bytes([0x99; 16]);

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let io = hyper_util::rt::TokioIo::new(stream);
        let svc = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
            let auth = auth_srv.clone();
            async move {
                let now_sec = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let (_user, nonce) = outline_wire::owf::verify_cookie_headers(
                    req.headers(),
                    "sid",
                    &format!("127.0.0.1:{port}"),
                    base_path,
                    now_sec,
                    std::iter::once(&auth),
                )
                .expect("valid cookie");
                let (tx, rx) = mpsc::channel::<Result<Bytes, std::convert::Infallible>>(4);
                let mut head = BytesMut::from(
                    super::build_accept_marker_frame(&auth, &nonce, &[0u8; 4]).as_ref(),
                );
                super::encode_frame_into(
                    &OwfFrame::OpenOk(OwfOpenOk {
                        status: OwfOpenStatus::Ok,
                        issued_session: Some(sid),
                        resume_hit: None,
                        dgram_ok: false,
                    }),
                    &mut head,
                );
                tx.send(Ok(head.freeze())).await.unwrap();
                let mut req_body = req.into_body();
                tokio::spawn(async move {
                    use http_body_util::BodyExt;
                    while req_body.frame().await.is_some() {}
                });
                let stream = futures_util::stream::unfold(rx, |mut rx| async move {
                    rx.recv().await.map(|r| (r.map(hyper::body::Frame::data), rx))
                });
                Ok::<_, std::convert::Infallible>(hyper::Response::new(
                    http_body_util::StreamBody::new(Box::pin(stream)),
                ))
            }
        });
        let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
            .serve_connection(io, svc)
            .await;
    }));

    let store = crate::UdpResumeStore::private();
    let key = "udp-close-forget-key";
    let dns = DnsCache::default();
    let url = Url::parse(&format!("http://127.0.0.1:{port}{base_path}")).unwrap();
    let connected = connect_owf_udp(OwfUdpDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: DialNetworkOptions::default(),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: None,
        resume_capable: true,
        home_affinity: None,
        on_session_id_fn: None,
        uplink_binding: None,
        resume_store: store.clone(),
        resume_key: Some(key.to_owned()),
        device_id: None,
    })
    .await
    .expect("connect_owf_udp");

    connected
        .transport
        .send_packet(b"\x01\x01\x01\x01\x01\x00\x35hi")
        .await
        .unwrap();
    let mut stored = None;
    for _ in 0..100 {
        if let Some(entry) = store.owf().take_owf_udp(key) {
            stored = Some(entry);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert!(stored.is_some(), "OPEN_OK must store session_id");
    store.owf().store_owf_udp(
        key,
        crate::OwfUdpResumeEntry {
            session_id: sid,
            default_target: TargetAddr::IpV4(Ipv4Addr::new(1, 1, 1, 1), 53),
        },
    );

    connected.transport.close().await.unwrap();

    assert!(
        store.owf().take_owf_udp(key).is_none(),
        "clean close() must forget matching OWF UDP resume entry"
    );
}

#[tokio::test]
async fn owf_udp_close_waits_for_server_fin_instead_of_aborting_reader() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let secret = outline_wire::owf::OwfSecret::from_bytes([0x5a; 32]);
    let auth_key = outline_wire::owf::OwfAuthKey::derive(&secret);
    let auth_srv = auth_key.clone();
    let base_path = "/owf-udp-clean-fin";
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server_fin_delivered = Arc::new(AtomicBool::new(false));
    let server_fin_srv = Arc::clone(&server_fin_delivered);

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let io = hyper_util::rt::TokioIo::new(stream);
        let svc = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
            let auth = auth_srv.clone();
            let fin_flag = Arc::clone(&server_fin_srv);
            async move {
                let now_sec = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let (_user, nonce) = outline_wire::owf::verify_cookie_headers(
                    req.headers(),
                    "sid",
                    &format!("127.0.0.1:{port}"),
                    base_path,
                    now_sec,
                    std::iter::once(&auth),
                )
                .expect("valid cookie");
                let (tx, rx) = mpsc::channel::<Result<Bytes, std::convert::Infallible>>(4);
                let mut head = BytesMut::from(
                    super::build_accept_marker_frame(&auth, &nonce, &[0u8; 4]).as_ref(),
                );
                super::encode_frame_into(
                    &OwfFrame::OpenOk(OwfOpenOk {
                        status: OwfOpenStatus::Ok,
                        issued_session: None,
                        resume_hit: None,
                        dgram_ok: false,
                    }),
                    &mut head,
                );
                tx.send(Ok(head.freeze())).await.unwrap();
                let mut req_body = req.into_body();
                tokio::spawn(async move {
                    use http_body_util::BodyExt;
                    while req_body.frame().await.is_some() {}
                    // Simulate 1 RTT before replying with OwfFrame::Fin.
                    tokio::time::sleep(std::time::Duration::from_millis(35)).await;
                    let mut fin = BytesMut::new();
                    super::encode_frame_into(&OwfFrame::Fin, &mut fin);
                    if tx.send(Ok(fin.freeze())).await.is_ok() {
                        fin_flag.store(true, Ordering::Release);
                    }
                });
                let stream = futures_util::stream::unfold(rx, |mut rx| async move {
                    rx.recv().await.map(|r| (r.map(hyper::body::Frame::data), rx))
                });
                Ok::<_, std::convert::Infallible>(hyper::Response::new(
                    http_body_util::StreamBody::new(Box::pin(stream)),
                ))
            }
        });
        let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
            .serve_connection(io, svc)
            .await;
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{port}{base_path}")).unwrap();
    let cache = DnsCache::default();
    let connected = connect_owf_udp(OwfUdpDialOptions {
        cache: &cache,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Probe,
        network: DialNetworkOptions::default(),
        auth_key: &auth_key,
        cookie_name: "sid",
        cookie_cache: None,
        resume_capable: false,
        home_affinity: None,
        on_session_id_fn: None,
        uplink_binding: None,
        resume_store: crate::UdpResumeStore::private(),
        resume_key: None,
        device_id: None,
    })
    .await
    .expect("connect_owf_udp");

    connected
        .transport
        .send_packet(b"\x01\x01\x01\x01\x01\x00\x35hi")
        .await
        .unwrap();

    connected.transport.close().await.unwrap();

    assert!(
        server_fin_delivered.load(Ordering::Acquire),
        "close() must wait briefly for the server's OwfFrame::Fin instead of aborting reader_task immediately"
    );
}

#[cfg(feature = "metrics")]
const CLOSE_WITHOUT_FIN_UPLINK: &str = "owf-udp-close-without-fin-metric-test";

#[cfg(feature = "metrics")]
#[tokio::test]
async fn owf_udp_close_aborting_reader_without_server_fin_is_not_recorded_as_dropped() {
    let secret = outline_wire::owf::OwfSecret::from_bytes([0x5b; 32]);
    let auth_key = outline_wire::owf::OwfAuthKey::derive(&secret);
    let auth_srv = auth_key.clone();
    let base_path = "/owf-udp-close-silent";
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let _srv = AbortOnDrop::new(tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let io = hyper_util::rt::TokioIo::new(stream);
        let svc = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
            let auth = auth_srv.clone();
            async move {
                let now_sec = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let (_user, nonce) = outline_wire::owf::verify_cookie_headers(
                    req.headers(),
                    "sid",
                    &format!("127.0.0.1:{port}"),
                    base_path,
                    now_sec,
                    std::iter::once(&auth),
                )
                .expect("valid cookie");
                let (tx, rx) = mpsc::channel::<Result<Bytes, std::convert::Infallible>>(4);
                let mut head = BytesMut::from(
                    super::build_accept_marker_frame(&auth, &nonce, &[0u8; 4]).as_ref(),
                );
                super::encode_frame_into(
                    &OwfFrame::OpenOk(OwfOpenOk {
                        status: OwfOpenStatus::Ok,
                        issued_session: None,
                        resume_hit: None,
                        dgram_ok: false,
                    }),
                    &mut head,
                );
                tx.send(Ok(head.freeze())).await.unwrap();
                let mut req_body = req.into_body();
                tokio::spawn(async move {
                    use http_body_util::BodyExt;
                    while req_body.frame().await.is_some() {}
                    // Keep the response body open and deliberately never send
                    // a reciprocal server FIN.
                    let _tx = tx;
                    std::future::pending::<()>().await;
                });
                let stream = futures_util::stream::unfold(rx, |mut rx| async move {
                    rx.recv().await.map(|r| (r.map(hyper::body::Frame::data), rx))
                });
                Ok::<_, std::convert::Infallible>(hyper::Response::new(
                    http_body_util::StreamBody::new(Box::pin(stream)),
                ))
            }
        });
        let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
            .serve_connection(io, svc)
            .await;
    }));

    let url = Url::parse(&format!("http://127.0.0.1:{port}{base_path}")).unwrap();
    let cache = DnsCache::default();
    let connected = crate::with_dial_uplink_scope(
        CLOSE_WITHOUT_FIN_UPLINK,
        connect_owf_udp(OwfUdpDialOptions {
            cache: &cache,
            url: &url,
            mode: TransportMode::XhttpH2,
            source: DialSource::Probe,
            network: DialNetworkOptions::default(),
            auth_key: &auth_key,
            cookie_name: "sid",
            cookie_cache: None,
            resume_capable: false,
            home_affinity: None,
            on_session_id_fn: None,
            uplink_binding: None,
            resume_store: crate::UdpResumeStore::private(),
            resume_key: None,
            device_id: None,
        }),
    )
    .await
    .expect("connect_owf_udp");

    connected
        .transport
        .send_packet(b"\x01\x01\x01\x01\x01\x00\x35hi")
        .await
        .unwrap();

    let clean_before = owf_stream_close_count("h2", "clean_fin", CLOSE_WITHOUT_FIN_UPLINK);
    let dropped_before = owf_stream_close_count("h2", "dropped", CLOSE_WITHOUT_FIN_UPLINK);
    connected.transport.close().await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let clean_after = owf_stream_close_count("h2", "clean_fin", CLOSE_WITHOUT_FIN_UPLINK);
    let dropped_after = owf_stream_close_count("h2", "dropped", CLOSE_WITHOUT_FIN_UPLINK);

    assert_eq!(
        dropped_after, dropped_before,
        "clean close() aborting a silent reader must not be recorded as dropped"
    );
    assert!(
        clean_after > clean_before,
        "clean close() must be recorded as clean_fin, got before={clean_before} after={clean_after}"
    );
}
