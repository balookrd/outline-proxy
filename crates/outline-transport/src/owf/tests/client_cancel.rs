use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, StreamBody, combinators::BoxBody};
use hyper::body::{Frame, Incoming};
use hyper::server::conn::http2::Builder as H2ServerBuilder;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use outline_wire::owf::{
    OwfAuthKey, OwfFrame, OwfOpenOk, OwfOpenStatus, OwfResetCode, OwfStreamDecoder,
    verify_cookie_headers,
};
use socks5_proto::TargetAddr;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use url::Url;

use crate::DnsCache;
use crate::config::TransportMode;
use crate::dial_plan::DialNetworkOptions;
use crate::guards::AbortOnDrop;
use crate::owf::tcp::OwfTerminalCause;
use crate::owf::{
    ConnectedOwfTcp, DialSource, OwfCookieCache, OwfDialOptions, OwfTcpReader, OwfTcpWriter,
    connect_owf_tcp,
};

use super::{build_accept_marker_frame, encode_frame_into, test_auth_key};

fn open_ok_and_pong() -> Bytes {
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
    encode_frame_into(&OwfFrame::Data(Bytes::from_static(b"pong")), &mut out);
    out.freeze()
}

async fn h2_fixture(
    auth_key: &OwfAuthKey,
) -> (
    OwfTcpWriter,
    OwfTcpReader,
    tokio::sync::oneshot::Receiver<Vec<OwfFrame>>,
    AbortOnDrop,
) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let auth_srv = auth_key.clone();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<Vec<OwfFrame>>();
    let done_tx = Arc::new(tokio::sync::Mutex::new(Some(done_tx)));

    let srv = AbortOnDrop::new(tokio::spawn(async move {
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
                    let _keep_tx_open = tx;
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
                                    let _ = _keep_tx_open.send(open_ok_and_pong()).await;
                                }
                            }
                        }
                    }
                    if let Some(ch) = done_tx.lock().await.take() {
                        let _ = ch.send(received);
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
    let ConnectedOwfTcp { writer, reader, .. } = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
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
    .expect("connect_owf_tcp");
    (writer, reader, done_rx, srv)
}

async fn h1_fixture(
    auth_key: &OwfAuthKey,
) -> (OwfTcpWriter, OwfTcpReader, Arc<tokio::sync::Mutex<Vec<OwfFrame>>>, AbortOnDrop) {
    use hyper::server::conn::http1::Builder as H1ServerBuilder;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let authority = format!("127.0.0.1:{}", addr.port());
    let authority_srv = authority.clone();
    let base_path = "/owf";
    let auth_srv = auth_key.clone();
    let frames = Arc::new(tokio::sync::Mutex::new(Vec::<OwfFrame>::new()));
    let frames_srv = Arc::clone(&frames);

    let srv = AbortOnDrop::new(tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let auth = auth_srv.clone();
            let authority = authority_srv.clone();
            let frames = Arc::clone(&frames_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let auth = auth.clone();
                    let authority = authority.clone();
                    let frames = Arc::clone(&frames);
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
                            let mut payload = BytesMut::from(marker.as_ref());
                            encode_frame_into(
                                &OwfFrame::OpenOk(OwfOpenOk {
                                    status: OwfOpenStatus::Ok,
                                    issued_session: None,
                                    resume_hit: None,
                                    dgram_ok: false,
                                }),
                                &mut payload,
                            );
                            encode_frame_into(
                                &OwfFrame::Data(Bytes::from_static(b"h1-pong")),
                                &mut payload,
                            );
                            let (tx, rx) = mpsc::channel::<Bytes>(8);
                            tx.send(payload.freeze()).await.unwrap();
                            let body_stream =
                                futures_util::stream::unfold((rx, tx), |(mut rx, tx)| async move {
                                    rx.recv().await.map(|b| {
                                        (
                                            Ok::<_, std::convert::Infallible>(Frame::data(b)),
                                            (rx, tx),
                                        )
                                    })
                                });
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
                            frames.lock().await.push(f);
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
    let ConnectedOwfTcp { writer, reader, .. } = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH1,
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
    .expect("connect_owf_tcp H1");
    (writer, reader, frames, srv)
}

#[cfg(feature = "h3")]
async fn h3_fixture(
    auth_key: &OwfAuthKey,
) -> (
    OwfTcpWriter,
    OwfTcpReader,
    tokio::sync::oneshot::Receiver<Vec<OwfFrame>>,
    AbortOnDrop,
) {
    let (cert_der, server_config) = super::test_quic_server_config();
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

    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<Vec<OwfFrame>>();
    let done_tx = Arc::new(tokio::sync::Mutex::new(Some(done_tx)));
    let auth_srv = auth_key.clone();

    let srv = AbortOnDrop::new(tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let auth = auth_srv.clone();
            let done_tx = Arc::clone(&done_tx);
            tokio::spawn(async move {
                let conn = incoming.await.expect("quic accept");
                let mut h3_conn = h3::server::Connection::new(h3_quinn::Connection::new(conn))
                    .await
                    .expect("h3 conn");
                while let Ok(Some(resolver)) = h3_conn.accept().await {
                    let auth = auth.clone();
                    let done_tx = Arc::clone(&done_tx);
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
                        let mut received = Vec::new();
                        let mut sent_ok = false;
                        while let Ok(Some(mut chunk)) = stream.recv_data().await {
                            let len = chunk.remaining();
                            buf.extend_from_slice(&chunk.copy_to_bytes(len));
                            while let Ok(Some(frame)) = dec.decode(&mut buf) {
                                let is_open = matches!(frame, OwfFrame::Open(_));
                                received.push(frame);
                                if is_open && !sent_ok {
                                    sent_ok = true;
                                    let _ = stream.send_data(open_ok_and_pong()).await;
                                }
                            }
                        }
                        if let Some(ch) = done_tx.lock().await.take() {
                            let _ = ch.send(received);
                        }
                    });
                }
            });
        }
    }));

    let url = Url::parse(&format!("https://localhost:{port}/owf")).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let ConnectedOwfTcp { writer, reader, .. } = connect_owf_tcp(OwfDialOptions {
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
    .expect("connect_owf_tcp H3");
    (writer, reader, done_rx, srv)
}

#[test]
fn client_cancelled_cause_is_non_broken_metric_label() {
    assert_eq!(OwfTerminalCause::ClientCancelled.metric_label(), "client_cancel");
    assert!(!OwfTerminalCause::ClientCancelled.is_broken());
}

#[test]
fn terminal_try_set_keeps_first_cause() {
    use crate::owf::tcp::OwfTerminalState;
    let state = OwfTerminalState::default();
    assert!(state.try_set(OwfTerminalCause::ClientCancelled));
    assert!(!state.try_set(OwfTerminalCause::CleanFin));
    assert!(!state.try_set(OwfTerminalCause::ClientCancelled));
    assert_eq!(state.get(), Some(OwfTerminalCause::ClientCancelled));
}

#[tokio::test]
async fn cancel_local_close_marks_open_sent_when_open_is_pending() {
    let auth_key = test_auth_key();
    let (mut writer, _reader, done_rx, _srv) = h2_fixture(&auth_key).await;
    assert!(writer.has_pending_open(), "fresh writer must still have a pending OPEN frame");

    writer.cancel_local_close().await.expect("cancel_local_close");
    assert_eq!(writer.shared_terminal().get(), Some(OwfTerminalCause::ClientCancelled));
    assert!(!writer.has_pending_open());
    tokio::time::timeout(Duration::from_millis(200), writer.shared_terminal().wait_open_sent())
        .await
        .expect("cancel_local_close must mark OPEN as sent before returning");

    let frames = tokio::time::timeout(Duration::from_secs(3), done_rx)
        .await
        .expect("server must observe the H2 stream end")
        .expect("oneshot");
    assert!(
        frames
            .iter()
            .any(|f| matches!(f, OwfFrame::Reset(OwfResetCode::Abort))),
        "expected OwfFrame::Reset(Abort), got: {frames:?}"
    );
}

#[tokio::test]
async fn abort_without_open_records_client_cancelled_terminal_cause() {
    let auth_key = test_auth_key();
    let (mut writer, _reader, _done_rx, _srv) = h2_fixture(&auth_key).await;

    writer.abort_without_open().await;

    assert_eq!(
        writer.shared_terminal().get(),
        Some(OwfTerminalCause::ClientCancelled),
        "intentional close before OPEN must not be recorded as dropped"
    );
}

#[tokio::test]
async fn cancel_local_close_sends_reset_abort_without_fin() {
    let auth_key = test_auth_key();
    let (mut writer, mut reader, done_rx, _srv) = h2_fixture(&auth_key).await;

    writer.send_chunk(b"hello").await.expect("send hello");
    assert_eq!(reader.read_chunk().await.expect("read pong"), Some(Bytes::from_static(b"pong")));

    writer.cancel_local_close().await.expect("cancel_local_close");
    assert_eq!(
        writer.shared_terminal().get(),
        Some(OwfTerminalCause::ClientCancelled),
        "cancel_local_close must record ClientCancelled"
    );

    let frames = tokio::time::timeout(Duration::from_secs(3), done_rx)
        .await
        .expect("server must observe the H2 stream end")
        .expect("oneshot");
    assert!(
        frames
            .iter()
            .any(|f| matches!(f, OwfFrame::Reset(OwfResetCode::Abort))),
        "expected OwfFrame::Reset(Abort), got: {frames:?}"
    );
    assert!(
        !frames.iter().any(|f| matches!(f, OwfFrame::Fin)),
        "cancel_local_close must not send OwfFrame::Fin, got: {frames:?}"
    );
}

#[tokio::test]
async fn cancel_local_close_sends_reset_abort_over_h1() {
    let auth_key = test_auth_key();
    let (mut writer, mut reader, frames, _srv) = h1_fixture(&auth_key).await;

    writer.send_chunk(b"hello").await.expect("send hello");
    assert_eq!(
        reader.read_chunk().await.expect("read pong"),
        Some(Bytes::from_static(b"h1-pong"))
    );

    writer.cancel_local_close().await.expect("cancel_local_close");
    assert_eq!(
        writer.shared_terminal().get(),
        Some(OwfTerminalCause::ClientCancelled),
        "cancel_local_close must record ClientCancelled"
    );

    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if frames
                .lock()
                .await
                .iter()
                .any(|f| matches!(f, OwfFrame::Reset(OwfResetCode::Abort)))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("server must observe Reset(Abort) over H1");
    let frames = frames.lock().await;
    assert!(
        !frames.iter().any(|f| matches!(f, OwfFrame::Fin)),
        "cancel_local_close must not send OwfFrame::Fin, got: {frames:?}"
    );
}

#[cfg(feature = "h3")]
#[tokio::test]
async fn cancel_local_close_h3_send_half_taken_fresh_cause_returns_ws_closed() {
    use crate::find_typed;

    let auth_key = test_auth_key();
    let (mut writer, mut reader, _done_rx, _srv) = h3_fixture(&auth_key).await;
    writer.send_chunk(b"hello").await.expect("send hello");
    assert_eq!(reader.read_chunk().await.expect("read pong"), Some(Bytes::from_static(b"pong")));
    assert!(writer.take_h3_send_half_for_test().await, "H3 send half must be present");

    let err = writer
        .cancel_local_close()
        .await
        .expect_err("missing H3 send half must fail after recording ClientCancelled");
    assert!(
        find_typed::<crate::CarrierClosed>(&err).is_some(),
        "unexpected error (expected CarrierClosed): {err:#}"
    );
    assert!(
        find_typed::<crate::OwfCarrierBroken>(&err).is_none(),
        "missing H3 send half under a fresh cancel must not be classified as carrier_broken: {err:#}"
    );
    assert_eq!(
        writer.shared_terminal().get(),
        Some(OwfTerminalCause::ClientCancelled),
        "missing H3 send half must keep the fresh ClientCancelled cause"
    );
    assert!(!OwfTerminalCause::ClientCancelled.is_broken());
    drop(reader);
}

#[cfg(feature = "h3")]
#[tokio::test]
async fn cancel_local_close_h3_send_half_taken_with_existing_cause_uses_finish_path() {
    use crate::find_typed;

    for (cause, expect_ok) in
        [(OwfTerminalCause::CleanFin, true), (OwfTerminalCause::CarrierBroken, false)]
    {
        let auth_key = test_auth_key();
        let (mut writer, mut reader, _done_rx, _srv) = h3_fixture(&auth_key).await;
        writer.send_chunk(b"hello").await.expect("send hello");
        assert_eq!(
            reader.read_chunk().await.expect("read pong"),
            Some(Bytes::from_static(b"pong"))
        );
        assert!(writer.take_h3_send_half_for_test().await, "H3 send half must be present");

        writer.shared_terminal().set(cause);
        let res = writer.cancel_local_close().await;
        assert_eq!(res.is_ok(), expect_ok, "cause {cause:?}: {res:?}");
        assert_eq!(writer.shared_terminal().get(), Some(cause));
        if let Err(err) = res {
            assert!(
                find_typed::<crate::OwfCarrierBroken>(&err).is_some(),
                "unexpected error for cause {cause:?}: {err:#}"
            );
        }
        drop(reader);
    }
}

#[cfg(feature = "h3")]
#[tokio::test]
async fn cancel_local_close_sends_reset_before_stream_teardown_h3() {
    let auth_key = test_auth_key();
    let (mut writer, mut reader, done_rx, _srv) = h3_fixture(&auth_key).await;

    writer.send_chunk(b"hello").await.expect("send hello");
    assert_eq!(reader.read_chunk().await.expect("read pong"), Some(Bytes::from_static(b"pong")));

    writer.cancel_local_close().await.expect("cancel_local_close");
    assert_eq!(
        writer.shared_terminal().get(),
        Some(OwfTerminalCause::ClientCancelled),
        "cancel_local_close must record ClientCancelled"
    );

    // Keep the reader alive until the server has actually observed the Reset,
    // so a premature reader drop cannot mask a STOP_SENDING race.
    let frames = tokio::time::timeout(Duration::from_secs(3), done_rx)
        .await
        .expect("server must observe Reset before H3 stream teardown")
        .expect("oneshot");
    drop(reader);
    assert!(
        frames
            .iter()
            .any(|f| matches!(f, OwfFrame::Reset(OwfResetCode::Abort))),
        "expected OwfFrame::Reset(Abort), got: {frames:?}"
    );
    assert!(
        !frames.iter().any(|f| matches!(f, OwfFrame::Fin)),
        "cancel_local_close must not send OwfFrame::Fin, got: {frames:?}"
    );
}

#[tokio::test]
async fn cancel_local_close_preserves_existing_terminal_cause() {
    for cause in [OwfTerminalCause::CleanFin, OwfTerminalCause::CarrierBroken] {
        let auth_key = test_auth_key();
        let (mut writer, mut reader, done_rx, _srv) = h2_fixture(&auth_key).await;

        writer.send_chunk(b"hello").await.expect("send hello");
        assert_eq!(
            reader.read_chunk().await.expect("read pong"),
            Some(Bytes::from_static(b"pong"))
        );

        writer.shared_terminal().set(cause);
        writer.cancel_local_close().await.expect("cancel_local_close");
        assert_eq!(
            writer.shared_terminal().get(),
            Some(cause),
            "cancel_local_close must not overwrite an existing terminal cause {cause:?}"
        );

        let frames = tokio::time::timeout(Duration::from_secs(3), done_rx)
            .await
            .expect("server must observe the H2 stream end")
            .expect("oneshot");
        assert!(
            !frames
                .iter()
                .any(|f| matches!(f, OwfFrame::Reset(OwfResetCode::Abort))),
            "cancel_local_close with existing cause {cause:?} must not send Reset(Abort), got: \
             {frames:?}"
        );
    }
}
