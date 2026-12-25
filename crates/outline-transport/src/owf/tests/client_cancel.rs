use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, StreamBody, combinators::BoxBody};
use hyper::body::{Frame, Incoming};
use hyper::server::conn::http2::Builder as H2ServerBuilder;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use outline_wire::owf::{
    OwfAuthKey, OwfFrame, OwfOpenOk, OwfOpenStatus, OwfResetCode, OwfStreamDecoder,
    build_accept_marker_frame as try_build_accept_marker_frame, try_encode_frame_into,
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

fn test_auth_key() -> OwfAuthKey {
    OwfAuthKey::derive(&outline_wire::owf::OwfSecret::from_bytes([0x42; 32]))
}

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
