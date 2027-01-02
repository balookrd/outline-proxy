use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, watch};

use super::super::{TunTcpEngine, with_teardown_trace};
use super::{
    TunCapture, build_test_manager, eviction_test_flow_state, test_flow_key, test_tun_tcp_config,
};
use crate::tcp::{TcpFlowKey, UpstreamCarrier, UpstreamWriter};
use outline_transport::owf::{
    ConnectedOwfTcp, DialSource, OwfCookieCache, OwfDialOptions, OwfTcpReader, OwfTcpWriter,
    connect_owf_tcp,
};
use outline_transport::{DnsCache, TransportMode};
use socks5_proto::TargetAddr;
use url::Url;

#[test]
fn local_close_reason_keeps_clean_fin_paths() {
    assert!(!super::super::flow_ops::local_close_needs_cancel("upstream_closed"));
    assert!(!super::super::flow_ops::local_close_needs_cancel("last_ack_acked"));
    for reason in [
        "client_rst",
        "write_tun_error",
        "build_packet_error",
        "read_error",
        "idle_gc",
        "half_close_timeout",
        "carrier_cap",
        "evicted",
    ] {
        assert!(super::super::flow_ops::local_close_needs_cancel(reason), "{reason}");
    }
    assert!(
        super::super::flow_ops::local_close_needs_cancel("some_new_close_reason"),
        "default-true: a new non-clean-FIN reason cancels unless denylisted"
    );
}

struct TeardownFixture {
    engine: TunTcpEngine,
    key: TcpFlowKey,
    close_rx: watch::Receiver<bool>,
    _peer: TcpStream,
}

async fn socket_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let accept = tokio::spawn(async move { listener.accept().await.unwrap().0 });
    let stream = TcpStream::connect(address).await.unwrap();
    let peer = accept.await.unwrap();
    (stream, peer)
}

async fn flow_with_carrier(
    client_port: u16,
    carrier: UpstreamCarrier,
    peer: TcpStream,
) -> TeardownFixture {
    let manager = build_test_manager("http://127.0.0.1:1/".parse().unwrap()).await;
    let (writer, _capture) = TunCapture::new().await;
    let engine = TunTcpEngine::new(
        writer,
        crate::TunRouting::from_single_manager(manager.clone()),
        128,
        Duration::from_secs(60),
        false,
        test_tun_tcp_config(),
        Arc::new(outline_transport::DnsCache::default()),
    );

    let carrier = Arc::new(Mutex::new(carrier));

    let key = test_flow_key(client_port);
    let mut state = eviction_test_flow_state(&engine, &manager, key.clone(), 1, Instant::now());
    let (close_signal, close_rx) = watch::channel(false);
    state.signals.close_signal = close_signal;
    state.routing.upstream_carrier = Some(carrier);
    engine
        .insert_flow(key.clone(), Arc::new(Mutex::new(state)))
        .await
        .unwrap();

    TeardownFixture { engine, key, close_rx, _peer: peer }
}

async fn flow_with_direct_carrier(client_port: u16) -> TeardownFixture {
    let (stream, peer) = socket_pair().await;
    let (_read_half, write_half) = stream.into_split();
    flow_with_carrier(client_port, UpstreamCarrier::new(UpstreamWriter::Direct(write_half)), peer)
        .await
}

#[tokio::test]
async fn clean_close_bounds_waiting_for_a_busy_carrier() {
    let fixture = flow_with_direct_carrier(40630).await;
    let flow = fixture.engine.lookup_flow(&fixture.key).await.unwrap();
    let carrier = flow.lock().await.routing.upstream_carrier.clone().unwrap();
    let _busy = carrier.lock().await;
    tokio::time::pause();

    tokio::time::timeout(
        Duration::from_secs(3),
        fixture.engine.close_flow(&fixture.key, "upstream_closed"),
    )
    .await
    .expect("clean shutdown must release the retiring flow even if its writer is busy");
    assert!(!fixture.engine.inner.flows.contains_key(&fixture.key));
}

async fn owf_h2_writer_fixture() -> (
    OwfTcpWriter,
    OwfTcpReader,
    tokio::sync::oneshot::Receiver<Vec<outline_wire::owf::OwfFrame>>,
    tokio::task::JoinHandle<()>,
) {
    use bytes::{Bytes, BytesMut};
    use http::{Request, Response, StatusCode};
    use http_body_util::{BodyExt, StreamBody, combinators::BoxBody};
    use hyper::body::{Frame, Incoming};
    use hyper::server::conn::http2::Builder as H2ServerBuilder;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use outline_wire::owf::{
        OwfAuthKey, OwfFrame, OwfSecret, OwfStreamDecoder, build_accept_marker_frame,
        verify_cookie_headers,
    };
    use tokio::sync::mpsc;

    let auth_key = OwfAuthKey::derive(&OwfSecret::from_bytes([0x42; 32]));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let auth_srv = auth_key.clone();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<Vec<OwfFrame>>();
    let done_tx = Arc::new(Mutex::new(Some(done_tx)));

    let srv = tokio::spawn(async move {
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
                let marker = build_accept_marker_frame(&auth, &nonce, &[0u8; 4]).unwrap();
                tx.send(marker).await.unwrap();

                let mut req_body = req.into_body();
                tokio::spawn(async move {
                    let _keep_tx_open = tx;
                    let mut dec = OwfStreamDecoder::new();
                    let mut buf = BytesMut::new();
                    let mut received = Vec::new();
                    while let Some(Ok(frame)) = req_body.frame().await {
                        if let Some(data) = frame.data_ref() {
                            buf.extend_from_slice(data);
                            while let Ok(Some(f)) = dec.decode(&mut buf) {
                                received.push(f);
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
                    BodyExt::boxed(StreamBody::new(body_stream));
                Ok::<_, std::convert::Infallible>(
                    Response::builder().status(StatusCode::OK).body(resp_body).unwrap(),
                )
            }
        });
        let _ = H2ServerBuilder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(stream), svc)
            .await;
    });

    let url = Url::parse(&format!("http://127.0.0.1:{}/owf", addr.port())).unwrap();
    let dns = DnsCache::default();
    let cache = OwfCookieCache::new();
    let ConnectedOwfTcp { writer, reader, .. } = connect_owf_tcp(OwfDialOptions {
        cache: &dns,
        url: &url,
        mode: TransportMode::XhttpH2,
        source: DialSource::Traffic,
        network: Default::default(),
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
    (writer, reader, done_rx, srv)
}

#[tokio::test]
async fn close_flow_cancels_writer_before_signaling_reader() {
    let fixture = flow_with_direct_carrier(40200).await;
    let (_, trace) =
        with_teardown_trace(fixture.engine.close_flow(&fixture.key, "client_rst")).await;
    assert_eq!(trace, ["writer_cancel", "signal"]);
    assert!(*fixture.close_rx.borrow());
}

#[tokio::test]
async fn close_flow_clean_fin_finishes_writer_before_signaling_reader() {
    let fixture = flow_with_direct_carrier(40201).await;
    let (_, trace) =
        with_teardown_trace(fixture.engine.close_flow(&fixture.key, "upstream_closed")).await;
    assert_eq!(trace, ["writer_finish", "signal"]);
    assert!(*fixture.close_rx.borrow());
}

#[tokio::test]
async fn abort_flow_writes_rst_before_cancelling_writer_and_signaling_reader() {
    let fixture = flow_with_direct_carrier(40202).await;
    let (_, trace) =
        with_teardown_trace(fixture.engine.abort_flow_with_rst(&fixture.key, "idle_gc")).await;
    assert_eq!(trace, ["rst", "writer_cancel", "signal"]);
    assert!(*fixture.close_rx.borrow());
}

fn prometheus_counter(rendered: &str, series: &str) -> f64 {
    rendered
        .lines()
        .find_map(|line| {
            line.strip_prefix(series)
                .and_then(|rest| rest.strip_prefix(' '))
                .and_then(|value| value.trim().parse::<f64>().ok())
        })
        .unwrap_or(0.0)
}

#[tokio::test]
async fn close_flow_with_owf_writer_records_client_cancel_and_sends_reset() {
    use outline_wire::owf::{OwfFrame, OwfResetCode};

    const CLIENT_CANCEL: &str = "outline_ws_owf_stream_close_total{carrier=\"h2\",cause=\"client_cancel\",transport=\"tcp\",uplink=\"unknown\"}";
    const DROPPED: &str = "outline_ws_owf_stream_close_total{carrier=\"h2\",cause=\"dropped\",transport=\"tcp\",uplink=\"unknown\"}";

    let (owf_writer, owf_reader, done_rx, _srv) = owf_h2_writer_fixture().await;
    assert!(owf_writer.has_pending_open(), "fresh OWF writer must have a pending OPEN");
    let (stream, peer) = socket_pair().await;
    drop(stream);
    let fixture = flow_with_carrier(
        40203,
        UpstreamCarrier::new(UpstreamWriter::TunneledOwf(owf_writer)),
        peer,
    )
    .await;

    let before = outline_metrics::render_prometheus(&[]).unwrap();
    let (_, trace) =
        with_teardown_trace(fixture.engine.close_flow(&fixture.key, "client_rst")).await;
    assert_eq!(trace, ["writer_cancel", "signal"]);
    assert!(*fixture.close_rx.borrow());

    let frames = tokio::time::timeout(Duration::from_secs(3), done_rx)
        .await
        .expect("server must observe the cancelled OWF stream")
        .expect("oneshot");
    assert!(
        frames
            .iter()
            .any(|f| matches!(f, OwfFrame::Reset(OwfResetCode::Abort))),
        "local TUN close with pending OPEN must send Reset(Abort), got: {frames:?}"
    );
    assert!(
        !frames.iter().any(|f| matches!(f, OwfFrame::Fin)),
        "local TUN cancel must not send Fin, got: {frames:?}"
    );

    // Dropping the reader records the stream close cause; it must be
    // client_cancel from the writer cancellation, not an unexplained drop.
    drop(owf_reader);
    let after = outline_metrics::render_prometheus(&[]).unwrap();
    assert!(
        prometheus_counter(&after, CLIENT_CANCEL) > prometheus_counter(&before, CLIENT_CANCEL),
        "expected client_cancel stream close increment:\nbefore={before}\nafter={after}"
    );
    assert_eq!(
        prometheus_counter(&after, DROPPED),
        prometheus_counter(&before, DROPPED),
        "local TUN close must not be recorded as dropped:\nbefore={before}\nafter={after}"
    );
}

#[tokio::test]
async fn background_scoped_write_releases_gate_while_waiting_for_wintun() {
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let release_rx = Arc::new(Mutex::new(Some(release_rx)));
    let started = Arc::new(tokio::sync::Notify::new());
    let serial = {
        let started = Arc::clone(&started);
        let release_rx = Arc::clone(&release_rx);
        crate::writer::SerialPacketWriter::spawn(4, move |packet: Vec<u8>| {
            let started = Arc::clone(&started);
            let release_rx = Arc::clone(&release_rx);
            async move {
                if packet[0] == 1 {
                    started.notify_one();
                    if let Some(rx) = release_rx.lock().await.take() {
                        let _ = rx.await;
                    }
                }
                Ok(())
            }
        })
    };
    let writer = crate::writer::SharedTunWriter::from_serial_writer(serial);
    let first = writer.clone();
    let first_task = tokio::spawn(async move { first.write_packet(&[1]).await });
    started.notified().await;

    let manager = build_test_manager("http://127.0.0.1:1/".parse().unwrap()).await;
    let engine = TunTcpEngine::new(
        writer,
        crate::TunRouting::from_single_manager(manager.clone()),
        128,
        Duration::from_secs(60),
        false,
        test_tun_tcp_config(),
        Arc::new(outline_transport::DnsCache::default()),
    );
    let key = test_flow_key(40205);
    let state = eviction_test_flow_state(&engine, &manager, key.clone(), 43, Instant::now());
    engine
        .insert_flow(key.clone(), Arc::new(Mutex::new(state)))
        .await
        .unwrap();
    let flow = engine.lookup_flow(&key).await.unwrap();
    let scoped = engine.for_flow(key.clone(), flow).await;
    let background = tokio::spawn(async move { scoped.write_scoped_packet(&[2]).await });
    tokio::time::sleep(Duration::from_millis(10)).await;

    tokio::time::timeout(Duration::from_millis(250), engine.close_flow(&key, "client_rst"))
        .await
        .expect("close_flow must not wait for a background queued write");

    let _ = release_tx.send(());
    first_task.await.unwrap().unwrap();
    background.await.unwrap().unwrap();
}

#[tokio::test]
async fn full_tun_write_queue_does_not_block_ack_handler_on_close_flow() {
    use std::net::Ipv4Addr;

    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let release_rx = Arc::new(Mutex::new(Some(release_rx)));
    let started = Arc::new(tokio::sync::Notify::new());
    let serial = {
        let started = Arc::clone(&started);
        let release_rx = Arc::clone(&release_rx);
        crate::writer::SerialPacketWriter::spawn(1, move |packet: Vec<u8>| {
            let started = Arc::clone(&started);
            let release_rx = Arc::clone(&release_rx);
            async move {
                if packet == [1] {
                    started.notify_one();
                    if let Some(rx) = release_rx.lock().await.take() {
                        let _ = rx.await;
                    }
                }
                Ok(())
            }
        })
    };
    let writer = crate::writer::SharedTunWriter::from_serial_writer(serial);
    let first = writer.clone();
    let first_task = tokio::spawn(async move { first.write_packet(&[1]).await });
    started.notified().await;
    let second = writer.clone();
    let second_task = tokio::spawn(async move { second.write_packet(&[2]).await });
    tokio::task::yield_now().await;

    let manager = build_test_manager("http://127.0.0.1:1/".parse().unwrap()).await;
    let engine = TunTcpEngine::new(
        writer,
        crate::TunRouting::from_single_manager(manager.clone()),
        128,
        Duration::from_secs(60),
        false,
        test_tun_tcp_config(),
        Arc::new(outline_transport::DnsCache::default()),
    );
    let (stream, peer) = socket_pair().await;
    let (_read_half, write_half) = stream.into_split();
    let carrier = Arc::new(Mutex::new(UpstreamCarrier::new(UpstreamWriter::Direct(write_half))));
    // Hold the carrier mutex so close_flow cannot finish until we release it
    // (or UPSTREAM_WRITER_TEARDOWN_TIMEOUT expires after 2 seconds).
    let carrier_guard = Arc::clone(&carrier).lock_owned().await;

    let key = test_flow_key(40204);
    let mut state = eviction_test_flow_state(&engine, &manager, key.clone(), 42, Instant::now());
    let (close_signal, mut close_rx) = watch::channel(false);
    state.status = crate::tcp::state_machine::TcpFlowStatus::Established;
    state.rcv_nxt = 1001;
    state.server_seq = 2001;
    state.signals.close_signal = close_signal;
    state.routing.upstream_carrier = Some(carrier);
    engine
        .insert_flow(key.clone(), Arc::new(Mutex::new(state)))
        .await
        .unwrap();

    // Send a FIN+ACK so the packet handler immediately attempts to write an
    // ACK into the already-full Wintun write queue.
    let pkt = super::build_client_packet(
        Ipv4Addr::new(10, 0, 0, 2),
        Ipv4Addr::new(8, 8, 8, 8),
        40204,
        443,
        1001,
        2001,
        4096,
        crate::tcp::TCP_FLAG_FIN | crate::tcp::TCP_FLAG_ACK,
        b"",
    );
    let elapsed_start = Instant::now();
    let result =
        tokio::time::timeout(Duration::from_millis(250), engine.handle_packet_unverified(&pkt))
            .await
            .expect("full write queue must not stall the shared TUN read loop in close_flow");
    assert!(result.is_err(), "full write queue must surface an error");
    assert!(
        elapsed_start.elapsed() < Duration::from_millis(250),
        "ACK handler returned slowly: {:?}",
        elapsed_start.elapsed()
    );

    drop(carrier_guard);
    drop(peer);
    let _ = release_tx.send(());
    first_task.await.unwrap().unwrap();
    second_task.await.unwrap().unwrap();

    tokio::time::timeout(Duration::from_secs(2), close_rx.changed())
        .await
        .expect("background close_flow must still tear down the flow")
        .unwrap();
    assert!(*close_rx.borrow());
}
