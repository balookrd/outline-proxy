use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, watch};

use super::super::{TunTcpEngine, with_teardown_trace};
use super::{
    TunCapture, build_test_manager, eviction_test_flow_state, test_flow_key, test_tun_tcp_config,
};
use crate::tcp::{TcpFlowKey, UpstreamCarrier, UpstreamWriter};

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

async fn flow_with_direct_carrier(client_port: u16) -> TeardownFixture {
    let manager = build_test_manager("ws://127.0.0.1:1/".parse().unwrap()).await;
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

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let accept = tokio::spawn(async move { listener.accept().await.unwrap().0 });
    let stream = TcpStream::connect(address).await.unwrap();
    let peer = accept.await.unwrap();
    let (_read_half, write_half) = stream.into_split();
    let carrier = Arc::new(Mutex::new(UpstreamCarrier::new(UpstreamWriter::Direct(write_half))));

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
async fn abort_flow_cancels_writer_before_signaling_reader() {
    let fixture = flow_with_direct_carrier(40202).await;
    let (_, trace) =
        with_teardown_trace(fixture.engine.abort_flow_with_rst(&fixture.key, "idle_gc")).await;
    assert_eq!(trace, ["writer_cancel", "signal"]);
    assert!(*fixture.close_rx.borrow());
}
