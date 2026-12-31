//! Tests for the per-session WebSocket writer task.
//!
//! The key H3-safe-keepalive invariant: on a quiet datagram channel the
//! writer must periodically `flush` (to drain a Pong the split reader
//! queued for a client keepalive Ping) but must NOT emit any frame of its
//! own — a server-originated Ping is what tore down the H3 carrier.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::Result;
use bytes::Bytes;
use tokio::sync::mpsc;

use crate::metrics::{AppProtocol, Metrics, Protocol, Transport};
use crate::server::nat::UdpResponseSender;
use crate::server::tests::sample_config;

use super::super::carrier_padding::CoverParams;
use super::super::frame_writer::run_frame_writer;
use super::super::h3_datagram::DatagramActivity;
use super::super::session_socket::{SessionFrame, SessionSocket};
use outline_wire::padding::{ControlSignal, PaddingDecoder, PaddingScheme};

#[derive(Default)]
struct Counters {
    send: AtomicUsize,
    sent: std::sync::Mutex<Vec<u8>>,
}

/// A `SessionSocket` whose writer half only records how many times the writer
/// task `flush`ed versus `send`. The reader half and frame-coding helpers
/// are unreachable on the writer-only path `run_frame_writer` drives, so they
/// are left `unimplemented!()`.
struct MockSession;

struct MockReader;

struct MockWriter(Arc<Counters>);

enum MockMsg {
    Binary(Bytes),
    Ctrl,
}

impl SessionSocket for MockSession {
    type Msg = MockMsg;
    type Reader = MockReader;
    type Writer = MockWriter;

    fn split_io(self) -> (Self::Reader, Self::Writer) {
        unimplemented!("run_frame_writer is handed the writer half directly")
    }

    async fn recv(_reader: &mut Self::Reader) -> Result<Option<Self::Msg>> {
        unimplemented!("the writer task never reads")
    }

    async fn send(writer: &mut Self::Writer, msg: Self::Msg) -> Result<()> {
        writer.0.send.fetch_add(1, Ordering::SeqCst);
        if let MockMsg::Binary(bytes) = msg {
            writer.0.sent.lock().unwrap().extend_from_slice(&bytes);
        }
        Ok(())
    }

    async fn finish(_writer: &mut Self::Writer) {}

    fn is_h3() -> bool {
        false
    }

    fn classify(_msg: Self::Msg) -> SessionFrame {
        unimplemented!("the writer task never classifies")
    }

    fn binary_msg(data: Bytes) -> Self::Msg {
        MockMsg::Binary(data)
    }
    fn close_msg() -> Self::Msg {
        MockMsg::Ctrl
    }
    fn close_try_again_msg() -> Self::Msg {
        MockMsg::Ctrl
    }
    fn ping_msg() -> Self::Msg {
        MockMsg::Ctrl
    }
    fn binary_len(msg: &Self::Msg) -> Option<usize> {
        match msg {
            MockMsg::Binary(b) => Some(b.len()),
            MockMsg::Ctrl => None,
        }
    }
    fn msg_len(msg: &Self::Msg) -> usize {
        match msg {
            MockMsg::Binary(b) => b.len(),
            MockMsg::Ctrl => 0,
        }
    }
    fn make_udp_response_sender(
        _tx: mpsc::Sender<Self::Msg>,
        _protocol: Protocol,
        _app_protocol: AppProtocol,
        _scheme: outline_wire::padding::PaddingScheme,
        _monitor: Option<std::sync::Arc<super::super::throughput_monitor::ThroughputMonitor>>,
    ) -> UdpResponseSender {
        unimplemented!("not exercised by the writer-only path")
    }
}

fn test_metrics() -> Arc<Metrics> {
    Metrics::new(&sample_config(SocketAddr::from((Ipv4Addr::LOCALHOST, 3000))))
}

/// On a quiet channel (no ctrl/data messages, mirroring a live-but-idle UDP
/// datagram session) the writer must not emit any frame of its own; closing
/// the channels makes it exit cleanly.
#[tokio::test(start_paused = true)]
async fn writer_stays_quiet_on_idle_channel_and_exits_when_channels_close() {
    let counters = Arc::new(Counters::default());
    let writer = MockWriter(Arc::clone(&counters));

    let (ctrl_tx, ctrl_rx) = mpsc::channel::<MockMsg>(8);
    let (data_tx, data_rx) = mpsc::channel::<MockMsg>(8);

    let task = tokio::spawn(run_frame_writer::<MockSession>(
        writer,
        ctrl_rx,
        data_rx,
        test_metrics(),
        Transport::Udp,
        Protocol::Http1,
        AppProtocol::Shadowsocks,
        None,
        None,
        None,
    ));

    tokio::time::sleep(Duration::from_secs(95)).await;
    assert_eq!(
        counters.send.load(Ordering::SeqCst),
        0,
        "writer must NOT send any frame on a quiet channel",
    );

    drop(ctrl_tx);
    drop(data_tx);
    task.await
        .expect("writer task must exit cleanly")
        .expect("writer returns Ok");
}

/// With cover enabled, a quiet channel must emit pad-only cover frames on the
/// jittered idle timer — `send` fires repeatedly even though no real data is
/// ever queued. (Contrast the test above, where cover is `None` and `send`
/// stays at zero.)
#[tokio::test(start_paused = true)]
async fn writer_emits_cover_frames_on_quiet_channel_when_enabled() {
    let counters = Arc::new(Counters::default());
    let writer = MockWriter(Arc::clone(&counters));

    let (ctrl_tx, ctrl_rx) = mpsc::channel::<MockMsg>(8);
    let (data_tx, data_rx) = mpsc::channel::<MockMsg>(8);

    // Fixed 100 ms gap (min == max) makes the cadence deterministic under
    // paused virtual time.
    let cover = CoverParams::new(PaddingScheme::new(8, 8), true, 100, 100)
        .map(|c| c.with_limits(0, 0, 100));

    let task = tokio::spawn(run_frame_writer::<MockSession>(
        writer,
        ctrl_rx,
        data_rx,
        test_metrics(),
        Transport::Tcp,
        Protocol::Http1,
        AppProtocol::Shadowsocks,
        cover,
        None,
        None,
    ));

    // Five 100 ms gaps should fire roughly five cover frames; assert a safe
    // lower bound to stay robust against scheduling slop.
    tokio::time::sleep(Duration::from_millis(550)).await;

    assert!(
        counters.send.load(Ordering::SeqCst) >= 3,
        "cover frames must be sent on an idle channel when cover is enabled (got {})",
        counters.send.load(Ordering::SeqCst),
    );

    drop(ctrl_tx);
    drop(data_tx);
    let _ = task.await;
}

/// On a stream that agreed HTTP/3 datagrams the downlink bypasses the writer.
/// While datagrams keep going out within every cover gap, no cover frame may
/// appear on the stream (it would interleave with live traffic); once they
/// stop, cover resumes on the usual idle cadence.
#[tokio::test(start_paused = true)]
async fn writer_holds_cover_while_datagrams_flow_and_resumes_when_they_stop() {
    let counters = Arc::new(Counters::default());
    let writer = MockWriter(Arc::clone(&counters));
    let (ctrl_tx, ctrl_rx) = mpsc::channel::<MockMsg>(8);
    let (data_tx, data_rx) = mpsc::channel::<MockMsg>(8);
    let activity = Arc::new(DatagramActivity::default());
    let cover = CoverParams::new(PaddingScheme::new(8, 8), true, 100, 100)
        .map(|c| c.with_limits(0, 0, 100));

    let task = tokio::spawn(run_frame_writer::<MockSession>(
        writer,
        ctrl_rx,
        data_rx,
        test_metrics(),
        Transport::Udp,
        Protocol::Http3,
        AppProtocol::Shadowsocks,
        cover,
        None,
        Some(Arc::clone(&activity)),
    ));

    // Live datagram downlink: one send every 40 ms for a full second.
    for _ in 0..25 {
        activity.note_send();
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert_eq!(
        counters.send.load(Ordering::SeqCst),
        0,
        "no cover frame may hit the stream while datagrams are flowing",
    );

    // Traffic stops: cover comes back within a few gaps.
    tokio::time::sleep(Duration::from_millis(550)).await;
    assert!(
        counters.send.load(Ordering::SeqCst) >= 2,
        "cover must resume once the datagram downlink goes quiet (got {})",
        counters.send.load(Ordering::SeqCst),
    );

    drop(ctrl_tx);
    drop(data_tx);
    let _ = task.await;
}

#[tokio::test(start_paused = true)]
async fn writer_stops_cover_after_max_frames_and_wakes_on_activity() {
    let counters = Arc::new(Counters::default());
    let writer = MockWriter(Arc::clone(&counters));
    let (ctrl_tx, ctrl_rx) = mpsc::channel::<MockMsg>(8);
    let (data_tx, data_rx) = mpsc::channel::<MockMsg>(8);
    let cover = CoverParams::new(PaddingScheme::new(8, 8), true, 100, 100)
        .map(|c| c.with_limits(0, 2, 100));

    let task = tokio::spawn(run_frame_writer::<MockSession>(
        writer,
        ctrl_rx,
        data_rx,
        test_metrics(),
        Transport::Tcp,
        Protocol::Http1,
        AppProtocol::Shadowsocks,
        cover,
        None,
        None,
    ));

    // Advance well past 2 gaps: only 2 cover frames may be sent before sleeping.
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(counters.send.load(Ordering::SeqCst), 2);

    // Real data write wakes the cover timer for another 2-frame spell.
    data_tx
        .send(MockMsg::Binary(Bytes::from_static(b"hi")))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(600)).await;
    // 2 initial cover + 1 real data + 2 new cover = 5
    assert_eq!(counters.send.load(Ordering::SeqCst), 5);

    drop(ctrl_tx);
    drop(data_tx);
    let _ = task.await;
}

#[tokio::test(start_paused = true)]
async fn throttle_monitor_signal_makes_writer_emit_switch_octl() {
    use super::super::throughput_monitor::{
        ThrottleDetectParams, ThroughputMonitor, run_throttle_tick,
    };

    let params = ThrottleDetectParams {
        enabled: true,
        ratio: 2.0,
        window: Duration::from_secs(1),
        sustain_windows: 1,
        min_in_bytes_per_sec: 0,
        signal_cooldown: Duration::from_secs(1),
    };
    let monitor = ThroughputMonitor::new(params);
    let tick = tokio::spawn(run_throttle_tick(Arc::clone(&monitor)));

    let counters = Arc::new(Counters::default());
    let writer = MockWriter(Arc::clone(&counters));
    let (ctrl_tx, ctrl_rx) = mpsc::channel::<MockMsg>(8);
    let (data_tx, data_rx) = mpsc::channel::<MockMsg>(8);
    let writer_task = tokio::spawn(run_frame_writer::<MockSession>(
        writer,
        ctrl_rx,
        data_rx,
        test_metrics(),
        Transport::Udp,
        Protocol::Http1,
        AppProtocol::Shadowsocks,
        None,
        Some(Arc::clone(&monitor)),
        None,
    ));

    monitor.add_inbound(10_000_000);
    monitor.note_backlog();
    tokio::time::sleep(Duration::from_millis(1600)).await;
    assert!(
        counters.send.load(Ordering::SeqCst) >= 1,
        "throttle monitor must trigger a writer control frame"
    );
    let sent = counters.sent.lock().unwrap().clone();
    let mut decoder = PaddingDecoder::new();
    let mut discard = Vec::new();
    decoder.push(&sent, &mut discard);
    assert_eq!(
        decoder.take_control(),
        Some(ControlSignal::ThrottleSwitchUplink),
        "writer must emit an OCTL ThrottleSwitchUplink cover frame"
    );

    tick.abort();
    drop(ctrl_tx);
    drop(data_tx);
    let _ = writer_task.await;
}
