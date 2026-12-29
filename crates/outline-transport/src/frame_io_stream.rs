//! Frame-stream implementations of [`FrameSink`] / [`FrameSource`] /
//! [`DatagramChannel`].
//!
//! Construction is paired so the source can route inbound `Ping` payloads
//! back through the sink's writer task as `Pong` replies. Entry points:
//!
//!   * [`from_ws_frames`] — byte-chunk pipe (VLESS TCP).
//!   * [`from_ws_datagrams`] — packet pipe (VLESS UDP, SS UDP).
//!
//! The writer task drains a `(ctrl, data)` mpsc pair into the carrier sink
//! with `biased` select on ctrl for Pong-priority scheduling. Once the data
//! channel is closed (sender dropped) the writer issues a clean Close frame
//! and exits. The reader task is implicit — we keep the `SplitStream` inline
//! in the source so `recv_frame` is just a `stream.next()` poll, with timeout
//! / Ping / Close handling baked in.

use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use bytes::Bytes;
use futures_util::{StreamExt, stream::SplitStream};
use outline_net::time::JitteredTicker;
use outline_wire::early_shape::{EarlyShaper, ShapeDirection};
use outline_wire::padding::PaddingDecoder;
use outline_wire::padding_frames::OutboundFramer;
use tokio::sync::{Mutex, mpsc, watch};
use tokio::time::timeout;
use tracing::debug;

use crate::carrier_frame::{CLOSE_CODE_TRY_AGAIN, CarrierFrame};
use crate::carrier_padding;
use crate::carrier_queue::BudgetedSender;
use crate::carrier_writer::{CarrierWriterOptions, spawn_carrier_writer};
use crate::carrier_writer_diag::WRITER_FRAME;

/// How long `close()` waits for the writer task to put the queued Close frame
/// on the wire before giving up on it. A Close is a handful of bytes, so on any
/// carrier whose peer is still reading this resolves immediately; the bound is
/// there for a peer that has stopped reading and whose socket buffer is full,
/// where waiting longer would only stall the caller's own teardown.
const WS_CLOSE_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);

use crate::frame_io::{DatagramChannel, FrameSink, FrameSource};
use crate::{AbortOnDrop, CarrierClosed, TransportOperation, TransportStream, TryAgain};

/// Default idle watchdog for WS transports. If no inbound frame arrives
/// within this window the reader tears the session down — the only way
/// to detect a silently-dead peer (mobile in tunnel, NAT rebind, ISP
/// black-hole) before the underlying TCP/QUIC keepalive fires, which
/// can take minutes or never. Mirrors the value already used by the
/// VLESS WS path and the SS WS reader.
pub(crate) const WS_READ_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Carrier-aware liveness knobs `(read_idle_timeout, keepalive)` for a
/// WebSocket-over-* session.
///
/// On the H3 carrier the WS stream rides a QUIC connection that already runs
/// its own keep-alive (10 s) and `max_idle_timeout` liveness check, so both
/// the WS read-idle watchdog and the client keepalive Ping are redundant —
/// and the Ping is unsafe: the server cannot deliver a reactive Pong on a
/// quiet H3 stream without risking a connection-level `H3_INTERNAL_ERROR`
/// that tears down every multiplexed stream on the QUIC connection, so
/// proving liveness from inbound WS frames would spuriously kill a
/// healthy-but-quiet session. Both are disabled on H3 (we trust QUIC). On
/// h1/h2 there is no shared QUIC keep-alive underneath, so the configured
/// watchdog and keepalive stay. Mirrors the server, which sends no keepalive
/// Ping on H3.
pub(crate) fn carrier_liveness(
    is_h3: bool,
    keepalive_interval: Option<Duration>,
) -> (Option<Duration>, Option<Duration>) {
    if is_h3 {
        (None, None)
    } else {
        (Some(WS_READ_IDLE_TIMEOUT), keepalive_interval)
    }
}

// ── Writer exit & keepalive ────────────────────────────────────────────────

/// Waits for the writer task to stop, bounded by [`WS_CLOSE_FLUSH_TIMEOUT`].
///
/// A `close()` that only queues the Close frame returns before the writer has
/// taken it off the queue, and the caller is typically dropping the carrier on
/// the next line — [`AbortOnDrop`] then kills the writer with the frame still
/// queued, so the peer is never told the session ended. Waiting here is what
/// makes "close" mean the frame reached the socket.
async fn await_writer_exit(exit: &watch::Receiver<bool>) {
    let mut exit = exit.clone();
    if *exit.borrow() {
        return;
    }
    // A timeout here leaves the carrier exactly where it was before this wait
    // existed: the drop that follows aborts the writer. Bounded on purpose —
    // a peer that has stopped reading must not pin the closing task.
    let _ = timeout(WS_CLOSE_FLUSH_TIMEOUT, exit.changed()).await;
}

fn spawn_keepalive(ctrl_tx: mpsc::Sender<CarrierFrame>, interval: Duration) -> AbortOnDrop {
    AbortOnDrop::new(tokio::spawn(async move {
        let mut ticker = JitteredTicker::new(interval);
        loop {
            ticker.tick().await;
            if ctrl_tx.send(CarrierFrame::Ping(vec![].into())).await.is_err() {
                break;
            }
        }
    }))
}

// ── Frame (byte-chunk) pipe ────────────────────────────────────────────────

/// WebSocket [`FrameSink`]. Wraps each `send_frame` payload in a single
/// `CarrierFrame::Binary` so VLESS request-header / chunk boundaries survive.
pub struct WsFrameSink {
    data_tx: Option<BudgetedSender<CarrierFrame>>,
    _writer_task: AbortOnDrop,
    /// Fires once the writer task has stopped. `close()` waits on it so the
    /// Close frame is on the wire before the caller drops this sink and
    /// [`AbortOnDrop`] takes the writer down with it.
    writer_exit: watch::Receiver<bool>,
    _keepalive_task: Option<AbortOnDrop>,
    /// Outbound framer applying optional early-session shaping, HTTP/2 cap,
    /// and carrier padding.
    framer: OutboundFramer,
}

#[async_trait]
impl FrameSink for WsFrameSink {
    async fn send_frame(&mut self, data: Bytes) -> Result<()> {
        let tx = self
            .data_tx
            .as_ref()
            .ok_or_else(|| anyhow!("ws frame sink already closed"))?;
        let frames = self.framer.frame(data, &mut rand::rng());
        for payload in frames {
            let bytes = payload.len();
            tx.send(CarrierFrame::Binary(payload), bytes)
                .await
                .context(TransportOperation::CarrierSend)?;
        }
        Ok(())
    }

    async fn close(&mut self) -> Result<()> {
        // Drop the sender; the writer task observes this via `recv() == None`
        // and emits a clean Close frame before exiting. Then wait for that exit:
        // the caller is free to drop this sink the moment `close` returns, and
        // an abort at that point would strand the Close frame unsent.
        drop(self.data_tx.take());
        await_writer_exit(&self.writer_exit).await;
        Ok(())
    }
}

/// WebSocket [`FrameSource`]. Strips Pings (auto-replied via the paired
/// sink's ctrl channel), surfaces Close as a clean EOF (`Ok(None)`), and
/// fails reads idle longer than `idle_timeout`.
pub struct WsFrameSource {
    stream: SplitStream<TransportStream>,
    ctrl_tx: mpsc::Sender<CarrierFrame>,
    idle_timeout: Option<Duration>,
    closed_cleanly: bool,
    diag_uplink: String,
    diag_target: String,
    /// `Some` when carrier padding is on: each inbound binary frame is run
    /// through the streaming decoder (which strips pad and yields the original
    /// VLESS bytes) instead of surfaced verbatim. `None` keeps the plain path.
    /// State is held across frames because a padding frame may span multiple
    /// WS / h2 / h3 DATA frames.
    padding: Option<PaddingDecoder>,
    /// Reaction for a recognised carrier control signal (set by the dispatch
    /// layer). `None` keeps the source inert. Only meaningful when `padding`
    /// is `Some`, since control signals ride cover frames.
    throttle: Option<crate::ThrottleSignalHandle>,
    /// Fires the throttle handler at most once per carrier: one notice is
    /// enough to penalise the uplink, and the server rate-limits anyway.
    throttle_fired: bool,
}

impl WsFrameSource {
    pub fn with_diag(mut self, uplink: impl Into<String>, target: impl Into<String>) -> Self {
        self.diag_uplink = uplink.into();
        self.diag_target = target.into();
        self
    }

    /// Invokes the throttle handler for `signal`, once per carrier.
    fn fire_throttle(&mut self, signal: outline_wire::padding::ControlSignal) {
        if self.throttle_fired {
            return;
        }
        if let Some(handle) = &self.throttle {
            handle(signal);
            self.throttle_fired = true;
        }
    }
}

#[async_trait]
impl FrameSource for WsFrameSource {
    async fn recv_frame(&mut self) -> Result<Option<Bytes>> {
        loop {
            let next = match self.idle_timeout {
                Some(d) => match timeout(d, self.stream.next()).await {
                    Err(_) => bail!(
                        "ws upstream read idle for {}s on uplink {} target {}",
                        d.as_secs(),
                        self.diag_uplink,
                        self.diag_target,
                    ),
                    Ok(item) => item,
                },
                None => self.stream.next().await,
            };
            let msg = match next {
                None => {
                    self.closed_cleanly = true;
                    return Ok(None);
                },
                Some(Ok(m)) => m,
                Some(Err(e)) => return Err(e).context(TransportOperation::CarrierRead),
            };
            match msg {
                CarrierFrame::Binary(bytes) => match self.padding.as_mut() {
                    // Padding on: strip the framing, recover the VLESS bytes.
                    // A cover frame (real_len = 0) yields nothing — keep
                    // reading rather than surfacing an empty chunk to the
                    // VLESS parser. A padding frame may span multiple WS
                    // frames, so the decoder state lives across calls. A cover
                    // frame may also carry an out-of-band control signal, which
                    // the decoder surfaces via `take_control`.
                    Some(decoder) => {
                        let mut out = Vec::with_capacity(bytes.len());
                        decoder.push(&bytes, &mut out);
                        let signal = decoder.take_control();
                        // `decoder`'s borrow of `self.padding` ends here (NLL),
                        // freeing `self` for the throttle handler below.
                        if let Some(sig) = signal {
                            self.fire_throttle(sig);
                        }
                        if out.is_empty() {
                            continue;
                        }
                        return Ok(Some(Bytes::from(out)));
                    },
                    None => return Ok(Some(bytes)),
                },
                CarrierFrame::Close(frame) => {
                    let try_again = frame
                        .as_ref()
                        .map(|f| f.code == CLOSE_CODE_TRY_AGAIN)
                        .unwrap_or(false);
                    if !try_again {
                        self.closed_cleanly = true;
                    }
                    debug!(
                        target: "outline_client::session_death",
                        try_again,
                        frame = ?frame,
                        "ws frame source: received Close from upstream",
                    );
                    if try_again {
                        // Tag a per-target 1013 so the uplink-health classifier
                        // can retry the flow without stamping an uplink cooldown.
                        return Err(anyhow::Error::from(CarrierClosed).context(TryAgain));
                    }
                    return Err(anyhow::Error::from(CarrierClosed));
                },
                CarrierFrame::Ping(payload) => {
                    let _ = self.ctrl_tx.try_send(CarrierFrame::Pong(payload));
                },
                CarrierFrame::Pong(_) => {},
                CarrierFrame::Text(_) => bail!("unexpected text websocket frame"),
            }
        }
    }

    fn closed_cleanly(&self) -> bool {
        self.closed_cleanly
    }

    fn set_throttle_handle(&mut self, handle: crate::ThrottleSignalHandle) {
        self.throttle = Some(handle);
    }
}

/// Build a paired [`WsFrameSink`] / [`WsFrameSource`] from a WS stream.
/// `idle_timeout` of `None` disables the read-side idle watchdog;
/// `keepalive` of `None` disables outbound Pings.
pub fn from_ws_frames(
    ws_stream: TransportStream,
    idle_timeout: Option<Duration>,
    keepalive: Option<Duration>,
) -> (WsFrameSink, WsFrameSource) {
    // Process-wide carrier padding. Disabled by default (no padding frames on
    // the wire); when on, the sink frames every VLESS write,
    // the source decodes inbound frames, and the writer emits idle cover
    // frames. VLESS-TCP-over-WS / -XHTTP ride this byte-chunk pipe; the
    // datagram pipe (`from_ws_datagrams`, used by SS-UDP / VLESS-UDP) does not.
    let padding = carrier_padding::effective_carrier_padding();
    let cover = padding.cover_params();
    // Early-session shaping: h1/h2 carriers only (not h3, not XHTTP packet-up).
    // h2 carriers: each uplink message fits one h2 DATA frame of one TLS record.
    let h2_cap = ws_stream
        .caps_h2_uplink()
        .then(|| carrier_padding::h2_uplink_cap(padding.scheme))
        .flatten();
    let shaper = ws_stream.shapes_client_start().then(|| {
        EarlyShaper::new(
            ShapeDirection::ClientToServer,
            padding.scheme.is_enabled(),
            &mut carrier_padding::draw_in(&mut rand::rng()),
        )
    });
    let framer = OutboundFramer::new(padding.scheme, shaper, h2_cap);
    let (sink, stream) = ws_stream.split();
    let handles = spawn_carrier_writer(
        sink,
        CarrierWriterOptions {
            cover,
            hold_header: None,
            diag_writer: WRITER_FRAME,
            stop_on_data_close_frame: false,
        },
    );
    let keepalive_task = keepalive.map(|i| spawn_keepalive(handles.ctrl_tx.clone(), i));
    let sink = WsFrameSink {
        data_tx: Some(handles.data_tx),
        _writer_task: handles.task,
        writer_exit: handles.exit_rx,
        _keepalive_task: keepalive_task,
        framer,
    };
    let source = WsFrameSource {
        stream,
        ctrl_tx: handles.ctrl_tx,
        idle_timeout,
        closed_cleanly: false,
        diag_uplink: String::new(),
        diag_target: String::new(),
        padding: padding.scheme.is_enabled().then(PaddingDecoder::new),
        throttle: None,
        throttle_fired: false,
    };
    (sink, source)
}

// ── Datagram pipe ──────────────────────────────────────────────────────────

/// WebSocket [`DatagramChannel`]. Each datagram is one `CarrierFrame::Binary`.
/// Reads run in a background task draining into a bounded mpsc so the
/// receive side is `&self`-safe and can be polled from any task.
pub struct WsDatagramChannel {
    data_tx: BudgetedSender<CarrierFrame>,
    downlink_rx: Mutex<mpsc::Receiver<Result<Bytes>>>,
    _writer_task: AbortOnDrop,
    /// Fires once the writer task has stopped. `close()` waits on it so the
    /// Close frame is on the wire before the carrier is dropped — see
    /// [`await_writer_exit`].
    writer_exit: watch::Receiver<bool>,
    _reader_task: AbortOnDrop,
    _keepalive_task: Option<AbortOnDrop>,
}

#[async_trait]
impl DatagramChannel for WsDatagramChannel {
    async fn send_datagram(&self, data: Bytes) -> Result<()> {
        let bytes = data.len();
        self.data_tx
            .send(CarrierFrame::Binary(data), bytes)
            .await
            .context(TransportOperation::CarrierSend)
    }

    async fn recv_datagram(&self) -> Result<Option<Bytes>> {
        let mut rx = self.downlink_rx.lock().await;
        match rx.recv().await {
            None => Ok(None),
            Some(Ok(b)) => Ok(Some(b)),
            Some(Err(e)) => Err(e),
        }
    }

    fn try_recv_datagram(&self) -> Result<Option<Bytes>> {
        let Ok(mut rx) = self.downlink_rx.try_lock() else {
            return Ok(None);
        };
        match rx.try_recv() {
            Ok(Ok(bytes)) => Ok(Some(bytes)),
            Ok(Err(err)) => Err(err),
            Err(mpsc::error::TryRecvError::Empty | mpsc::error::TryRecvError::Disconnected) => {
                Ok(None)
            },
        }
    }

    async fn close(&self) {
        // Unbudgeted: a Close must propagate even when the data queue is full.
        let _ = self.data_tx.send_control(CarrierFrame::Close(None)).await;
        // Queuing the frame is not sending it. Callers close a carrier and drop
        // it immediately after (uplink repoint, session teardown), and the drop
        // aborts the writer — so without this wait the peer sees no Close at
        // all, and on a carrier whose descriptor is duplicated elsewhere (the
        // TCP carrier-loss probe) it sees no FIN either, leaving the session
        // open on the server until its own idle watchdog fires.
        await_writer_exit(&self.writer_exit).await;
    }
}

/// Build a [`WsDatagramChannel`] from a WS stream. Spawns the writer task
/// (ctrl-priority biased select on Pings) and a reader task that forwards
/// each `CarrierFrame::Binary` payload as a single datagram.
///
/// `idle_timeout` of `Some(d)` tears the session down if no inbound frame
/// (Binary, Ping, Pong, Close) arrives within `d` — silently-dead servers
/// (mobile in tunnel, NAT rebind, ISP black-hole) otherwise hold the WS
/// reader on `stream.next()` indefinitely, pinning the underlying
/// TCP/QUIC socket and 64 KiB stream buffers. `None` disables the
/// watchdog (used in tests). `keepalive` of `None` disables outbound
/// Pings.
pub fn from_ws_datagrams(
    ws_stream: TransportStream,
    idle_timeout: Option<Duration>,
    keepalive: Option<Duration>,
) -> WsDatagramChannel {
    // No cover on the datagram pipe: SS-UDP stays plain, and VLESS-UDP is
    // padded per-datagram inside `VlessUdpTransport`, not here. Should cover
    // ever be enabled here, its idle timer must also count the packets
    // `H3DatagramChannel` sends as HTTP/3 datagrams past this writer, or it
    // would fire during live traffic (the server writer does this through
    // its datagram activity counter).
    let (sink, mut stream) = ws_stream.split();
    let handles = spawn_carrier_writer(
        sink,
        CarrierWriterOptions {
            cover: None,
            hold_header: None,
            diag_writer: WRITER_FRAME,
            stop_on_data_close_frame: true,
        },
    );
    let keepalive_task = keepalive.map(|i| spawn_keepalive(handles.ctrl_tx.clone(), i));
    let (downlink_tx, downlink_rx) = mpsc::channel::<Result<Bytes>>(64);
    let reader_ctrl_tx = handles.ctrl_tx;
    let reader_task = tokio::spawn(async move {
        loop {
            let next = match idle_timeout {
                Some(d) => match timeout(d, stream.next()).await {
                    Err(_) => {
                        let _ = downlink_tx
                            .send(Err(anyhow!(
                                "ws upstream read idle for {}s on datagram channel",
                                d.as_secs(),
                            )))
                            .await;
                        return;
                    },
                    Ok(item) => item,
                },
                None => stream.next().await,
            };
            let msg = match next {
                None => return,
                Some(Ok(m)) => m,
                Some(Err(e)) => {
                    let err: anyhow::Result<()> = Err(e).context(TransportOperation::CarrierRead);
                    let _ = downlink_tx.send(Err(err.unwrap_err())).await;
                    return;
                },
            };
            match msg {
                CarrierFrame::Binary(bytes) => {
                    if downlink_tx.send(Ok(bytes)).await.is_err() {
                        return;
                    }
                },
                CarrierFrame::Close(_) => {
                    let _ = downlink_tx.send(Err(anyhow::Error::from(CarrierClosed))).await;
                    return;
                },
                CarrierFrame::Ping(payload) => {
                    let _ = reader_ctrl_tx.try_send(CarrierFrame::Pong(payload));
                },
                CarrierFrame::Pong(_) => {},
                CarrierFrame::Text(_) => {
                    let _ = downlink_tx
                        .send(Err(anyhow!("unexpected text websocket frame")))
                        .await;
                    return;
                },
            }
        }
    });
    WsDatagramChannel {
        data_tx: handles.data_tx,
        downlink_rx: Mutex::new(downlink_rx),
        _writer_task: handles.task,
        writer_exit: handles.exit_rx,
        _reader_task: AbortOnDrop::new(reader_task),
        _keepalive_task: keepalive_task,
    }
}

#[cfg(test)]
#[path = "tests/frame_io_stream.rs"]
mod tests;
