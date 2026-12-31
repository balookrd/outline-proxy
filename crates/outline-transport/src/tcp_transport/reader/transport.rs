use crate::TransportOperation;
use crate::TransportStream;
use crate::carrier_frame::{CLOSE_CODE_TRY_AGAIN, CarrierFrame};
use crate::{CarrierClosed, TryAgain};
use anyhow::{Context, Result, bail};
use bytes::BytesMut;
use futures_util::StreamExt;
use futures_util::stream::SplitStream;
use outline_wire::padding::PaddingDecoder;
use tokio::io::AsyncReadExt;
use tokio::net::tcp::OwnedReadHalf;
use tokio::sync::mpsc;
use tracing::debug;

pub(super) type CarrierStream = SplitStream<TransportStream>;

// XHTTP carriers have no on-wire Ping/Pong framing: the client keepalive
// Ping is dropped by every XHTTP driver and the server keeps the session warm
// out-of-band via `XhttpMsg::Noop`. A read-idle watchdog here would therefore
// only false-fire on a healthy-but-quiet stream (e.g. a long-running upstream
// response); liveness is owned by the HTTP/1, HTTP/2 and HTTP/3 layers and by
// the SOCKS idle watcher.

#[allow(async_fn_in_trait)]
pub trait ReadTransport: Send + 'static {
    async fn read_exact(&mut self, len: usize, closed_cleanly: &mut bool) -> Result<BytesMut>;
    /// Installs a handler for out-of-band carrier control signals (a
    /// server-initiated downstream-throttle notice riding a padding cover
    /// frame). Default no-op: only the padding-aware WS transport recognises
    /// such signals; socket transports ignore the call.
    fn set_throttle_handle(&mut self, _handle: crate::ThrottleSignalHandle) {}
}

/// Diagnostic context attached to a carrier reader so that stream-level EOF
/// logs include the uplink name, target, and — for H2/H3 streams — the shared
/// connection id.  Correlating bursts of EOFs with a single `conn_id` vs many
/// distinguishes "underlying transport died" from "server reset individual
/// streams at the app layer".
#[derive(Clone, Debug, Default)]
pub struct CarrierReadDiag {
    pub conn_id: Option<u64>,
    /// Human-readable carrier mode (`h1`/`h2`/`h3`/…) for EOF / idle-timeout
    /// logs only. Do not gate behaviour on this string — use `is_h3` below.
    pub mode: &'static str,
    /// Authoritative H3 flag, taken from `TransportStream::is_h3()` at
    /// construction (before the stream is split). The read-idle watchdog gates
    /// on THIS, not on the `mode` string, so a mislabelled / empty `mode`
    /// cannot accidentally arm the 300 s watchdog on a healthy-but-quiet H3
    /// stream — on H3 the QUIC layer owns liveness and a server response can
    /// legitimately be silent for minutes.
    pub is_h3: bool,
    pub uplink: String,
    pub target: String,
}

#[doc(hidden)]
pub struct CarrierReadTransport {
    pub(super) stream: CarrierStream,
    pub(super) ctrl_tx: mpsc::Sender<CarrierFrame>,
    pub(super) buffer: BytesMut,
    pub(super) diag: CarrierReadDiag,
    /// `Some` when carrier padding is on: each inbound binary frame is run
    /// through the streaming decoder (which strips pad and yields the original
    /// SS bytes into `buffer`) instead of copied verbatim. `None` keeps the
    /// plain path. Padding-frame boundaries are unrelated to WS/h2/h3 DATA
    /// boundaries, so the decoder state is held across frames here.
    pub(super) padding: Option<PaddingDecoder>,
    /// Reaction for a recognised carrier control signal (set by the dispatch
    /// layer). `None` keeps the transport inert. Only meaningful when `padding`
    /// is `Some`, since control signals ride cover frames.
    pub(super) throttle: Option<crate::ThrottleSignalHandle>,
    /// Fires the throttle handler at most once per carrier.
    pub(super) throttle_fired: bool,
}

impl CarrierReadTransport {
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

impl ReadTransport for CarrierReadTransport {
    fn set_throttle_handle(&mut self, handle: crate::ThrottleSignalHandle) {
        self.throttle = Some(handle);
    }

    async fn read_exact(&mut self, len: usize, closed_cleanly: &mut bool) -> Result<BytesMut> {
        while self.buffer.len() < len {
            let item = self.stream.next().await;
            let next = match item {
                None => {
                    *closed_cleanly = true;
                    debug!(
                        target: "outline_client::session_death",
                        need = len,
                        have = self.buffer.len(),
                        uplink = %self.diag.uplink,
                        target_addr = %self.diag.target,
                        mode = self.diag.mode,
                        conn_id = ?self.diag.conn_id,
                        "reader: carrier stream returned None (EOF without Close frame)"
                    );
                    return Err(anyhow::Error::from(CarrierClosed));
                },
                Some(Ok(msg)) => msg,
                Some(Err(e)) => {
                    debug!(
                        target: "outline_client::session_death",
                        need = len,
                        have = self.buffer.len(),
                        uplink = %self.diag.uplink,
                        target_addr = %self.diag.target,
                        mode = self.diag.mode,
                        conn_id = ?self.diag.conn_id,
                        error = %format!("{e}"),
                        "reader: carrier stream yielded error"
                    );
                    // Use Result-form .context() so the typed marker is
                    // preserved in the anyhow chain for downcast_ref (anyhow
                    // only preserves typed context when applied to Result,
                    // not when applied to an already-constructed Error).
                    return Err(e).context(TransportOperation::CarrierRead);
                },
            };

            match next {
                CarrierFrame::Binary(bytes) => {
                    // Padding on: strip the framing, append recovered SS bytes.
                    // A cover frame (real_len = 0) yields nothing and is dropped
                    // here transparently; it may also carry an out-of-band
                    // control signal, surfaced via `take_control`.
                    let signal = match self.padding.as_mut() {
                        Some(decoder) => {
                            decoder.push(&bytes, &mut self.buffer);
                            decoder.take_control()
                        },
                        None => {
                            self.buffer.extend_from_slice(&bytes);
                            None
                        },
                    };
                    // `self.padding`'s borrow ends above (NLL), freeing `self`
                    // for the throttle handler.
                    if let Some(sig) = signal {
                        self.fire_throttle(sig);
                    }
                },
                CarrierFrame::Close(frame) => {
                    // RFC 6455 code 1013 "Try Again Later" means the server
                    // could not reach the upstream target but the request
                    // itself is valid.  Treat it the same as a TCP RST:
                    // closed_cleanly stays false so the proxy layer retries
                    // on the same or a different uplink.  All other close
                    // codes are normal terminations (closed_cleanly = true).
                    let try_again = frame
                        .as_ref()
                        .map(|f| f.code == CLOSE_CODE_TRY_AGAIN)
                        .unwrap_or(false);
                    if !try_again {
                        *closed_cleanly = true;
                    }
                    debug!(
                        target: "outline_client::session_death",
                        try_again,
                        frame = ?frame,
                        "reader: carrier received Close frame from upstream"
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
                CarrierFrame::Text(_) => bail!("unexpected text carrier frame"),
            }
        }

        // Zero-copy hand-off: `split_to` returns `[0, len)` sharing the buffer's
        // allocation and keeps `[len, …)` (any residual payload from the same WS
        // frame) in `self.buffer` for the next record. The old `split_off`
        // copied that residual out into a fresh Vec on every length-block read.
        Ok(self.buffer.split_to(len))
    }
}

#[doc(hidden)]
pub struct SocketReadTransport {
    pub(super) reader: OwnedReadHalf,
}

impl ReadTransport for SocketReadTransport {
    async fn read_exact(&mut self, len: usize, closed_cleanly: &mut bool) -> Result<BytesMut> {
        let mut buf = BytesMut::zeroed(len);
        if let Err(err) = self.reader.read_exact(&mut buf).await {
            if err.kind() == std::io::ErrorKind::UnexpectedEof {
                *closed_cleanly = true;
                bail!("socket closed");
            }
            return Err(err).context("socket read failed");
        }
        Ok(buf)
    }
}
