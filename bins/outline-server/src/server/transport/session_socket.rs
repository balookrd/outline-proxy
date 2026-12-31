use std::sync::Arc;

use anyhow::Result;
use bytes::Bytes;
use outline_wire::padding::PaddingScheme;
use tokio::sync::mpsc;

use crate::{
    metrics::{AppProtocol, Protocol},
    server::nat::UdpResponseSender,
};

/// Frame classification the relay loop matches on. Named neutrally because the
/// only implementor left is the XHTTP duplex (the WebSocket carriers are gone):
/// its `Pong` is the relay's own keepalive no-op, not a wire frame.
pub(super) enum SessionFrame {
    Binary(Bytes),
    Close,
    Pong,
}

/// A bidirectional session carrier the generic relay engines
/// (`run_tcp_relay`, `run_udp_relay`, `run_vless_relay`) pump bytes over.
/// The WebSocket impls (`AxumWs`, `H3Ws`) were removed; `XhttpDuplex` is the
/// sole implementor.
pub(super) trait SessionSocket: Send + Sized + 'static {
    type Msg: Send + 'static;
    type Reader: Send + 'static;
    type Writer: Send + 'static;

    fn split_io(self) -> (Self::Reader, Self::Writer);
    fn recv(
        reader: &mut Self::Reader,
    ) -> impl Future<Output = Result<Option<Self::Msg>>> + Send + '_;
    fn send(
        writer: &mut Self::Writer,
        msg: Self::Msg,
    ) -> impl Future<Output = Result<()>> + Send + '_;
    fn finish(writer: &mut Self::Writer) -> impl Future<Output = ()> + Send + '_;
    /// Flush any control-frame responses the transport buffered but has not
    /// yet written. The per-session writer task calls this on a timer
    /// (`CONTROL_FLUSH_INTERVAL_SECS`) so a quiet channel still delivers
    /// a buffered response. `XhttpDuplex` has no on-wire control frames, so
    /// its flush is a no-op (keepalive is handled out-of-band via `touch()`).
    fn flush(writer: &mut Self::Writer) -> impl Future<Output = Result<()>> + Send + '_;
    /// Whether this carrier multiplexes frames over an HTTP/3 (QUIC) stream.
    /// XHTTP rides h2/h3 underneath but emits no server-originated Ping, so it
    /// reports `false` and keeps the relay's normal keepalive-tick bookkeeping.
    fn is_h3() -> bool;
    /// Whether absence of inbound application frames past `pong_deadline`
    /// proves the peer is gone. Only carriers with an on-wire Ping/Pong
    /// exchange can assert that; XHTTP keepalive is an out-of-band `Noop`
    /// that touches the registry without producing an inbound frame, so it
    /// must not trip the relay's pong-deadline reap on a quiet download-only
    /// stream.
    fn has_pong_liveness() -> bool {
        true
    }
    fn classify(msg: Self::Msg) -> SessionFrame;
    fn binary_msg(data: Bytes) -> Self::Msg;
    fn close_msg() -> Self::Msg;
    /// Close frame asking the client to retry the same request. XHTTP has no
    /// equivalent of RFC 6455 code 1013, so this falls back to a plain close.
    fn close_try_again_msg() -> Self::Msg;
    fn ping_msg() -> Self::Msg;
    fn binary_len(msg: &Self::Msg) -> Option<usize>;
    /// Approximate payload length of a frame, regardless of kind. Used by
    /// the probe-sink helper to cap how many bytes of junk a rejected peer
    /// can drain before we close.
    fn msg_len(msg: &Self::Msg) -> usize;
    /// Build the per-session UDP downlink sender. `scheme` is the carrier
    /// padding resolved for the path: when enabled, the sender frames every
    /// downlink datagram (so the encrypted SS packet size no longer leaks);
    /// disabled keeps the plain wire. Mirrors the per-path TCP padding.
    fn make_udp_response_sender(
        tx: mpsc::Sender<Self::Msg>,
        protocol: Protocol,
        app_protocol: AppProtocol,
        scheme: PaddingScheme,
        monitor: Option<Arc<super::throughput_monitor::ThroughputMonitor>>,
    ) -> UdpResponseSender;
}
