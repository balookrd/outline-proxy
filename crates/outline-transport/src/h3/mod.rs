// HTTP/3 WebSocket transport — only compiled when the `h3` feature is enabled.
// All H3-specific types, statics, and functions live here so that transport.rs
// is free of scattered #[cfg(feature = "h3")] annotations.
//
// Layout:
//   mod.rs   — stream adapter types (`H3WsStream`, `H3ConnectionGuard`),
//              message-format conversion helpers, URI builder.
//   shared   — connection infrastructure: QUIC/TLS configs, shared endpoints,
//              per-key connect locks, shared-connection cache, connect / gc fns.
//   datagram — client UDP over HTTP/3 datagrams (RFC 9297) on one request
//              stream, with the stream channel as per-packet fallback.
//   no_gso   — QUIC socket wrapper that keeps quinn off UDP GSO, for egress
//              devices without TX checksum offload (`disable_udp_gso`).
//   vendored — gate over the patched `h3` / `sockudo-ws` API surface; every
//              direct sockudo-ws reference lives there (CI-enforced).

mod datagram;
mod no_gso;
mod shared;
pub(crate) mod vendored;

pub(crate) use datagram::{H3DatagramBinding, H3DatagramChannel};

pub(crate) use shared::{
    TrackedEndpoint, choose_slot, classify_h3_close, clear_shared_h3_connections, client_endpoint,
    connect_websocket_h3, gc_shared_h3_connections, is_expected_h3_close, record_datagram_drop,
};

use std::sync::Arc;

use anyhow::{Context, Result};
use bytes::Bytes;
use futures_util::{Sink, Stream};
use http::Uri;
use pin_project_lite::pin_project;
use tokio_tungstenite::tungstenite::protocol::frame::{CloseFrame, Utf8Bytes, coding::CloseCode};
use tokio_tungstenite::tungstenite::{Error as WsError, protocol::Message};

use shared::{CarrierActiveGuard, SharedH3Connection};
use vendored::{RawH3WsStream, SockudoCloseReason, SockudoError, SockudoMessage};

// ── H3WsStream ────────────────────────────────────────────────────────────────

pin_project! {
    pub(crate) struct H3WsStream {
        #[pin]
        inner: RawH3WsStream,
        // Decrements this carrier's live-stream count on drop. Ordered before
        // `_shared_connection` so the count is updated while the carrier is
        // still alive. A plain (non-pinned) field: pin_project drops it
        // normally, running its `Drop`.
        _active: CarrierActiveGuard,
        // Keep the shared connection alive for as long as this websocket stream
        // is active so the underlying HTTP/3 state does not get torn down.
        _shared_connection: Arc<SharedH3Connection>,
    }
}

impl H3WsStream {
    pub(crate) fn is_connection_alive(&self) -> bool {
        self._shared_connection.is_open()
    }

    pub(crate) fn shared_connection_info(&self) -> (u64, &'static str) {
        (self._shared_connection.id, "h3")
    }

    pub(crate) fn loss_probe(&self) -> Option<crate::CarrierLossProbe> {
        Some(self._shared_connection.loss_probe())
    }
}

impl Stream for H3WsStream {
    type Item = Result<SockudoMessage, SockudoError>;

    fn poll_next(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.project().inner.poll_next(cx)
    }
}

impl Sink<SockudoMessage> for H3WsStream {
    type Error = SockudoError;

    fn poll_ready(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.project().inner.poll_ready(cx)
    }

    fn start_send(self: std::pin::Pin<&mut Self>, item: SockudoMessage) -> Result<(), Self::Error> {
        self.project().inner.start_send(item)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.project().inner.poll_flush(cx)
    }

    fn poll_close(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.project().inner.poll_close(cx)
    }
}

// ── H3ConnectionGuard ─────────────────────────────────────────────────────────

/// Sends QUIC `CONNECTION_CLOSE` when dropped so the server is notified
/// immediately rather than waiting for its idle timeout to fire.
pub(crate) struct H3ConnectionGuard(pub(crate) quinn::Connection);

impl Drop for H3ConnectionGuard {
    fn drop(&mut self) {
        // H3_NO_ERROR = 0x100 per RFC 9114 §8.1. Using 0 is not a valid H3
        // application error code and causes some servers to respond with
        // H3_INTERNAL_ERROR, triggering a reconnect storm under load.
        self.0.close(0x100u32.into(), b"websocket stream closed");
    }
}

use crate::url_utils::format_authority;
pub(super) use crate::url_utils::websocket_path;

// ── URI helper ────────────────────────────────────────────────────────────────

pub(super) fn websocket_h3_target_uri(host: &str, port: u16, path: &str) -> Result<Uri> {
    Uri::builder()
        .scheme("https")
        // Browsers leave the scheme's default port out of `:authority`.
        .authority(format_authority(host, (port != 443).then_some(port)))
        .path_and_query(path)
        .build()
        .context("failed to build HTTP/3 websocket target URI")
}

// ── Message conversion (sockudo ↔ tungstenite) ────────────────────────────────

pub(crate) fn sockudo_to_tungstenite_message(message: SockudoMessage) -> Message {
    match message {
        SockudoMessage::Text(bytes) => {
            Message::Text(String::from_utf8_lossy(&bytes).into_owned().into())
        },
        SockudoMessage::Binary(bytes) => Message::Binary(bytes),
        SockudoMessage::Ping(bytes) => Message::Ping(bytes),
        SockudoMessage::Pong(bytes) => Message::Pong(bytes),
        SockudoMessage::Close(reason) => Message::Close(reason.map(sockudo_close_to_tungstenite)),
    }
}

pub(crate) fn tungstenite_to_sockudo_message(message: Message) -> Result<SockudoMessage, WsError> {
    match message {
        Message::Text(text) => Ok(SockudoMessage::Text(Bytes::copy_from_slice(text.as_bytes()))),
        Message::Binary(bytes) => Ok(SockudoMessage::Binary(bytes)),
        Message::Ping(bytes) => Ok(SockudoMessage::Ping(bytes)),
        Message::Pong(bytes) => Ok(SockudoMessage::Pong(bytes)),
        Message::Close(frame) => Ok(SockudoMessage::Close(frame.map(tungstenite_close_to_sockudo))),
        Message::Frame(_) => Err(WsError::Io(std::io::Error::other(
            "raw websocket frames are not supported by the h3 transport adapter",
        ))),
    }
}

pub(crate) fn sockudo_to_ws_error(error: SockudoError) -> WsError {
    WsError::Io(std::io::Error::other(error.to_string()))
}

fn sockudo_close_to_tungstenite(reason: SockudoCloseReason) -> CloseFrame {
    CloseFrame {
        code: CloseCode::from(reason.code),
        reason: Utf8Bytes::from(reason.reason),
    }
}

fn tungstenite_close_to_sockudo(frame: CloseFrame) -> SockudoCloseReason {
    SockudoCloseReason::new(u16::from(frame.code), frame.reason.to_string())
}
