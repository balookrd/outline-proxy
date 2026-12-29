//! Neutral carrier frame and error types.
//!
//! These replace `tungstenite::Message` / `tungstenite::Error` as the frame
//! vocabulary of the byte-stream carriers after WebSocket was removed. The
//! XHTTP carrier emits `Binary` (payload), `Close` (downlink GET end) and the
//! `Ping`/`Pong` control variants, exactly as the WS carriers did; the
//! frame layer above (`frame_io`, the TCP/UDP/VLESS writers and readers) is
//! unchanged apart from the type name.

use std::fmt;

use bytes::Bytes;

/// One frame on a byte-stream carrier (formerly `tungstenite::Message`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CarrierFrame {
    /// A payload chunk. For the XHTTP carrier this is a slice of the downlink
    /// byte stream (a body frame), or a length-prefixed UDP record when
    /// `X-Outline-Udp-Records` was negotiated.
    Binary(Bytes),
    /// Text frame. Never produced by a well-behaved peer; surfaced so the
    /// reader can reject it with a clear error.
    Text(String),
    Ping(Bytes),
    Pong(Bytes),
    /// `Some` carries a close code + reason, `None` a bare close.
    Close(Option<CarrierClose>),
}

/// Close reason carried by a [`CarrierFrame::Close`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CarrierClose {
    pub code: u16,
    pub reason: String,
}

/// RFC 6455 close code 1013 "Try Again Later" — the server's per-target
/// signal that it could not reach the upstream destination.
pub const CLOSE_CODE_TRY_AGAIN: u16 = 1013;

/// Error type of the carrier frame streams (formerly `tungstenite::Error`).
///
/// The writer diagnostics (`carrier_writer_diag`) match the typed variants to
/// separate "the carrier was already closed" (quiet) from a genuine write
/// failure (kept at `warn!`).
#[derive(Debug)]
pub enum CarrierError {
    /// The carrier was already closed (normal end of the close handshake, or
    /// a write racing it).
    Closed,
    /// A send was attempted after the carrier closed.
    SendAfterClosing,
    /// Underlying I/O error.
    Io(std::io::Error),
    /// Any other error. The source is boxed rather than flattened to a string
    /// so its `Display`, `source()` chain and downcast identity survive `{:#}`
    /// formatting and chain-walking classification.
    Other(Box<dyn std::error::Error + Send + Sync + 'static>),
}

/// Leaf error for a bare message (no underlying source).
#[derive(Debug)]
struct MessageError(String);

impl fmt::Display for MessageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for MessageError {}

impl CarrierError {
    pub fn io(error: std::io::Error) -> Self {
        Self::Io(error)
    }

    /// Wrap an arbitrary source error, preserving its chain and downcast type.
    pub fn other<E>(error: E) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        Self::Other(Box::new(error))
    }

    /// Build from a bare message when there is no source error to carry.
    pub fn message(msg: impl Into<String>) -> Self {
        Self::Other(Box::new(MessageError(msg.into())))
    }
}

impl fmt::Display for CarrierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => f.write_str("carrier already closed"),
            Self::SendAfterClosing => f.write_str("sending after carrier closed"),
            Self::Io(e) => write!(f, "carrier I/O error: {e}"),
            Self::Other(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for CarrierError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Other(e) => Some(e.as_ref()),
            Self::Closed | Self::SendAfterClosing => None,
        }
    }
}

#[cfg(test)]
#[path = "tests/carrier_frame.rs"]
mod tests;
