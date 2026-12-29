mod reader;
mod writer;

pub use reader::{CarrierReadDiag, CarrierTcpReader, SocketTcpReader, TcpShadowsocksReader};
pub use writer::{CarrierTcpWriter, SocketTcpWriter, TcpShadowsocksWriter};

use crate::owf::{OwfTcpReader, OwfTcpWriter};
use crate::vless::{VlessTcpReader, VlessTcpWriter};

use crate::TransportMode;
use anyhow::Result;
use bytes::Bytes;

// ---------------------------------------------------------------------------
// Enum wrappers for mixed-transport storage
// ---------------------------------------------------------------------------

/// Owns either a WebSocket, plain-socket Shadowsocks, VLESS, or OWF writer.
/// Use the concrete aliases (`CarrierTcpWriter` / `SocketTcpWriter`) when the
/// transport kind is statically known at the call site.
pub enum TcpWriter {
    Carrier(CarrierTcpWriter),
    Socket(SocketTcpWriter),
    Vless(VlessTcpWriter),
    Owf(OwfTcpWriter),
}

impl TcpWriter {
    pub fn request_salt(&self) -> Option<[u8; 32]> {
        match self {
            Self::Carrier(w) => w.request_salt(),
            Self::Socket(w) => w.request_salt(),
            Self::Vless(_) | Self::Owf(_) => None,
        }
    }

    pub fn supports_half_close(&self) -> bool {
        match self {
            Self::Carrier(w) => w.supports_half_close(),
            Self::Socket(w) => w.supports_half_close(),
            Self::Vless(w) => w.supports_half_close(),
            Self::Owf(w) => w.supports_half_close(),
        }
    }

    /// Actual OWF carrier mode when this writer is OWF; `None` for other transports.
    pub fn owf_carrier_mode(&self) -> Option<TransportMode> {
        match self {
            Self::Owf(w) => Some(w.carrier_mode()),
            _ => None,
        }
    }

    pub fn has_pending_open(&self) -> bool {
        match self {
            Self::Owf(w) => w.has_pending_open(),
            _ => false,
        }
    }

    pub async fn flush_pending_open(&mut self) -> Result<()> {
        match self {
            Self::Owf(w) => w.flush_pending_open().await,
            _ => Ok(()),
        }
    }

    pub async fn send_chunk(&mut self, payload: &[u8]) -> Result<()> {
        match self {
            Self::Carrier(w) => w.send_chunk(payload).await,
            Self::Socket(w) => w.send_chunk(payload).await,
            Self::Vless(w) => w.send_chunk(payload).await,
            Self::Owf(w) => w.send_chunk(payload).await,
        }
    }

    pub async fn send_keepalive(&mut self) -> Result<()> {
        match self {
            Self::Carrier(w) => w.send_keepalive().await,
            Self::Socket(w) => w.send_keepalive().await,
            Self::Vless(w) => w.send_keepalive().await,
            Self::Owf(w) => w.send_keepalive().await,
        }
    }

    pub async fn close(&mut self) -> Result<()> {
        match self {
            Self::Carrier(w) => w.close().await,
            Self::Socket(w) => w.close().await,
            Self::Vless(w) => w.close().await,
            Self::Owf(w) => w.finish().await,
        }
    }

    /// Local cancellation of an OWF TCP stream (`Reset(Abort)` +
    /// `client_cancel`); non-OWF transports fall back to a clean close.
    pub async fn cancel_local_close(&mut self) -> Result<()> {
        match self {
            Self::Owf(w) => w.cancel_local_close().await,
            _ => self.close().await,
        }
    }

    /// Retires the writer for migration without emitting an application-level
    /// `FIN` frame on OWF carriers so the server parks the session instead of
    /// closing it. Non-OWF transports fall back to [`Self::close`].
    pub async fn retire_for_migration(&mut self) -> Result<()> {
        match self {
            Self::Owf(w) => w.retire_for_migration().await,
            _ => self.close().await,
        }
    }
}

/// Owns either a WebSocket, plain-socket Shadowsocks, VLESS, or OWF reader.
pub enum TcpReader {
    // Boxed: `CarrierTcpReader` is by far the largest variant (WS stream + decode
    // buffer + padding decoder + diag), so inlining it would bloat every
    // `TcpReader` move. The box keeps the enum small.
    Carrier(Box<CarrierTcpReader>),
    Socket(SocketTcpReader),
    Vless(VlessTcpReader),
    Owf(OwfTcpReader),
}

impl TcpReader {
    /// Actual OWF carrier mode when this reader is OWF; `None` for other transports.
    pub fn owf_carrier_mode(&self) -> Option<TransportMode> {
        match self {
            Self::Owf(r) => Some(r.carrier_mode()),
            _ => None,
        }
    }

    pub fn with_request_salt(self, salt: Option<[u8; 32]>) -> Self {
        match self {
            Self::Carrier(r) => Self::Carrier(Box::new(r.with_request_salt(salt))),
            Self::Socket(r) => Self::Socket(r.with_request_salt(salt)),
            Self::Vless(r) => Self::Vless(r),
            Self::Owf(r) => Self::Owf(r),
        }
    }

    /// Installs a carrier control-signal handler (server-initiated downstream
    /// throttle). Acts on the padded WS carriers — VLESS-over-WS and
    /// SS-over-WS — whose readers decode the control cover frame; the
    /// raw-socket variant ignores the call.
    pub fn with_throttle_handle(self, handle: crate::ThrottleSignalHandle) -> Self {
        match self {
            Self::Vless(r) => Self::Vless(r.with_throttle_handle(handle)),
            Self::Carrier(r) => Self::Carrier(Box::new(r.with_throttle_handle(handle))),
            other => other,
        }
    }

    /// Attach diagnostic context to a WebSocket reader; no-op for socket readers.
    /// VLESS reader takes its diag at construction (in `vless_tcp_pair_from_ws`),
    /// so this is a no-op for `Vless` here.
    pub fn with_diag(self, diag: CarrierReadDiag) -> Self {
        match self {
            Self::Carrier(r) => Self::Carrier(Box::new(r.with_diag(diag))),
            other => other,
        }
    }

    /// Tells the inner reader to expect a v1 Ack-Prefix control
    /// frame as the very first payload bytes after handshake.
    /// Forwarded to the WS (SS-WS) and VLESS variants — the
    /// Socket variant ignores the call so callers can wire it
    /// unconditionally regardless of negotiation outcome.
    pub fn with_expect_ack_prefix(self, expect: bool) -> Self {
        match self {
            Self::Carrier(r) => Self::Carrier(Box::new(r.with_expect_ack_prefix(expect))),
            Self::Vless(r) => Self::Vless(r.with_expect_ack_prefix(expect)),
            other => other,
        }
    }

    /// Tells the reader to expect a v2 Symmetric Downlink Replay
    /// frame after the v1 control frame on a resume hit. Forwarded
    /// to the WS / VLESS variants; Socket ignores it.
    pub fn with_expect_downlink_replay(self, expect: bool) -> Self {
        match self {
            Self::Carrier(r) => Self::Carrier(Box::new(r.with_expect_downlink_replay(expect))),
            Self::Vless(r) => Self::Vless(r.with_expect_downlink_replay(expect)),
            other => other,
        }
    }

    /// Returns the server-issued `SessionId` parsed from `OPEN_OK` for OWF
    /// streams, or `None` for other transports / when not issued.
    pub fn issued_session_id(&self) -> Option<crate::resumption::SessionId> {
        match self {
            Self::Owf(r) => r.issued_session_id(),
            _ => None,
        }
    }

    /// Returns a shared handle to the server-issued `SessionId` cell on OWF
    /// streams so callers can observe it even if a downlink task is aborted
    /// between `OPEN_OK` and the first `DATA` frame.
    pub fn shared_issued_session(
        &self,
    ) -> Option<std::sync::Arc<std::sync::OnceLock<crate::resumption::SessionId>>> {
        match self {
            Self::Owf(r) => Some(r.shared_issued_session()),
            _ => None,
        }
    }

    /// Returns the server-reported `up_acked` byte offset parsed from
    /// the v1 Ack-Prefix control frame. `None` for non-negotiating
    /// variants (Socket) and for negotiating variants where the prefix
    /// has not yet been parsed.
    pub fn upstream_acked_offset(&self) -> Option<u64> {
        match self {
            Self::Carrier(r) => r.upstream_acked_offset(),
            Self::Vless(r) => r.upstream_acked_offset(),
            Self::Owf(r) => r.upstream_acked_offset(),
            Self::Socket(_) => None,
        }
    }

    /// Drives the v1 Ack-Prefix control frame consume up-front,
    /// bounded by `timeout`. On success the parsed offset is parked
    /// on the inner reader and returned; subsequent
    /// [`Self::upstream_acked_offset`] calls observe the same value.
    /// `Ok(None)` on no-op (protocol not negotiated, prefix already
    /// consumed, or the reader is a non-negotiating variant).
    ///
    /// Forwarded to the WS (SS-WS), VLESS, and OWF variants. The Socket
    /// variant returns `Ok(None)` without touching the network.
    pub async fn consume_ack_prefix_with_timeout(
        &mut self,
        timeout: std::time::Duration,
    ) -> anyhow::Result<Option<u64>> {
        match self {
            Self::Carrier(r) => r.consume_ack_prefix_with_timeout(timeout).await,
            Self::Vless(r) => r.consume_ack_prefix_with_timeout(timeout).await,
            Self::Owf(r) => r.consume_ack_prefix_with_timeout(timeout).await,
            Self::Socket(_) => Ok(None),
        }
    }

    /// Drives the v2 Symmetric Downlink Replay frame consume,
    /// bounded by `timeout` and capped by `max_bytes`. Surfaces the
    /// outcome (`Replay(payload)` / `Truncated`) to the caller, or
    /// `Ok(None)` when v2 is not engaged on this reader / variant.
    pub async fn consume_downlink_replay_with_timeout(
        &mut self,
        timeout: std::time::Duration,
        max_bytes: usize,
    ) -> anyhow::Result<Option<crate::downlink_replay::DownlinkReplayOutcome>> {
        match self {
            Self::Carrier(r) => r.consume_downlink_replay_with_timeout(timeout, max_bytes).await,
            Self::Vless(r) => r.consume_downlink_replay_with_timeout(timeout, max_bytes).await,
            Self::Owf(r) => r.consume_downlink_replay_with_timeout(timeout, max_bytes).await,
            Self::Socket(_) => Ok(None),
        }
    }

    pub fn closed_cleanly(&self) -> bool {
        match self {
            Self::Carrier(r) => r.closed_cleanly,
            Self::Socket(r) => r.closed_cleanly,
            Self::Vless(r) => r.closed_cleanly(),
            Self::Owf(r) => r.closed_cleanly(),
        }
    }

    /// Records `clean_fin` on an OWF reader when the caller sent a clean FIN
    /// and drained the reader, but the reciprocal server FIN did not arrive
    /// before the drain window expired. Preserves any existing terminal cause.
    pub fn mark_clean_fin_if_unset(&mut self) {
        if let Self::Owf(r) = self {
            r.mark_clean_fin_if_unset();
        }
    }

    pub async fn read_chunk(&mut self) -> Result<Bytes> {
        match self {
            Self::Carrier(r) => r.read_chunk().await,
            Self::Socket(r) => r.read_chunk().await,
            Self::Vless(r) => r.read_chunk().await,
            Self::Owf(r) => match r.read_chunk().await? {
                Some(chunk) => Ok(chunk),
                None => Err(anyhow::Error::from(crate::CarrierClosed)),
            },
        }
    }
}
