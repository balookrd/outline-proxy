//! Client-side OWF TCP transport over HTTP/3 and HTTP/2 stream-one.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use bytes::{Buf, Bytes, BytesMut};
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Version};
use http_body_util::{BodyExt, StreamBody};
use hyper::body::Frame;
use hyper::client::conn::http2;
use outline_wire::early_shape::{EarlyShaper, ShapeDirection};
use outline_wire::owf::{
    AcceptMarkerCheck, H2_DATA_PAYLOAD_MAX, MAX_FRAME_LEN, OwfAuthKey, OwfFrame, OwfFrameEncoder,
    OwfOpenMode, OwfOpenOk, OwfOpenStatus, OwfResetCode, OwfResumeHit, OwfStreamDecoder,
    compute_accept_tag, try_encode_frame_into, udp_frame_body_len, verify_accept_marker_prefix,
};
use rand::RngExt;
use socks5_proto::TargetAddr;
use tokio::sync::watch;
use tokio::time::{Instant, timeout, timeout_at};
#[cfg(not(feature = "h3"))]
use tracing::debug;
use tracing::warn;
use url::Url;

use crate::carrier_padding::draw_in;
use crate::config::TransportMode;
use crate::dial_plan::DialNetworkOptions;
use crate::dial_timeouts::fresh_connect_timeout;
use crate::dns::resolve_host_with_preference;
use crate::dns_cache::DnsCache;
use crate::downlink_replay::DownlinkReplayOutcome;
use crate::find_typed;
use crate::request_headers::{CarrierSlots, HttpVersion, RequestKind, browser_headers};
use crate::resumption::SessionId;
use crate::xhttp::authority_for;
use crate::{
    OwfCarrierBroken, OwfConfigRejected, OwfServerReset, OwfUpstreamReset, TargetConnectRejected,
    TransportOperation, WsClosed,
    xhttp_mode_cache::{self, ModeNamespace},
};

pub(super) fn tag_endpoint_unreachable_if_l4(err: anyhow::Error) -> anyhow::Error {
    if find_typed::<crate::L4ConnectError>(&err).is_some()
        && find_typed::<crate::EndpointUnreachable>(&err).is_none()
    {
        err.context(crate::EndpointUnreachable)
    } else {
        err
    }
}

#[cfg(feature = "h3")]
fn is_h3_goaway_or_closing(err: &anyhow::Error) -> bool {
    let msg = format!("{err:#}").to_ascii_lowercase();
    msg.contains("goaway") || msg.contains("closing") || msg.contains("h3_no_error")
}

pub(super) enum OwfUdpReadError {
    Plain(anyhow::Error),
    ResetAndFail(anyhow::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OwfTerminalCause {
    CleanFin,
    UpstreamReset,
    ServerReset(OwfResetCode),
    TargetRejected(OwfOpenStatus),
}

#[derive(Default)]
pub(super) struct OwfTerminalState {
    cause: parking_lot::Mutex<Option<OwfTerminalCause>>,
    open_sent: AtomicBool,
    open_notify: tokio::sync::Notify,
}

impl OwfTerminalState {
    pub(super) fn mark_open_sent(&self) {
        if !self.open_sent.swap(true, Ordering::Release) {
            self.open_notify.notify_waiters();
        }
    }

    pub(super) async fn wait_open_sent(&self) {
        loop {
            let notified = self.open_notify.notified();
            if self.open_sent.load(Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }

    pub(super) fn set(&self, cause: OwfTerminalCause) {
        let mut guard = self.cause.lock();
        if guard.is_none() {
            *guard = Some(cause);
        }
    }

    pub(super) fn get(&self) -> Option<OwfTerminalCause> {
        *self.cause.lock()
    }

    pub(super) fn writer_error(
        &self,
        context: &str,
        raw_err: Option<anyhow::Error>,
    ) -> anyhow::Error {
        match self.get() {
            Some(OwfTerminalCause::CleanFin) => {
                anyhow!("{context}: OWF stream closed by FIN").context(WsClosed)
            },
            Some(OwfTerminalCause::UpstreamReset) => {
                anyhow!("{context}: OWF upstream target reset").context(OwfUpstreamReset)
            },
            Some(OwfTerminalCause::ServerReset(code)) => {
                anyhow!("{context}: OWF server reset ({code:?})").context(OwfServerReset(code))
            },
            Some(OwfTerminalCause::TargetRejected(status)) => {
                anyhow!("{context}: OWF OPEN_OK rejected ({status:?})")
                    .context(TargetConnectRejected(status))
            },
            None => match raw_err {
                Some(err) => err.context(context.to_owned()).context(OwfCarrierBroken),
                None => anyhow!("{context}").context(OwfCarrierBroken),
            },
        }
    }
}

fn peer_reset_error(context: impl std::fmt::Display, code: OwfResetCode) -> anyhow::Error {
    let err = anyhow!("{context}: {code:?}");
    match code {
        OwfResetCode::UpstreamReset => err.context(OwfUpstreamReset),
        OwfResetCode::Abort | OwfResetCode::ResourceLimit => err.context(OwfServerReset(code)),
        OwfResetCode::ProtocolError => err,
    }
}

use super::cookie_cache::{OwfCookieCache, fresh_cookie_header, global_cookie_cache};
use super::h2_pool::{OwfH2Body, PooledH2Session, PooledOwfH2Carrier};

/// Maximum time to wait for `OPEN_OK` after sending `OPEN` (+ initial `DATA`).
pub const OPEN_OK_TIMEOUT: Duration = Duration::from_secs(14);

/// Maximum random per-write `PAD` frame body length (always enabled).
pub(super) const OWF_PAD_MAX: usize = 256;
const MAX_H1_POST_PAYLOAD: usize = 240 * 1024;

/// Origin of an OWF dial (`Traffic` honours the per-host downgrade cache;
/// `Probe` bypasses the cache to test the requested carrier directly).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DialSource {
    #[default]
    Traffic,
    Probe,
}

impl DialSource {
    pub(super) const fn as_metric_source(self) -> &'static str {
        match self {
            Self::Traffic => "traffic",
            Self::Probe => "probe",
        }
    }
}

/// Dial parameters for [`connect_owf_tcp`].
#[derive(Clone)]
pub struct OwfDialOptions<'a> {
    pub cache: &'a DnsCache,
    pub url: &'a Url,
    pub mode: TransportMode,
    pub source: DialSource,
    pub network: DialNetworkOptions,
    pub target: TargetAddr,
    pub auth_key: &'a OwfAuthKey,
    pub cookie_name: &'a str,
    pub cookie_cache: Option<&'a OwfCookieCache>,
    pub resume_capable: bool,
    pub home_affinity: Option<SessionId>,
    pub resume: Option<(SessionId, u64)>,
    pub on_session_id: Option<Arc<dyn Fn(SessionId) + Send + Sync>>,
}

#[cfg(feature = "h3")]
pub(super) struct OwfH3ClientDatagram {
    pub(super) connection: quinn::Connection,
    pub(super) quarter_stream_id: u64,
    pub(super) registration: outline_wire::h3_datagram::DatagramRegistration,
}

/// Result of opening an OWF TCP stream over HTTP/3 or HTTP/2.
pub struct ConnectedOwfTcp {
    pub writer: OwfTcpWriter,
    pub reader: OwfTcpReader,
    /// Set when an `XhttpH3` dial fell back to `XhttpH2`.
    pub downgraded_from: Option<TransportMode>,
    /// Live carrier loss probe for the underlying QUIC or TCP socket.
    pub loss_probe: Option<crate::CarrierLossProbe>,
    /// RFC 9297 H3 `DATAGRAM` route (only populated for UDP streams on H3 carriers with datagrams).
    #[cfg(feature = "h3")]
    pub(super) h3_datagram: Option<OwfH3ClientDatagram>,
}

type H2BodyFrameTx = crate::carrier_queue::BudgetedSender<Result<Frame<Bytes>, std::io::Error>>;

#[derive(Clone, Debug, PartialEq, Eq)]
enum H2StreamControl {
    Active,
    ResetThenAbort(Bytes),
    AbortOnly,
}

enum EitherAbortOrRecv {
    Abort(std::result::Result<(), watch::error::RecvError>),
    Recv(Option<crate::carrier_queue::Queued<Result<Frame<Bytes>, std::io::Error>>>),
}

#[cfg(feature = "h3")]
type H3SendHalf = h3::client::RequestStream<
    <h3_quinn::BidiStream<Bytes> as h3::quic::BidiStream<Bytes>>::SendStream,
    Bytes,
>;

enum WriterSink {
    H1 {
        h1_guard: Arc<super::h1::OwfH1FlowLifetime>,
    },
    H2 {
        frame_tx: H2BodyFrameTx,
        _h2_session: Arc<PooledH2Session>,
    },
    #[cfg(feature = "h3")]
    H3 { h3_guard: Arc<H3StreamLifetime> },
}

#[derive(Clone, Copy)]
enum WriterKind {
    H1,
    H2,
    #[cfg(feature = "h3")]
    H3,
}

#[cfg(feature = "h3")]
struct H3StreamLifetime {
    _send_request: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    _carrier: Option<Arc<dyn crate::CarrierLossCounters>>,
    send_half: tokio::sync::Mutex<Option<Box<H3SendHalf>>>,
}

#[cfg(feature = "h3")]
impl H3StreamLifetime {
    async fn finish_send_without_fin(&self) -> Result<()> {
        let mut guard = self.send_half.lock().await;
        let Some(mut send_half) = guard.take() else {
            return Ok(());
        };
        if let Err(err) = send_half.finish().await {
            let _ = crate::h3::vendored::finish_send_side_without_grease(&mut send_half).await;
            return Err(anyhow!(err)).context("OWF H3 finish without FIN failed");
        }
        Ok(())
    }
}

enum ReaderSource {
    H1 {
        body: hyper::body::Incoming,
        h1_guard: Arc<super::h1::OwfH1FlowLifetime>,
        aborted: bool,
    },
    H2 {
        body: hyper::body::Incoming,
        abort_tx: watch::Sender<H2StreamControl>,
        _h2_session: Arc<PooledH2Session>,
        aborted: bool,
    },
    #[cfg(feature = "h3")]
    H3 {
        recv_half: h3::client::RequestStream<
            <h3_quinn::BidiStream<Bytes> as h3::quic::BidiStream<Bytes>>::RecvStream,
            Bytes,
        >,
        h3_guard: Arc<H3StreamLifetime>,
        aborted: bool,
    },
}

pub(super) struct OwfOpenInit {
    pub(super) target: TargetAddr,
    pub(super) resume_capable: bool,
    pub(super) home_affinity: Option<SessionId>,
    pub(super) resume: Option<(SessionId, u64)>,
    pub(super) is_udp: bool,
    pub(super) dgram_capable: bool,
}

impl OwfOpenInit {
    fn into_frame(self) -> OwfFrame {
        match self.resume {
            Some((session_id, down_acked)) => OwfFrame::Open(OwfOpenMode::Resume {
                is_udp: self.is_udp,
                dgram_capable: self.dgram_capable,
                session_id,
                down_acked,
            }),
            None => OwfFrame::Open(OwfOpenMode::Fresh {
                is_udp: self.is_udp,
                resume_capable: self.resume_capable,
                dgram_capable: self.dgram_capable,
                target: self.target,
                home_affinity: self.home_affinity,
            }),
        }
    }
}

pub(super) struct OwfReaderResumeInit {
    pub(super) issued_session: Arc<OnceLock<SessionId>>,
    pub(super) on_session_id: Option<Arc<dyn Fn(SessionId) + Send + Sync>>,
    pub(super) expect_resume_hit: bool,
    pub(super) terminal: Arc<OwfTerminalState>,
}

/// Client-side OWF TCP uplink writer.
///
/// Unconditionally applies `0..=256` B random `PAD` frames and (on H2)
/// [`EarlyShaper`] with `covers_allowed = true` and `H2_DATA_PAYLOAD_MAX`
/// record packing.
pub struct OwfTcpWriter {
    sink: Option<WriterSink>,
    pending_open: Option<OwfFrame>,
    shaper: Option<EarlyShaper>,
    kind: WriterKind,
    finished: bool,
    issued_session: Arc<OnceLock<SessionId>>,
    terminal: Arc<OwfTerminalState>,
    _lifetime: Option<Arc<crate::UpstreamTransportGuard>>,
}

impl Drop for OwfTcpWriter {
    fn drop(&mut self) {
        self.terminal.mark_open_sent();
    }
}

impl OwfTcpWriter {
    fn from_parts(
        sink: WriterSink,
        kind: WriterKind,
        shaper: Option<EarlyShaper>,
        open: OwfOpenInit,
        issued_session: Arc<OnceLock<SessionId>>,
        terminal: Arc<OwfTerminalState>,
    ) -> Self {
        Self {
            sink: Some(sink),
            pending_open: Some(open.into_frame()),
            shaper,
            kind,
            finished: false,
            issued_session,
            terminal,
            _lifetime: None,
        }
    }

    pub(super) fn new_h1(
        h1_guard: Arc<super::h1::OwfH1FlowLifetime>,
        open: OwfOpenInit,
        issued_session: Arc<OnceLock<SessionId>>,
        terminal: Arc<OwfTerminalState>,
    ) -> Self {
        Self::from_parts(
            WriterSink::H1 { h1_guard },
            WriterKind::H1,
            None,
            open,
            issued_session,
            terminal,
        )
    }

    fn new_h2(
        frame_tx: H2BodyFrameTx,
        h2_session: Arc<PooledH2Session>,
        open: OwfOpenInit,
        issued_session: Arc<OnceLock<SessionId>>,
        terminal: Arc<OwfTerminalState>,
    ) -> Self {
        let shaper = (!open.is_udp).then(|| {
            EarlyShaper::new(ShapeDirection::ClientToServer, true, &mut draw_in(&mut rand::rng()))
        });
        Self::from_parts(
            WriterSink::H2 { frame_tx, _h2_session: h2_session },
            WriterKind::H2,
            shaper,
            open,
            issued_session,
            terminal,
        )
    }

    #[cfg(feature = "h3")]
    fn new_h3(
        h3_guard: Arc<H3StreamLifetime>,
        open: OwfOpenInit,
        issued_session: Arc<OnceLock<SessionId>>,
        terminal: Arc<OwfTerminalState>,
    ) -> Self {
        Self::from_parts(
            WriterSink::H3 { h3_guard },
            WriterKind::H3,
            None,
            open,
            issued_session,
            terminal,
        )
    }

    pub(super) fn shared_terminal(&self) -> Arc<OwfTerminalState> {
        Arc::clone(&self.terminal)
    }

    /// Returns the server-issued `SessionId` once `OPEN_OK` has been parsed by
    /// the paired reader.
    pub fn issued_session_id(&self) -> Option<SessionId> {
        self.issued_session.get().copied()
    }

    /// Attach an [`UpstreamTransportGuard`] so transport-lifetime metrics stay
    /// active until this writer is dropped.
    pub fn with_lifetime(mut self, lifetime: Arc<crate::UpstreamTransportGuard>) -> Self {
        self._lifetime = Some(lifetime);
        self
    }

    /// Returns `true` if `OPEN` has not yet been flushed to the stream.
    pub fn has_pending_open(&self) -> bool {
        self.pending_open.is_some()
    }

    /// Updates the `TargetAddr` inside a pending fresh `OPEN` frame prior to the first write.
    pub(super) fn set_open_target(&mut self, new_target: TargetAddr) {
        if let Some(OwfFrame::Open(OwfOpenMode::Fresh { target, .. })) = self.pending_open.as_mut()
        {
            *target = new_target;
        }
    }

    /// Tears down the uplink stream cleanly when closed before `OPEN` was ever sent.
    pub(super) async fn abort_without_open(&mut self) {
        self.pending_open = None;
        self.finished = true;
        match self.sink.take() {
            #[cfg(feature = "h3")]
            Some(WriterSink::H3 { h3_guard }) => {
                if let Some(mut send_half) = h3_guard.send_half.lock().await.take() {
                    let _ =
                        crate::h3::vendored::finish_send_side_without_grease(&mut send_half).await;
                }
            },
            _ => {},
        }
    }

    /// OWF supports half-close via `OwfFrame::Fin`.
    pub fn supports_half_close(&self) -> bool {
        true
    }

    /// Flushes the pending `OPEN` frame (plus random `PAD`) for server-first
    /// protocols when the 50 ms coalescing timer fires without client payload.
    pub async fn flush_pending_open(&mut self) -> Result<()> {
        if self.pending_open.is_none() {
            return Ok(());
        }
        self.send_chunk(&[]).await
    }

    /// Writes `payload` (coalescing any pending `OPEN` frame on the first call).
    pub async fn send_chunk(&mut self, payload: &[u8]) -> Result<()> {
        if self.finished {
            bail!("OWF writer already closed");
        }
        if matches!(self.pending_open, Some(OwfFrame::Open(OwfOpenMode::Resume { .. })))
            && !payload.is_empty()
        {
            bail!("OWF resume stream must flush OPEN and await OPEN_OK before sending DATA");
        }
        let open_frame = self.pending_open.take();
        if open_frame.is_none() && payload.is_empty() {
            return Ok(());
        }
        let had_open = open_frame.is_some();

        let res = match self.kind {
            WriterKind::H1 => self.send_h1_chunk(open_frame.as_ref(), payload).await,
            WriterKind::H2 => self.send_h2_chunk(open_frame.as_ref(), payload).await,
            #[cfg(feature = "h3")]
            WriterKind::H3 => self.send_h3_chunk(open_frame.as_ref(), payload).await,
        };
        if had_open {
            self.terminal.mark_open_sent();
            if res.is_err() {
                self.finished = true;
            }
        }
        res
    }

    async fn send_h1_chunk(&mut self, open_frame: Option<&OwfFrame>, payload: &[u8]) -> Result<()> {
        let posts = {
            let mut rng = rand::rng();
            let mut out = Vec::new();
            let mut current = BytesMut::new();
            if let Some(open) = open_frame {
                try_encode_frame_into(open, &mut current)?;
            }
            let mut offset = 0usize;
            while offset < payload.len() {
                let end = (offset + MAX_FRAME_LEN).min(payload.len());
                let slice = &payload[offset..end];
                let frame_wire_len = 3 + slice.len();
                if !current.is_empty() && current.len() + frame_wire_len > MAX_H1_POST_PAYLOAD {
                    let pad_len = rng.random_range(0..=OWF_PAD_MAX);
                    if pad_len > 0 && current.len() + 3 + pad_len <= MAX_H1_POST_PAYLOAD + 300 {
                        try_encode_frame_into(&OwfFrame::Pad(pad_len), &mut current)?;
                    }
                    out.push(current.split().freeze());
                }
                try_encode_frame_into(
                    &OwfFrame::Data(Bytes::copy_from_slice(slice)),
                    &mut current,
                )?;
                offset = end;
            }
            let pad_len = rng.random_range(0..=OWF_PAD_MAX);
            if pad_len > 0 {
                try_encode_frame_into(&OwfFrame::Pad(pad_len), &mut current)?;
            }
            if !current.is_empty() {
                out.push(current.freeze());
            }
            out
        };

        let Some(WriterSink::H1 { h1_guard }) = self.sink.as_ref() else {
            return Err(self.terminal.writer_error("OWF H1 writer sink missing", None));
        };
        let h1_guard = Arc::clone(h1_guard);
        for post_bytes in posts {
            h1_guard
                .send_post(post_bytes, false)
                .await
                .map_err(|err| self.terminal.writer_error("OWF H1 send_post failed", Some(err)))?;
        }
        Ok(())
    }

    async fn send_h2_chunk(&mut self, open_frame: Option<&OwfFrame>, payload: &[u8]) -> Result<()> {
        let records = {
            let mut rng = rand::rng();
            let mut out = Vec::new();
            if let Some(shaper) = self.shaper.as_mut() {
                let plan = shaper.plan(payload.len(), &mut draw_in(&mut rng));
                if !shaper.is_active() {
                    self.shaper = None;
                }
                for cover_pad in plan.covers {
                    out.extend(OwfFrameEncoder::pack_h2_record(None, &[], cover_pad)?);
                }
                if plan.pieces.is_empty() || payload.is_empty() {
                    let pad_len = rng.random_range(0..=OWF_PAD_MAX);
                    out.extend(OwfFrameEncoder::pack_h2_record(open_frame, &[], pad_len)?);
                } else {
                    let mut offset = 0usize;
                    for (idx, piece_len) in plan.pieces.into_iter().enumerate() {
                        let prefix = if idx == 0 { open_frame } else { None };
                        let pad_len = rng.random_range(0..=OWF_PAD_MAX);
                        let slice = &payload[offset..offset + piece_len];
                        offset += piece_len;
                        out.extend(OwfFrameEncoder::pack_h2_record(prefix, slice, pad_len)?);
                    }
                }
            } else {
                let pad_len = rng.random_range(0..=OWF_PAD_MAX);
                out.extend(OwfFrameEncoder::pack_h2_record(open_frame, payload, pad_len)?);
            }
            out
        };

        let Some(WriterSink::H2 { frame_tx, .. }) = self.sink.as_mut() else {
            return Err(self.terminal.writer_error("OWF H2 writer sink missing", None));
        };
        for rec in records {
            let bytes = rec.freeze();
            let len = bytes.len();
            frame_tx
                .send(Ok(Frame::data(bytes)), len)
                .await
                .map_err(|_| self.terminal.writer_error("OWF H2 request body closed", None))?;
        }
        Ok(())
    }

    #[cfg(feature = "h3")]
    async fn send_h3_chunk(&mut self, open_frame: Option<&OwfFrame>, payload: &[u8]) -> Result<()> {
        let buf = {
            let mut rng = rand::rng();
            let mut out = BytesMut::new();
            if let Some(open) = open_frame {
                try_encode_frame_into(open, &mut out)?;
            }
            let mut offset = 0usize;
            while offset < payload.len() {
                let end = (offset + MAX_FRAME_LEN).min(payload.len());
                try_encode_frame_into(
                    &OwfFrame::Data(Bytes::copy_from_slice(&payload[offset..end])),
                    &mut out,
                )?;
                offset = end;
            }
            let pad_len = rng.random_range(0..=OWF_PAD_MAX);
            if pad_len > 0 {
                try_encode_frame_into(&OwfFrame::Pad(pad_len), &mut out)?;
            }
            out.freeze()
        };

        let Some(WriterSink::H3 { h3_guard }) = self.sink.as_mut() else {
            return Err(self.terminal.writer_error("OWF H3 writer sink missing", None));
        };
        let mut guard = h3_guard.send_half.lock().await;
        let Some(mut send_half) = guard.take() else {
            return Err(self.terminal.writer_error("OWF H3 writer sink closed", None));
        };
        if !buf.is_empty() {
            match send_half.send_data(buf).await {
                Ok(()) => {
                    *guard = Some(send_half);
                    Ok(())
                },
                Err(err) => {
                    let _ =
                        crate::h3::vendored::finish_send_side_without_grease(&mut send_half).await;
                    Err(self
                        .terminal
                        .writer_error("OWF H3 send_data failed", Some(anyhow!(err))))
                },
            }
        } else {
            *guard = Some(send_half);
            Ok(())
        }
    }

    /// Sends one OWF `0x06 UDP` frame (coalescing any pending `OPEN` on the first write).
    pub(super) async fn send_udp_frame(
        &mut self,
        target: Option<TargetAddr>,
        payload: Bytes,
    ) -> Result<()> {
        if self.finished {
            bail!("OWF writer already closed");
        }
        if udp_frame_body_len(target.as_ref(), payload.len()) > MAX_FRAME_LEN {
            bail!(crate::OversizedUdpDatagram {
                transport: "owf-udp",
                payload_len: payload.len(),
                limit: MAX_FRAME_LEN,
            });
        }

        let open_frame = self.pending_open.take();
        let had_open = open_frame.is_some();
        let udp_frame = OwfFrame::Udp { target, payload };
        let pad_len = rand::rng().random_range(0..=OWF_PAD_MAX);

        let res = match self.kind {
            WriterKind::H1 => {
                let mut current = BytesMut::new();
                if let Some(open) = open_frame.as_ref() {
                    try_encode_frame_into(open, &mut current)?;
                }
                try_encode_frame_into(&udp_frame, &mut current)?;
                if pad_len > 0 {
                    try_encode_frame_into(&OwfFrame::Pad(pad_len), &mut current)?;
                }
                let Some(WriterSink::H1 { h1_guard }) = self.sink.as_ref() else {
                    return Err(self.terminal.writer_error("OWF H1 writer sink missing", None));
                };
                Arc::clone(h1_guard)
                    .send_post(current.freeze(), false)
                    .await
                    .map_err(|err| {
                        self.terminal.writer_error("OWF H1 UDP send_post failed", Some(err))
                    })
            },
            WriterKind::H2 => {
                let mut frames = Vec::with_capacity(2);
                if let Some(open) = open_frame {
                    frames.push(open);
                }
                frames.push(udp_frame);
                let records =
                    OwfFrameEncoder::pack_h2_frames(&frames, H2_DATA_PAYLOAD_MAX, pad_len)?;
                let Some(WriterSink::H2 { frame_tx, .. }) = self.sink.as_mut() else {
                    return Err(self.terminal.writer_error("OWF H2 writer sink missing", None));
                };
                for rec in records {
                    let bytes = rec.freeze();
                    let len = bytes.len();
                    frame_tx.send(Ok(Frame::data(bytes)), len).await.map_err(|_| {
                        self.terminal.writer_error("OWF H2 request body closed", None)
                    })?;
                }
                Ok(())
            },
            #[cfg(feature = "h3")]
            WriterKind::H3 => {
                let mut current = BytesMut::new();
                if let Some(open) = open_frame.as_ref() {
                    try_encode_frame_into(open, &mut current)?;
                }
                try_encode_frame_into(&udp_frame, &mut current)?;
                if pad_len > 0 {
                    try_encode_frame_into(&OwfFrame::Pad(pad_len), &mut current)?;
                }
                let Some(WriterSink::H3 { h3_guard }) = self.sink.as_mut() else {
                    return Err(self.terminal.writer_error("OWF H3 writer sink missing", None));
                };
                let mut guard = h3_guard.send_half.lock().await;
                let Some(mut send_half) = guard.take() else {
                    return Err(self.terminal.writer_error("OWF H3 writer sink closed", None));
                };
                match send_half.send_data(current.freeze()).await {
                    Ok(()) => {
                        *guard = Some(send_half);
                        Ok(())
                    },
                    Err(err) => {
                        let _ =
                            crate::h3::vendored::finish_send_side_without_grease(&mut send_half)
                                .await;
                        Err(self
                            .terminal
                            .writer_error("OWF H3 UDP send_data failed", Some(anyhow!(err))))
                    },
                }
            },
        };
        if had_open {
            self.terminal.mark_open_sent();
            if res.is_err() {
                self.finished = true;
            }
        }
        res
    }

    /// No-op keepalive for OWF (carrier keepalive is handled by H2/QUIC).
    pub async fn send_keepalive(&mut self) -> Result<()> {
        Ok(())
    }

    /// Sends `OwfFrame::Fin` and cleanly finishes the uplink stream.
    pub async fn finish(&mut self) -> Result<()> {
        if self.finished {
            return Ok(());
        }
        if self.pending_open.is_some() {
            self.flush_pending_open().await?;
        }
        self.finished = true;
        let mut out = BytesMut::new();
        try_encode_frame_into(&OwfFrame::Fin, &mut out)?;
        let fin_bytes = out.freeze();

        match self.sink.take() {
            Some(WriterSink::H1 { h1_guard }) => {
                if let Err(err) = h1_guard.send_post(fin_bytes, true).await {
                    if self.terminal.get() == Some(OwfTerminalCause::CleanFin) {
                        return Ok(());
                    }
                    return Err(self.terminal.writer_error("OWF H1 finish failed", Some(err)));
                }
                Ok(())
            },
            Some(WriterSink::H2 { frame_tx, .. }) => {
                let _ = frame_tx.send_control(Ok(Frame::data(fin_bytes))).await;
                drop(frame_tx);
                Ok(())
            },
            #[cfg(feature = "h3")]
            Some(WriterSink::H3 { h3_guard }) => {
                let mut guard = h3_guard.send_half.lock().await;
                let Some(mut send_half) = guard.take() else {
                    return match self.terminal.get() {
                        Some(OwfTerminalCause::CleanFin) | None => Ok(()),
                        Some(_) => {
                            Err(self.terminal.writer_error("OWF H3 writer sink closed", None))
                        },
                    };
                };
                if let Err(err) = send_half.send_data(fin_bytes).await {
                    let _ =
                        crate::h3::vendored::finish_send_side_without_grease(&mut send_half).await;
                    if self.terminal.get() == Some(OwfTerminalCause::CleanFin) {
                        return Ok(());
                    }
                    return Err(self
                        .terminal
                        .writer_error("OWF H3 FIN send_data failed", Some(anyhow!(err))));
                }
                if let Err(err) = send_half.finish().await {
                    if self.terminal.get() == Some(OwfTerminalCause::CleanFin) {
                        return Ok(());
                    }
                    return Err(self
                        .terminal
                        .writer_error("OWF H3 finish failed", Some(anyhow!(err))));
                }
                Ok(())
            },
            None => Ok(()),
        }
    }

    /// Closes the uplink stream for migration without sending `OwfFrame::Fin`
    /// (`0x04`) so the server parks the session instead of tearing it down.
    ///
    /// For HTTP/2 (`WriterSink::H2`), dropping `frame_tx` only releases the
    /// writer half of the request-body channel; the paired [`OwfTcpReader`]
    /// holds the other clone of `frame_tx` (for example, to send `OwfFrame::Reset`
    /// on protocol errors). For an immediate `END_STREAM` on the HTTP/2 request
    /// stream, the caller must therefore also finish or drop the paired
    /// [`OwfTcpReader`].
    pub async fn retire_for_migration(&mut self) -> Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        self.pending_open = None;
        match self.sink.take() {
            Some(WriterSink::H1 { h1_guard }) => {
                h1_guard.abort_for_migration();
                Ok(())
            },
            Some(WriterSink::H2 { frame_tx, .. }) => {
                drop(frame_tx);
                tokio::task::yield_now().await;
                Ok(())
            },
            #[cfg(feature = "h3")]
            Some(WriterSink::H3 { h3_guard }) => h3_guard.finish_send_without_fin().await,
            None => Ok(()),
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum OwfClientResumeState {
    Hit { up_acked: u64, remaining_replay: usize },
    ReplayConsumed { up_acked: u64 },
    Truncated,
    TruncatedConsumed,
}

/// Client-side OWF TCP downlink reader.
pub struct OwfTcpReader {
    source: ReaderSource,
    decoder: OwfStreamDecoder,
    read_buf: BytesMut,
    pending_data: VecDeque<Bytes>,
    open_ok_received: bool,
    eof: bool,
    is_udp: bool,
    issued_session: Arc<OnceLock<SessionId>>,
    on_session_id: Option<Arc<dyn Fn(SessionId) + Send + Sync>>,
    expect_resume_hit: bool,
    resume_hit_state: Option<OwfClientResumeState>,
    terminal: Arc<OwfTerminalState>,
    _lifetime: Option<Arc<crate::UpstreamTransportGuard>>,
}

impl OwfTcpReader {
    fn record_clean_fin(&mut self) {
        self.eof = true;
        self.terminal.set(OwfTerminalCause::CleanFin);
    }

    fn record_reset(&self, code: OwfResetCode) {
        match code {
            OwfResetCode::UpstreamReset => self.terminal.set(OwfTerminalCause::UpstreamReset),
            OwfResetCode::Abort | OwfResetCode::ResourceLimit => {
                self.terminal.set(OwfTerminalCause::ServerReset(code));
            },
            OwfResetCode::ProtocolError => {},
        }
    }
    /// Returns `true` if the stream observed a clean `FIN`/EOF.
    pub fn closed_cleanly(&self) -> bool {
        self.eof
    }

    /// Returns the `SessionId` issued by the server in `OPEN_OK`, if any.
    pub fn issued_session_id(&self) -> Option<SessionId> {
        self.issued_session.get().copied()
    }

    /// Returns a shared handle to the server-issued `SessionId` cell.
    pub fn shared_issued_session(&self) -> Arc<OnceLock<SessionId>> {
        Arc::clone(&self.issued_session)
    }

    /// Returns the server-reported `up_acked` offset from `OPEN_OK(RESUME_HIT)`.
    pub fn upstream_acked_offset(&self) -> Option<u64> {
        match self.resume_hit_state {
            Some(
                OwfClientResumeState::Hit { up_acked, .. }
                | OwfClientResumeState::ReplayConsumed { up_acked },
            ) => Some(up_acked),
            Some(OwfClientResumeState::Truncated | OwfClientResumeState::TruncatedConsumed)
            | None => None,
        }
    }

    /// Attach an [`UpstreamTransportGuard`] so transport-lifetime metrics stay
    /// active until this reader is dropped.
    pub fn with_lifetime(mut self, lifetime: Arc<crate::UpstreamTransportGuard>) -> Self {
        self._lifetime = Some(lifetime);
        self
    }

    fn from_source(
        source: ReaderSource,
        read_buf: BytesMut,
        is_udp: bool,
        resume: OwfReaderResumeInit,
    ) -> Self {
        Self {
            source,
            decoder: OwfStreamDecoder::new_for_response(is_udp),
            read_buf,
            pending_data: VecDeque::new(),
            open_ok_received: false,
            eof: false,
            is_udp,
            issued_session: resume.issued_session,
            on_session_id: resume.on_session_id,
            expect_resume_hit: resume.expect_resume_hit,
            resume_hit_state: None,
            terminal: resume.terminal,
            _lifetime: None,
        }
    }

    pub(super) fn new_h1(
        body: hyper::body::Incoming,
        h1_guard: Arc<super::h1::OwfH1FlowLifetime>,
        read_buf: BytesMut,
        is_udp: bool,
        resume: OwfReaderResumeInit,
    ) -> Self {
        Self::from_source(
            ReaderSource::H1 { body, h1_guard, aborted: false },
            read_buf,
            is_udp,
            resume,
        )
    }

    fn new_h2(
        body: hyper::body::Incoming,
        abort_tx: watch::Sender<H2StreamControl>,
        h2_session: Arc<PooledH2Session>,
        read_buf: BytesMut,
        is_udp: bool,
        resume: OwfReaderResumeInit,
    ) -> Self {
        Self::from_source(
            ReaderSource::H2 {
                body,
                abort_tx,
                _h2_session: h2_session,
                aborted: false,
            },
            read_buf,
            is_udp,
            resume,
        )
    }

    #[cfg(feature = "h3")]
    fn new_h3(
        recv_half: h3::client::RequestStream<
            <h3_quinn::BidiStream<Bytes> as h3::quic::BidiStream<Bytes>>::RecvStream,
            Bytes,
        >,
        h3_guard: Arc<H3StreamLifetime>,
        read_buf: BytesMut,
        is_udp: bool,
        resume: OwfReaderResumeInit,
    ) -> Self {
        Self::from_source(
            ReaderSource::H3 { recv_half, h3_guard, aborted: false },
            read_buf,
            is_udp,
            resume,
        )
    }

    async fn abort_stream_with_reset(&mut self, code: OwfResetCode) {
        let mut out = BytesMut::with_capacity(3);
        let _ = try_encode_frame_into(&OwfFrame::Reset(code), &mut out);
        let reset_bytes = out.freeze();

        match &mut self.source {
            ReaderSource::H1 { h1_guard, aborted, .. } => {
                if *aborted {
                    return;
                }
                *aborted = true;
                h1_guard.send_reset_and_close(code).await;
            },
            ReaderSource::H2 { abort_tx, aborted, .. } => {
                if *aborted {
                    return;
                }
                *aborted = true;
                let _ = abort_tx.send(H2StreamControl::ResetThenAbort(reset_bytes));
            },
            #[cfg(feature = "h3")]
            ReaderSource::H3 { recv_half, h3_guard, aborted } => {
                if *aborted {
                    return;
                }
                *aborted = true;
                recv_half.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
                if let Some(mut send_half) = h3_guard.send_half.lock().await.take() {
                    let _ = send_half.send_data(reset_bytes).await;
                    let _ =
                        crate::h3::vendored::finish_send_side_without_grease(&mut send_half).await;
                }
            },
        }
    }

    async fn abort_stream_no_reset(&mut self) {
        match &mut self.source {
            ReaderSource::H1 { aborted, .. } => {
                *aborted = true;
            },
            ReaderSource::H2 { abort_tx, aborted, .. } => {
                if *aborted {
                    return;
                }
                *aborted = true;
                let _ = abort_tx.send(H2StreamControl::AbortOnly);
            },
            #[cfg(feature = "h3")]
            ReaderSource::H3 { recv_half, h3_guard, aborted } => {
                if *aborted {
                    return;
                }
                *aborted = true;
                recv_half.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
                if let Some(mut send_half) = h3_guard.send_half.lock().await.take() {
                    let _ =
                        crate::h3::vendored::finish_send_side_without_grease(&mut send_half).await;
                }
            },
        }
    }

    fn maybe_shrink_read_buf(&mut self) {
        if self.read_buf.is_empty() && self.read_buf.capacity() > 64 * 1024 {
            self.read_buf = BytesMut::new();
        }
    }

    #[cfg(test)]
    pub(crate) fn read_buf_capacity(&self) -> usize {
        self.read_buf.capacity()
    }

    async fn recv_raw_chunk(&mut self) -> Result<Option<Bytes>> {
        match &mut self.source {
            ReaderSource::H1 { body, .. } | ReaderSource::H2 { body, .. } => loop {
                match body.frame().await {
                    Some(Ok(frame)) => {
                        if let Some(data) = frame.data_ref()
                            && !data.is_empty()
                        {
                            return Ok(Some(data.clone()));
                        }
                    },
                    Some(Err(err)) => {
                        return Err(anyhow!(err))
                            .context("OWF H2 response body failed")
                            .context(OwfCarrierBroken);
                    },
                    None => return Ok(None),
                }
            },
            #[cfg(feature = "h3")]
            ReaderSource::H3 { recv_half, .. } => loop {
                match recv_half.recv_data().await {
                    Ok(Some(mut chunk)) => {
                        let remaining = chunk.remaining();
                        if remaining > 0 {
                            return Ok(Some(chunk.copy_to_bytes(remaining)));
                        }
                    },
                    Ok(None) => return Ok(None),
                    Err(err) => {
                        return Err(anyhow!(err))
                            .context("OWF H3 response recv_data failed")
                            .context(OwfCarrierBroken);
                    },
                }
            },
        }
    }

    async fn wait_for_open_ok(&mut self) -> Result<OwfOpenOk> {
        self.terminal.wait_open_sent().await;
        self.wait_for_open_ok_with_deadline(Instant::now() + OPEN_OK_TIMEOUT)
            .await
    }

    async fn wait_for_open_ok_with_deadline(&mut self, deadline: Instant) -> Result<OwfOpenOk> {
        loop {
            match self.decoder.decode(&mut self.read_buf) {
                Ok(Some(OwfFrame::Pad(_))) => continue,
                Ok(Some(OwfFrame::OpenOk(open_ok))) => {
                    self.open_ok_received = true;
                    match open_ok.status {
                        OwfOpenStatus::Ok => {
                            if self.expect_resume_hit {
                                if self.is_udp {
                                    let Some(OwfResumeHit::Udp) = open_ok.resume_hit else {
                                        self.abort_stream_no_reset().await;
                                        bail!(
                                            "OWF server returned OPEN_OK without UDP RESUME_HIT on a resume dial"
                                        );
                                    };
                                } else {
                                    let Some(OwfResumeHit::Tcp { up_acked, replay_len }) =
                                        open_ok.resume_hit
                                    else {
                                        self.abort_stream_no_reset().await;
                                        bail!(
                                            "OWF server returned OPEN_OK without TCP RESUME_HIT on a resume dial"
                                        );
                                    };
                                    let remaining_replay = usize::try_from(replay_len)
                                        .context("OWF replay_len exceeds usize")?;
                                    self.resume_hit_state = Some(OwfClientResumeState::Hit {
                                        up_acked,
                                        remaining_replay,
                                    });
                                }
                            }
                            if let Some(id) = open_ok.issued_session {
                                let _ = self.issued_session.set(id);
                                if let Some(cb) = &self.on_session_id {
                                    cb(id);
                                }
                            }
                            return Ok(open_ok);
                        },
                        OwfOpenStatus::ResumeTruncated
                            if self.expect_resume_hit && !self.is_udp =>
                        {
                            self.resume_hit_state = Some(OwfClientResumeState::Truncated);
                            return Ok(open_ok);
                        },
                        other => {
                            self.terminal.set(OwfTerminalCause::TargetRejected(other));
                            self.abort_stream_no_reset().await;
                            return Err(anyhow!("OWF OPEN_OK rejected: {:?}", other)
                                .context(TargetConnectRejected(other)));
                        },
                    }
                },
                Ok(Some(OwfFrame::Reset(code))) => {
                    self.record_reset(code);
                    self.abort_stream_no_reset().await;
                    return Err(peer_reset_error("OWF stream reset before OPEN_OK", code));
                },
                Ok(Some(OwfFrame::Fin)) => {
                    self.abort_stream_with_reset(OwfResetCode::ProtocolError).await;
                    bail!("OWF stream received FIN before OPEN_OK");
                },
                Ok(Some(_other)) => {
                    self.abort_stream_with_reset(OwfResetCode::ProtocolError).await;
                    bail!("OWF protocol violation: unexpected frame before OPEN_OK");
                },
                Ok(None) => match timeout_at(deadline, self.recv_raw_chunk()).await {
                    Ok(Ok(Some(chunk))) => {
                        self.read_buf.extend_from_slice(&chunk);
                    },
                    Ok(Ok(None)) => {
                        self.abort_stream_no_reset().await;
                        return Err(anyhow::Error::new(OwfCarrierBroken)
                            .context("OWF response ended before OPEN_OK"));
                    },
                    Ok(Err(err)) => {
                        self.abort_stream_no_reset().await;
                        return Err(err.context(OwfCarrierBroken));
                    },
                    Err(_elapsed) => {
                        self.abort_stream_with_reset(OwfResetCode::Abort).await;
                        return Err(anyhow::Error::new(OwfCarrierBroken).context(format!(
                            "OWF OPEN_OK timed out after {}s",
                            OPEN_OK_TIMEOUT.as_secs()
                        )));
                    },
                },
                Err(err) => {
                    self.abort_stream_with_reset(OwfResetCode::ProtocolError).await;
                    return Err(anyhow!(err)).context("OWF decode failed before OPEN_OK");
                },
            }
        }
    }

    /// Awaits `OPEN_OK` on a resume dial (bounded by `budget`) and returns the
    /// server-reported `up_acked` byte offset. Returns `Ok(None)` on non-resume
    /// streams, and `Ok(Some(0))` on `ResumeTruncated` so the caller proceeds to
    /// [`Self::consume_downlink_replay_with_timeout`] and surfaces `Truncated`.
    pub async fn consume_ack_prefix_with_timeout(
        &mut self,
        budget: Duration,
    ) -> Result<Option<u64>> {
        if !self.expect_resume_hit {
            return Ok(None);
        }
        if !self.open_ok_received {
            let deadline = Instant::now() + budget.min(OPEN_OK_TIMEOUT);
            self.wait_for_open_ok_with_deadline(deadline).await?;
        }
        match self.resume_hit_state {
            Some(
                OwfClientResumeState::Hit { up_acked, .. }
                | OwfClientResumeState::ReplayConsumed { up_acked },
            ) => Ok(Some(up_acked)),
            Some(OwfClientResumeState::Truncated | OwfClientResumeState::TruncatedConsumed) => {
                Ok(Some(0))
            },
            None => Ok(None),
        }
    }

    /// Reads the `replay_len` downlink replay bytes promised by `OPEN_OK(RESUME_HIT)`
    /// (bounded by `budget` and capped at `max_bytes`). Any trailing bytes inside
    /// a `DATA` frame beyond `replay_len` are pushed onto the front of
    /// `pending_data` so [`Self::read_chunk`] delivers them next in exact order.
    pub async fn consume_downlink_replay_with_timeout(
        &mut self,
        budget: Duration,
        max_bytes: usize,
    ) -> Result<Option<DownlinkReplayOutcome>> {
        if !self.expect_resume_hit {
            return Ok(None);
        }
        let deadline = Instant::now() + budget;
        if !self.open_ok_received {
            let open_deadline = deadline.min(Instant::now() + OPEN_OK_TIMEOUT);
            self.wait_for_open_ok_with_deadline(open_deadline).await?;
        }
        let (up_acked, mut remaining) = match self.resume_hit_state {
            Some(OwfClientResumeState::Hit { up_acked, remaining_replay }) => {
                (up_acked, remaining_replay)
            },
            Some(OwfClientResumeState::Truncated) => {
                self.resume_hit_state = Some(OwfClientResumeState::TruncatedConsumed);
                return Ok(Some(DownlinkReplayOutcome::Truncated));
            },
            Some(
                OwfClientResumeState::ReplayConsumed { .. }
                | OwfClientResumeState::TruncatedConsumed,
            )
            | None => return Ok(None),
        };
        if remaining > max_bytes {
            self.abort_stream_no_reset().await;
            bail!("OWF downlink replay length {remaining} exceeds cap {max_bytes}");
        }
        let mut out = Vec::with_capacity(remaining);
        while remaining > 0 {
            match self.decoder.decode(&mut self.read_buf) {
                Ok(Some(OwfFrame::Pad(_))) => continue,
                Ok(Some(OwfFrame::Data(chunk))) => {
                    if chunk.len() <= remaining {
                        out.extend_from_slice(&chunk);
                        remaining -= chunk.len();
                    } else {
                        out.extend_from_slice(&chunk[..remaining]);
                        self.pending_data.push_front(chunk.slice(remaining..));
                        remaining = 0;
                    }
                },
                Ok(Some(OwfFrame::Fin)) => {
                    self.abort_stream_with_reset(OwfResetCode::ProtocolError).await;
                    bail!("OWF downlink replay interrupted by FIN ({remaining} bytes remaining)");
                },
                Ok(Some(OwfFrame::Reset(code))) => {
                    self.record_reset(code);
                    self.abort_stream_no_reset().await;
                    return Err(peer_reset_error(
                        format_args!(
                            "OWF downlink replay interrupted ({remaining} bytes remaining)"
                        ),
                        code,
                    ));
                },
                Ok(Some(_other)) => {
                    self.abort_stream_with_reset(OwfResetCode::ProtocolError).await;
                    bail!("OWF protocol violation: unexpected frame during downlink replay");
                },
                Ok(None) => match timeout_at(deadline, self.recv_raw_chunk()).await {
                    Ok(Ok(Some(chunk))) => {
                        self.read_buf.extend_from_slice(&chunk);
                    },
                    Ok(Ok(None)) => {
                        return Err(anyhow!(
                            "OWF downlink replay ended with EOF ({remaining} bytes remaining)"
                        )
                        .context(OwfCarrierBroken));
                    },
                    Ok(Err(err)) => return Err(err.context(OwfCarrierBroken)),
                    Err(_elapsed) => {
                        self.abort_stream_with_reset(OwfResetCode::Abort).await;
                        return Err(anyhow!(
                            "OWF downlink replay timed out after {} ms",
                            budget.as_millis()
                        )
                        .context(OwfCarrierBroken));
                    },
                },
                Err(err) => {
                    self.abort_stream_with_reset(OwfResetCode::ProtocolError).await;
                    return Err(anyhow!(err)).context("OWF decode failed during downlink replay");
                },
            }
        }
        self.resume_hit_state = Some(OwfClientResumeState::ReplayConsumed { up_acked });
        Ok(Some(DownlinkReplayOutcome::Replay(out)))
    }

    pub(super) async fn await_udp_open_ok(&mut self) -> Result<OwfOpenOk> {
        self.wait_for_open_ok().await
    }

    async fn drain_post_fin(
        &mut self,
        stream_label: &str,
        wait_for_stream_end: bool,
    ) -> Result<()> {
        const POST_FIN_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
        let deadline = Instant::now() + POST_FIN_DRAIN_TIMEOUT;
        loop {
            match self.decoder.decode(&mut self.read_buf) {
                Ok(Some(OwfFrame::Pad(_))) => continue,
                Ok(Some(OwfFrame::Reset(code))) => {
                    self.abort_stream_with_reset(OwfResetCode::ProtocolError).await;
                    bail!("OWF {stream_label} stream reset by peer after FIN: {code:?}");
                },
                Ok(Some(_)) => {
                    self.abort_stream_with_reset(OwfResetCode::ProtocolError).await;
                    bail!("OWF protocol violation: unexpected frame after FIN");
                },
                Ok(None) if !wait_for_stream_end && self.read_buf.is_empty() => {
                    self.eof = true;
                    return Ok(());
                },
                Ok(None) => match timeout_at(deadline, self.recv_raw_chunk()).await {
                    Ok(Ok(Some(chunk))) => {
                        self.read_buf.extend_from_slice(&chunk);
                    },
                    Ok(Ok(None)) | Err(_) => {
                        if !self.read_buf.is_empty() && !wait_for_stream_end {
                            bail!("OWF {stream_label} stream ended with truncated bytes after FIN");
                        }
                        self.eof = true;
                        return Ok(());
                    },
                    Ok(Err(_)) if wait_for_stream_end => {
                        // Logical OWF Fin was already decoded cleanly; ignore transport-tail
                        // errors/resets while draining trailing stream bytes.
                        self.eof = true;
                        return Ok(());
                    },
                    Ok(Err(err)) => return Err(err),
                },
                Err(err) => {
                    self.abort_stream_with_reset(OwfResetCode::ProtocolError).await;
                    return Err(anyhow!(err)).context("OWF decode failed after FIN");
                },
            }
        }
    }

    /// Reads the next `0x06 UDP` frame without calling `abort_stream_with_reset` inside
    /// a cancellable `select!` branch; callers invoke `finish_udp_read_error` after `select!`.
    pub(super) async fn read_next_udp_frame_no_abort(
        &mut self,
    ) -> std::result::Result<Option<(Option<TargetAddr>, Bytes)>, OwfUdpReadError> {
        if self.eof {
            return Ok(None);
        }
        loop {
            match self.decoder.decode(&mut self.read_buf) {
                Ok(Some(OwfFrame::Pad(_))) => continue,
                Ok(Some(OwfFrame::Udp { target, payload })) => return Ok(Some((target, payload))),
                Ok(Some(OwfFrame::Fin)) => {
                    self.record_clean_fin();
                    self.drain_post_fin("UDP", true)
                        .await
                        .map_err(OwfUdpReadError::Plain)?;
                    return Ok(None);
                },
                Ok(Some(OwfFrame::Reset(code))) => {
                    self.record_reset(code);
                    return Err(OwfUdpReadError::Plain(peer_reset_error(
                        "OWF UDP stream reset by peer",
                        code,
                    )));
                },
                Ok(Some(_other)) => {
                    return Err(OwfUdpReadError::ResetAndFail(anyhow!(
                        "OWF protocol violation: unexpected frame on UDP stream"
                    )));
                },
                Ok(None) => match self.recv_raw_chunk().await.map_err(OwfUdpReadError::Plain)? {
                    Some(chunk) => self.read_buf.extend_from_slice(&chunk),
                    None => {
                        return Err(OwfUdpReadError::Plain(
                            anyhow!("OWF UDP response stream ended before FIN")
                                .context(OwfCarrierBroken),
                        ));
                    },
                },
                Err(err) => {
                    return Err(OwfUdpReadError::ResetAndFail(
                        anyhow!(err).context("OWF UDP decode failed"),
                    ));
                },
            }
        }
    }

    pub(super) async fn finish_udp_read_error(&mut self, err: OwfUdpReadError) -> anyhow::Error {
        match err {
            OwfUdpReadError::Plain(e) => e,
            OwfUdpReadError::ResetAndFail(e) => {
                self.abort_stream_with_reset(OwfResetCode::ProtocolError).await;
                e
            },
        }
    }

    /// Reads the next `0x06 UDP` frame from the OWF response stream (`Ok(None)` on clean `FIN`).
    #[cfg(not(feature = "h3"))]
    pub(super) async fn read_next_udp_frame(
        &mut self,
    ) -> Result<Option<(Option<TargetAddr>, Bytes)>> {
        match self.read_next_udp_frame_no_abort().await {
            Ok(pkt) => Ok(pkt),
            Err(err) => Err(self.finish_udp_read_error(err).await),
        }
    }

    /// Reads the next decrypted/deframed payload chunk (`Ok(None)` on clean `FIN`/EOF).
    ///
    /// On the first call (before `OPEN_OK`), enforces [`OPEN_OK_TIMEOUT`] (14 s).
    /// On `OPEN_OK(status != Ok)` returns an error tagged with [`TargetConnectRejected`].
    /// On timeout or transport break before `OPEN_OK`, aborts/resets the stream
    /// without resending client data.
    pub async fn read_chunk(&mut self) -> Result<Option<Bytes>> {
        if let Some(data) = self.pending_data.pop_front() {
            return Ok(Some(data));
        }
        if self.eof {
            return Ok(None);
        }

        if !self.open_ok_received {
            self.wait_for_open_ok().await?;
        }

        loop {
            match self.decoder.decode(&mut self.read_buf) {
                Ok(Some(OwfFrame::Pad(_))) => {
                    self.maybe_shrink_read_buf();
                    continue;
                },
                Ok(Some(OwfFrame::Data(data))) => {
                    self.maybe_shrink_read_buf();
                    return Ok(Some(data));
                },
                Ok(Some(OwfFrame::Fin)) => {
                    self.record_clean_fin();
                    self.drain_post_fin("TCP", false).await?;
                    return Ok(None);
                },
                Ok(Some(OwfFrame::Reset(code))) => {
                    self.record_reset(code);
                    return Err(peer_reset_error("OWF stream reset by peer", code));
                },
                Ok(Some(_other)) => {
                    self.abort_stream_with_reset(OwfResetCode::ProtocolError).await;
                    bail!("OWF protocol violation: unexpected frame on TCP stream");
                },
                Ok(None) => match self.recv_raw_chunk().await? {
                    Some(chunk) => {
                        self.read_buf.extend_from_slice(&chunk);
                    },
                    None => {
                        return Err(anyhow!("OWF response stream ended before FIN")
                            .context(OwfCarrierBroken));
                    },
                },
                Err(err) => {
                    self.abort_stream_with_reset(OwfResetCode::ProtocolError).await;
                    return Err(anyhow!(err)).context("OWF decode failed");
                },
            }
        }
    }
}

/// Connects an OWF TCP stream over HTTP/3 (with fallback `XhttpH3 → XhttpH2 → XhttpH1`
/// on transport failure, never on [`OwfConfigRejected`]), HTTP/2 (with fallback to HTTP/1.1),
/// or HTTP/1.1 directly.
pub async fn connect_owf_tcp(options: OwfDialOptions<'_>) -> Result<ConnectedOwfTcp> {
    connect_owf_with_kind(options, false).await
}

/// Connects an OWF UDP stream (supporting RFC 9297 H3 `DATAGRAM` on H3 and `0x06 UDP` on H2/H1).
pub(super) async fn connect_owf_udp_stream(options: OwfDialOptions<'_>) -> Result<ConnectedOwfTcp> {
    connect_owf_with_kind(options, true).await
}

fn resolve_owf_url_fp_pin(
    url: &Url,
) -> Result<Option<&'static crate::fingerprint_profile::Profile>> {
    let Some((_, raw)) = url.query_pairs().find(|(k, _)| k.eq_ignore_ascii_case("fp")) else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let wanted = trimmed.to_ascii_lowercase();
    if !matches!(wanted.as_str(), "chrome" | "firefox" | "safari") {
        bail!("unsupported OWF fp={raw:?}; expected chrome, firefox, or safari");
    }
    match crate::fingerprint_profile::resolve_pin(&wanted) {
        Ok(profile) => Ok(Some(profile)),
        Err(err) => {
            tracing::warn!(
                fp = %wanted,
                error = %err,
                "OWF ?fp= browser pin is unavailable on this OS; falling back to default fingerprint strategy"
            );
            Ok(None)
        },
    }
}

async fn connect_owf_with_kind(
    options: OwfDialOptions<'_>,
    is_udp: bool,
) -> Result<ConnectedOwfTcp> {
    let url = options.url;
    let fp_pin = resolve_owf_url_fp_pin(url)?;
    let dial_fut = crate::fingerprint_profile::with_dial_profile(
        url,
        Box::pin(async move {
            let cookie_name = if options.cookie_name.is_empty() {
                outline_wire::owf::DEFAULT_COOKIE_NAME
            } else {
                options.cookie_name
            };
            let requested_mode = options.mode;
            if requested_mode == TransportMode::XhttpH3
                && !matches!(options.url.scheme(), "https" | "wss")
            {
                return Err(anyhow!(OwfConfigRejected).context("owf/h3 requires an https URL"));
            }
            let effective_mode = match options.source {
                DialSource::Probe => requested_mode,
                DialSource::Traffic => {
                    xhttp_mode_cache::effective_mode_for(
                        ModeNamespace::Owf,
                        options.url,
                        requested_mode,
                    )
                    .await
                },
            };
            let (mut connected, actual_mode) = match effective_mode {
                TransportMode::XhttpH3 => {
                    connect_owf_h3_or_fallback(options, cookie_name, is_udp).await?
                },
                TransportMode::XhttpH2 => {
                    connect_owf_h2_or_fallback(options, cookie_name, false, is_udp).await?
                },
                TransportMode::XhttpH1 => {
                    let c =
                        super::h1::connect_owf_h1_with_kind(&options, cookie_name, is_udp).await?;
                    xhttp_mode_cache::record_success_for(
                        ModeNamespace::Owf,
                        options.url,
                        TransportMode::XhttpH1,
                    )
                    .await;
                    (c, TransportMode::XhttpH1)
                },
                other => bail!("unsupported transport mode for OWF: {other}"),
            };
            connected.downgraded_from = (actual_mode != requested_mode).then_some(requested_mode);
            Ok(connected)
        }),
    );
    if let Some(pin) = fp_pin {
        crate::fingerprint_profile::with_pinned_profile(Some(pin), dial_fut).await
    } else {
        dial_fut.await
    }
}

pub(super) struct ParsedUrl {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) use_tls: bool,
    pub(super) authority: String,
    pub(super) base_path: String,
    pub(super) full_uri: String,
    pub(super) web_origin: String,
}

pub(super) fn parse_owf_url(url: &Url) -> Result<ParsedUrl> {
    let host = url
        .host_str()
        .ok_or_else(|| anyhow!("owf url missing host: {url}"))?
        .to_owned();
    let port = url
        .port_or_known_default()
        .ok_or_else(|| anyhow!("owf url missing port and no scheme default: {url}"))?;
    let base_path = url.path().trim_end_matches('/').to_owned();
    if base_path.is_empty() {
        bail!("owf url path must be a non-empty base (e.g. /xh): {url}");
    }
    let use_tls = matches!(url.scheme(), "https" | "wss");
    let scheme = if use_tls { "https" } else { "http" };
    let authority = authority_for(use_tls, &host, port);
    let full_uri = format!("{scheme}://{authority}{base_path}");
    let web_origin = format!("{scheme}://{authority}");
    Ok(ParsedUrl {
        host,
        port,
        use_tls,
        authority,
        base_path,
        full_uri,
        web_origin,
    })
}

pub(super) fn build_owf_post_headers(
    profile: Option<&'static crate::fingerprint_profile::Profile>,
    version: HttpVersion,
    origin: &str,
    cookie_header: HeaderValue,
) -> HeaderMap {
    let slots = CarrierSlots {
        cookie: Some(cookie_header),
        ..Default::default()
    };
    let mut headers = HeaderMap::new();
    browser_headers(profile, RequestKind::FetchPost, version, origin, &slots, &mut headers);
    headers
}

#[cfg(feature = "h3")]
async fn connect_owf_h3_or_fallback(
    options: OwfDialOptions<'_>,
    cookie_name: &str,
    is_udp: bool,
) -> Result<(ConnectedOwfTcp, TransportMode)> {
    let mut connect_guard =
        crate::TransportConnectGuard::new(options.source.as_metric_source(), "h3");
    match Box::pin(connect_owf_h3(&options, cookie_name, is_udp)).await {
        Ok(connected) => {
            connect_guard.finish("success");
            xhttp_mode_cache::record_success_for(
                ModeNamespace::Owf,
                options.url,
                TransportMode::XhttpH3,
            )
            .await;
            Ok((connected, TransportMode::XhttpH3))
        },
        Err(err) => {
            drop(connect_guard);
            if find_typed::<OwfConfigRejected>(&err).is_some() {
                return Err(err);
            }
            warn!(
                url = %options.url,
                error = %format!("{err:#}"),
                fallback = "xhttp_h2",
                "OWF h3 dial failed, falling back to h2"
            );
            xhttp_mode_cache::record_failure_for(
                ModeNamespace::Owf,
                options.url,
                TransportMode::XhttpH3,
            )
            .await;
            Box::pin(connect_owf_h2_or_fallback(options, cookie_name, true, is_udp)).await
        },
    }
}

#[cfg(not(feature = "h3"))]
async fn connect_owf_h3_or_fallback(
    options: OwfDialOptions<'_>,
    cookie_name: &str,
    is_udp: bool,
) -> Result<(ConnectedOwfTcp, TransportMode)> {
    debug!(url = %options.url, "h3 feature disabled, using OWF h2");
    connect_owf_h2_or_fallback(options, cookie_name, false, is_udp).await
}

async fn connect_owf_h2_or_fallback(
    options: OwfDialOptions<'_>,
    cookie_name: &str,
    via_h3_fallback: bool,
    is_udp: bool,
) -> Result<(ConnectedOwfTcp, TransportMode)> {
    let mut connect_guard =
        crate::TransportConnectGuard::new(options.source.as_metric_source(), "h2");
    match Box::pin(connect_owf_h2(&options, cookie_name, is_udp)).await {
        Ok(connected) => {
            connect_guard.finish("success");
            if !via_h3_fallback {
                xhttp_mode_cache::record_success_for(
                    ModeNamespace::Owf,
                    options.url,
                    TransportMode::XhttpH2,
                )
                .await;
            }
            Ok((connected, TransportMode::XhttpH2))
        },
        Err(err) => {
            drop(connect_guard);
            if find_typed::<OwfConfigRejected>(&err).is_some()
                || find_typed::<crate::L4ConnectError>(&err).is_some()
            {
                return Err(err);
            }
            warn!(
                url = %options.url,
                error = %format!("{err:#}"),
                fallback = "xhttp_h1",
                "OWF h2 dial failed, falling back to h1"
            );
            xhttp_mode_cache::record_failure_for(
                ModeNamespace::Owf,
                options.url,
                TransportMode::XhttpH2,
            )
            .await;
            let connected =
                super::h1::connect_owf_h1_with_kind(&options, cookie_name, is_udp).await?;
            xhttp_mode_cache::record_success_for(
                ModeNamespace::Owf,
                options.url,
                TransportMode::XhttpH1,
            )
            .await;
            Ok((connected, TransportMode::XhttpH1))
        },
    }
}

#[cfg(feature = "h3")]
async fn connect_owf_h3(
    options: &OwfDialOptions<'_>,
    cookie_name: &str,
    is_udp: bool,
) -> Result<ConnectedOwfTcp> {
    let parsed = parse_owf_url(options.url)?;
    if !parsed.use_tls {
        return Err(anyhow!(OwfConfigRejected).context("owf/h3 requires an https URL"));
    }
    let profile = crate::fingerprint_profile::select(options.url);
    let cookie_cache = match options.cookie_cache {
        Some(c) => c,
        None => global_cookie_cache(),
    };

    let open_on = |carrier: super::h3_pool::PooledCarrier,
                   target: TargetAddr,
                   resume_capable: bool,
                   home_affinity: Option<SessionId>| {
        let parsed_uri = parsed.full_uri.clone();
        let web_origin = parsed.web_origin.clone();
        let url = options.url.clone();
        let resume = options.resume;
        let on_session_id = options.on_session_id.clone();
        let authority = parsed.authority.clone();
        let base_path = parsed.base_path.clone();
        let auth_key = options.auth_key.clone();
        let cookie_name = cookie_name.to_owned();
        let cookie_cache = cookie_cache.clone();
        async move {
            let (cookie_header, cookie_nonce) = cookie_cache.get_or_insert_for_carrier(
                &auth_key,
                &authority,
                &base_path,
                &cookie_name,
                carrier.id(),
            )?;
            let expected_tag = compute_accept_tag(&auth_key, &cookie_nonce);
            let mut req = Request::builder()
                .method(Method::POST)
                .uri(&parsed_uri)
                .version(Version::HTTP_3)
                .body(())
                .context("failed to build OWF h3 POST request")?;
            *req.headers_mut() =
                build_owf_post_headers(profile, HttpVersion::H3, &web_origin, cookie_header);

            let mut send = carrier.send_request.clone();
            let mut stream = send
                .send_request(req)
                .await
                .map_err(|e| anyhow!(e))
                .context("OWF h3 send_request failed")?;

            let h3_datagram = if is_udp {
                let qsid = crate::h3::vendored::request_quarter_stream_id(&stream);
                carrier.datagrams.as_ref().map(|demux| OwfH3ClientDatagram {
                    connection: carrier.connection.clone(),
                    quarter_stream_id: qsid,
                    registration: demux.register(qsid),
                })
            } else {
                None
            };
            let dgram_capable = h3_datagram.is_some();

            // Wait for 200 OK AND AcceptMarkerCheck::Verified BEFORE writing OPEN + DATA.
            let resp = stream
                .recv_response()
                .await
                .map_err(|e| anyhow!(e))
                .context("OWF h3 recv_response failed")?;
            let status = resp.status();
            if status != StatusCode::OK {
                warn_config_rejected(
                    &url,
                    status,
                    resp.headers(),
                    "OWF h3 server returned non-200 status",
                );
                return Err(anyhow!("OWF h3 server returned {status}").context(OwfConfigRejected));
            }

            let mut read_buf = BytesMut::new();
            loop {
                match verify_accept_marker_prefix(&read_buf, &expected_tag) {
                    AcceptMarkerCheck::Verified { consumed } => {
                        read_buf.advance(consumed);
                        break;
                    },
                    AcceptMarkerCheck::Rejected => {
                        warn_config_rejected(
                            &url,
                            status,
                            resp.headers(),
                            "OWF h3 accept_tag verification rejected",
                        );
                        return Err(anyhow!("OWF h3 accept_tag verification failed")
                            .context(OwfConfigRejected));
                    },
                    AcceptMarkerCheck::NeedMore => match stream.recv_data().await {
                        Ok(Some(mut chunk)) => {
                            let remaining = chunk.remaining();
                            if remaining > 0 {
                                read_buf.extend_from_slice(&chunk.copy_to_bytes(remaining));
                            }
                        },
                        Ok(None) => {
                            warn_config_rejected(
                                &url,
                                status,
                                resp.headers(),
                                "OWF h3 response ended before accept_tag",
                            );
                            return Err(anyhow!("OWF h3 response ended before accept_tag")
                                .context(OwfConfigRejected));
                        },
                        Err(e) => {
                            return Err(anyhow!(e)).context("OWF h3 recv_data during accept_tag");
                        },
                    },
                }
            }

            let (send_half, recv_half) = stream.split();
            let loss_probe = carrier.loss_probe;
            let h3_guard = Arc::new(H3StreamLifetime {
                _send_request: carrier.send_request,
                _carrier: carrier.carrier,
                send_half: tokio::sync::Mutex::new(Some(Box::new(send_half))),
            });
            let issued_session = Arc::new(OnceLock::new());
            let terminal = Arc::new(OwfTerminalState::default());
            let writer = OwfTcpWriter::new_h3(
                Arc::clone(&h3_guard),
                OwfOpenInit {
                    target,
                    resume_capable,
                    home_affinity,
                    resume,
                    is_udp,
                    dgram_capable,
                },
                Arc::clone(&issued_session),
                Arc::clone(&terminal),
            );
            let reader = OwfTcpReader::new_h3(
                recv_half,
                h3_guard,
                read_buf,
                is_udp,
                OwfReaderResumeInit {
                    issued_session,
                    on_session_id,
                    expect_resume_hit: resume.is_some(),
                    terminal,
                },
            );
            Ok(ConnectedOwfTcp {
                writer,
                reader,
                downgraded_from: None,
                loss_probe,
                h3_datagram,
            })
        }
    };

    enum Step {
        Opened(Box<ConnectedOwfTcp>),
        Redial(super::h3_pool::ReusedCarrier, SocketAddr),
    }

    let first = async {
        let addrs = resolve_host_with_preference(
            options.cache,
            &parsed.host,
            parsed.port,
            "failed to resolve OWF h3 host",
            options.network.ipv6_first,
            options.network.ipv4_only,
        )
        .await?;
        if addrs.is_empty() {
            return Err(anyhow::Error::new(TransportOperation::DnsResolveNoAddresses {
                host: parsed.host.clone(),
            }));
        }

        let mut last_err = None;
        for &server_addr in addrs.iter() {
            let acquired = match super::h3_pool::acquire(
                server_addr,
                &parsed.host,
                parsed.port,
                options.network.socket_mark(),
                options.network.disable_udp_gso,
            )
            .await
            {
                Ok(acq) => acq,
                Err(err) if find_typed::<crate::L4ConnectError>(&err).is_some() => {
                    last_err = Some(err);
                    continue;
                },
                Err(err) => return Err(err),
            };

            let Some(reused) = acquired.reused else {
                return open_on(
                    acquired.carrier,
                    options.target.clone(),
                    options.resume_capable,
                    options.home_affinity,
                )
                .await
                .map(|pair| Step::Opened(Box::new(pair)));
            };

            let budget = crate::dial_timeouts::reused_h3_open_budget(reused.rtt());
            let reason = match timeout(
                budget,
                open_on(
                    acquired.carrier,
                    options.target.clone(),
                    options.resume_capable,
                    options.home_affinity,
                ),
            )
            .await
            {
                Ok(Ok(opened)) => return Ok(Step::Opened(Box::new(opened))),
                Ok(Err(err)) if find_typed::<OwfConfigRejected>(&err).is_some() => return Err(err),
                Ok(Err(err)) if reused.connection_alive() && !is_h3_goaway_or_closing(&err) => {
                    return Err(err);
                },
                Ok(Err(err)) => format!("{err:#}"),
                Err(_) => format!("no OWF accept_tag within {budget:?}"),
            };
            warn!(
                url = %options.url,
                carrier = reused.id(),
                %reason,
                "pooled OWF h3 carrier did not verify accept_tag; redialing"
            );
            return Ok(Step::Redial(reused, server_addr));
        }
        Err(tag_endpoint_unreachable_if_l4(last_err.expect("addrs non-empty")))
    };

    let step = timeout(fresh_connect_timeout(), first)
        .await
        .with_context(|| format!("OWF h3 dial to {} timed out", options.url))??;

    let (stale, server_addr) = match step {
        Step::Opened(pair) => return Ok(*pair),
        Step::Redial(stale, addr) => (stale, addr),
    };

    let retry = async {
        let fresh = super::h3_pool::redial(
            stale,
            server_addr,
            &parsed.host,
            options.network.socket_mark(),
            options.network.disable_udp_gso,
        )
        .await?;
        open_on(fresh, options.target.clone(), options.resume_capable, options.home_affinity).await
    };
    timeout(fresh_connect_timeout(), retry)
        .await
        .with_context(|| format!("OWF h3 redial to {} timed out", options.url))?
}

async fn connect_owf_h2(
    options: &OwfDialOptions<'_>,
    cookie_name: &str,
    is_udp: bool,
) -> Result<ConnectedOwfTcp> {
    let parsed = parse_owf_url(options.url)?;
    let profile = crate::fingerprint_profile::select(options.url);
    let cookie_cache = match options.cookie_cache {
        Some(c) => c,
        None => global_cookie_cache(),
    };

    let open_h2_on = |carrier: PooledOwfH2Carrier,
                      target: TargetAddr,
                      resume_capable: bool,
                      home_affinity: Option<SessionId>| {
        let parsed_uri = parsed.full_uri.clone();
        let web_origin = parsed.web_origin.clone();
        let url = options.url.clone();
        let resume = options.resume;
        let on_session_id = options.on_session_id.clone();
        let authority = parsed.authority.clone();
        let base_path = parsed.base_path.clone();
        let auth_key = options.auth_key.clone();
        let cookie_name = cookie_name.to_owned();
        let use_tls = parsed.use_tls;
        let cookie_cache = cookie_cache.clone();
        async move {
            let (cookie_header, cookie_nonce) = if use_tls {
                cookie_cache.get_or_insert_for_carrier(
                    &auth_key,
                    &authority,
                    &base_path,
                    &cookie_name,
                    carrier.id(),
                )?
            } else {
                fresh_cookie_header(&auth_key, &authority, &base_path, &cookie_name)?
            };
            let expected_tag = compute_accept_tag(&auth_key, &cookie_nonce);
            let (frame_tx, frame_rx) =
                crate::carrier_queue::channel::<Result<Frame<Bytes>, std::io::Error>>();
            let (abort_tx, abort_rx) = watch::channel(H2StreamControl::Active);
            let body_stream = futures_util::stream::unfold(
                (frame_rx, Some(abort_rx), false),
                |(mut rx, mut abort_opt, reset_sent)| async move {
                    if reset_sent {
                        // Yield so hyper/h2 flushes DATA(Reset) before RST_STREAM aborts the stream.
                        tokio::task::yield_now().await;
                        tokio::task::yield_now().await;
                        return Some((
                            Err(std::io::Error::new(
                                std::io::ErrorKind::ConnectionAborted,
                                "OWF stream aborted",
                            )),
                            (rx, abort_opt, false),
                        ));
                    }
                    if let Some(ref abort) = abort_opt {
                        let ctrl = abort.borrow().clone();
                        match ctrl {
                            H2StreamControl::ResetThenAbort(reset_bytes) => {
                                return Some((Ok(Frame::data(reset_bytes)), (rx, abort_opt, true)));
                            },
                            H2StreamControl::AbortOnly => {
                                return Some((
                                    Err(std::io::Error::new(
                                        std::io::ErrorKind::ConnectionAborted,
                                        "OWF stream aborted",
                                    )),
                                    (rx, abort_opt, false),
                                ));
                            },
                            H2StreamControl::Active => {},
                        }
                    }
                    match abort_opt.take() {
                        Some(mut abort) => {
                            let res = tokio::select! {
                                biased;
                                res = abort.changed() => EitherAbortOrRecv::Abort(res),
                                maybe = rx.recv() => EitherAbortOrRecv::Recv(maybe),
                            };
                            match res {
                                EitherAbortOrRecv::Abort(Ok(())) => {
                                    let ctrl = abort.borrow().clone();
                                    match ctrl {
                                        H2StreamControl::ResetThenAbort(reset_bytes) => Some((
                                            Ok(Frame::data(reset_bytes)),
                                            (rx, Some(abort), true),
                                        )),
                                        H2StreamControl::AbortOnly => Some((
                                            Err(std::io::Error::new(
                                                std::io::ErrorKind::ConnectionAborted,
                                                "OWF stream aborted",
                                            )),
                                            (rx, Some(abort), false),
                                        )),
                                        H2StreamControl::Active => rx.recv().await.map(|queued| {
                                            (queued.into_parts().0, (rx, Some(abort), false))
                                        }),
                                    }
                                },
                                EitherAbortOrRecv::Abort(Err(_)) => {
                                    // All abort_tx senders dropped; drain remaining queued frames.
                                    rx.recv()
                                        .await
                                        .map(|queued| (queued.into_parts().0, (rx, None, false)))
                                },
                                EitherAbortOrRecv::Recv(maybe) => maybe.map(|queued| {
                                    (queued.into_parts().0, (rx, Some(abort), false))
                                }),
                            }
                        },
                        None => rx
                            .recv()
                            .await
                            .map(|queued| (queued.into_parts().0, (rx, None, false))),
                    }
                },
            );
            let req_body: OwfH2Body = StreamBody::new(body_stream).boxed();

            let mut req = Request::builder()
                .method(Method::POST)
                .uri(&parsed_uri)
                .version(Version::HTTP_2)
                .body(req_body)
                .context("failed to build OWF h2 POST request")?;
            *req.headers_mut() =
                build_owf_post_headers(profile, HttpVersion::H2, &web_origin, cookie_header);

            let mut send_req: http2::SendRequest<OwfH2Body> = carrier.send_request;
            send_req.ready().await.context("OWF h2 not ready for POST")?;
            let resp = send_req
                .send_request(req)
                .await
                .context("OWF h2 send_request failed")?;
            let status = resp.status();
            if status != StatusCode::OK {
                warn_config_rejected(
                    &url,
                    status,
                    resp.headers(),
                    "OWF h2 server returned non-200 status",
                );
                return Err(anyhow!("OWF h2 server returned {status}").context(OwfConfigRejected));
            }

            let resp_headers = resp.headers().clone();
            let mut body = resp.into_body();
            let mut read_buf = BytesMut::new();
            loop {
                match verify_accept_marker_prefix(&read_buf, &expected_tag) {
                    AcceptMarkerCheck::Verified { consumed } => {
                        read_buf.advance(consumed);
                        break;
                    },
                    AcceptMarkerCheck::Rejected => {
                        warn_config_rejected(
                            &url,
                            status,
                            &resp_headers,
                            "OWF h2 accept_tag verification rejected",
                        );
                        return Err(anyhow!("OWF h2 accept_tag verification failed")
                            .context(OwfConfigRejected));
                    },
                    AcceptMarkerCheck::NeedMore => match body.frame().await {
                        Some(Ok(frame)) => {
                            if let Some(data) = frame.data_ref()
                                && !data.is_empty()
                            {
                                read_buf.extend_from_slice(data);
                            }
                        },
                        Some(Err(err)) => {
                            return Err(anyhow!(err))
                                .context("OWF h2 response body during accept_tag");
                        },
                        None => {
                            warn_config_rejected(
                                &url,
                                status,
                                &resp_headers,
                                "OWF h2 response ended before accept_tag",
                            );
                            return Err(anyhow!("OWF h2 response ended before accept_tag")
                                .context(OwfConfigRejected));
                        },
                    },
                }
            }

            let issued_session = Arc::new(OnceLock::new());
            let terminal = Arc::new(OwfTerminalState::default());
            let writer = OwfTcpWriter::new_h2(
                frame_tx,
                Arc::clone(&carrier._session),
                OwfOpenInit {
                    target,
                    resume_capable,
                    home_affinity,
                    resume,
                    is_udp,
                    dgram_capable: false,
                },
                Arc::clone(&issued_session),
                Arc::clone(&terminal),
            );
            let reader = OwfTcpReader::new_h2(
                body,
                abort_tx,
                carrier._session,
                read_buf,
                is_udp,
                OwfReaderResumeInit {
                    issued_session,
                    on_session_id,
                    expect_resume_hit: resume.is_some(),
                    terminal,
                },
            );
            Ok(ConnectedOwfTcp {
                writer,
                reader,
                downgraded_from: None,
                loss_probe: carrier.loss_probe,
                #[cfg(feature = "h3")]
                h3_datagram: None,
            })
        }
    };

    enum Step {
        Opened(Box<ConnectedOwfTcp>),
        Redial(super::h2_pool::ReusedOwfH2Carrier, SocketAddr),
    }

    let first = async {
        let addrs = resolve_host_with_preference(
            options.cache,
            &parsed.host,
            parsed.port,
            "failed to resolve OWF h2 host",
            options.network.ipv6_first,
            options.network.ipv4_only,
        )
        .await?;
        if addrs.is_empty() {
            return Err(anyhow::Error::new(TransportOperation::DnsResolveNoAddresses {
                host: parsed.host.clone(),
            }));
        }

        let mut last_err = None;
        for &server_addr in addrs.iter() {
            let acquired = match super::h2_pool::acquire(
                server_addr,
                &parsed.host,
                parsed.port,
                parsed.use_tls,
                options.network.socket_mark(),
            )
            .await
            {
                Ok(acq) => acq,
                Err(err) if find_typed::<crate::L4ConnectError>(&err).is_some() => {
                    last_err = Some(err);
                    continue;
                },
                Err(err) => return Err(err),
            };

            let Some(reused) = acquired.reused else {
                return open_h2_on(
                    acquired.carrier,
                    options.target.clone(),
                    options.resume_capable,
                    options.home_affinity,
                )
                .await
                .map(|c| Step::Opened(Box::new(c)));
            };

            if !reused.is_alive() {
                return Ok(Step::Redial(reused, server_addr));
            }

            let budget = crate::dial_timeouts::reused_h3_open_floor();
            let reason = match timeout(
                budget,
                open_h2_on(
                    acquired.carrier,
                    options.target.clone(),
                    options.resume_capable,
                    options.home_affinity,
                ),
            )
            .await
            {
                Ok(Ok(opened)) => return Ok(Step::Opened(Box::new(opened))),
                Ok(Err(err)) if find_typed::<OwfConfigRejected>(&err).is_some() => return Err(err),
                Ok(Err(err)) if reused.is_alive() => return Err(err),
                Ok(Err(err)) => format!("{err:#}"),
                Err(_) => format!("no OWF accept_tag within {budget:?}"),
            };
            warn!(
                url = %options.url,
                carrier = reused.id(),
                %reason,
                "pooled OWF h2 carrier did not verify accept_tag; redialing"
            );
            return Ok(Step::Redial(reused, server_addr));
        }
        Err(tag_endpoint_unreachable_if_l4(last_err.expect("addrs non-empty")))
    };

    let step = timeout(fresh_connect_timeout(), first)
        .await
        .with_context(|| format!("OWF h2 dial to {} timed out", options.url))??;

    let (stale, server_addr) = match step {
        Step::Opened(connected) => return Ok(*connected),
        Step::Redial(stale, addr) => (stale, addr),
    };

    let retry = async {
        let fresh =
            super::h2_pool::redial(stale, server_addr, &parsed.host, options.network.socket_mark())
                .await?;
        open_h2_on(fresh, options.target.clone(), options.resume_capable, options.home_affinity)
            .await
    };
    timeout(fresh_connect_timeout(), retry)
        .await
        .with_context(|| format!("OWF h2 redial to {} timed out", options.url))?
}

pub(super) fn warn_config_rejected(
    url: &Url,
    status: StatusCode,
    headers: &HeaderMap,
    reason: &str,
) {
    let client_unix_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let date_raw = headers.get(http::header::DATE).and_then(|v| v.to_str().ok());
    let server_unix_sec = date_raw.and_then(parse_http_date_unix);
    let skew_secs = server_unix_sec.map(|s| s as i64 - client_unix_sec as i64);

    warn!(
        %url,
        %status,
        server_date = ?date_raw,
        ?server_unix_sec,
        client_unix_sec,
        ?skew_secs,
        "{reason}: check system clock and owf_secret"
    );
}

/// Parses an IMF-fixdate HTTP `Date` header (e.g. `"Wed, 21 Oct 2015 07:28:00 GMT"`)
/// into Unix seconds.
fn parse_http_date_unix(raw: &str) -> Option<u64> {
    let (_, rest) = raw.trim().split_once(',')?;
    let parts: Vec<&str> = rest.split_whitespace().collect();
    if parts.len() != 5 || !parts[4].eq_ignore_ascii_case("GMT") {
        return None;
    }
    let day: i64 = parts[0].parse().ok()?;
    let month: i64 = match parts[1] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts[2].parse().ok()?;
    let mut time_parts = parts[3].split(':');
    let hour: i64 = time_parts.next()?.parse().ok()?;
    let min: i64 = time_parts.next()?.parse().ok()?;
    let sec: i64 = time_parts.next()?.parse().ok()?;
    if time_parts.next().is_some()
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let total_secs = days * 86_400 + hour * 3600 + min * 60 + sec;
    u64::try_from(total_secs).ok()
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}
