//! OWF stream reader/writer (`OwfTcpWriter`, `OwfTcpReader`) and framing state machine.

use std::collections::VecDeque;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
#[cfg(feature = "h3")]
use bytes::Buf;
use bytes::{Bytes, BytesMut};
use http_body_util::BodyExt;
use hyper::body::Frame;
use outline_wire::early_shape::{EarlyShaper, ShapeDirection};
use outline_wire::owf::{
    H2_DATA_PAYLOAD_MAX, MAX_FRAME_LEN, OwfDeviceId, OwfFrame, OwfFrameEncoder, OwfOpenMode,
    OwfOpenOk, OwfOpenStatus, OwfResetCode, OwfResumeHit, OwfStreamDecoder, try_encode_frame_into,
    udp_frame_body_len,
};
use rand::RngExt;
use socks5_proto::TargetAddr;
use tokio::sync::watch;
use tokio::time::{Instant, timeout_at};

use super::error::{OwfTerminalCause, OwfTerminalState, OwfUdpReadError, peer_reset_error};
use super::h2_pool::PooledH2Session;
use super::tcp::{MAX_H1_POST_PAYLOAD, OPEN_OK_TIMEOUT, OWF_PAD_MAX};
use crate::carrier_padding::draw_in;
use crate::downlink_replay::DownlinkReplayOutcome;
use crate::resumption::SessionId;
use crate::{OwfCarrierBroken, OwfCarrierFailure, TargetConnectRejected, TransportMode};

fn annotate_carrier_failure(error: anyhow::Error, mode: TransportMode) -> anyhow::Error {
    if crate::find_typed::<OwfCarrierBroken>(&error).is_some()
        && crate::find_typed::<OwfCarrierFailure>(&error).is_none()
    {
        let message = format!("OWF carrier failed ({mode}): {error:#}");
        error.context(OwfCarrierFailure { mode }).context(message)
    } else {
        error
    }
}

pub(in crate::owf) type H2BodyFrameTx =
    crate::carrier_queue::BudgetedSender<Result<Frame<Bytes>, std::io::Error>>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::owf) enum H2StreamControl {
    Active,
    ResetThenAbort(Bytes),
    AbortOnly,
}

pub(in crate::owf) enum EitherAbortOrRecv {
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

impl WriterKind {
    const fn transport_mode(self) -> TransportMode {
        match self {
            Self::H1 => TransportMode::XhttpH1,
            Self::H2 => TransportMode::XhttpH2,
            #[cfg(feature = "h3")]
            Self::H3 => TransportMode::XhttpH3,
        }
    }

    #[allow(dead_code)]
    const fn carrier_label(self) -> &'static str {
        match self {
            Self::H1 => "h1",
            Self::H2 => "h2",
            #[cfg(feature = "h3")]
            Self::H3 => "h3",
        }
    }
}

#[cfg(feature = "h3")]
pub(in crate::owf) struct H3StreamLifetime {
    pub(in crate::owf) _send_request: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    pub(in crate::owf) _carrier: Option<Arc<dyn crate::CarrierLossCounters>>,
    pub(in crate::owf) send_half: tokio::sync::Mutex<Option<Box<H3SendHalf>>>,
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
        recv_half: Option<
            Box<
                h3::client::RequestStream<
                    <h3_quinn::BidiStream<Bytes> as h3::quic::BidiStream<Bytes>>::RecvStream,
                    Bytes,
                >,
            >,
        >,
        h3_guard: Arc<H3StreamLifetime>,
        aborted: bool,
    },
}

impl ReaderSource {
    const fn transport_mode(&self) -> TransportMode {
        match self {
            Self::H1 { .. } => TransportMode::XhttpH1,
            Self::H2 { .. } => TransportMode::XhttpH2,
            #[cfg(feature = "h3")]
            Self::H3 { .. } => TransportMode::XhttpH3,
        }
    }

    const fn carrier_label(&self) -> &'static str {
        match self {
            Self::H1 { .. } => "h1",
            Self::H2 { .. } => "h2",
            #[cfg(feature = "h3")]
            Self::H3 { .. } => "h3",
        }
    }
}

pub(in crate::owf) struct OwfOpenInit {
    pub(super) target: TargetAddr,
    pub(super) resume_capable: bool,
    pub(super) home_affinity: Option<SessionId>,
    pub(super) device_id: Option<OwfDeviceId>,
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
                device_id: self.device_id,
            }),
            None => OwfFrame::Open(OwfOpenMode::Fresh {
                is_udp: self.is_udp,
                resume_capable: self.resume_capable,
                dgram_capable: self.dgram_capable,
                target: self.target,
                home_affinity: self.home_affinity,
                device_id: self.device_id,
            }),
        }
    }
}

pub(in crate::owf) struct OwfReaderResumeInit {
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

/// Ensures `mark_open_sent()` runs even if an `OPEN`-carrying send future is
/// cancelled mid-flight, preventing `wait_open_sent()` from hanging forever.
struct OpenCancelGuard {
    terminal: Arc<OwfTerminalState>,
    armed: bool,
}

impl Drop for OpenCancelGuard {
    fn drop(&mut self) {
        if self.armed {
            self.terminal.mark_open_sent();
        }
    }
}

/// Marks the writer finished if a multi-record send is cancelled after at least
/// one record was enqueued, preventing subsequent writes over a truncated chunk.
struct PartialWriteGuard<'a> {
    finished: &'a mut bool,
    armed: bool,
}

impl Drop for PartialWriteGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            *self.finished = true;
        }
    }
}

#[cfg(feature = "h3")]
pub(in crate::owf) fn new_h3_shaper(is_udp: bool) -> Option<EarlyShaper> {
    (!is_udp).then(|| {
        EarlyShaper::new(ShapeDirection::ClientToServer, true, &mut draw_in(&mut rand::rng()))
    })
}

pub(in crate::owf) fn build_shaped_owf_records(
    shaper: &mut Option<EarlyShaper>,
    open_frame: Option<&OwfFrame>,
    payload: &[u8],
) -> Result<(Vec<BytesMut>, u64, u64)> {
    let mut rng = rand::rng();
    let mut cover_bytes = 0u64;
    let mut pad_bytes = 0u64;
    let mut out = Vec::new();
    if let Some(active) = shaper.as_mut() {
        let plan = active.plan(payload.len(), &mut draw_in(&mut rng));
        if !active.is_active() {
            *shaper = None;
        }
        for cover_pad in plan.covers {
            cover_bytes += cover_pad as u64;
            out.extend(OwfFrameEncoder::pack_h2_record(None, &[], cover_pad)?);
        }
        if plan.pieces.is_empty() || payload.is_empty() {
            let pad_len = rng.random_range(0..=OWF_PAD_MAX);
            pad_bytes += pad_len as u64;
            out.extend(OwfFrameEncoder::pack_h2_record(open_frame, &[], pad_len)?);
        } else {
            let mut offset = 0usize;
            for (idx, piece_len) in plan.pieces.into_iter().enumerate() {
                let prefix = if idx == 0 { open_frame } else { None };
                let pad_len = rng.random_range(0..=OWF_PAD_MAX);
                pad_bytes += pad_len as u64;
                let slice = &payload[offset..offset + piece_len];
                offset += piece_len;
                out.extend(OwfFrameEncoder::pack_h2_record(prefix, slice, pad_len)?);
            }
        }
    } else {
        let pad_len = rng.random_range(0..=OWF_PAD_MAX);
        pad_bytes += pad_len as u64;
        out.extend(OwfFrameEncoder::pack_h2_record(open_frame, payload, pad_len)?);
    }
    Ok((out, pad_bytes, cover_bytes))
}

impl OwfTcpWriter {
    /// Actual carrier mode this writer is bound to.
    pub fn carrier_mode(&self) -> TransportMode {
        self.kind.transport_mode()
    }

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

    pub(in crate::owf) fn new_h2(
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
    pub(in crate::owf) fn new_h3(
        h3_guard: Arc<H3StreamLifetime>,
        open: OwfOpenInit,
        issued_session: Arc<OnceLock<SessionId>>,
        terminal: Arc<OwfTerminalState>,
    ) -> Self {
        let shaper = new_h3_shaper(open.is_udp);
        Self::from_parts(
            WriterSink::H3 { h3_guard },
            WriterKind::H3,
            shaper,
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

    #[cfg(all(test, feature = "h3"))]
    pub(in crate::owf) async fn take_h3_send_half_for_test(&mut self) -> bool {
        let Some(WriterSink::H3 { h3_guard }) = self.sink.as_ref() else {
            return false;
        };
        h3_guard.send_half.lock().await.take().is_some()
    }

    /// Updates the `TargetAddr` inside a pending fresh `OPEN` frame prior to the first write.
    pub(super) fn set_open_target(&mut self, new_target: TargetAddr) {
        if let Some(OwfFrame::Open(OwfOpenMode::Fresh { target, .. })) = self.pending_open.as_mut()
        {
            *target = new_target;
        }
    }

    /// Tears down the uplink stream cleanly when locally closed before `OPEN` was sent.
    ///
    /// Records a client cancellation so dropping the paired reader does not
    /// classify this intentional close as an unclassified drop.
    pub async fn abort_without_open(&mut self) {
        self.terminal.try_set(OwfTerminalCause::ClientCancelled);
        self.pending_open = None;
        self.finished = true;
        self.terminal.mark_open_sent();
        match self.sink.take() {
            Some(WriterSink::H1 { h1_guard }) => {
                h1_guard.abort_for_migration();
            },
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

    /// Sends a diagnostic control OPEN on a newly authenticated carrier.
    pub async fn send_diagnostics(
        &mut self,
        reader: &mut OwfTcpReader,
        batch: outline_wire::owf::diagnostics::DiagnosticBatch,
    ) -> Result<()> {
        if !matches!(self.pending_open, Some(OwfFrame::Open(OwfOpenMode::Fresh { .. }))) {
            bail!("OWF diagnostics requires an unsent fresh OPEN");
        }
        self.pending_open = Some(OwfFrame::Open(OwfOpenMode::Diagnostics(batch)));
        reader.expect_resume_hit = false;
        self.flush_pending_open().await?;
        let ack = reader.wait_for_open_ok().await?;
        anyhow::ensure!(
            ack.issued_session.is_none() && ack.resume_hit.is_none() && !ack.dgram_ok,
            "unexpected OWF diagnostics acknowledgement"
        );
        Ok(())
    }

    /// Replaces the unsent Resume OPEN with a cancellation and waits for acknowledgement.
    pub async fn cancel_pending_resume(&mut self, reader: &mut OwfTcpReader) -> Result<()> {
        let Some(OwfFrame::Open(OwfOpenMode::Resume { session_id, .. })) = self.pending_open else {
            bail!("OWF CancelResume requires an unsent Resume OPEN");
        };
        self.pending_open = Some(OwfFrame::Open(OwfOpenMode::CancelResume { session_id }));
        reader.expect_resume_hit = false;
        self.flush_pending_open().await?;
        let ack = reader.wait_for_open_ok().await?;
        anyhow::ensure!(
            ack.issued_session.is_none() && ack.resume_hit.is_none() && !ack.dgram_ok,
            "unexpected OWF CancelResume acknowledgement"
        );
        Ok(())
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
            return Err(self.terminal.writer_error("OWF writer already closed", None));
        }
        if matches!(self.pending_open, Some(OwfFrame::Open(OwfOpenMode::Resume { .. })))
            && !payload.is_empty()
        {
            bail!("OWF resume stream must flush OPEN and await OPEN_OK before sending DATA");
        }
        let res = self.send_chunk_inner(payload).await;
        self.finished = res.is_err();
        res
    }

    async fn send_chunk_inner(&mut self, payload: &[u8]) -> Result<()> {
        let open_frame = self.pending_open.take();
        if open_frame.is_none() && payload.is_empty() {
            return Ok(());
        }
        let had_open = open_frame.is_some();

        let mut open_guard = if had_open {
            self.finished = true;
            Some(OpenCancelGuard {
                terminal: Arc::clone(&self.terminal),
                armed: true,
            })
        } else {
            None
        };

        let res = match self.kind {
            WriterKind::H1 => self.send_h1_chunk(open_frame.as_ref(), payload).await,
            WriterKind::H2 => self.send_h2_chunk(open_frame.as_ref(), payload).await,
            #[cfg(feature = "h3")]
            WriterKind::H3 => self.send_h3_chunk(open_frame.as_ref(), payload).await,
        };
        if let Some(guard) = open_guard.as_mut() {
            guard.armed = false;
            self.terminal.mark_open_sent();
        }
        if res.is_err() {
            self.finished = true;
        }
        res.map_err(|err| annotate_carrier_failure(err, self.kind.transport_mode()))
    }

    /// Coalesces small consecutive chunks into carrier-appropriate batches before
    /// sending (`MAX_H1_POST_PAYLOAD` on H1, `H2_DATA_PAYLOAD_MAX - 3` on H2/H3),
    /// avoiding per-packet framing overhead while bounding scratch size.
    pub async fn send_chunks(&mut self, chunks: &[Bytes]) -> Result<()> {
        if self.finished {
            return Err(self.terminal.writer_error("OWF writer already closed", None));
        }
        if matches!(self.pending_open, Some(OwfFrame::Open(OwfOpenMode::Resume { .. })))
            && chunks.iter().any(|c| !c.is_empty())
        {
            bail!("OWF resume stream must flush OPEN and await OPEN_OK before sending DATA");
        }
        let batch_cap = match self.sink.as_ref() {
            Some(WriterSink::H1 { .. }) => MAX_H1_POST_PAYLOAD,
            _ => H2_DATA_PAYLOAD_MAX - 3,
        };
        if chunks.is_empty() {
            return Ok(());
        }
        if chunks.len() == 1 {
            return self.send_chunk(&chunks[0]).await;
        }
        let mut scratch = BytesMut::new();
        for chunk in chunks {
            if chunk.is_empty() {
                continue;
            }
            if !scratch.is_empty() && scratch.len() + chunk.len() > batch_cap {
                self.send_chunk_inner(&scratch).await?;
                self.finished = true;
                scratch.clear();
            }
            if chunk.len() >= batch_cap {
                self.send_chunk_inner(chunk).await?;
                self.finished = true;
            } else {
                scratch.extend_from_slice(chunk);
            }
        }
        if !scratch.is_empty() {
            self.send_chunk_inner(&scratch).await?;
        }
        self.finished = false;
        Ok(())
    }

    async fn send_h1_chunk(&mut self, open_frame: Option<&OwfFrame>, payload: &[u8]) -> Result<()> {
        let mut pad_bytes = 0u64;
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
                        pad_bytes += pad_len as u64;
                    }
                    out.push(current.split().freeze());
                }
                outline_wire::owf::encode_data_frame_into(slice, &mut current)?;
                offset = end;
            }
            let pad_len = rng.random_range(0..=OWF_PAD_MAX);
            if pad_len > 0 {
                try_encode_frame_into(&OwfFrame::Pad(pad_len), &mut current)?;
                pad_bytes += pad_len as u64;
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
        let prev_finished = self.finished;
        self.finished = true;
        for post_bytes in posts {
            let post_len = post_bytes.len();
            h1_guard
                .send_post(post_bytes, false)
                .await
                .map_err(|err| self.terminal.carrier_error("OWF H1 send_post failed", Some(err)))?;
            outline_metrics::record_owf_record_size("h1", "up", post_len);
        }
        self.finished = prev_finished;
        self.terminal.add_bytes_up(payload.len() as u64);
        outline_metrics::add_owf_frame_bytes("h1", "up", "payload", payload.len() as u64);
        outline_metrics::add_owf_frame_bytes("h1", "up", "pad", pad_bytes);
        Ok(())
    }

    async fn send_h2_chunk(&mut self, open_frame: Option<&OwfFrame>, payload: &[u8]) -> Result<()> {
        let (records, pad_bytes, cover_bytes) =
            build_shaped_owf_records(&mut self.shaper, open_frame, payload)?;

        let prev_finished = self.finished;
        let terminal = Arc::clone(&self.terminal);
        let mut partial_guard = PartialWriteGuard {
            finished: &mut self.finished,
            armed: false,
        };
        let Some(WriterSink::H2 { frame_tx, .. }) = self.sink.as_mut() else {
            return Err(terminal.writer_error("OWF H2 writer sink missing", None));
        };
        for rec in records {
            let bytes = rec.freeze();
            let len = bytes.len();
            frame_tx
                .send(Ok(Frame::data(bytes)), len)
                .await
                .map_err(|_| terminal.carrier_error("OWF H2 request body closed", None))?;
            outline_metrics::record_owf_record_size("h2", "up", len);
            partial_guard.armed = true;
        }
        partial_guard.armed = false;
        *partial_guard.finished = prev_finished;
        self.terminal.add_bytes_up(payload.len() as u64);
        outline_metrics::add_owf_frame_bytes("h2", "up", "payload", payload.len() as u64);
        outline_metrics::add_owf_frame_bytes("h2", "up", "pad", pad_bytes);
        outline_metrics::add_owf_frame_bytes("h2", "up", "cover", cover_bytes);
        Ok(())
    }

    #[cfg(feature = "h3")]
    async fn send_h3_chunk(&mut self, open_frame: Option<&OwfFrame>, payload: &[u8]) -> Result<()> {
        let (records, pad_bytes, cover_bytes) =
            build_shaped_owf_records(&mut self.shaper, open_frame, payload)?;

        let prev_finished = self.finished;
        let terminal = Arc::clone(&self.terminal);
        let mut partial_guard = PartialWriteGuard {
            finished: &mut self.finished,
            armed: false,
        };
        let Some(WriterSink::H3 { h3_guard }) = self.sink.as_mut() else {
            return Err(terminal.writer_error("OWF H3 writer sink missing", None));
        };
        let mut guard = h3_guard.send_half.lock().await;
        let Some(mut send_half) = guard.take() else {
            return Err(terminal.carrier_error("OWF H3 writer sink closed", None));
        };
        for rec in records {
            let bytes = rec.freeze();
            if bytes.is_empty() {
                continue;
            }
            let len = bytes.len();
            partial_guard.armed = true;
            if let Err(err) = send_half.send_data(bytes).await {
                let _ = crate::h3::vendored::finish_send_side_without_grease(&mut send_half).await;
                return Err(terminal.carrier_error("OWF H3 send_data failed", Some(anyhow!(err))));
            }
            outline_metrics::record_owf_record_size("h3", "up", len);
        }
        *guard = Some(send_half);
        partial_guard.armed = false;
        *partial_guard.finished = prev_finished;
        self.terminal.add_bytes_up(payload.len() as u64);
        outline_metrics::add_owf_frame_bytes("h3", "up", "payload", payload.len() as u64);
        outline_metrics::add_owf_frame_bytes("h3", "up", "pad", pad_bytes);
        outline_metrics::add_owf_frame_bytes("h3", "up", "cover", cover_bytes);
        Ok(())
    }

    /// Sends one OWF `0x06 UDP` frame (coalescing any pending `OPEN` on the first write).
    pub(super) async fn send_udp_frame(
        &mut self,
        target: Option<TargetAddr>,
        payload: Bytes,
    ) -> Result<()> {
        if self.finished {
            return Err(self.terminal.writer_error("OWF writer already closed", None));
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
        let payload_len = payload.len() as u64;
        let carrier = self.kind.carrier_label();
        let udp_frame = OwfFrame::Udp { target, payload };
        let pad_len = rand::rng().random_range(0..=OWF_PAD_MAX);

        if had_open {
            self.finished = true;
        }
        let mut open_guard = had_open.then(|| OpenCancelGuard {
            terminal: Arc::clone(&self.terminal),
            armed: true,
        });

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
                let post_bytes = current.freeze();
                let post_len = post_bytes.len();
                Arc::clone(h1_guard)
                    .send_post(post_bytes, false)
                    .await
                    .map(|()| {
                        outline_metrics::record_owf_record_size("h1", "up", post_len);
                    })
                    .map_err(|err| {
                        self.terminal.carrier_error("OWF H1 UDP send_post failed", Some(err))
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
                let prev_finished = self.finished;
                let terminal = Arc::clone(&self.terminal);
                let mut partial_guard = PartialWriteGuard {
                    finished: &mut self.finished,
                    armed: false,
                };
                let Some(WriterSink::H2 { frame_tx, .. }) = self.sink.as_mut() else {
                    return Err(terminal.writer_error("OWF H2 writer sink missing", None));
                };
                for rec in records {
                    let bytes = rec.freeze();
                    let len = bytes.len();
                    frame_tx
                        .send(Ok(Frame::data(bytes)), len)
                        .await
                        .map_err(|_| terminal.carrier_error("OWF H2 request body closed", None))?;
                    outline_metrics::record_owf_record_size("h2", "up", len);
                    partial_guard.armed = true;
                }
                partial_guard.armed = false;
                *partial_guard.finished = prev_finished;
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
                    return Err(self.terminal.carrier_error("OWF H3 writer sink closed", None));
                };
                let chunk = current.freeze();
                let chunk_len = chunk.len();
                match send_half.send_data(chunk).await {
                    Ok(()) => {
                        *guard = Some(send_half);
                        outline_metrics::record_owf_record_size("h3", "up", chunk_len);
                        Ok(())
                    },
                    Err(err) => {
                        let _ =
                            crate::h3::vendored::finish_send_side_without_grease(&mut send_half)
                                .await;
                        Err(self
                            .terminal
                            .carrier_error("OWF H3 UDP send_data failed", Some(anyhow!(err))))
                    },
                }
            },
        };
        if let Some(guard) = open_guard.as_mut() {
            guard.armed = false;
            self.terminal.mark_open_sent();
            if res.is_ok() {
                self.finished = false;
            }
        }
        if res.is_ok() {
            self.terminal.add_bytes_up(payload_len);
            outline_metrics::add_owf_frame_bytes(carrier, "up", "payload", payload_len);
            outline_metrics::add_owf_frame_bytes(carrier, "up", "pad", pad_len as u64);
        } else {
            self.finished = true;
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
            if matches!(self.sink.as_ref(), Some(WriterSink::H2 { .. })) {
                self.sink.take();
            }
            return Ok(());
        }
        if self.pending_open.is_some()
            && let Err(err) = self.flush_pending_open().await
        {
            self.sink.take();
            return Err(err);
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
                    return Err(self.terminal.carrier_error("OWF H1 finish failed", Some(err)));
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
                        Some(OwfTerminalCause::CleanFin) => Ok(()),
                        Some(_) | None => {
                            Err(self.terminal.carrier_error("OWF H3 writer sink closed", None))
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
                        .carrier_error("OWF H3 FIN send_data failed", Some(anyhow!(err))));
                }
                if let Err(err) = send_half.finish().await {
                    if self.terminal.get() == Some(OwfTerminalCause::CleanFin) {
                        return Ok(());
                    }
                    return Err(self
                        .terminal
                        .carrier_error("OWF H3 finish failed", Some(anyhow!(err))));
                }
                Ok(())
            },
            None => Ok(()),
        }
    }

    /// Cancels the uplink stream during a local (client or gateway) close.
    ///
    /// Sends `OwfFrame::Reset(Abort)` before tearing down the send half and
    /// records [`OwfTerminalCause::ClientCancelled`] so the server classifies
    /// the close as a client cancellation instead of a carrier failure. If a
    /// terminal cause is already recorded, closes via [`Self::finish`] without
    /// overwriting it or sending `Reset`.
    pub async fn cancel_local_close(&mut self) -> Result<()> {
        if !self.terminal.try_set(OwfTerminalCause::ClientCancelled) {
            return self.finish().await;
        }
        self.finished = true;
        self.pending_open = None;
        self.terminal.mark_open_sent();
        let mut out = BytesMut::new();
        try_encode_frame_into(&OwfFrame::Reset(OwfResetCode::Abort), &mut out)?;
        let reset_bytes = out.freeze();
        match self.sink.take() {
            Some(WriterSink::H1 { h1_guard }) => {
                if let Err(err) = h1_guard.send_post(reset_bytes, true).await {
                    return Err(self
                        .terminal
                        .writer_error("OWF H1 cancel_local_close failed", Some(err)));
                }
                Ok(())
            },
            Some(WriterSink::H2 { frame_tx, .. }) => {
                let _ = frame_tx.send_control(Ok(Frame::data(reset_bytes))).await;
                drop(frame_tx);
                Ok(())
            },
            #[cfg(feature = "h3")]
            Some(WriterSink::H3 { h3_guard }) => {
                let mut guard = h3_guard.send_half.lock().await;
                let Some(mut send_half) = guard.take() else {
                    return Err(self.terminal.writer_error("OWF H3 writer sink closed", None));
                };
                if let Err(err) = send_half.send_data(reset_bytes).await {
                    let _ =
                        crate::h3::vendored::finish_send_side_without_grease(&mut send_half).await;
                    return Err(self
                        .terminal
                        .writer_error("OWF H3 Reset send_data failed", Some(anyhow!(err))));
                }
                if let Err(err) = send_half.finish().await {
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
    /// For HTTP/2 (`WriterSink::H2`), dropping `frame_tx` releases the writer
    /// half of the request-body channel; the background body task still keeps
    /// the request stream open until the paired [`OwfTcpReader`] (or background
    /// reader task in `OwfUdpTransport`) signals `abort_tx`
    /// (`watch::Sender<H2StreamControl>`) — for example, to send `OwfFrame::Reset`
    /// on protocol errors — or is finished/dropped. For an immediate
    /// `END_STREAM` on the HTTP/2 request stream, the caller must therefore
    /// also finish or drop the paired reader.
    pub async fn retire_for_migration(&mut self) -> Result<()> {
        self.terminal.mark_open_sent();
        if self.finished {
            if matches!(self.sink.as_ref(), Some(WriterSink::H2 { .. })) {
                self.sink.take();
            }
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
    draining_after_fin: bool,
    pending_terminal_err: Option<anyhow::Error>,
    pub(in crate::owf) is_udp: bool,
    issued_session: Arc<OnceLock<SessionId>>,
    pub(in crate::owf) on_session_id: Option<Arc<dyn Fn(SessionId) + Send + Sync>>,
    pub(in crate::owf) expect_resume_hit: bool,
    resume_hit_state: Option<OwfClientResumeState>,
    terminal: Arc<OwfTerminalState>,
    _lifetime: Option<Arc<crate::UpstreamTransportGuard>>,
}

impl OwfTcpReader {
    /// Actual carrier mode this reader is bound to.
    pub fn carrier_mode(&self) -> TransportMode {
        self.source.transport_mode()
    }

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
            OwfResetCode::ProtocolError => self.terminal.set(OwfTerminalCause::ProtocolReset),
        }
    }
    /// Returns `true` if the stream observed a clean `FIN`/EOF.
    pub fn closed_cleanly(&self) -> bool {
        self.eof
    }

    /// Classifies a clean caller-initiated close as `clean_fin` when the
    /// reciprocal server `FIN` has not arrived yet. Preserves any existing
    /// terminal cause (carrier failure, reset, ...).
    pub fn mark_clean_fin_if_unset(&self) {
        let _ = self.terminal.try_set(OwfTerminalCause::CleanFin);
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
            draining_after_fin: false,
            pending_terminal_err: None,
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

    pub(in crate::owf) fn new_h2(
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
    pub(in crate::owf) fn new_h3(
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
            ReaderSource::H3 {
                recv_half: Some(Box::new(recv_half)),
                h3_guard,
                aborted: false,
            },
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
                // Drop `recv_half` instead of calling `stop_sending`: `quinn::RecvStream::drop`
                // issues `STOP_SENDING` cleanly without touching `h3-quinn`'s inner `Option`
                // after a cancelled `poll_data()` (e.g. `timeout_at` on OPEN_OK / replay).
                let _ = recv_half.take();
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
                let _ = recv_half.take();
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
        let mode = self.source.transport_mode();
        self.recv_raw_chunk_inner()
            .await
            .map_err(|err| annotate_carrier_failure(err, mode))
    }

    async fn recv_raw_chunk_inner(&mut self) -> Result<Option<Bytes>> {
        let label = match &self.source {
            ReaderSource::H1 { .. } => "OWF H1 response body failed",
            ReaderSource::H2 { .. } => "OWF H2 response body failed",
            #[cfg(feature = "h3")]
            ReaderSource::H3 { .. } => "OWF H3 response recv_data failed",
        };
        let carrier = self.source.carrier_label();
        match &mut self.source {
            ReaderSource::H1 { body, .. } | ReaderSource::H2 { body, .. } => loop {
                match body.frame().await {
                    Some(Ok(frame)) => {
                        if let Some(data) = frame.data_ref()
                            && !data.is_empty()
                        {
                            outline_metrics::record_owf_record_size(carrier, "down", data.len());
                            return Ok(Some(data.clone()));
                        }
                    },
                    Some(Err(err)) => {
                        self.terminal.set(OwfTerminalCause::CarrierBroken);
                        return Err(anyhow!(err)).context(label).context(OwfCarrierBroken);
                    },
                    None => return Ok(None),
                }
            },
            #[cfg(feature = "h3")]
            ReaderSource::H3 { recv_half, .. } => {
                let Some(recv_half) = recv_half.as_mut() else {
                    return Ok(None);
                };
                loop {
                    match recv_half.recv_data().await {
                        Ok(Some(mut chunk)) => {
                            let remaining = chunk.remaining();
                            if remaining > 0 {
                                outline_metrics::record_owf_record_size(carrier, "down", remaining);
                                return Ok(Some(chunk.copy_to_bytes(remaining)));
                            }
                        },
                        Ok(None) => return Ok(None),
                        Err(err) => {
                            self.terminal.set(OwfTerminalCause::CarrierBroken);
                            return Err(anyhow!(err)).context(label).context(OwfCarrierBroken);
                        },
                    }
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
        if let Some(err) = self.pending_terminal_err.take() {
            return Err(err);
        }
        loop {
            match self.decoder.decode(&mut self.read_buf) {
                Ok(Some(OwfFrame::Pad(pad_len))) => {
                    outline_metrics::add_owf_frame_bytes(
                        self.source.carrier_label(),
                        "down",
                        "pad",
                        pad_len as u64,
                    );
                    continue;
                },
                Ok(Some(OwfFrame::OpenOk(open_ok))) => {
                    self.open_ok_received = true;
                    match open_ok.status {
                        OwfOpenStatus::Ok => {
                            if self.expect_resume_hit {
                                if self.is_udp {
                                    let Some(OwfResumeHit::Udp) = open_ok.resume_hit else {
                                        self.pending_terminal_err = Some(
                                            anyhow!(
                                                "OWF server returned OPEN_OK without UDP RESUME_HIT on a resume dial"
                                            )
                                            .context(TargetConnectRejected(
                                                OwfOpenStatus::ResumeMiss,
                                            )),
                                        );
                                        self.abort_stream_no_reset().await;
                                        return Err(self
                                            .pending_terminal_err
                                            .take()
                                            .unwrap_or_else(|| anyhow!("OWF stream aborted")));
                                    };
                                } else {
                                    let Some(OwfResumeHit::Tcp { up_acked, replay_len }) =
                                        open_ok.resume_hit
                                    else {
                                        self.pending_terminal_err = Some(anyhow!(
                                            "OWF server returned OPEN_OK without TCP RESUME_HIT on a resume dial"
                                        ));
                                        self.abort_stream_no_reset().await;
                                        return Err(self
                                            .pending_terminal_err
                                            .take()
                                            .unwrap_or_else(|| anyhow!("OWF stream aborted")));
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
                            self.pending_terminal_err = Some(
                                anyhow!("OWF OPEN_OK rejected: {:?}", other)
                                    .context(TargetConnectRejected(other)),
                            );
                            self.abort_stream_no_reset().await;
                            return Err(self
                                .pending_terminal_err
                                .take()
                                .unwrap_or_else(|| anyhow!("OWF stream aborted")));
                        },
                    }
                },
                Ok(Some(OwfFrame::Reset(code))) => {
                    self.record_reset(code);
                    self.pending_terminal_err =
                        Some(peer_reset_error("OWF stream reset before OPEN_OK", code));
                    self.abort_stream_no_reset().await;
                    return Err(self
                        .pending_terminal_err
                        .take()
                        .unwrap_or_else(|| anyhow!("OWF stream aborted")));
                },
                Ok(Some(OwfFrame::Fin)) => {
                    self.pending_terminal_err =
                        Some(anyhow!("OWF stream received FIN before OPEN_OK"));
                    self.abort_stream_with_reset(OwfResetCode::ProtocolError).await;
                    return Err(self
                        .pending_terminal_err
                        .take()
                        .unwrap_or_else(|| anyhow!("OWF stream aborted")));
                },
                Ok(Some(_other)) => {
                    self.pending_terminal_err =
                        Some(anyhow!("OWF protocol violation: unexpected frame before OPEN_OK"));
                    self.abort_stream_with_reset(OwfResetCode::ProtocolError).await;
                    return Err(self
                        .pending_terminal_err
                        .take()
                        .unwrap_or_else(|| anyhow!("OWF stream aborted")));
                },
                Ok(None) => match timeout_at(deadline, self.recv_raw_chunk()).await {
                    Ok(Ok(Some(chunk))) => {
                        self.read_buf.extend_from_slice(&chunk);
                    },
                    Ok(Ok(None)) => {
                        self.terminal.set(OwfTerminalCause::CarrierBroken);
                        self.pending_terminal_err = Some(
                            anyhow::Error::new(OwfCarrierBroken)
                                .context("OWF response ended before OPEN_OK"),
                        );
                        self.abort_stream_no_reset().await;
                        return Err(self
                            .pending_terminal_err
                            .take()
                            .unwrap_or_else(|| anyhow!("OWF stream aborted")));
                    },
                    Ok(Err(err)) => {
                        self.terminal.set(OwfTerminalCause::CarrierBroken);
                        self.pending_terminal_err = Some(err.context(OwfCarrierBroken));
                        self.abort_stream_no_reset().await;
                        return Err(self
                            .pending_terminal_err
                            .take()
                            .unwrap_or_else(|| anyhow!("OWF stream aborted")));
                    },
                    Err(_elapsed) => {
                        self.terminal.set(OwfTerminalCause::CarrierBroken);
                        self.pending_terminal_err = Some(
                            anyhow::Error::new(OwfCarrierBroken).context("OWF OPEN_OK timed out"),
                        );
                        self.abort_stream_with_reset(OwfResetCode::Abort).await;
                        return Err(self
                            .pending_terminal_err
                            .take()
                            .unwrap_or_else(|| anyhow!("OWF stream aborted")));
                    },
                },
                Err(err) => {
                    self.pending_terminal_err =
                        Some(anyhow!(err).context("OWF decode failed before OPEN_OK"));
                    self.abort_stream_with_reset(OwfResetCode::ProtocolError).await;
                    return Err(self
                        .pending_terminal_err
                        .take()
                        .unwrap_or_else(|| anyhow!("OWF stream aborted")));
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
            self.terminal.wait_open_sent().await;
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
            self.terminal.wait_open_sent().await;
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
                Ok(Some(OwfFrame::Pad(pad_len))) => {
                    outline_metrics::add_owf_frame_bytes(
                        self.source.carrier_label(),
                        "down",
                        "pad",
                        pad_len as u64,
                    );
                    continue;
                },
                Ok(Some(OwfFrame::Data(chunk))) => {
                    self.terminal.add_bytes_down(chunk.len() as u64);
                    outline_metrics::add_owf_frame_bytes(
                        self.source.carrier_label(),
                        "down",
                        "payload",
                        chunk.len() as u64,
                    );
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
                        self.abort_stream_no_reset().await;
                        return Err(anyhow!(
                            "OWF downlink replay ended with EOF ({remaining} bytes remaining)"
                        )
                        .context(OwfCarrierBroken));
                    },
                    Ok(Err(err)) => {
                        self.abort_stream_no_reset().await;
                        return Err(err.context(OwfCarrierBroken));
                    },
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
    ) -> std::result::Result<(), OwfUdpReadError> {
        const POST_FIN_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);
        let deadline = Instant::now() + POST_FIN_DRAIN_TIMEOUT;
        loop {
            match self.decoder.decode(&mut self.read_buf) {
                Ok(Some(OwfFrame::Pad(_))) => continue,
                Ok(Some(OwfFrame::Reset(code))) => {
                    return Err(OwfUdpReadError::ResetAndFail(anyhow!(
                        "OWF {stream_label} stream reset by peer after FIN: {code:?}"
                    )));
                },
                Ok(Some(_)) => {
                    return Err(OwfUdpReadError::ResetAndFail(anyhow!(
                        "OWF protocol violation: unexpected frame after FIN"
                    )));
                },
                Ok(None) if !wait_for_stream_end && self.read_buf.is_empty() => {
                    self.eof = true;
                    return Ok(());
                },
                Ok(None) => match timeout_at(deadline, self.recv_raw_chunk()).await {
                    Ok(Ok(Some(chunk))) => {
                        self.read_buf.extend_from_slice(&chunk);
                    },
                    Ok(Ok(None)) => {
                        if !self.read_buf.is_empty() && !wait_for_stream_end {
                            return Err(OwfUdpReadError::Plain(anyhow!(
                                "OWF {stream_label} stream ended with truncated bytes after FIN"
                            )));
                        }
                        self.eof = true;
                        return Ok(());
                    },
                    Err(_) | Ok(Err(_)) => {
                        // Logical OWF Fin was already decoded cleanly; ignore post-FIN tail
                        // timeout or transport-tail errors while draining trailing padding.
                        self.eof = true;
                        return Ok(());
                    },
                },
                Err(err) => {
                    return Err(OwfUdpReadError::ResetAndFail(
                        anyhow!(err).context("OWF decode failed after FIN"),
                    ));
                },
            }
        }
    }

    /// Reads the next `0x06 UDP` frame without calling `abort_stream_with_reset` inside
    /// a cancellable `select!` branch; callers invoke `finish_udp_read_error` after `select!`.
    pub(super) async fn read_next_udp_frame_no_abort(
        &mut self,
    ) -> std::result::Result<Option<(Option<TargetAddr>, Bytes)>, OwfUdpReadError> {
        if let Some(err) = self.pending_terminal_err.take() {
            return Err(OwfUdpReadError::Plain(err));
        }
        if self.eof {
            return Ok(None);
        }
        if self.draining_after_fin {
            self.drain_post_fin("UDP", true).await?;
            self.draining_after_fin = false;
            self.record_clean_fin();
            return Ok(None);
        }
        loop {
            match self.decoder.decode(&mut self.read_buf) {
                Ok(Some(OwfFrame::Pad(pad_len))) => {
                    outline_metrics::add_owf_frame_bytes(
                        self.source.carrier_label(),
                        "down",
                        "pad",
                        pad_len as u64,
                    );
                    self.maybe_shrink_read_buf();
                    continue;
                },
                Ok(Some(OwfFrame::Udp { target, payload })) => {
                    self.terminal.add_bytes_down(payload.len() as u64);
                    outline_metrics::add_owf_frame_bytes(
                        self.source.carrier_label(),
                        "down",
                        "payload",
                        payload.len() as u64,
                    );
                    self.maybe_shrink_read_buf();
                    return Ok(Some((target, payload)));
                },
                Ok(Some(OwfFrame::Fin)) => {
                    self.draining_after_fin = true;
                    self.drain_post_fin("UDP", true).await?;
                    self.draining_after_fin = false;
                    self.record_clean_fin();
                    return Ok(None);
                },
                Ok(Some(OwfFrame::Reset(code))) => {
                    self.record_reset(code);
                    return Err(OwfUdpReadError::AbortNoReset(peer_reset_error(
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
                        self.terminal.set(OwfTerminalCause::CarrierBroken);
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
        let error = match err {
            OwfUdpReadError::Plain(e) => e,
            OwfUdpReadError::AbortNoReset(e) => {
                self.abort_stream_no_reset().await;
                e
            },
            OwfUdpReadError::ResetAndFail(e) => {
                self.abort_stream_with_reset(OwfResetCode::ProtocolError).await;
                e
            },
        };
        annotate_carrier_failure(error, self.source.transport_mode())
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
        let mode = self.source.transport_mode();
        self.read_chunk_inner()
            .await
            .map_err(|err| annotate_carrier_failure(err, mode))
    }

    async fn read_chunk_inner(&mut self) -> Result<Option<Bytes>> {
        if let Some(err) = self.pending_terminal_err.take() {
            return Err(err);
        }
        if let Some(data) = self.pending_data.pop_front() {
            return Ok(Some(data));
        }
        if self.eof {
            return Ok(None);
        }
        if self.draining_after_fin {
            if let Err(err) = self.drain_post_fin("TCP", false).await {
                return Err(self.finish_udp_read_error(err).await);
            }
            self.draining_after_fin = false;
            self.record_clean_fin();
            return Ok(None);
        }

        if !self.open_ok_received {
            self.wait_for_open_ok().await?;
        }

        loop {
            match self.decoder.decode(&mut self.read_buf) {
                Ok(Some(OwfFrame::Pad(pad_len))) => {
                    outline_metrics::add_owf_frame_bytes(
                        self.source.carrier_label(),
                        "down",
                        "pad",
                        pad_len as u64,
                    );
                    self.maybe_shrink_read_buf();
                    continue;
                },
                Ok(Some(OwfFrame::Data(data))) => {
                    self.terminal.add_bytes_down(data.len() as u64);
                    outline_metrics::add_owf_frame_bytes(
                        self.source.carrier_label(),
                        "down",
                        "payload",
                        data.len() as u64,
                    );
                    self.maybe_shrink_read_buf();
                    return Ok(Some(data));
                },
                Ok(Some(OwfFrame::Fin)) => {
                    self.draining_after_fin = true;
                    if let Err(err) = self.drain_post_fin("TCP", false).await {
                        return Err(self.finish_udp_read_error(err).await);
                    }
                    self.draining_after_fin = false;
                    self.record_clean_fin();
                    return Ok(None);
                },
                Ok(Some(OwfFrame::Reset(code))) => {
                    self.record_reset(code);
                    self.pending_terminal_err =
                        Some(peer_reset_error("OWF stream reset by peer", code));
                    self.abort_stream_no_reset().await;
                    return Err(self
                        .pending_terminal_err
                        .take()
                        .unwrap_or_else(|| anyhow!("OWF stream aborted")));
                },
                Ok(Some(_other)) => {
                    self.pending_terminal_err =
                        Some(anyhow!("OWF protocol violation: unexpected frame on TCP stream"));
                    self.abort_stream_with_reset(OwfResetCode::ProtocolError).await;
                    return Err(self
                        .pending_terminal_err
                        .take()
                        .unwrap_or_else(|| anyhow!("OWF stream aborted")));
                },
                Ok(None) => match self.recv_raw_chunk().await? {
                    Some(chunk) => {
                        self.read_buf.extend_from_slice(&chunk);
                    },
                    None => {
                        self.terminal.set(OwfTerminalCause::CarrierBroken);
                        return Err(anyhow!("OWF response stream ended before FIN")
                            .context(OwfCarrierBroken));
                    },
                },
                Err(err) => {
                    self.terminal.set(OwfTerminalCause::ProtocolReset);
                    self.pending_terminal_err = Some(anyhow!(err).context("OWF decode failed"));
                    self.abort_stream_with_reset(OwfResetCode::ProtocolError).await;
                    return Err(self
                        .pending_terminal_err
                        .take()
                        .unwrap_or_else(|| anyhow!("OWF stream aborted")));
                },
            }
        }
    }
}

impl Drop for OwfTcpReader {
    fn drop(&mut self) {
        let transport = if self.is_udp { "udp" } else { "tcp" };
        self.terminal
            .record_stream_closed(self.source.carrier_label(), transport);
    }
}
