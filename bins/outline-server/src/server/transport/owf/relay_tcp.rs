//! OWF `stream-one` TCP relay state machine shared by H2 (`axum`) and H3.

use std::{io, net::SocketAddr, sync::Arc};

use axum::body::BodyDataStream;
use bytes::{Buf, Bytes, BytesMut};
use futures_util::StreamExt;
use outline_wire::TargetAddr;
use outline_wire::early_shape::{EarlyShaper, ShapeDirection};
use outline_wire::owf::{
    OwfDecodeError, OwfDeviceId, OwfFrame, OwfFrameEncoder, OwfOpenMode, OwfOpenOk, OwfOpenStatus,
    OwfResetCode, OwfResumeHit, OwfStreamDecoder, try_encode_frame_into,
};
use outline_wire::padding_frames::draw_in;
use rand::RngExt;
use tokio::{
    io::AsyncWriteExt,
    net::tcp::{OwnedReadHalf, OwnedWriteHalf},
    sync::mpsc,
    time::Instant,
};
use tracing::{debug, warn};

use super::super::carrier_padding::owf_padding_range;
use super::super::h3_datagram::H3DatagramRoute;
use super::super::mesh_relay::{
    OwfTcpEdgeFreshArgs, OwfTcpEdgeResumeArgs, open_edge_relay, relay_owf_tcp_fresh_via_mesh,
    relay_owf_tcp_resume_via_mesh,
};
use super::super::resume_headers::EdgeResumeAdvert;
use super::h1_packet_up::OwfH1Session;
use super::relay_udp::{OwfUdpMode, run_owf_udp_session};
use super::{
    FIRST_RESPONSE_HOLD_WITH_DATA, OPEN_READ_TIMEOUT, OWF_CONNECT_BUDGET, OwfUser,
    SERVER_FIRST_HOLD,
};
use crate::metrics::{
    AppProtocol, DeviceEntry, DisconnectReason, Metrics, PerUserCounters, Protocol,
    TcpUpstreamGuard, Transport,
};
use crate::server::{
    cluster::{
        RouteDecision, decide,
        mesh::{MeshFraming, MeshProtocol},
    },
    connect::connect_tcp_target,
    constants::{KEEPALIVE_DEADLINE_MULTIPLIER, keepalive_interval},
    h3::vendored::{H3RecvStream, H3RequestStream, H3SendStream, finish_send_side_without_grease},
    resumption::{
        LiveOwfGuard, ParkQuery, ParkReservation, ParkShape, Parked, ParkedOwfTcp, ResumeOutcome,
        SessionId,
        downlink_ring::{DownlinkRing, ReplayOutcome},
    },
    state::Services,
};

const TCP_READ_BUF_SIZE: usize = 16_384;

pub(in crate::server) enum OwfUplinkSource {
    H1(Arc<OwfH1Session>),
    H2(BodyDataStream),
    H3(H3RequestStream<H3RecvStream>),
}

impl OwfUplinkSource {
    pub(in crate::server) async fn next_chunk(&mut self) -> Option<Result<Bytes, ()>> {
        match self {
            Self::H1(session) => session.next_uplink_chunk().await,
            Self::H2(stream) => match stream.next().await {
                Some(Ok(bytes)) => Some(Ok(bytes)),
                Some(Err(_)) => Some(Err(())),
                None => None,
            },
            Self::H3(recv_half) => match recv_half.recv_data().await {
                Ok(Some(mut chunk)) => {
                    let remaining = chunk.remaining();
                    Some(Ok(chunk.copy_to_bytes(remaining)))
                },
                Ok(None) => None,
                Err(error) => {
                    debug!(%error, carrier = "h3", "OWF uplink receive failed");
                    Some(Err(()))
                },
            },
        }
    }
}

pub(in crate::server) enum OwfDownlinkSink {
    H1 {
        tx: mpsc::Sender<Bytes>,
        session: Arc<OwfH1Session>,
    },
    H2(mpsc::Sender<Bytes>),
    H3 {
        send_half: Box<H3RequestStream<H3SendStream>>,
        poisoned: bool,
    },
}

impl OwfDownlinkSink {
    pub(in crate::server) fn h3(send_half: H3RequestStream<H3SendStream>) -> Self {
        Self::H3 {
            send_half: Box::new(send_half),
            poisoned: false,
        }
    }

    pub(in crate::server) async fn send_bytes(&mut self, data: Bytes) -> Result<(), ()> {
        if data.is_empty() {
            return Ok(());
        }
        match self {
            Self::H1 { tx, session } => {
                if session.is_closed() {
                    return Err(());
                }
                let mut close_rx = session.subscribe_close();
                tokio::select! {
                    biased;
                    _ = close_rx.wait_for(|&closed| closed) => Err(()),
                    res = tx.send(data) => {
                        if res.is_ok() {
                            session.touch_progress();
                        }
                        res.map_err(|_| ())
                    }
                }
            },
            Self::H2(tx) => tx.send(data).await.map_err(|_| ()),
            Self::H3 { send_half, poisoned } => {
                if let Err(error) = send_half.send_data(data).await {
                    debug!(%error, carrier = "h3", "OWF downlink send failed");
                    *poisoned = true;
                    return Err(());
                }
                Ok(())
            },
        }
    }

    pub(in crate::server) async fn send_records(
        &mut self,
        records: Vec<BytesMut>,
    ) -> Result<(), ()> {
        for rec in records {
            self.send_bytes(rec.freeze()).await?;
        }
        Ok(())
    }

    pub(in crate::server) async fn wait_closed(&self) {
        match self {
            Self::H1 { tx, session } => {
                let mut close_rx = session.subscribe_close();
                if *close_rx.borrow() {
                    return;
                }
                tokio::select! {
                    biased;
                    _ = close_rx.wait_for(|&closed| closed) => (),
                    _ = tx.closed() => (),
                }
            },
            Self::H2(tx) => tx.closed().await,
            Self::H3 { .. } => std::future::pending().await,
        }
    }

    pub(in crate::server) async fn finish(self) {
        match self {
            Self::H1 { tx, .. } => drop(tx),
            Self::H2(tx) => drop(tx),
            Self::H3 { mut send_half, poisoned } => {
                if poisoned {
                    let _ = finish_send_side_without_grease(&mut send_half).await;
                } else {
                    let _ = send_half.finish().await;
                }
            },
        }
    }
}

pub(in crate::server) fn draw_owf_pad_len() -> usize {
    let (min_b, max_b) = owf_padding_range();
    let min_u = usize::from(min_b);
    let max_u = usize::from(max_b).max(min_u);
    rand::rng().random_range(min_u..=max_u)
}

pub(in crate::server) fn map_connect_error(err: &anyhow::Error) -> OwfOpenStatus {
    for cause in err.chain() {
        if let Some(io_err) = cause.downcast_ref::<io::Error>() {
            match io_err.kind() {
                io::ErrorKind::ConnectionRefused => return OwfOpenStatus::ConnectRefused,
                io::ErrorKind::TimedOut => return OwfOpenStatus::ConnectTimeout,
                _ => {},
            }
        }
    }
    let msg = err.to_string().to_ascii_lowercase();
    if msg.contains("timed out") {
        OwfOpenStatus::ConnectTimeout
    } else if msg.contains("dns lookup") {
        OwfOpenStatus::DnsNxdomain
    } else {
        OwfOpenStatus::TargetDeniedOrUnreachable
    }
}

pub(in crate::server) async fn send_open_error_and_finish(
    mut sink: OwfDownlinkSink,
    status: OwfOpenStatus,
) {
    let pad_len = rand::rng().random_range(40..=160usize);
    let open_ok = OwfFrame::OpenOk(OwfOpenOk {
        status,
        issued_session: None,
        resume_hit: None,
        dgram_ok: false,
    });
    let Ok(records) = OwfFrameEncoder::pack_h2_record(Some(&open_ok), &[], pad_len) else {
        sink.finish().await;
        return;
    };
    let _ = sink.send_records(records).await;
    sink.finish().await;
}

pub(in crate::server) async fn send_reset_bytes(
    sink: &mut OwfDownlinkSink,
    code: OwfResetCode,
) -> Result<(), ()> {
    let mut out = BytesMut::with_capacity(8);
    try_encode_frame_into(&OwfFrame::Reset(code), &mut out).map_err(|_| ())?;
    sink.send_bytes(out.freeze()).await
}

pub(in crate::server) async fn send_reset_and_finish(
    mut sink: OwfDownlinkSink,
    code: OwfResetCode,
) {
    let _ = send_reset_bytes(&mut sink, code).await;
    sink.finish().await;
}

pub(in crate::server) async fn send_fin_and_finish(mut sink: OwfDownlinkSink) {
    let Ok(records) =
        OwfFrameEncoder::pack_h2_record(Some(&OwfFrame::Fin), &[], draw_owf_pad_len())
    else {
        sink.finish().await;
        return;
    };
    let _ = sink.send_records(records).await;
    sink.finish().await;
}

pub(super) const BULK_DOWNLINK_CAP_MIN: usize = 8_192;
pub(super) const BULK_DOWNLINK_CAP_MAX: usize = 15_360;

pub(super) fn split_bulk_downlink(data: &[u8]) -> Vec<&[u8]> {
    if data.is_empty() {
        return Vec::new();
    }
    if data.len() <= BULK_DOWNLINK_CAP_MIN {
        return vec![data];
    }
    use rand::RngExt;
    let mut rng = rand::rng();
    let mut parts = Vec::with_capacity(2);
    let mut offset = 0usize;
    while offset < data.len() {
        let remaining = data.len() - offset;
        let cap = if remaining <= BULK_DOWNLINK_CAP_MIN {
            remaining
        } else {
            rng.random_range(BULK_DOWNLINK_CAP_MIN..=BULK_DOWNLINK_CAP_MAX)
                .min(remaining)
        };
        parts.push(&data[offset..offset + cap]);
        offset += cap;
    }
    parts
}

pub(in crate::server) fn new_server_shaper(protocol: Protocol) -> Option<EarlyShaper> {
    matches!(protocol, Protocol::XhttpH3 | Protocol::XhttpH2 | Protocol::XhttpH1).then(|| {
        EarlyShaper::new(ShapeDirection::ServerToClient, true, &mut draw_in(&mut rand::rng()))
    })
}

async fn send_records_counted(
    sink: &mut OwfDownlinkSink,
    records: Vec<BytesMut>,
    (metrics, carrier): (&Metrics, &'static str),
) -> Result<(), bool> {
    let mut sent_any = false;
    for rec in records {
        let len = rec.len();
        if sink.send_bytes(rec.freeze()).await.is_err() {
            return Err(sent_any);
        }
        sent_any = true;
        metrics.record_owf_record_size(carrier, "down", len);
    }
    Ok(())
}

async fn send_downlink_cover(
    sink: &mut OwfDownlinkSink,
    pad_len: usize,
    measurement: (&Metrics, &'static str),
) -> Result<(), ()> {
    let records = OwfFrameEncoder::pack_h2_record(None, &[], pad_len).map_err(|_| ())?;
    send_records_counted(sink, records, measurement)
        .await
        .map_err(|_| ())?;
    let (metrics, carrier) = measurement;
    metrics.add_owf_frame_bytes(carrier, "down", "cover", pad_len as u64);
    Ok(())
}

/// On failure, returns whether the record carrying `OPEN_OK` was sent.
pub(in crate::server) async fn send_open_ok_with_optional_data(
    sink: &mut OwfDownlinkSink,
    shaper: &mut Option<EarlyShaper>,
    open_ok: &OwfOpenOk,
    data: &[u8],
    measurement: (&Metrics, &'static str),
) -> Result<(), bool> {
    let open_ok_frame = OwfFrame::OpenOk(open_ok.clone());
    if let Some(shaper) = shaper.as_mut().filter(|_| !data.is_empty()) {
        let plan = shaper.plan(data.len(), &mut draw_in(&mut rand::rng()));
        for cover_pad in plan.covers {
            send_downlink_cover(sink, cover_pad, measurement)
                .await
                .map_err(|_| false)?;
        }
        let mut offset = 0usize;
        for (idx, piece_len) in plan.pieces.into_iter().enumerate() {
            let prefix = (idx == 0).then_some(&open_ok_frame);
            let slice = &data[offset..offset + piece_len];
            offset += piece_len;
            let open_ok_sent = idx != 0;
            let records = OwfFrameEncoder::pack_h2_record(prefix, slice, draw_owf_pad_len())
                .map_err(|_| open_ok_sent)?;
            send_records_counted(sink, records, measurement)
                .await
                .map_err(|sent_any| open_ok_sent || sent_any)?;
        }
        Ok(())
    } else {
        let records =
            OwfFrameEncoder::pack_h2_record(Some(&open_ok_frame), data, draw_owf_pad_len())
                .map_err(|_| false)?;
        send_records_counted(sink, records, measurement).await
    }
}

pub(in crate::server) const fn owf_carrier_label(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::XhttpH3 => "h3",
        Protocol::XhttpH2 => "h2",
        _ => "h1",
    }
}

pub(in crate::server) async fn send_downlink_data(
    sink: &mut OwfDownlinkSink,
    shaper: &mut Option<EarlyShaper>,
    data: &[u8],
    measurement: (&Metrics, &'static str),
) -> Result<(), ()> {
    let mut pad_bytes = 0u64;
    if let Some(shaper) = shaper.as_mut().filter(|s| s.is_active()) {
        let plan = shaper.plan(data.len(), &mut draw_in(&mut rand::rng()));
        let mut offset = 0usize;
        for cover_pad in plan.covers {
            send_downlink_cover(sink, cover_pad, measurement).await?;
        }
        for piece_len in plan.pieces {
            let slice = &data[offset..offset + piece_len];
            offset += piece_len;
            let pad_len = draw_owf_pad_len();
            pad_bytes += pad_len as u64;
            let records = OwfFrameEncoder::pack_h2_record(None, slice, pad_len).map_err(|_| ())?;
            send_records_counted(sink, records, measurement)
                .await
                .map_err(|_| ())?;
        }
    } else {
        for slice in split_bulk_downlink(data) {
            let pad_len = draw_owf_pad_len();
            pad_bytes += pad_len as u64;
            let records = OwfFrameEncoder::pack_h2_record(None, slice, pad_len).map_err(|_| ())?;
            send_records_counted(sink, records, measurement)
                .await
                .map_err(|_| ())?;
        }
    }
    let (metrics, carrier) = measurement;
    metrics.add_owf_frame_bytes(carrier, "down", "pad", pad_bytes);
    Ok(())
}

struct InitialOpen {
    mode: OwfOpenMode,
    initial_data: Vec<Bytes>,
    initial_udps: Vec<(Option<TargetAddr>, Bytes)>,
    client_fin: bool,
    pre_open_budget: PreOpenBudget,
}

enum InitialOpenError {
    SilentEof,
    ClientReset,
    ResetAfterOpen(OwfOpenMode),
    UnsupportedVersion,
    ProtocolError {
        mode: Option<OwfOpenMode>,
        stage: &'static str,
        reason: &'static str,
    },
    ResourceLimit(Option<OwfOpenMode>),
}

pub(in crate::server) const MAX_PRE_OPEN_BUFFERED_BYTES: usize = 256 * 1024;
pub(in crate::server) const MAX_PRE_OPEN_FRAMES: usize = 256;
const PRE_OPEN_FRAME_OVERHEAD_BYTES: usize = 64;

#[derive(Debug, Default, Clone, Copy)]
pub(in crate::server) struct PreOpenBudget {
    pub bytes: usize,
    pub frames: usize,
}

impl PreOpenBudget {
    pub(in crate::server) fn try_record(&mut self, frame: &OwfFrame) -> bool {
        let target_bytes = match frame {
            OwfFrame::Udp { target: Some(t), .. } => match t {
                TargetAddr::IpV4(_, _) => 7,
                TargetAddr::IpV6(_, _) => 19,
                TargetAddr::Domain(d, _) => 4 + d.len(),
            },
            _ => 0,
        };
        let payload_bytes = match frame {
            OwfFrame::Data(d) => d.len(),
            OwfFrame::Udp { payload, .. } => payload.len(),
            _ => 0,
        };
        let frame_bytes = PRE_OPEN_FRAME_OVERHEAD_BYTES
            .saturating_add(target_bytes)
            .saturating_add(payload_bytes);
        let next_bytes = self.bytes.saturating_add(frame_bytes);
        let next_frames = self.frames.saturating_add(1);
        if next_bytes > MAX_PRE_OPEN_BUFFERED_BYTES || next_frames > MAX_PRE_OPEN_FRAMES {
            return false;
        }
        self.bytes = next_bytes;
        self.frames = next_frames;
        true
    }
}

pub(in crate::server) enum PreOpenAwaitError {
    Aborted,
    ClientReset,
    ProtocolError,
    ResourceLimit,
}

pub(crate) fn maybe_shrink_buf(buf: &mut BytesMut) {
    if buf.is_empty() && buf.capacity() > 64 * 1024 {
        *buf = BytesMut::new();
    }
}

pub(in crate::server) fn push_pre_open_tcp_frame(
    initial_data: &mut Vec<Bytes>,
    frame: OwfFrame,
) -> bool {
    match frame {
        OwfFrame::Data(d) => {
            initial_data.push(d);
            true
        },
        _ => false,
    }
}

pub(in crate::server) fn push_pre_open_udp_frame(
    initial_udps: &mut Vec<(Option<TargetAddr>, Bytes)>,
    frame: OwfFrame,
) -> bool {
    match frame {
        OwfFrame::Udp { target, payload } => {
            initial_udps.push((target, payload));
            true
        },
        _ => false,
    }
}

/// Waits for `fut` while draining pre-`OPEN_OK` uplink frames (`Pad`, payload via
/// `on_payload`, and `Fin` without skipping trailing `AfterFin` frames) and
/// cancelling promptly on shutdown, uplink drop, or protocol violations.
#[allow(clippy::too_many_arguments)]
pub(in crate::server) async fn await_with_pre_open_uplink<Fut, F>(
    fut: Fut,
    shutdown: &mut crate::server::shutdown::ShutdownSignal,
    uplink: &mut OwfUplinkSource,
    sink: &OwfDownlinkSink,
    decoder: &mut OwfStreamDecoder,
    uplink_buf: &mut BytesMut,
    client_fin: &mut bool,
    pre_open_budget: &mut PreOpenBudget,
    mut on_payload: F,
) -> Result<Fut::Output, PreOpenAwaitError>
where
    Fut: std::future::Future,
    F: FnMut(OwfFrame) -> bool,
{
    tokio::pin!(fut);
    let mut transport_eof = false;
    loop {
        tokio::select! {
            biased;
            res = &mut fut => {
                maybe_shrink_buf(uplink_buf);
                return Ok(res);
            },
            _ = shutdown.cancelled() => return Err(PreOpenAwaitError::Aborted),
            _ = sink.wait_closed() => return Err(PreOpenAwaitError::Aborted),
            chunk_opt = uplink.next_chunk(), if !transport_eof => {
                match chunk_opt {
                    Some(Ok(bytes)) => {
                        uplink_buf.extend_from_slice(&bytes);
                        if uplink_buf.len()
                            > MAX_PRE_OPEN_BUFFERED_BYTES + outline_wire::owf::MAX_FRAME_LEN
                        {
                            return Err(PreOpenAwaitError::ResourceLimit);
                        }
                        loop {
                            match decoder.decode(uplink_buf) {
                                Ok(Some(OwfFrame::Pad(_))) => continue,
                                Ok(Some(OwfFrame::Fin)) => {
                                    *client_fin = true;
                                    // Keep decoding `uplink_buf` in `AfterFin` so trailing
                                    // `Pad` limits or illegal frames fail immediately.
                                },
                                Ok(Some(OwfFrame::Reset(_))) => {
                                    return Err(PreOpenAwaitError::ClientReset);
                                },
                                Ok(Some(frame)) => {
                                    if !pre_open_budget.try_record(&frame) {
                                        return Err(PreOpenAwaitError::ResourceLimit);
                                    }
                                    if !on_payload(frame) {
                                        return Err(PreOpenAwaitError::ProtocolError);
                                    }
                                },
                                Ok(None) => {
                                    maybe_shrink_buf(uplink_buf);
                                    break;
                                },
                                Err(_) => return Err(PreOpenAwaitError::ProtocolError),
                            }
                        }
                    },
                    None if *client_fin => {
                        if !uplink_buf.is_empty() {
                            return Err(PreOpenAwaitError::ProtocolError);
                        }
                        transport_eof = true;
                    },
                    Some(Err(())) | None => return Err(PreOpenAwaitError::Aborted),
                }
            }
        }
    }
}

pub(in crate::server) async fn finish_pre_open_await_error(
    sink: OwfDownlinkSink,
    err: PreOpenAwaitError,
) -> DisconnectReason {
    match err {
        PreOpenAwaitError::Aborted | PreOpenAwaitError::ClientReset => {
            sink.finish().await;
            DisconnectReason::ClientDisconnect
        },
        PreOpenAwaitError::ProtocolError => {
            send_reset_and_finish(sink, OwfResetCode::ProtocolError).await;
            DisconnectReason::Error
        },
        PreOpenAwaitError::ResourceLimit => {
            send_reset_and_finish(sink, OwfResetCode::ResourceLimit).await;
            DisconnectReason::Error
        },
    }
}

pub(super) fn owf_decode_error_reason(error: OwfDecodeError) -> &'static str {
    use outline_wire::TargetAddrError;

    match error {
        OwfDecodeError::ProtocolViolation(reason) => reason,
        OwfDecodeError::UnsupportedVersion(_) => "unsupported OWF version",
        OwfDecodeError::TargetAddr(error) => match error {
            TargetAddrError::EmptyBuffer => "missing target address",
            TargetAddrError::ShortAddress { .. } => "truncated target address",
            TargetAddrError::UnsupportedAddressType(_) => "unsupported target address type",
            TargetAddrError::DomainTooLong => "target domain too long",
            TargetAddrError::DomainNotUtf8 => "target domain is not valid UTF-8",
        },
    }
}

async fn read_initial_open(
    uplink: &mut OwfUplinkSource,
    uplink_buf: &mut BytesMut,
    decoder: &mut OwfStreamDecoder,
) -> Result<InitialOpen, InitialOpenError> {
    let initial_open_error = |reason| InitialOpenError::ProtocolError {
        mode: None,
        stage: "initial_open",
        reason,
    };
    let deadline = Instant::now() + OPEN_READ_TIMEOUT;
    let mut saw_any_chunk = !uplink_buf.is_empty();
    let mode = 'read_open: loop {
        loop {
            match decoder.decode(uplink_buf) {
                Ok(Some(OwfFrame::Pad(_))) => continue,
                Ok(Some(OwfFrame::Open(mode))) => break 'read_open mode,
                Ok(Some(OwfFrame::Reset(_))) => return Err(InitialOpenError::ClientReset),
                Ok(Some(_)) => return Err(initial_open_error("unexpected frame before OPEN")),
                Ok(None) => break,
                Err(OwfDecodeError::UnsupportedVersion(_)) => {
                    return Err(InitialOpenError::UnsupportedVersion);
                },
                Err(error) => return Err(initial_open_error(owf_decode_error_reason(error))),
            }
        }
        match tokio::time::timeout_at(deadline, uplink.next_chunk()).await {
            Ok(Some(Ok(bytes))) => {
                if !bytes.is_empty() {
                    saw_any_chunk = true;
                }
                uplink_buf.extend_from_slice(&bytes);
                if uplink_buf.len() > MAX_PRE_OPEN_BUFFERED_BYTES + outline_wire::owf::MAX_FRAME_LEN
                {
                    return Err(InitialOpenError::ResourceLimit(None));
                }
            },
            Ok(None) => {
                if !saw_any_chunk && uplink_buf.is_empty() {
                    return Err(InitialOpenError::SilentEof);
                }
                return Err(initial_open_error(if uplink_buf.is_empty() {
                    "uplink ended before OPEN"
                } else {
                    "uplink ended with an incomplete frame before OPEN"
                }));
            },
            Ok(Some(Err(()))) => return Err(initial_open_error("uplink read failed before OPEN")),
            Err(_) => return Err(initial_open_error("timed out waiting for OPEN")),
        }
    };

    let mut initial_data = Vec::new();
    let mut initial_udps = Vec::new();
    let mut client_fin = false;
    let mut pre_open_budget = PreOpenBudget::default();
    loop {
        match decoder.decode(uplink_buf) {
            Ok(Some(OwfFrame::Pad(_))) => continue,
            Ok(Some(frame @ OwfFrame::Data(_))) => {
                if !pre_open_budget.try_record(&frame) {
                    return Err(InitialOpenError::ResourceLimit(Some(mode)));
                }
                let OwfFrame::Data(d) = frame else {
                    unreachable!();
                };
                initial_data.push(d);
            },
            Ok(Some(frame @ OwfFrame::Udp { .. })) => {
                if !pre_open_budget.try_record(&frame) {
                    return Err(InitialOpenError::ResourceLimit(Some(mode)));
                }
                let OwfFrame::Udp { target, payload } = frame else {
                    unreachable!();
                };
                initial_udps.push((target, payload));
            },
            Ok(Some(OwfFrame::Fin)) => {
                client_fin = true;
                // Keep decoding `uplink_buf` in `AfterFin` phase so trailing invalid frames fail.
            },
            Ok(Some(OwfFrame::Reset(_))) => return Err(InitialOpenError::ResetAfterOpen(mode)),
            unexpected => {
                let reason = match unexpected {
                    Ok(Some(_)) => "unexpected buffered frame after OPEN",
                    Err(error) => owf_decode_error_reason(error),
                    Ok(None) => {
                        maybe_shrink_buf(uplink_buf);
                        break;
                    },
                };
                return Err(InitialOpenError::ProtocolError {
                    mode: Some(mode),
                    stage: "buffered_after_open",
                    reason,
                });
            },
        }
    }

    Ok(InitialOpen {
        mode,
        initial_data,
        initial_udps,
        client_fin,
        pre_open_budget,
    })
}

pub(in crate::server) async fn run_owf_session(
    mut uplink: OwfUplinkSource,
    sink: OwfDownlinkSink,
    services: Arc<Services>,
    user: OwfUser,
    peer_addr: SocketAddr,
    protocol: Protocol,
    datagram_route: Option<H3DatagramRoute>,
) {
    let tcp_ctx = services.tcp_server_ctx();
    let carrier = owf_carrier_label(protocol);
    let session_started_at = Instant::now();
    tcp_ctx.metrics.record_tcp_authenticated_session(
        Arc::clone(&user.id),
        protocol,
        AppProtocol::Owf,
    );

    let mut uplink_buf = BytesMut::new();
    let mut decoder = OwfStreamDecoder::new();

    let InitialOpen {
        mode,
        initial_data,
        initial_udps,
        client_fin,
        pre_open_budget,
    } = match read_initial_open(&mut uplink, &mut uplink_buf, &mut decoder).await {
        Ok(open) => open,
        Err(InitialOpenError::SilentEof) => {
            let dur = session_started_at.elapsed();
            tcp_ctx
                .metrics
                .record_owf_session_close(carrier, "silent_eof", &user.id, "tcp");
            tcp_ctx.metrics.record_owf_broken_session(carrier, 0, 0, dur, "tcp");
            debug!(
                %peer_addr,
                user = %user.id,
                carrier,
                cause = "silent_eof",
                duration_ms = dur.as_millis() as u64,
                "OWF session closed before OPEN"
            );
            sink.finish().await;
            return;
        },
        Err(InitialOpenError::ClientReset) => {
            tcp_ctx
                .metrics
                .record_owf_session_close(carrier, "client_reset", &user.id, "tcp");
            debug!(
                %peer_addr,
                user = %user.id,
                carrier,
                cause = "client_reset",
                "OWF session reset by client before OPEN"
            );
            sink.finish().await;
            return;
        },
        Err(InitialOpenError::ResetAfterOpen(open_mode)) => {
            tcp_ctx
                .metrics
                .record_owf_session_close(carrier, "reset_after_open", &user.id, "tcp");
            debug!(%peer_addr, user = %user.id, carrier, cause = "reset_after_open", "OWF session reset before relay");
            if let OwfOpenMode::Resume { session_id, .. } = open_mode {
                services.orphan_registry.remove_if_owned(session_id, &user.id);
            }
            sink.finish().await;
            return;
        },
        Err(InitialOpenError::UnsupportedVersion) => {
            tcp_ctx.metrics.record_owf_session_close(
                carrier,
                "unsupported_version",
                &user.id,
                "tcp",
            );
            debug!(%peer_addr, user = %user.id, carrier, cause = "unsupported_version", "OWF session unsupported version");
            send_open_error_and_finish(sink, OwfOpenStatus::UnsupportedVersion).await;
            return;
        },
        Err(InitialOpenError::ProtocolError { mode, stage, reason }) => {
            let dur = session_started_at.elapsed();
            tcp_ctx
                .metrics
                .record_owf_session_close(carrier, "protocol_error", &user.id, "tcp");
            tcp_ctx.metrics.record_owf_broken_session(carrier, 0, 0, dur, "tcp");
            warn!(
                user = %user.id,
                carrier,
                cause = "protocol_error",
                stage,
                reason,
                duration_ms = dur.as_millis() as u64,
                "OWF session protocol error"
            );
            if let Some(OwfOpenMode::Resume { session_id, .. }) = mode {
                services.orphan_registry.remove_if_owned(session_id, &user.id);
            }
            send_reset_and_finish(sink, OwfResetCode::ProtocolError).await;
            return;
        },
        Err(InitialOpenError::ResourceLimit(open_mode)) => {
            tcp_ctx
                .metrics
                .record_owf_session_close(carrier, "resource_limit", &user.id, "tcp");
            debug!(%peer_addr, user = %user.id, carrier, cause = "resource_limit", "OWF session resource limit during initial OPEN");
            if let Some(OwfOpenMode::Resume { session_id, .. }) = open_mode {
                services.orphan_registry.remove_if_owned(session_id, &user.id);
            }
            send_reset_and_finish(sink, OwfResetCode::ResourceLimit).await;
            return;
        },
    };

    if let OwfOpenMode::Diagnostics(ref batch) = mode {
        let status = if tcp_ctx.metrics.record_client_diagnostics(&user.id, batch) {
            OwfOpenStatus::Ok
        } else {
            OwfOpenStatus::TargetDeniedOrUnreachable
        };
        send_open_error_and_finish(sink, status).await;
        return;
    }
    if let OwfOpenMode::CancelResume { session_id } = mode {
        use crate::server::cluster::{RouteDecision, decide};
        let registry = &services.orphan_registry;
        let status = match decide(registry.cluster_identity(), Some(session_id)) {
            RouteDecision::Local => {
                registry.cancel_owf_tcp(session_id, &user.id).await;
                OwfOpenStatus::Ok
            },
            RouteDecision::Relay(shard) => match services.cluster() {
                Some(cluster) => match super::super::mesh_relay::cancel_owf_tcp_at_home(
                    cluster, shard, session_id, &user.id,
                )
                .await
                {
                    Ok(()) => OwfOpenStatus::Ok,
                    Err(error) => {
                        debug!(?error, "OWF CancelResume could not reach its mesh home");
                        OwfOpenStatus::ResumeMiss
                    },
                },
                None => OwfOpenStatus::ResumeMiss,
            },
        };
        send_open_error_and_finish(sink, status).await;
        return;
    }
    let transport = if matches!(
        mode,
        OwfOpenMode::Fresh { is_udp: true, .. } | OwfOpenMode::Resume { is_udp: true, .. }
    ) {
        Transport::Udp
    } else {
        Transport::Tcp
    };
    let session_guard =
        tcp_ctx
            .metrics
            .open_websocket_session(transport, protocol, AppProtocol::Owf);

    let _client_session = tcp_ctx
        .metrics
        .open_client_session(Arc::clone(&user.id), AppProtocol::Owf);
    let _topology_session = tcp_ctx.metrics.track_session(
        Arc::clone(&user.id),
        AppProtocol::Owf,
        protocol,
        transport,
        mode.device_id(),
    );

    let disconnect_reason = match mode {
        OwfOpenMode::CancelResume { .. } | OwfOpenMode::Diagnostics(_) => {
            unreachable!("control OPEN handled before relay setup")
        },
        OwfOpenMode::Fresh {
            is_udp: true,
            resume_capable,
            dgram_capable,
            target,
            home_affinity,
            device_id,
        } => {
            run_owf_udp_session(
                uplink,
                sink,
                services,
                user,
                peer_addr,
                protocol,
                OwfUdpMode::Fresh {
                    target,
                    resume_capable,
                    dgram_capable,
                    home_affinity,
                    device_id,
                },
                datagram_route,
                decoder,
                uplink_buf,
                initial_udps,
                client_fin,
                pre_open_budget,
            )
            .await
        },
        OwfOpenMode::Resume {
            is_udp: true,
            dgram_capable,
            session_id,
            device_id,
            ..
        } => {
            run_owf_udp_session(
                uplink,
                sink,
                services,
                user,
                peer_addr,
                protocol,
                OwfUdpMode::Resume { session_id, dgram_capable, device_id },
                datagram_route,
                decoder,
                uplink_buf,
                initial_udps,
                client_fin,
                pre_open_budget,
            )
            .await
        },
        OwfOpenMode::Resume {
            is_udp: false,
            session_id,
            down_acked,
            device_id,
            ..
        } => {
            drop(datagram_route);
            run_owf_tcp_resume(
                uplink,
                sink,
                services,
                user,
                peer_addr,
                protocol,
                session_id,
                down_acked,
                device_id,
                decoder,
                uplink_buf,
                initial_data,
                client_fin,
                pre_open_budget,
            )
            .await
        },
        OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable,
            target,
            home_affinity,
            device_id,
            ..
        } => {
            drop(datagram_route);
            run_owf_tcp_fresh(
                uplink,
                sink,
                services,
                user,
                peer_addr,
                protocol,
                target,
                resume_capable,
                home_affinity,
                device_id,
                decoder,
                uplink_buf,
                initial_data,
                client_fin,
                pre_open_budget,
            )
            .await
        },
    };
    session_guard.finish(disconnect_reason);
}

#[allow(clippy::too_many_arguments)]
async fn run_owf_tcp_fresh(
    uplink: OwfUplinkSource,
    sink: OwfDownlinkSink,
    services: Arc<Services>,
    user: OwfUser,
    peer_addr: SocketAddr,
    protocol: Protocol,
    target: TargetAddr,
    resume_capable: bool,
    home_affinity: Option<SessionId>,
    device_id: Option<OwfDeviceId>,
    decoder: OwfStreamDecoder,
    uplink_buf: BytesMut,
    initial_data: Vec<Bytes>,
    client_fin: bool,
    mut pre_open_budget: PreOpenBudget,
) -> DisconnectReason {
    let (mut uplink, mut sink, mut decoder, mut uplink_buf, mut initial_data, mut client_fin) =
        (uplink, sink, decoder, uplink_buf, initial_data, client_fin);
    let mut shutdown = services.shutdown_signal();

    if let Some(affinity) = home_affinity
        && let Some(cluster) = services.cluster().cloned()
        && let RouteDecision::Relay(shard) =
            decide(services.orphan_registry.cluster_identity(), Some(affinity))
    {
        let advert = EdgeResumeAdvert {
            session_id: affinity,
            resume_capable,
            ack_prefix: false,
            symmetric_replay: false,
            down_acked: 0,
            home_affinity: true,
        };
        let edge_res = match await_with_pre_open_uplink(
            open_edge_relay(
                &cluster,
                shard,
                &advert,
                MeshFraming::Tcp,
                MeshProtocol::Owf,
                peer_addr,
            ),
            &mut shutdown,
            &mut uplink,
            &sink,
            &mut decoder,
            &mut uplink_buf,
            &mut client_fin,
            &mut pre_open_budget,
            |frame| push_pre_open_tcp_frame(&mut initial_data, frame),
        )
        .await
        {
            Ok(res) => res,
            Err(err) => {
                return finish_pre_open_await_error(sink, err).await;
            },
        };
        if let Some((pooled, _)) = edge_res {
            let issued_session = if resume_capable {
                services.orphan_registry.mint_session_id_for_shard(shard)
            } else {
                None
            };
            return relay_owf_tcp_fresh_via_mesh(
                pooled,
                &cluster,
                OwfTcpEdgeFreshArgs {
                    uplink,
                    sink,
                    services,
                    user,
                    protocol,
                    target,
                    issued_session,
                    device_id,
                    decoder,
                    uplink_buf,
                    initial_data,
                    client_fin,
                    pre_open_budget,
                },
            )
            .await;
        }
        debug!(
            shard = shard.get(),
            "home_affinity OWF TCP relay unavailable; falling back locally"
        );
    }

    let tcp_ctx = services.tcp_server_ctx();
    let target_host: Arc<str> = Arc::from(target.to_string());
    let connect_started = Instant::now();
    let connect_res = match await_with_pre_open_uplink(
        tokio::time::timeout(
            OWF_CONNECT_BUDGET,
            connect_tcp_target(
                &tcp_ctx.dns_cache,
                &target,
                user.fwmark,
                tcp_ctx.prefer_ipv4_upstream,
                tcp_ctx.outbound_ipv6.as_deref(),
                &tcp_ctx.outbound_filter,
            ),
        ),
        &mut shutdown,
        &mut uplink,
        &sink,
        &mut decoder,
        &mut uplink_buf,
        &mut client_fin,
        &mut pre_open_budget,
        |frame| push_pre_open_tcp_frame(&mut initial_data, frame),
    )
    .await
    {
        Ok(res) => res,
        Err(err) => {
            return finish_pre_open_await_error(sink, err).await;
        },
    };

    let tcp_stream = match connect_res {
        Ok(Ok(stream)) => {
            tcp_ctx.metrics.record_tcp_connect(
                Arc::clone(&user.id),
                protocol,
                AppProtocol::Owf,
                "ok",
                connect_started.elapsed().as_secs_f64(),
            );
            stream
        },
        Ok(Err(err)) => {
            tcp_ctx.metrics.record_tcp_connect(
                Arc::clone(&user.id),
                protocol,
                AppProtocol::Owf,
                "error",
                connect_started.elapsed().as_secs_f64(),
            );
            let status = map_connect_error(&err);
            debug!(
                user = user.log_label_for_peer(peer_addr.ip()),
                %target,
                ?status,
                ?err,
                "owf tcp connect failed"
            );
            send_open_error_and_finish(sink, status).await;
            return DisconnectReason::Normal;
        },
        Err(_) => {
            tcp_ctx.metrics.record_tcp_connect(
                Arc::clone(&user.id),
                protocol,
                AppProtocol::Owf,
                "timeout",
                connect_started.elapsed().as_secs_f64(),
            );
            debug!(
                user = user.log_label_for_peer(peer_addr.ip()),
                %target,
                "owf tcp connect timed out"
            );
            send_open_error_and_finish(sink, OwfOpenStatus::ConnectTimeout).await;
            return DisconnectReason::Normal;
        },
    };

    let upstream_guard = tcp_ctx.metrics.open_tcp_upstream_connection(
        Arc::clone(&user.id),
        protocol,
        AppProtocol::Owf,
    );
    let user_counters = tcp_ctx.metrics.user_counters(&user.id);
    let device_entry = device_id.and_then(|id| {
        tcp_ctx.metrics.record_device_if_active(&user.id, id, protocol, || {
            services.is_active_owf_user(&user.id)
        })
    });
    let tcp_in_counter = user_counters.tcp_in(AppProtocol::Owf, protocol);
    let tcp_out_counter = user_counters.tcp_out(AppProtocol::Owf, protocol);

    let active_session_id = if resume_capable && services.orphan_registry.enabled() {
        services.orphan_registry.mint_session_id()
    } else {
        None
    };
    let mut downlink_ring = DownlinkRing::new(if active_session_id.is_some() {
        services.orphan_registry.effective_owf_downlink_buffer_bytes()
    } else {
        0
    });

    let (tcp_read, mut tcp_write) = tcp_stream.into_split();
    let had_initial_data = !initial_data.is_empty();
    let mut up_acked: u64 = 0;
    for chunk in initial_data {
        if tcp_write.write_all(&chunk).await.is_err() {
            send_reset_and_finish(sink, OwfResetCode::UpstreamReset).await;
            return DisconnectReason::Error;
        }
        up_acked += chunk.len() as u64;
        tcp_in_counter.increment(chunk.len() as u64);
        if let Some(d) = device_entry.as_deref() {
            d.record_up(chunk.len() as u64);
        }
    }
    if client_fin {
        let _ = tcp_write.shutdown().await;
    }

    // Hold OPEN_OK briefly so server-first or fast echo responses coalesce into one frame.
    let hold_dur = if had_initial_data {
        FIRST_RESPONSE_HOLD_WITH_DATA
    } else {
        SERVER_FIRST_HOLD
    };
    let hold_deadline = Instant::now() + hold_dur;
    let mut read_buf = outline_net::RelayReadBuf::adaptive(TCP_READ_BUF_SIZE, 65_536);
    let mut first_chunk: Option<Bytes> = None;
    let mut tcp_eof = false;
    let mut shutdown = services.shutdown_signal();

    loop {
        tokio::select! {
            ready_res = read_buf.park(tcp_read.readable()) => {
                if ready_res.is_err() {
                    send_reset_and_finish(sink, OwfResetCode::UpstreamReset).await;
                    return DisconnectReason::Error;
                }
                match tcp_read.try_read_buf(read_buf.ready()) {
                    Ok(0) => {
                        tcp_eof = true;
                        break;
                    },
                    Ok(n) => {
                        tcp_out_counter.increment(n as u64);
                        if let Some(d) = device_entry.as_deref() {
                            d.record_down(n as u64);
                        }
                        first_chunk = Some(Bytes::copy_from_slice(read_buf.filled()));
                        break;
                    },
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(_) => {
                        send_reset_and_finish(sink, OwfResetCode::UpstreamReset).await;
                        return DisconnectReason::Error;
                    },
                }
            }
            chunk_opt = uplink.next_chunk(), if !client_fin => {
                match chunk_opt {
                    Some(Ok(bytes)) => {
                        uplink_buf.extend_from_slice(&bytes);
                        loop {
                            match decoder.decode(&mut uplink_buf) {
                                Ok(Some(OwfFrame::Pad(_))) => continue,
                                Ok(Some(OwfFrame::Data(d))) => {
                                    if tcp_write.write_all(&d).await.is_err() {
                                        send_reset_and_finish(sink, OwfResetCode::UpstreamReset).await;
                                        return DisconnectReason::Error;
                                    }
                                    up_acked += d.len() as u64;
                                    tcp_in_counter.increment(d.len() as u64);
                                    if let Some(dev) = device_entry.as_deref() {
                                        dev.record_up(d.len() as u64);
                                    }
                                },
                                Ok(Some(OwfFrame::Fin)) => {
                                    let _ = tcp_write.shutdown().await;
                                    client_fin = true;
                                },
                                Ok(Some(OwfFrame::Reset(_))) => {
                                    sink.finish().await;
                                    return DisconnectReason::ClientDisconnect;
                                },
                                Ok(Some(_)) | Err(_) => {
                                    send_reset_and_finish(sink, OwfResetCode::ProtocolError).await;
                                    return DisconnectReason::Error;
                                },
                                Ok(None) => break,
                            }
                        }
                        maybe_shrink_buf(&mut uplink_buf);
                    },
                    Some(Err(())) | None => {
                        // Carrier ended before OPEN_OK; never park because the client
                        // has not received `issued_session` yet.
                        sink.finish().await;
                        return DisconnectReason::ClientDisconnect;
                    },
                }
            }
            _ = tokio::time::sleep_until(hold_deadline) => {
                break;
            }
            _ = shutdown.cancelled() => {
                sink.finish().await;
                return DisconnectReason::Normal;
            }
        }
    }

    let open_ok = OwfOpenOk {
        status: OwfOpenStatus::Ok,
        issued_session: active_session_id,
        resume_hit: None,
        dgram_ok: false,
    };
    let mut shaper = new_server_shaper(protocol);
    if let Some(ref data) = first_chunk {
        downlink_ring.push(data);
    }

    let reservation = active_session_id.map(|id| services.orphan_registry.reserve_park(id));
    if let Err(open_ok_sent) = send_open_ok_with_optional_data(
        &mut sink,
        &mut shaper,
        &open_ok,
        first_chunk.as_deref().unwrap_or(&[]),
        (&services.metrics, owf_carrier_label(protocol)),
    )
    .await
    {
        if open_ok_sent
            && !(client_fin && tcp_eof)
            && let Some(res) = reservation
        {
            park_owf_tcp_with_reservation(
                res,
                false,
                sink,
                tcp_read,
                tcp_write,
                up_acked,
                downlink_ring,
                client_fin,
                tcp_eof,
                target_host,
                Arc::clone(&user.id),
                user_counters,
                device_entry,
                upstream_guard,
            )
            .await;
            return DisconnectReason::ClientDisconnect;
        }
        drop(reservation);
        sink.finish().await;
        return DisconnectReason::ClientDisconnect;
    }
    drop(reservation);

    run_owf_tcp_post_open_ok(
        uplink,
        sink,
        services,
        user,
        protocol,
        decoder,
        uplink_buf,
        tcp_read,
        tcp_write,
        up_acked,
        downlink_ring,
        client_fin,
        tcp_eof,
        active_session_id,
        target_host,
        user_counters,
        device_entry,
        upstream_guard,
        shaper,
        read_buf,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_owf_tcp_resume(
    mut uplink: OwfUplinkSource,
    mut sink: OwfDownlinkSink,
    services: Arc<Services>,
    user: OwfUser,
    peer_addr: SocketAddr,
    protocol: Protocol,
    session_id: SessionId,
    down_acked: u64,
    device_id: Option<OwfDeviceId>,
    mut decoder: OwfStreamDecoder,
    mut uplink_buf: BytesMut,
    initial_data: Vec<Bytes>,
    mut client_fin: bool,
    mut pre_open_budget: PreOpenBudget,
) -> DisconnectReason {
    if !initial_data.is_empty() {
        services.orphan_registry.remove_if_owned(session_id, &user.id);
        send_reset_and_finish(sink, OwfResetCode::ProtocolError).await;
        return DisconnectReason::Error;
    }

    if let Some(cluster) = services.cluster().cloned()
        && let RouteDecision::Relay(shard) =
            decide(services.orphan_registry.cluster_identity(), Some(session_id))
    {
        let advert = EdgeResumeAdvert {
            session_id,
            resume_capable: true,
            ack_prefix: false,
            symmetric_replay: false,
            down_acked,
            home_affinity: false,
        };
        let mut shutdown = services.shutdown_signal();
        let relay_res = await_with_pre_open_uplink(
            open_edge_relay(
                &cluster,
                shard,
                &advert,
                MeshFraming::Tcp,
                MeshProtocol::Owf,
                peer_addr,
            ),
            &mut shutdown,
            &mut uplink,
            &sink,
            &mut decoder,
            &mut uplink_buf,
            &mut client_fin,
            &mut pre_open_budget,
            |_frame| false,
        )
        .await;
        let pooled = match relay_res {
            Ok(Some((pooled, _))) => pooled,
            Ok(None) => {
                send_open_error_and_finish(sink, OwfOpenStatus::ResumeMiss).await;
                return DisconnectReason::Normal;
            },
            Err(err) => {
                if matches!(
                    err,
                    PreOpenAwaitError::ClientReset
                        | PreOpenAwaitError::ProtocolError
                        | PreOpenAwaitError::ResourceLimit
                ) {
                    services.orphan_registry.remove_if_owned(session_id, &user.id);
                }
                return finish_pre_open_await_error(sink, err).await;
            },
        };
        let next_session_id = services.orphan_registry.mint_session_id_for_shard(shard);
        return relay_owf_tcp_resume_via_mesh(
            pooled,
            &cluster,
            OwfTcpEdgeResumeArgs {
                uplink,
                sink,
                services,
                user,
                protocol,
                next_session_id,
                device_id,
                decoder,
                uplink_buf,
                client_fin,
            },
        )
        .await;
    }

    let outcome = services
        .orphan_registry
        .take_for_resume_matching(session_id, &user.id, ParkQuery::Exact(ParkShape::OwfTcp))
        .await;
    let mut parked = match outcome {
        ResumeOutcome::Hit(Parked::OwfTcp(p)) => p,
        ResumeOutcome::Hit(_) | ResumeOutcome::Miss(_) => {
            send_open_error_and_finish(sink, OwfOpenStatus::ResumeMiss).await;
            return DisconnectReason::Normal;
        },
    };

    let tcp_ctx = services.tcp_server_ctx();
    let device_entry = match device_id {
        Some(id) => tcp_ctx.metrics.record_device_if_active(&user.id, id, protocol, || {
            services.is_active_owf_user(&user.id)
        }),
        None => parked.device_entry.clone(),
    };
    let read_buf = outline_net::RelayReadBuf::adaptive(TCP_READ_BUF_SIZE, 65_536);
    let tcp_eof = parked.server_fin_sent;

    // Never pre-drain `parked.read_half` into `downlink_ring` before `replay_from`:
    // bytes that arrived while parked remain safely buffered in the kernel SO_RCVBUF
    // under TCP flow control and stream out right after replay without overflowing
    // the 64 KiB replay ring into a false `ResumeTruncated`.
    let replay_bytes: Bytes = match parked.downlink_ring.replay_from(down_acked) {
        ReplayOutcome::Available(vec) => Bytes::from(vec),
        outcome @ (ReplayOutcome::Truncated | ReplayOutcome::OffsetAhead) => {
            let reason = match outcome {
                ReplayOutcome::Truncated => "evicted",
                ReplayOutcome::OffsetAhead => "offset_ahead",
                ReplayOutcome::Available(_) => unreachable!(),
            };
            tcp_ctx.metrics.record_orphan_downlink_replay_truncated(
                "owf",
                reason,
                protocol.as_str(),
            );
            drop(parked);
            send_open_error_and_finish(sink, OwfOpenStatus::ResumeTruncated).await;
            return DisconnectReason::Normal;
        },
    };
    tcp_ctx
        .metrics
        .record_orphan_downlink_replay_bytes("owf", replay_bytes.len() as u64);

    if client_fin && !parked.client_fin_received {
        let _ = parked.write_half.shutdown().await;
        parked.client_fin_received = true;
    }

    let next_session_id = services.orphan_registry.mint_session_id();
    let open_ok = OwfOpenOk {
        status: OwfOpenStatus::Ok,
        issued_session: next_session_id,
        resume_hit: Some(OwfResumeHit::Tcp {
            up_acked: parked.up_acked,
            replay_len: replay_bytes.len() as u64,
        }),
        dgram_ok: false,
    };
    let mut shaper = new_server_shaper(protocol);
    let reservation = next_session_id.map(|id| services.orphan_registry.reserve_park(id));

    // 0 ms hold: emit OPEN_OK + replay DATA + PAD immediately.
    if let Err(open_ok_sent) = send_open_ok_with_optional_data(
        &mut sink,
        &mut shaper,
        &open_ok,
        &replay_bytes,
        (&services.metrics, owf_carrier_label(protocol)),
    )
    .await
    {
        if open_ok_sent {
            if !(parked.client_fin_received && tcp_eof)
                && let Some(res) = reservation
            {
                park_owf_tcp_with_reservation(
                    res,
                    false,
                    sink,
                    parked.read_half,
                    parked.write_half,
                    parked.up_acked,
                    parked.downlink_ring,
                    parked.client_fin_received,
                    tcp_eof,
                    parked.target_host,
                    parked.owner,
                    parked.user_counters,
                    device_entry,
                    parked.upstream_guard,
                )
                .await;
                return DisconnectReason::ClientDisconnect;
            }
            drop(reservation);
        } else {
            drop(reservation);
            // Client never received OPEN_OK / next_session_id: re-park under the original
            // session_id so an idempotent retry on another carrier can still hit.
            park_owf_tcp(
                &services,
                session_id,
                false,
                sink,
                parked.read_half,
                parked.write_half,
                parked.up_acked,
                parked.downlink_ring,
                parked.client_fin_received,
                tcp_eof,
                parked.target_host,
                parked.owner,
                parked.user_counters,
                device_entry,
                parked.upstream_guard,
            )
            .await;
            return DisconnectReason::ClientDisconnect;
        }
        sink.finish().await;
        return DisconnectReason::ClientDisconnect;
    }
    drop(reservation);

    run_owf_tcp_post_open_ok(
        uplink,
        sink,
        services,
        user,
        protocol,
        decoder,
        uplink_buf,
        parked.read_half,
        parked.write_half,
        parked.up_acked,
        parked.downlink_ring,
        parked.client_fin_received,
        tcp_eof,
        next_session_id,
        parked.target_host,
        parked.user_counters,
        device_entry,
        parked.upstream_guard,
        shaper,
        read_buf,
    )
    .await
}

#[derive(Clone, Copy)]
enum TcpRelayExit {
    CleanMutualFin,
    ClientReset,
    AbortedOrReset,
    CarrierBroken(&'static str),
    ServerShutdown,
}

pub(in crate::server::transport) enum OwfUplinkDecodeStep {
    Continue,
    CleanMutualFin,
    ClientReset,
    AbortedOrReset,
}

pub(in crate::server::transport) trait OwfUplinkTarget {
    async fn write_data(&mut self, data: &[u8]) -> Result<(), ()>;
    async fn shutdown_target(&mut self);
    async fn send_reset(&mut self, code: OwfResetCode);
    fn record_pad(&mut self, _pad_len: usize) {}
}

struct LocalUplinkTarget<'a> {
    tcp_write: &'a mut OwnedWriteHalf,
    sink: &'a mut OwfDownlinkSink,
    tcp_in_counter: &'a metrics::Counter,
    device_entry: Option<&'a DeviceEntry>,
    metrics: &'a crate::metrics::Metrics,
    carrier: &'static str,
    bytes_up: &'a mut u64,
}

impl OwfUplinkTarget for LocalUplinkTarget<'_> {
    async fn write_data(&mut self, data: &[u8]) -> Result<(), ()> {
        self.tcp_write.write_all(data).await.map_err(|_| ())?;
        let len = data.len() as u64;
        *self.bytes_up += len;
        self.tcp_in_counter.increment(len);
        self.metrics.add_owf_frame_bytes(self.carrier, "up", "payload", len);
        if let Some(d) = self.device_entry {
            d.record_up(len);
        }
        Ok(())
    }

    async fn shutdown_target(&mut self) {
        let _ = self.tcp_write.shutdown().await;
    }

    async fn send_reset(&mut self, code: OwfResetCode) {
        let _ = send_reset_bytes(self.sink, code).await;
    }

    fn record_pad(&mut self, pad_len: usize) {
        self.metrics
            .add_owf_frame_bytes(self.carrier, "up", "pad", pad_len as u64);
    }
}

/// Shared OWF uplink TLV decode step for both local TCP relay and home mesh splice.
pub(in crate::server::transport) async fn drain_owf_tcp_uplink_frames(
    decoder: &mut OwfStreamDecoder,
    uplink_buf: &mut BytesMut,
    client_fin_received: &mut bool,
    up_acked: &mut u64,
    server_fin_sent: bool,
    target: &mut impl OwfUplinkTarget,
) -> OwfUplinkDecodeStep {
    let mut mutual_fin = false;
    loop {
        match decoder.decode(uplink_buf) {
            Ok(Some(OwfFrame::Pad(pad_len))) => {
                target.record_pad(pad_len);
                continue;
            },
            Ok(Some(OwfFrame::Data(d))) => {
                if *client_fin_received {
                    target.send_reset(OwfResetCode::ProtocolError).await;
                    return OwfUplinkDecodeStep::AbortedOrReset;
                }
                let len = d.len() as u64;
                if target.write_data(&d).await.is_err() {
                    target.send_reset(OwfResetCode::UpstreamReset).await;
                    return OwfUplinkDecodeStep::AbortedOrReset;
                }
                *up_acked += len;
            },
            Ok(Some(OwfFrame::Fin)) => {
                target.shutdown_target().await;
                *client_fin_received = true;
                if server_fin_sent {
                    // Keep decoding the remaining bytes in `uplink_buf` under `AfterFin` so
                    // trailing DATA/oversized PAD/truncated frames are caught as ProtocolError.
                    mutual_fin = true;
                }
            },
            Ok(Some(OwfFrame::Reset(_))) => {
                return OwfUplinkDecodeStep::ClientReset;
            },
            Ok(Some(_)) | Err(_) => {
                target.send_reset(OwfResetCode::ProtocolError).await;
                return OwfUplinkDecodeStep::AbortedOrReset;
            },
            Ok(None) => {
                if mutual_fin {
                    return OwfUplinkDecodeStep::CleanMutualFin;
                }
                maybe_shrink_buf(uplink_buf);
                return OwfUplinkDecodeStep::Continue;
            },
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn park_owf_tcp_with_reservation(
    reservation: ParkReservation<'_>,
    is_shutdown: bool,
    sink: OwfDownlinkSink,
    read_half: OwnedReadHalf,
    write_half: OwnedWriteHalf,
    up_acked: u64,
    downlink_ring: DownlinkRing,
    client_fin_received: bool,
    server_fin_sent: bool,
    target_host: Arc<str>,
    owner: Arc<str>,
    user_counters: Arc<PerUserCounters>,
    device_entry: Option<Arc<DeviceEntry>>,
    upstream_guard: TcpUpstreamGuard,
) {
    let mut sink = Some(sink);
    if is_shutdown && let Some(s) = sink.take() {
        // Close HTTP body cleanly WITHOUT OwfFrame::Fin or Reset before committing park.
        s.finish().await;
    }
    reservation.commit(Parked::OwfTcp(ParkedOwfTcp {
        read_half,
        write_half,
        up_acked,
        downlink_ring,
        client_fin_received,
        server_fin_sent,
        target_host,
        owner,
        user_counters,
        device_entry,
        upstream_guard,
    }));
    if let Some(s) = sink {
        s.finish().await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn park_owf_tcp(
    services: &Services,
    id: SessionId,
    is_shutdown: bool,
    sink: OwfDownlinkSink,
    read_half: OwnedReadHalf,
    write_half: OwnedWriteHalf,
    up_acked: u64,
    downlink_ring: DownlinkRing,
    client_fin_received: bool,
    server_fin_sent: bool,
    target_host: Arc<str>,
    owner: Arc<str>,
    user_counters: Arc<PerUserCounters>,
    device_entry: Option<Arc<DeviceEntry>>,
    upstream_guard: TcpUpstreamGuard,
) {
    let reservation = services.orphan_registry.reserve_park(id);
    park_owf_tcp_with_reservation(
        reservation,
        is_shutdown,
        sink,
        read_half,
        write_half,
        up_acked,
        downlink_ring,
        client_fin_received,
        server_fin_sent,
        target_host,
        owner,
        user_counters,
        device_entry,
        upstream_guard,
    )
    .await;
}

async fn wait_tcp_preempt(guard: &mut Option<LiveOwfGuard<'_>>) {
    match guard.as_mut() {
        Some(g) => g.preempted().await,
        None => std::future::pending().await,
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_owf_tcp_post_open_ok(
    mut uplink: OwfUplinkSource,
    mut sink: OwfDownlinkSink,
    services: Arc<Services>,
    user: OwfUser,
    protocol: Protocol,
    mut decoder: OwfStreamDecoder,
    mut uplink_buf: BytesMut,
    tcp_read: OwnedReadHalf,
    mut tcp_write: OwnedWriteHalf,
    mut up_acked: u64,
    mut downlink_ring: DownlinkRing,
    mut client_fin_received: bool,
    tcp_eof: bool,
    active_session_id: Option<SessionId>,
    target_host: Arc<str>,
    user_counters: Arc<PerUserCounters>,
    device_entry: Option<Arc<DeviceEntry>>,
    upstream_guard: TcpUpstreamGuard,
    mut shaper: Option<EarlyShaper>,
    mut read_buf: outline_net::RelayReadBuf,
) -> DisconnectReason {
    let mut live_guard = active_session_id.map(|id| {
        services
            .orphan_registry
            .register_live_owf(id, Arc::clone(&user.id), ParkShape::OwfTcp)
    });
    let tcp_in_counter = user_counters.tcp_in(AppProtocol::Owf, protocol);
    let tcp_out_counter = user_counters.tcp_out(AppProtocol::Owf, protocol);

    let mut server_fin_sent = false;
    if tcp_eof {
        let Ok(records) =
            OwfFrameEncoder::pack_h2_record(Some(&OwfFrame::Fin), &[], draw_owf_pad_len())
        else {
            sink.finish().await;
            return DisconnectReason::Error;
        };
        if sink.send_records(records).await.is_err() {
            if let Some(guard) = live_guard.take() {
                let res = guard.retire_for_park();
                park_owf_tcp_with_reservation(
                    res,
                    false,
                    sink,
                    tcp_read,
                    tcp_write,
                    up_acked,
                    downlink_ring,
                    client_fin_received,
                    true,
                    target_host,
                    Arc::clone(&user.id),
                    user_counters,
                    device_entry,
                    upstream_guard,
                )
                .await;
            } else {
                sink.finish().await;
            }
            return DisconnectReason::ClientDisconnect;
        }
        server_fin_sent = true;
        if client_fin_received {
            drop(live_guard);
            let reason = if !uplink_buf.is_empty() {
                let _ = send_reset_bytes(&mut sink, OwfResetCode::ProtocolError).await;
                DisconnectReason::Error
            } else {
                DisconnectReason::Normal
            };
            sink.finish().await;
            return reason;
        }
    }

    let carrier = owf_carrier_label(protocol);
    let relay_started_at = Instant::now();
    let mut bytes_up = up_acked;
    let mut bytes_down = 0u64;
    let idle_timeout = keepalive_interval().saturating_mul(KEEPALIVE_DEADLINE_MULTIPLIER);
    let mut idle_deadline = Instant::now() + idle_timeout;
    let mut uplink_closed = false;
    let mut shutdown = services.shutdown_signal();

    let exit = loop {
        tokio::select! {
            ready_res = read_buf.park(tcp_read.readable()), if !server_fin_sent => {
                if ready_res.is_err() {
                    let _ = send_reset_bytes(&mut sink, OwfResetCode::UpstreamReset).await;
                    break TcpRelayExit::AbortedOrReset;
                }
                match tcp_read.try_read_buf(read_buf.ready()) {
                    Ok(0) => {
                        let Ok(records) = OwfFrameEncoder::pack_h2_record(
                            Some(&OwfFrame::Fin),
                            &[],
                            draw_owf_pad_len(),
                        ) else {
                            break TcpRelayExit::CarrierBroken("fin_encode");
                        };
                        if sink.send_records(records).await.is_err() {
                            break TcpRelayExit::CarrierBroken("fin_send");
                        }
                        server_fin_sent = true;
                        if client_fin_received {
                            break TcpRelayExit::CleanMutualFin;
                        }
                        idle_deadline = Instant::now() + idle_timeout;
                    },
                    Ok(n) => {
                        idle_deadline = Instant::now() + idle_timeout;
                        let len = n as u64;
                        bytes_down += len;
                        tcp_out_counter.increment(len);
                        services
                                                        .metrics
                            .add_owf_frame_bytes(carrier, "down", "payload", len);
                        if let Some(d) = device_entry.as_deref() {
                            d.record_down(len);
                        }
                        let data = read_buf.filled();
                        downlink_ring.push(data);
                        if send_downlink_data(
                            &mut sink,
                            &mut shaper,
                            data,
                            (&services.metrics, carrier),
                        )
                        .await
                        .is_err()
                        {
                            break TcpRelayExit::CarrierBroken("data_send");
                        }
                    },
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(_) => {
                        let _ = send_reset_bytes(&mut sink, OwfResetCode::UpstreamReset).await;
                        break TcpRelayExit::AbortedOrReset;
                    },
                }
            }
            chunk_opt = uplink.next_chunk(), if !uplink_closed => {
                match chunk_opt {
                    Some(Ok(bytes)) => {
                        services
                                                        .metrics
                            .record_owf_record_size(carrier, "up", bytes.len());
                        uplink_buf.extend_from_slice(&bytes);
                        let prev_fin = client_fin_received;
                        let mut target = LocalUplinkTarget {
                            tcp_write: &mut tcp_write,
                            sink: &mut sink,
                            tcp_in_counter,
                            device_entry: device_entry.as_deref(),
                            metrics: &services.metrics,
                            carrier,
                            bytes_up: &mut bytes_up,
                        };
                        let step = drain_owf_tcp_uplink_frames(
                            &mut decoder,
                            &mut uplink_buf,
                            &mut client_fin_received,
                            &mut up_acked,
                            server_fin_sent,
                            &mut target,
                        )
                        .await;
                        if !prev_fin && client_fin_received {
                            idle_deadline = Instant::now() + idle_timeout;
                        }
                        match step {
                            OwfUplinkDecodeStep::Continue => {},
                            OwfUplinkDecodeStep::CleanMutualFin => {
                                break TcpRelayExit::CleanMutualFin;
                            },
                            OwfUplinkDecodeStep::ClientReset => {
                                break TcpRelayExit::ClientReset;
                            },
                            OwfUplinkDecodeStep::AbortedOrReset => {
                                break TcpRelayExit::AbortedOrReset;
                            },
                        }
                    },
                    None => {
                        if client_fin_received {
                            if !uplink_buf.is_empty() {
                                let _ = send_reset_bytes(&mut sink, OwfResetCode::ProtocolError).await;
                                break TcpRelayExit::AbortedOrReset;
                            }
                            uplink_closed = true;
                        } else {
                            break TcpRelayExit::CarrierBroken("uplink_eof");
                        }
                    },
                    Some(Err(())) => {
                        break TcpRelayExit::CarrierBroken("uplink_error");
                    },
                }
            }
            // Enforce the application idle deadline only in the half-closed phase
            // (`client_fin_received || server_fin_sent`); while both directions are open,
            // transport H2 PING / QUIC keep-alive own connection liveness.
            _ = tokio::time::sleep_until(idle_deadline), if client_fin_received || server_fin_sent => {
                let _ = send_reset_bytes(&mut sink, OwfResetCode::Abort).await;
                break TcpRelayExit::AbortedOrReset;
            }
            _ = shutdown.cancelled() => {
                break TcpRelayExit::ServerShutdown;
            }
            _ = sink.wait_closed() => {
                break TcpRelayExit::CarrierBroken("sink_closed");
            }
            _ = wait_tcp_preempt(&mut live_guard) => {
                break TcpRelayExit::CarrierBroken("resume_preempted");
            }
        }
    };

    match exit {
        TcpRelayExit::CleanMutualFin => {
            services
                .metrics
                .record_owf_session_close(carrier, "clean", &user.id, "tcp");
            drop(live_guard);
            sink.finish().await;
            DisconnectReason::Normal
        },
        TcpRelayExit::ClientReset => {
            services
                .metrics
                .record_owf_session_close(carrier, "client_reset", &user.id, "tcp");
            drop(live_guard);
            if let Some(id) = active_session_id {
                services.orphan_registry.remove_if_owned(id, &user.id);
            }
            sink.finish().await;
            DisconnectReason::Normal
        },
        TcpRelayExit::AbortedOrReset => {
            services
                .metrics
                .record_owf_session_close(carrier, "upstream_error", &user.id, "tcp");
            drop(live_guard);
            if let Some(id) = active_session_id {
                services.orphan_registry.remove_if_owned(id, &user.id);
            }
            sink.finish().await;
            DisconnectReason::Error
        },
        TcpRelayExit::CarrierBroken(_) | TcpRelayExit::ServerShutdown => {
            let is_shutdown = matches!(exit, TcpRelayExit::ServerShutdown);
            if is_shutdown {
                services
                    .metrics
                    .record_owf_session_close(carrier, "clean", &user.id, "tcp");
            } else {
                if let TcpRelayExit::CarrierBroken(reason) = exit {
                    services.metrics.record_owf_tcp_carrier_break(carrier, reason);
                }
                let dur = relay_started_at.elapsed();
                services.metrics.record_owf_session_close(
                    carrier,
                    "carrier_broken",
                    &user.id,
                    "tcp",
                );
                services
                    .metrics
                    .record_owf_broken_session(carrier, bytes_up, bytes_down, dur, "tcp");
                debug!(
                    user = %user.id,
                    carrier,
                    bytes_up,
                    bytes_down,
                    duration_ms = dur.as_millis() as u64,
                    "OWF server TCP carrier broken"
                );
            }
            if !(client_fin_received && server_fin_sent)
                && let Some(guard) = live_guard.take()
            {
                let res = guard.retire_for_park();
                park_owf_tcp_with_reservation(
                    res,
                    is_shutdown,
                    sink,
                    tcp_read,
                    tcp_write,
                    up_acked,
                    downlink_ring,
                    client_fin_received,
                    server_fin_sent,
                    target_host,
                    Arc::clone(&user.id),
                    user_counters,
                    device_entry,
                    upstream_guard,
                )
                .await;
            } else {
                drop(live_guard);
                sink.finish().await;
            }
            if is_shutdown {
                DisconnectReason::Normal
            } else {
                DisconnectReason::ClientDisconnect
            }
        },
    }
}

#[cfg(test)]
#[path = "tests/relay_tcp.rs"]
mod tests;
