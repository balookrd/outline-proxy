//! OWF `stream-one` TCP relay state machine shared by H2 (`axum`) and H3.

use std::{io, net::SocketAddr, sync::Arc};

use axum::body::BodyDataStream;
use bytes::{Buf, Bytes, BytesMut};
use futures_util::StreamExt;
use outline_wire::early_shape::{EarlyShaper, ShapeDirection};
use outline_wire::owf::{
    OwfDecodeError, OwfFrame, OwfFrameEncoder, OwfOpenMode, OwfOpenOk, OwfOpenStatus, OwfResetCode,
    OwfStreamDecoder, encode_frame_into,
};
use outline_wire::padding_frames::draw_in;
use rand::RngExt;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::mpsc,
    time::Instant,
};
use tracing::debug;

use super::super::carrier_padding::owf_padding_range;
use super::{
    FIRST_RESPONSE_HOLD_WITH_DATA, OPEN_READ_TIMEOUT, OWF_CONNECT_BUDGET, OwfUser,
    SERVER_FIRST_HOLD,
};
use crate::server::{connect::connect_tcp_target, state::Services};

const TCP_READ_BUF_SIZE: usize = 16_384;

pub(super) enum OwfUplinkSource {
    H2(BodyDataStream),
    H3(h3::server::RequestStream<h3_quinn::RecvStream, Bytes>),
}

impl OwfUplinkSource {
    async fn next_chunk(&mut self) -> Option<Result<Bytes, ()>> {
        match self {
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
                Err(_) => Some(Err(())),
            },
        }
    }
}

pub(super) enum OwfDownlinkSink {
    H2(mpsc::Sender<Bytes>),
    H3(Box<h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>>),
}

impl OwfDownlinkSink {
    async fn send_bytes(&mut self, data: Bytes) -> Result<(), ()> {
        if data.is_empty() {
            return Ok(());
        }
        match self {
            Self::H2(tx) => tx.send(data).await.map_err(|_| ()),
            Self::H3(send_half) => send_half.send_data(data).await.map_err(|_| ()),
        }
    }

    async fn send_records(&mut self, records: Vec<BytesMut>) -> Result<(), ()> {
        for rec in records {
            self.send_bytes(rec.freeze()).await?;
        }
        Ok(())
    }

    async fn finish(self) {
        match self {
            Self::H2(tx) => drop(tx),
            Self::H3(mut send_half) => {
                let _ = send_half.finish().await;
            },
        }
    }
}

fn draw_owf_pad_len() -> usize {
    let (min_b, max_b) = owf_padding_range();
    let min_u = usize::from(min_b);
    let max_u = usize::from(max_b).max(min_u);
    rand::rng().random_range(min_u..=max_u)
}

fn map_connect_error(err: &anyhow::Error) -> OwfOpenStatus {
    for cause in err.chain() {
        if let Some(io_err) = cause.downcast_ref::<io::Error>()
            && io_err.kind() == io::ErrorKind::ConnectionRefused
        {
            return OwfOpenStatus::ConnectRefused;
        }
    }
    let msg = err.to_string().to_ascii_lowercase();
    if msg.contains("dns lookup") {
        OwfOpenStatus::DnsNxdomain
    } else {
        OwfOpenStatus::TargetDeniedOrUnreachable
    }
}

async fn send_open_error_and_finish(mut sink: OwfDownlinkSink, status: OwfOpenStatus) {
    let pad_len = rand::rng().random_range(40..=160usize);
    let open_ok = OwfFrame::OpenOk(OwfOpenOk {
        status,
        issued_session: None,
        resume_hit: None,
        dgram_ok: false,
    });
    let records = OwfFrameEncoder::pack_h2_record(Some(&open_ok), &[], pad_len);
    let _ = sink.send_records(records).await;
    sink.finish().await;
}

async fn send_reset_and_finish(mut sink: OwfDownlinkSink, code: OwfResetCode) {
    let mut out = BytesMut::with_capacity(8);
    encode_frame_into(&OwfFrame::Reset(code), &mut out);
    let _ = sink.send_bytes(out.freeze()).await;
    sink.finish().await;
}

async fn send_fin_and_finish(mut sink: OwfDownlinkSink) {
    let mut out = BytesMut::new();
    encode_frame_into(&OwfFrame::Fin, &mut out);
    let pad_len = draw_owf_pad_len();
    if pad_len > 0 {
        encode_frame_into(&OwfFrame::Pad(pad_len), &mut out);
    }
    let _ = sink.send_bytes(out.freeze()).await;
    sink.finish().await;
}

struct InitialOpen {
    mode: OwfOpenMode,
    initial_data: Vec<Bytes>,
    client_fin: bool,
}

async fn read_initial_open(
    uplink: &mut OwfUplinkSource,
    uplink_buf: &mut BytesMut,
    decoder: &mut OwfStreamDecoder,
) -> Result<InitialOpen, Option<OwfOpenStatus>> {
    let deadline = Instant::now() + OPEN_READ_TIMEOUT;
    let mode = 'read_open: loop {
        loop {
            match decoder.decode(uplink_buf) {
                Ok(Some(OwfFrame::Pad(_))) => continue,
                Ok(Some(OwfFrame::Open(mode))) => break 'read_open mode,
                Ok(Some(_)) => return Err(None),
                Ok(None) => break,
                Err(OwfDecodeError::UnsupportedVersion(_)) => {
                    return Err(Some(OwfOpenStatus::UnsupportedVersion));
                },
                Err(_) => return Err(None),
            }
        }
        match tokio::time::timeout_at(deadline, uplink.next_chunk()).await {
            Ok(Some(Ok(bytes))) => uplink_buf.extend_from_slice(&bytes),
            Ok(Some(Err(()))) | Ok(None) | Err(_) => return Err(None),
        }
    };

    let mut initial_data = Vec::new();
    let mut client_fin = false;
    loop {
        match decoder.decode(uplink_buf) {
            Ok(Some(OwfFrame::Pad(_))) => continue,
            Ok(Some(OwfFrame::Data(d))) => initial_data.push(d),
            Ok(Some(OwfFrame::Fin)) => {
                client_fin = true;
                break;
            },
            Ok(Some(OwfFrame::Reset(_))) => return Err(None),
            Ok(Some(_)) => return Err(None),
            Ok(None) => break,
            Err(_) => return Err(None),
        }
    }

    Ok(InitialOpen { mode, initial_data, client_fin })
}

pub(super) async fn run_owf_session(
    mut uplink: OwfUplinkSource,
    mut sink: OwfDownlinkSink,
    services: Arc<Services>,
    user: OwfUser,
    peer_addr: SocketAddr,
    is_h2: bool,
) {
    let mut uplink_buf = BytesMut::new();
    let mut decoder = OwfStreamDecoder::new();

    let InitialOpen { mode, initial_data, mut client_fin } =
        match read_initial_open(&mut uplink, &mut uplink_buf, &mut decoder).await {
            Ok(open) => open,
            Err(Some(status)) => {
                send_open_error_and_finish(sink, status).await;
                return;
            },
            Err(None) => {
                sink.finish().await;
                return;
            },
        };

    let target = match mode {
        OwfOpenMode::Resume { .. } => {
            send_open_error_and_finish(sink, OwfOpenStatus::ResumeMiss).await;
            return;
        },
        OwfOpenMode::Fresh { is_udp: true, .. } => {
            send_open_error_and_finish(sink, OwfOpenStatus::TargetDeniedOrUnreachable).await;
            return;
        },
        OwfOpenMode::Fresh { is_udp: false, target, .. } => target,
    };

    let tcp_ctx = &services.tcp_server;
    let connect_res = tokio::time::timeout(
        OWF_CONNECT_BUDGET,
        connect_tcp_target(
            &tcp_ctx.dns_cache,
            &target,
            user.fwmark,
            tcp_ctx.prefer_ipv4_upstream,
            tcp_ctx.outbound_ipv6.as_deref(),
            &tcp_ctx.outbound_filter,
        ),
    )
    .await;

    let tcp_stream = match connect_res {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => {
            let status = map_connect_error(&err);
            debug!(
                user = user.log_label_for_peer(peer_addr.ip()),
                %target,
                ?status,
                ?err,
                "owf tcp connect failed"
            );
            send_open_error_and_finish(sink, status).await;
            return;
        },
        Err(_) => {
            debug!(
                user = user.log_label_for_peer(peer_addr.ip()),
                %target,
                "owf tcp connect timed out"
            );
            send_open_error_and_finish(sink, OwfOpenStatus::ConnectTimeout).await;
            return;
        },
    };

    let (mut tcp_read, mut tcp_write) = tcp_stream.into_split();
    let had_initial_data = !initial_data.is_empty();
    for chunk in initial_data {
        if tcp_write.write_all(&chunk).await.is_err() {
            send_reset_and_finish(sink, OwfResetCode::UpstreamReset).await;
            return;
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
    let mut read_buf = vec![0u8; TCP_READ_BUF_SIZE];
    let mut first_chunk: Option<Bytes> = None;
    let mut tcp_eof = false;

    loop {
        tokio::select! {
            read_res = tcp_read.read(&mut read_buf) => {
                match read_res {
                    Ok(0) => {
                        tcp_eof = true;
                        break;
                    },
                    Ok(n) => {
                        first_chunk = Some(Bytes::copy_from_slice(&read_buf[..n]));
                        break;
                    },
                    Err(_) => {
                        send_reset_and_finish(sink, OwfResetCode::UpstreamReset).await;
                        return;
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
                                        return;
                                    }
                                },
                                Ok(Some(OwfFrame::Fin)) => {
                                    let _ = tcp_write.shutdown().await;
                                    client_fin = true;
                                    break;
                                },
                                Ok(Some(OwfFrame::Reset(_))) => {
                                    sink.finish().await;
                                    return;
                                },
                                Ok(Some(_)) | Err(_) => {
                                    send_reset_and_finish(sink, OwfResetCode::ProtocolError).await;
                                    return;
                                },
                                Ok(None) => break,
                            }
                        }
                    },
                    Some(Err(())) | None => {
                        let _ = tcp_write.shutdown().await;
                        client_fin = true;
                    },
                }
            }
            _ = tokio::time::sleep_until(hold_deadline) => {
                break;
            }
        }
    }

    let open_ok = OwfFrame::OpenOk(OwfOpenOk {
        status: OwfOpenStatus::Ok,
        issued_session: None,
        resume_hit: None,
        dgram_ok: false,
    });
    let mut shaper = is_h2.then(|| {
        EarlyShaper::new(ShapeDirection::ServerToClient, false, &mut draw_in(&mut rand::rng()))
    });

    let send_initial_res = if let Some(data) = first_chunk {
        if let Some(shaper) = shaper.as_mut() {
            let plan = shaper.plan(data.len(), &mut draw_in(&mut rand::rng()));
            let mut offset = 0usize;
            let mut res = Ok(());
            for (idx, piece_len) in plan.pieces.into_iter().enumerate() {
                let prefix = (idx == 0).then_some(&open_ok);
                let slice = &data[offset..offset + piece_len];
                offset += piece_len;
                let records = OwfFrameEncoder::pack_h2_record(prefix, slice, draw_owf_pad_len());
                if sink.send_records(records).await.is_err() {
                    res = Err(());
                    break;
                }
            }
            res
        } else {
            let records =
                OwfFrameEncoder::pack_h2_record(Some(&open_ok), &data, draw_owf_pad_len());
            sink.send_records(records).await
        }
    } else {
        let records = OwfFrameEncoder::pack_h2_record(Some(&open_ok), &[], draw_owf_pad_len());
        sink.send_records(records).await
    };

    if send_initial_res.is_err() {
        return;
    }

    if tcp_eof {
        send_fin_and_finish(sink).await;
        return;
    }

    loop {
        tokio::select! {
            read_res = tcp_read.read(&mut read_buf) => {
                match read_res {
                    Ok(0) => {
                        send_fin_and_finish(sink).await;
                        return;
                    },
                    Ok(n) => {
                        let data = &read_buf[..n];
                        if let Some(shaper) = shaper.as_mut().filter(|s| s.is_active()) {
                            let plan = shaper.plan(n, &mut draw_in(&mut rand::rng()));
                            let mut offset = 0usize;
                            for piece_len in plan.pieces {
                                let slice = &data[offset..offset + piece_len];
                                offset += piece_len;
                                let records = OwfFrameEncoder::pack_h2_record(None, slice, draw_owf_pad_len());
                                if sink.send_records(records).await.is_err() {
                                    return;
                                }
                            }
                        } else {
                            let records = OwfFrameEncoder::pack_h2_record(None, data, draw_owf_pad_len());
                            if sink.send_records(records).await.is_err() {
                                return;
                            }
                        }
                    },
                    Err(_) => {
                        send_reset_and_finish(sink, OwfResetCode::UpstreamReset).await;
                        return;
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
                                        return;
                                    }
                                },
                                Ok(Some(OwfFrame::Fin)) => {
                                    let _ = tcp_write.shutdown().await;
                                    client_fin = true;
                                    break;
                                },
                                Ok(Some(OwfFrame::Reset(_))) => {
                                    sink.finish().await;
                                    return;
                                },
                                Ok(Some(_)) | Err(_) => {
                                    send_reset_and_finish(sink, OwfResetCode::ProtocolError).await;
                                    return;
                                },
                                Ok(None) => break,
                            }
                        }
                    },
                    Some(Err(())) | None => {
                        let _ = tcp_write.shutdown().await;
                        client_fin = true;
                    },
                }
            }
        }
    }
}
