//! OWF `stream-one` TCP relay state machine shared by H2 (`axum`) and H3.

use std::{io, net::SocketAddr, sync::Arc};

use axum::body::BodyDataStream;
use bytes::{Buf, Bytes, BytesMut};
use futures_util::StreamExt;
use outline_wire::TargetAddr;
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
use super::super::h3_datagram::H3DatagramRoute;
use super::h1_packet_up::OwfH1Session;
use super::relay_udp::run_owf_udp_session;
use super::{
    FIRST_RESPONSE_HOLD_WITH_DATA, OPEN_READ_TIMEOUT, OWF_CONNECT_BUDGET, OwfUser,
    SERVER_FIRST_HOLD,
};
use crate::metrics::{AppProtocol, Protocol};
use crate::server::{
    connect::connect_tcp_target,
    constants::{WS_PONG_DEADLINE_MULTIPLIER, ws_keepalive_interval},
    h3::vendored::{H3RecvStream, H3RequestStream, H3SendStream, finish_send_side_without_grease},
    state::Services,
};

const TCP_READ_BUF_SIZE: usize = 16_384;

pub(in crate::server) enum OwfUplinkSource {
    H1(Arc<OwfH1Session>),
    H2(BodyDataStream),
    H3(H3RequestStream<H3RecvStream>),
}

impl OwfUplinkSource {
    pub(super) async fn next_chunk(&mut self) -> Option<Result<Bytes, ()>> {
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
                Err(_) => Some(Err(())),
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

    pub(super) async fn send_bytes(&mut self, data: Bytes) -> Result<(), ()> {
        if data.is_empty() {
            return Ok(());
        }
        match self {
            Self::H1 { tx, session } => {
                session.touch_progress();
                tx.send(data).await.map_err(|_| ())
            },
            Self::H2(tx) => tx.send(data).await.map_err(|_| ()),
            Self::H3 { send_half, poisoned } => {
                if send_half.send_data(data).await.is_err() {
                    *poisoned = true;
                    return Err(());
                }
                Ok(())
            },
        }
    }

    pub(super) async fn send_records(&mut self, records: Vec<BytesMut>) -> Result<(), ()> {
        for rec in records {
            self.send_bytes(rec.freeze()).await?;
        }
        Ok(())
    }

    pub(super) async fn finish(self) {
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

pub(super) fn draw_owf_pad_len() -> usize {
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

pub(super) async fn send_open_error_and_finish(mut sink: OwfDownlinkSink, status: OwfOpenStatus) {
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

pub(super) async fn send_reset_and_finish(mut sink: OwfDownlinkSink, code: OwfResetCode) {
    let mut out = BytesMut::with_capacity(8);
    encode_frame_into(&OwfFrame::Reset(code), &mut out);
    let _ = sink.send_bytes(out.freeze()).await;
    sink.finish().await;
}

pub(super) async fn send_fin_and_finish(mut sink: OwfDownlinkSink) {
    let records = OwfFrameEncoder::pack_h2_record(Some(&OwfFrame::Fin), &[], draw_owf_pad_len());
    let _ = sink.send_records(records).await;
    sink.finish().await;
}

struct InitialOpen {
    mode: OwfOpenMode,
    initial_data: Vec<Bytes>,
    initial_udps: Vec<(Option<TargetAddr>, Bytes)>,
    client_fin: bool,
}

enum InitialOpenError {
    SilentEof,
    UnsupportedVersion,
    ProtocolError,
}

async fn read_initial_open(
    uplink: &mut OwfUplinkSource,
    uplink_buf: &mut BytesMut,
    decoder: &mut OwfStreamDecoder,
) -> Result<InitialOpen, InitialOpenError> {
    let deadline = Instant::now() + OPEN_READ_TIMEOUT;
    let mut saw_any_chunk = !uplink_buf.is_empty();
    let mode = 'read_open: loop {
        loop {
            match decoder.decode(uplink_buf) {
                Ok(Some(OwfFrame::Pad(_))) => continue,
                Ok(Some(OwfFrame::Open(mode))) => break 'read_open mode,
                Ok(Some(OwfFrame::Reset(_))) => return Err(InitialOpenError::SilentEof),
                Ok(Some(_)) => return Err(InitialOpenError::ProtocolError),
                Ok(None) => break,
                Err(OwfDecodeError::UnsupportedVersion(_)) => {
                    return Err(InitialOpenError::UnsupportedVersion);
                },
                Err(_) => return Err(InitialOpenError::ProtocolError),
            }
        }
        match tokio::time::timeout_at(deadline, uplink.next_chunk()).await {
            Ok(Some(Ok(bytes))) => {
                if !bytes.is_empty() {
                    saw_any_chunk = true;
                }
                uplink_buf.extend_from_slice(&bytes);
            },
            Ok(None) => {
                if !saw_any_chunk && uplink_buf.is_empty() {
                    return Err(InitialOpenError::SilentEof);
                }
                return Err(InitialOpenError::ProtocolError);
            },
            Ok(Some(Err(()))) | Err(_) => return Err(InitialOpenError::ProtocolError),
        }
    };

    let mut initial_data = Vec::new();
    let mut initial_udps = Vec::new();
    let mut client_fin = false;
    loop {
        match decoder.decode(uplink_buf) {
            Ok(Some(OwfFrame::Pad(_))) => continue,
            Ok(Some(OwfFrame::Data(d))) => initial_data.push(d),
            Ok(Some(OwfFrame::Udp { target, payload })) => initial_udps.push((target, payload)),
            Ok(Some(OwfFrame::Fin)) => {
                client_fin = true;
                // Keep decoding `uplink_buf` in `AfterFin` phase so trailing invalid frames fail.
            },
            Ok(Some(OwfFrame::Reset(_))) => return Err(InitialOpenError::SilentEof),
            Ok(Some(_)) | Err(_) => return Err(InitialOpenError::ProtocolError),
            Ok(None) => break,
        }
    }

    Ok(InitialOpen {
        mode,
        initial_data,
        initial_udps,
        client_fin,
    })
}

pub(in crate::server) async fn run_owf_session(
    mut uplink: OwfUplinkSource,
    mut sink: OwfDownlinkSink,
    services: Arc<Services>,
    user: OwfUser,
    peer_addr: SocketAddr,
    protocol: Protocol,
    datagram_route: Option<H3DatagramRoute>,
) {
    let tcp_ctx = &services.tcp_server;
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
        mut client_fin,
    } = match read_initial_open(&mut uplink, &mut uplink_buf, &mut decoder).await {
        Ok(open) => open,
        Err(InitialOpenError::SilentEof) => {
            sink.finish().await;
            return;
        },
        Err(InitialOpenError::UnsupportedVersion) => {
            send_open_error_and_finish(sink, OwfOpenStatus::UnsupportedVersion).await;
            return;
        },
        Err(InitialOpenError::ProtocolError) => {
            send_reset_and_finish(sink, OwfResetCode::ProtocolError).await;
            return;
        },
    };

    let target = match mode {
        OwfOpenMode::Resume { .. } => {
            send_open_error_and_finish(sink, OwfOpenStatus::ResumeMiss).await;
            return;
        },
        OwfOpenMode::Fresh { is_udp: true, dgram_capable, target, .. } => {
            run_owf_udp_session(
                uplink,
                sink,
                services,
                user,
                peer_addr,
                protocol,
                target,
                dgram_capable,
                datagram_route,
                decoder,
                uplink_buf,
                initial_udps,
                client_fin,
            )
            .await;
            return;
        },
        OwfOpenMode::Fresh { is_udp: false, target, .. } => {
            drop(datagram_route);
            target
        },
    };

    let connect_started = Instant::now();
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
            return;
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
            return;
        },
    };

    let _upstream_guard = tcp_ctx.metrics.open_tcp_upstream_connection(
        Arc::clone(&user.id),
        protocol,
        AppProtocol::Owf,
    );
    let user_counters = tcp_ctx.metrics.user_counters(&user.id);
    let tcp_in_counter = user_counters.tcp_in(AppProtocol::Owf, protocol);
    let tcp_out_counter = user_counters.tcp_out(AppProtocol::Owf, protocol);

    let (mut tcp_read, mut tcp_write) = tcp_stream.into_split();
    let had_initial_data = !initial_data.is_empty();
    for chunk in initial_data {
        if tcp_write.write_all(&chunk).await.is_err() {
            send_reset_and_finish(sink, OwfResetCode::UpstreamReset).await;
            return;
        }
        tcp_in_counter.increment(chunk.len() as u64);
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
                        tcp_out_counter.increment(n as u64);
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
                                    tcp_in_counter.increment(d.len() as u64);
                                },
                                Ok(Some(OwfFrame::Fin)) => {
                                    let _ = tcp_write.shutdown().await;
                                    client_fin = true;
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
                        // Carrier ended or aborted before OwfFrame::Fin; tear down
                        // upstream immediately without holding or half-closing.
                        return;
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
    let mut shaper = matches!(protocol, Protocol::XhttpH2 | Protocol::XhttpH1).then(|| {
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
        sink.finish().await;
        return;
    }

    if tcp_eof {
        send_fin_and_finish(sink).await;
        return;
    }

    let idle_timeout = ws_keepalive_interval().saturating_mul(WS_PONG_DEADLINE_MULTIPLIER);
    let mut idle_deadline = Instant::now() + idle_timeout;

    loop {
        tokio::select! {
            read_res = tcp_read.read(&mut read_buf) => {
                match read_res {
                    Ok(0) => {
                        send_fin_and_finish(sink).await;
                        return;
                    },
                    Ok(n) => {
                        idle_deadline = Instant::now() + idle_timeout;
                        tcp_out_counter.increment(n as u64);
                        let data = &read_buf[..n];
                        if let Some(shaper) = shaper.as_mut().filter(|s| s.is_active()) {
                            let plan = shaper.plan(n, &mut draw_in(&mut rand::rng()));
                            let mut offset = 0usize;
                            for piece_len in plan.pieces {
                                let slice = &data[offset..offset + piece_len];
                                offset += piece_len;
                                let records = OwfFrameEncoder::pack_h2_record(None, slice, draw_owf_pad_len());
                                if sink.send_records(records).await.is_err() {
                                    sink.finish().await;
                                    return;
                                }
                            }
                        } else {
                            let records = OwfFrameEncoder::pack_h2_record(None, data, draw_owf_pad_len());
                            if sink.send_records(records).await.is_err() {
                                sink.finish().await;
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
                                    tcp_in_counter.increment(d.len() as u64);
                                },
                                Ok(Some(OwfFrame::Fin)) => {
                                    let _ = tcp_write.shutdown().await;
                                    client_fin = true;
                                    idle_deadline = Instant::now() + idle_timeout;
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
                        // Carrier ended or aborted without OwfFrame::Fin; close upstream
                        // immediately without sending OwfFrame::Fin to client.
                        return;
                    },
                }
            }
            // Enforce the application idle deadline only in the half-closed phase
            // (`client_fin == true`); while the client stream is open, transport
            // H2 PING / QUIC keep-alive own connection liveness.
            _ = tokio::time::sleep_until(idle_deadline), if client_fin => {
                send_reset_and_finish(sink, OwfResetCode::Abort).await;
                return;
            }
        }
    }
}
