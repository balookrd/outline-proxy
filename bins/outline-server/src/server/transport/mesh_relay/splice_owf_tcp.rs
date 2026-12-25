//! Raw TLV OWF TCP splice (`OwfFrame::{Data, Fin, Reset}` without `PAD`) over a cluster mesh stream.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use bytes::{Bytes, BytesMut};
use outline_wire::early_shape::EarlyShaper;
use outline_wire::owf::{
    MAX_FRAME_LEN, OwfDeviceId, OwfFrame, OwfOpenOk, OwfOpenStatus, OwfResetCode, OwfResumeHit,
    OwfStreamDecoder, try_encode_frame_into,
};
use tokio::io::AsyncWriteExt;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::time::Instant;
use tracing::debug;

use super::MESH_HOME_SPLICE_CHUNK;
use super::edge::open_ack_wait;
use super::home::USER_FRAME_WAIT;
use crate::metrics::{
    AppProtocol, DeviceEntry, DisconnectReason, PerUserCounters, Protocol, TcpUpstreamGuard,
};
use crate::server::cluster::ClusterCtx;
use crate::server::cluster::mesh::{
    CloseIntent, FreshSessionKind, PooledRelay, UserFrame, read_owf_mesh_reply,
    write_fresh_target_frame, write_optional_session_id,
};
use crate::server::constants::{WS_PONG_DEADLINE_MULTIPLIER, ws_keepalive_interval};
use crate::server::resumption::{
    LiveOwfGuard, ParkReservation, ParkShape, Parked, ParkedOwfTcp, SessionId,
    downlink_ring::DownlinkRing,
};
use crate::server::state::Services;
use crate::server::transport::owf::relay_tcp::{
    OwfDownlinkSink, OwfUplinkSource, PreOpenAwaitError, await_with_pre_open_uplink,
    draw_owf_pad_len, finish_pre_open_await_error, maybe_shrink_buf, new_server_shaper,
    owf_carrier_label, push_pre_open_tcp_frame, send_downlink_data, send_open_error_and_finish,
    send_open_ok_with_optional_data, send_reset_and_finish, send_reset_bytes,
};
use crate::server::transport::owf::{
    FIRST_RESPONSE_HOLD_WITH_DATA, OWF_CONNECT_BUDGET, OwfUser, SERVER_FIRST_HOLD,
};

pub(crate) const MAX_MESH_REPLAY_BYTES: usize = 2 * 1024 * 1024;
const OWF_MIN_PARK_RING_BYTES: usize = 65_536;

pub(super) async fn write_owf_mesh_frame(
    send: &mut quinn::SendStream,
    frame: &OwfFrame,
    budget: Duration,
) -> Result<(), ()> {
    let mut buf = BytesMut::with_capacity(64);
    if try_encode_frame_into(frame, &mut buf).is_err() {
        return Err(());
    }
    match tokio::time::timeout(budget, send.write_all(&buf)).await {
        Ok(Ok(())) => Ok(()),
        _ => Err(()),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ResumeOpenOkAck {
    Delivered,
    NotDelivered,
    TruncatedByEdge,
}

pub(super) async fn read_resume_open_ok_ack(recv: &mut quinn::RecvStream) -> ResumeOpenOkAck {
    let mut ack = [0u8; 1];
    match tokio::time::timeout(USER_FRAME_WAIT, recv.read_exact(&mut ack)).await {
        Ok(Ok(())) if ack[0] == 1 => ResumeOpenOkAck::Delivered,
        Ok(Ok(())) if ack[0] == 2 => ResumeOpenOkAck::TruncatedByEdge,
        _ => ResumeOpenOkAck::NotDelivered,
    }
}

pub(super) struct OwfTcpHomeArgs {
    pub(super) send: quinn::SendStream,
    pub(super) recv: quinn::RecvStream,
    pub(super) park_id: Option<SessionId>,
    pub(super) read_half: OwnedReadHalf,
    pub(super) write_half: OwnedWriteHalf,
    pub(super) up_acked: u64,
    pub(super) downlink_ring: DownlinkRing,
    pub(super) client_fin_received: bool,
    pub(super) tcp_eof: bool,
    pub(super) target_host: Arc<str>,
    pub(super) owner: Arc<str>,
    pub(super) user_counters: Arc<PerUserCounters>,
    pub(super) device_entry: Option<Arc<crate::metrics::DeviceEntry>>,
    pub(super) upstream_guard: TcpUpstreamGuard,
}

enum HomeTcpExit {
    CleanMutualFin,
    AbortedOrReset,
    CarrierBroken,
    ServerShutdown,
}

struct MeshUplinkTarget<'a> {
    write_half: &'a mut OwnedWriteHalf,
    send: &'a mut quinn::SendStream,
    up_bytes: &'a metrics::Counter,
    budget: Duration,
}

impl super::super::owf::relay_tcp::OwfUplinkTarget for MeshUplinkTarget<'_> {
    async fn write_data(&mut self, data: &[u8]) -> Result<(), ()> {
        match tokio::time::timeout(self.budget, self.write_half.write_all(data)).await {
            Ok(Ok(())) => {
                self.up_bytes.increment(data.len() as u64);
                Ok(())
            },
            _ => Err(()),
        }
    }

    async fn shutdown_target(&mut self) {
        let _ = self.write_half.shutdown().await;
    }

    async fn send_reset(&mut self, code: OwfResetCode) {
        let _ = write_owf_mesh_frame(self.send, &OwfFrame::Reset(code), self.budget).await;
    }
}

#[allow(clippy::too_many_arguments)]
fn park_owf_tcp_on_home_with_reservation(
    reservation: ParkReservation<'_>,
    read_half: OwnedReadHalf,
    write_half: OwnedWriteHalf,
    up_acked: u64,
    downlink_ring: DownlinkRing,
    client_fin_received: bool,
    server_fin_sent: bool,
    target_host: Arc<str>,
    owner: Arc<str>,
    user_counters: Arc<PerUserCounters>,
    device_entry: Option<Arc<crate::metrics::DeviceEntry>>,
    upstream_guard: TcpUpstreamGuard,
) {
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
}

async fn wait_home_tcp_preempt(guard: &mut Option<LiveOwfGuard<'_>>) {
    match guard.as_mut() {
        Some(g) => g.preempted().await,
        None => std::future::pending().await,
    }
}

pub(super) async fn splice_owf_tcp_home(
    args: OwfTcpHomeArgs,
    cluster: &ClusterCtx,
    services: &Services,
) -> Result<()> {
    let OwfTcpHomeArgs {
        mut send,
        mut recv,
        park_id,
        read_half,
        mut write_half,
        mut up_acked,
        mut downlink_ring,
        mut client_fin_received,
        tcp_eof,
        target_host,
        owner,
        user_counters,
        device_entry,
        upstream_guard,
    } = args;

    let mut live_guard = park_id.map(|id| {
        services
            .orphan_registry
            .register_live_owf(id, Arc::clone(&owner), ParkShape::OwfTcp)
    });

    let up_bytes = cluster.metrics.mesh_bytes_counter("home", "up", "tcp");
    let down_bytes = cluster.metrics.mesh_bytes_counter("home", "down", "tcp");
    let budget = cluster.relay_budget;

    let mut server_fin_sent = false;
    if tcp_eof {
        if write_owf_mesh_frame(&mut send, &OwfFrame::Fin, budget).await.is_err() {
            cluster
                .metrics
                .record_mesh_relay_outcome("hit", CloseIntent::CarrierEnded.metric_label());
            let _ = send.finish();
            if !client_fin_received
                && services.orphan_registry.enabled()
                && downlink_ring.capacity_bytes() >= OWF_MIN_PARK_RING_BYTES
                && let Some(guard) = live_guard.take()
            {
                let res = guard.retire_for_park();
                park_owf_tcp_on_home_with_reservation(
                    res,
                    read_half,
                    write_half,
                    up_acked,
                    downlink_ring,
                    client_fin_received,
                    true,
                    target_host,
                    owner,
                    user_counters,
                    device_entry,
                    upstream_guard,
                );
            }
            return Ok(());
        }
        server_fin_sent = true;
        if client_fin_received {
            drop(live_guard);
            cluster
                .metrics
                .record_mesh_relay_outcome("hit", CloseIntent::ClientDone.metric_label());
            let _ = send.finish();
            let _ = write_half.shutdown().await;
            return Ok(());
        }
    }

    let idle_timeout = ws_keepalive_interval().saturating_mul(WS_PONG_DEADLINE_MULTIPLIER);
    let mut idle_deadline = Instant::now() + idle_timeout;
    let mut shutdown = services.shutdown_signal();
    let mut mesh_buf = BytesMut::new();
    let mut decoder = OwfStreamDecoder::new_after_open(false);
    let mut read_buf = outline_net::RelayReadBuf::fixed(MAX_FRAME_LEN);
    let mut encode_buf = BytesMut::with_capacity(MAX_FRAME_LEN + 8);

    let exit = loop {
        tokio::select! {
            ready_res = read_buf.park(read_half.readable()), if !server_fin_sent => {
                if ready_res.is_err() {
                    let _ = write_owf_mesh_frame(&mut send, &OwfFrame::Reset(OwfResetCode::UpstreamReset), budget).await;
                    break HomeTcpExit::AbortedOrReset;
                }
                match read_half.try_read_buf(read_buf.ready()) {
                    Ok(0) => {
                        if write_owf_mesh_frame(&mut send, &OwfFrame::Fin, budget).await.is_err() {
                            break HomeTcpExit::CarrierBroken;
                        }
                        server_fin_sent = true;
                        if client_fin_received {
                            break HomeTcpExit::CleanMutualFin;
                        }
                        idle_deadline = Instant::now() + idle_timeout;
                    },
                    Ok(n) => {
                        idle_deadline = Instant::now() + idle_timeout;
                        let data = read_buf.filled();
                        downlink_ring.push(data);
                        encode_buf.clear();
                        if outline_wire::owf::encode_data_frame_into(data, &mut encode_buf)
                            .is_err()
                        {
                            break HomeTcpExit::AbortedOrReset;
                        }
                        match tokio::time::timeout(budget, send.write_all(&encode_buf)).await {
                            Ok(Ok(())) => down_bytes.increment(n as u64),
                            _ => break HomeTcpExit::CarrierBroken,
                        }
                    },
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(_) => {
                        let _ = write_owf_mesh_frame(&mut send, &OwfFrame::Reset(OwfResetCode::UpstreamReset), budget).await;
                        break HomeTcpExit::AbortedOrReset;
                    },
                }
            }
            chunk_res = recv.read_chunk(MESH_HOME_SPLICE_CHUNK, true) => {
                match chunk_res {
                    Ok(Some(chunk)) => {
                        mesh_buf.extend_from_slice(&chunk.bytes);
                        let prev_fin = client_fin_received;
                        let mut target = MeshUplinkTarget {
                            write_half: &mut write_half,
                            send: &mut send,
                            up_bytes: &up_bytes,
                            budget,
                        };
                        let step = super::super::owf::relay_tcp::drain_owf_tcp_uplink_frames(
                            &mut decoder,
                            &mut mesh_buf,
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
                            super::super::owf::relay_tcp::OwfUplinkDecodeStep::Continue => {},
                            super::super::owf::relay_tcp::OwfUplinkDecodeStep::CleanMutualFin => {
                                break HomeTcpExit::CleanMutualFin;
                            },
                            super::super::owf::relay_tcp::OwfUplinkDecodeStep::ClientReset => {
                                break HomeTcpExit::AbortedOrReset;
                            },
                            super::super::owf::relay_tcp::OwfUplinkDecodeStep::AbortedOrReset => {
                                break HomeTcpExit::AbortedOrReset;
                            },
                        }
                    },
                    Ok(None) | Err(_) => {
                        // The edge keeps `mesh_send` open after forwarding `OwfFrame::Fin` and
                        // only finishes `mesh_send` on relay exit / carrier drop, so a mesh recv
                        // EOF before mutual FIN always means the edge carrier died.
                        break HomeTcpExit::CarrierBroken;
                    },
                }
            }
            _ = tokio::time::sleep_until(idle_deadline), if client_fin_received || server_fin_sent => {
                let _ = write_owf_mesh_frame(&mut send, &OwfFrame::Reset(OwfResetCode::Abort), budget).await;
                break HomeTcpExit::AbortedOrReset;
            }
            _ = shutdown.cancelled() => {
                break HomeTcpExit::ServerShutdown;
            }
            _ = wait_home_tcp_preempt(&mut live_guard) => {
                break HomeTcpExit::CarrierBroken;
            }
        }
    };

    match exit {
        HomeTcpExit::CleanMutualFin => {
            drop(live_guard);
            cluster
                .metrics
                .record_mesh_relay_outcome("hit", CloseIntent::ClientDone.metric_label());
            let _ = send.finish();
            let _ = write_half.shutdown().await;
        },
        HomeTcpExit::AbortedOrReset => {
            drop(live_guard);
            cluster
                .metrics
                .record_mesh_relay_outcome("hit", CloseIntent::ClientDone.metric_label());
            if let Some(id) = park_id {
                services.orphan_registry.remove_if_owned(id, &owner);
            }
            let _ = send.finish();
            let _ = write_half.shutdown().await;
        },
        HomeTcpExit::CarrierBroken | HomeTcpExit::ServerShutdown => {
            cluster
                .metrics
                .record_mesh_relay_outcome("hit", CloseIntent::CarrierEnded.metric_label());
            let _ = send.finish();
            if !(client_fin_received && server_fin_sent)
                && services.orphan_registry.enabled()
                && downlink_ring.capacity_bytes() >= OWF_MIN_PARK_RING_BYTES
                && let Some(guard) = live_guard.take()
            {
                debug!(
                    user = %owner,
                    target = %target_host,
                    "parking relayed OWF tcp upstream on home after edge carrier ended",
                );
                let res = guard.retire_for_park();
                park_owf_tcp_on_home_with_reservation(
                    res,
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
                );
            } else {
                drop(live_guard);
                let _ = write_half.shutdown().await;
            }
        },
    }
    Ok(())
}

pub(in crate::server) struct OwfTcpEdgeFreshArgs {
    pub(in crate::server) uplink: OwfUplinkSource,
    pub(in crate::server) sink: OwfDownlinkSink,
    pub(in crate::server) services: Arc<Services>,
    pub(in crate::server) user: OwfUser,
    pub(in crate::server) protocol: Protocol,
    pub(in crate::server) target: outline_wire::TargetAddr,
    pub(in crate::server) issued_session: Option<SessionId>,
    pub(in crate::server) device_id: Option<OwfDeviceId>,
    pub(in crate::server) decoder: OwfStreamDecoder,
    pub(in crate::server) uplink_buf: BytesMut,
    pub(in crate::server) initial_data: Vec<Bytes>,
    pub(in crate::server) client_fin: bool,
    pub(in crate::server) pre_open_budget: crate::server::transport::owf::relay_tcp::PreOpenBudget,
}

pub(in crate::server) async fn relay_owf_tcp_fresh_via_mesh(
    pooled: PooledRelay,
    cluster: &ClusterCtx,
    args: OwfTcpEdgeFreshArgs,
) -> DisconnectReason {
    let (mut mesh_send, mut mesh_recv, _permit) = pooled.into_parts();
    let OwfTcpEdgeFreshArgs {
        mut uplink,
        mut sink,
        services,
        user,
        protocol,
        target,
        issued_session,
        device_id,
        mut decoder,
        mut uplink_buf,
        mut initial_data,
        mut client_fin,
        mut pre_open_budget,
    } = args;

    let budget = cluster.relay_budget;
    let user_frame = UserFrame { user: user.id.to_string() }.encode();
    if mesh_send.write_all(&user_frame).await.is_err()
        || write_fresh_target_frame(&mut mesh_send, &FreshSessionKind::OwfTcp(target))
            .await
            .is_err()
        || write_optional_session_id(&mut mesh_send, issued_session.as_ref().map(|s| s.as_bytes()))
            .await
            .is_err()
    {
        send_reset_and_finish(sink, OwfResetCode::UpstreamReset).await;
        return DisconnectReason::Error;
    }

    let reply_wait = budget.max(OWF_CONNECT_BUDGET + Duration::from_secs(2));
    let mut shutdown = services.shutdown_signal();
    let reply_res = match await_with_pre_open_uplink(
        tokio::time::timeout(reply_wait, read_owf_mesh_reply(&mut mesh_recv)),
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
            let _ =
                write_owf_mesh_frame(&mut mesh_send, &OwfFrame::Reset(OwfResetCode::Abort), budget)
                    .await;
            let _ = mesh_send.finish();
            return finish_pre_open_await_error(sink, err).await;
        },
    };
    match reply_res {
        Ok(Ok(crate::server::cluster::mesh::OwfMeshReply::FreshOk)) => {},
        Ok(Ok(crate::server::cluster::mesh::OwfMeshReply::OpenStatus(status))) => {
            let _ = mesh_send.finish();
            send_open_error_and_finish(sink, status).await;
            return DisconnectReason::Normal;
        },
        Ok(Ok(crate::server::cluster::mesh::OwfMeshReply::Reset(code))) => {
            let _ = mesh_send.finish();
            send_reset_and_finish(sink, code).await;
            return DisconnectReason::Error;
        },
        _ => {
            let _ = mesh_send.finish();
            send_reset_and_finish(sink, OwfResetCode::UpstreamReset).await;
            return DisconnectReason::Error;
        },
    }

    let user_counters = services.tcp_server.metrics.user_counters(&user.id);
    let device_entry = device_id.and_then(|id| {
        services
            .tcp_server
            .metrics
            .record_device_if_active(&user.id, id, protocol, || {
                services.is_active_owf_user(&user.id)
            })
    });
    let tcp_in_counter = user_counters.tcp_in(AppProtocol::Owf, protocol);
    let tcp_out_counter = user_counters.tcp_out(AppProtocol::Owf, protocol);
    let had_initial_data = !initial_data.is_empty();

    for chunk in initial_data {
        let len = chunk.len() as u64;
        if write_owf_mesh_frame(&mut mesh_send, &OwfFrame::Data(chunk), budget)
            .await
            .is_err()
        {
            send_reset_and_finish(sink, OwfResetCode::UpstreamReset).await;
            return DisconnectReason::Error;
        }
        tcp_in_counter.increment(len);
        if let Some(d) = device_entry.as_deref() {
            d.record_up(len);
        }
    }
    if client_fin
        && write_owf_mesh_frame(&mut mesh_send, &OwfFrame::Fin, budget)
            .await
            .is_err()
    {
        send_reset_and_finish(sink, OwfResetCode::UpstreamReset).await;
        return DisconnectReason::Error;
    }

    let hold_dur = if had_initial_data {
        FIRST_RESPONSE_HOLD_WITH_DATA
    } else {
        SERVER_FIRST_HOLD
    };
    let hold_deadline = Instant::now() + hold_dur;
    let mut mesh_buf = BytesMut::new();
    let mut mesh_decoder = OwfStreamDecoder::new_after_open(false);
    let mut first_chunk: Option<Bytes> = None;
    let mut tcp_eof = false;
    let mut shutdown = services.shutdown_signal();

    loop {
        if let Some(frame) = match mesh_decoder.decode(&mut mesh_buf) {
            Ok(f) => f,
            Err(_) => {
                send_reset_and_finish(sink, OwfResetCode::UpstreamReset).await;
                return DisconnectReason::Error;
            },
        } {
            match frame {
                OwfFrame::Pad(_) => continue,
                OwfFrame::Data(d) => {
                    let len = d.len() as u64;
                    tcp_out_counter.increment(len);
                    if let Some(dev) = device_entry.as_deref() {
                        dev.record_down(len);
                    }
                    first_chunk = Some(d);
                    break;
                },
                OwfFrame::Fin => {
                    tcp_eof = true;
                    break;
                },
                OwfFrame::Reset(code) => {
                    let _ = mesh_send.finish();
                    send_reset_and_finish(sink, code).await;
                    return DisconnectReason::Error;
                },
                _ => {
                    send_reset_and_finish(sink, OwfResetCode::UpstreamReset).await;
                    return DisconnectReason::Error;
                },
            }
        }
        maybe_shrink_buf(&mut mesh_buf);

        tokio::select! {
            chunk_res = mesh_recv.read_chunk(MESH_HOME_SPLICE_CHUNK, true) => {
                match chunk_res {
                    Ok(Some(chunk)) => mesh_buf.extend_from_slice(&chunk.bytes),
                    Ok(None) | Err(_) => {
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
                                    if client_fin {
                                        let _ = write_owf_mesh_frame(&mut mesh_send, &OwfFrame::Reset(OwfResetCode::ProtocolError), budget).await;
                                        let _ = mesh_send.finish();
                                        send_reset_and_finish(sink, OwfResetCode::ProtocolError).await;
                                        return DisconnectReason::Error;
                                    }
                                    let len = d.len() as u64;
                                    if write_owf_mesh_frame(&mut mesh_send, &OwfFrame::Data(d), budget).await.is_err() {
                                        send_reset_and_finish(sink, OwfResetCode::UpstreamReset).await;
                                        return DisconnectReason::Error;
                                    }
                                    tcp_in_counter.increment(len);
                                    if let Some(dev) = device_entry.as_deref() {
                                        dev.record_up(len);
                                    }
                                },
                                Ok(Some(OwfFrame::Fin)) => {
                                    if write_owf_mesh_frame(&mut mesh_send, &OwfFrame::Fin, budget).await.is_err() {
                                        send_reset_and_finish(sink, OwfResetCode::UpstreamReset).await;
                                        return DisconnectReason::Error;
                                    }
                                    client_fin = true;
                                },
                                Ok(Some(OwfFrame::Reset(code))) => {
                                    let _ = write_owf_mesh_frame(&mut mesh_send, &OwfFrame::Reset(code), budget).await;
                                    let _ = mesh_send.finish();
                                    sink.finish().await;
                                    return DisconnectReason::ClientDisconnect;
                                },
                                Ok(Some(_)) | Err(_) => {
                                    let _ = write_owf_mesh_frame(&mut mesh_send, &OwfFrame::Reset(OwfResetCode::ProtocolError), budget).await;
                                    let _ = mesh_send.finish();
                                    send_reset_and_finish(sink, OwfResetCode::ProtocolError).await;
                                    return DisconnectReason::Error;
                                },
                                Ok(None) => break,
                            }
                        }
                        maybe_shrink_buf(&mut uplink_buf);
                    },
                    Some(Err(())) | None => {
                        // Client carrier ended before OPEN_OK: tell home to abort so it does
                        // not park under an issued_session the client never saw.
                        let _ = write_owf_mesh_frame(&mut mesh_send, &OwfFrame::Reset(OwfResetCode::Abort), budget).await;
                        let _ = mesh_send.finish();
                        sink.finish().await;
                        return DisconnectReason::ClientDisconnect;
                    },
                }
            }
            _ = tokio::time::sleep_until(hold_deadline) => break,
            _ = shutdown.cancelled() => {
                let _ = write_owf_mesh_frame(&mut mesh_send, &OwfFrame::Reset(OwfResetCode::Abort), budget).await;
                let _ = mesh_send.finish();
                sink.finish().await;
                return DisconnectReason::Normal;
            }
        }
    }

    let open_ok = OwfOpenOk {
        status: OwfOpenStatus::Ok,
        issued_session,
        resume_hit: None,
        dgram_ok: false,
    };
    let mut shaper = new_server_shaper(protocol);
    if let Err(open_ok_sent) = send_open_ok_with_optional_data(
        &mut sink,
        &mut shaper,
        &open_ok,
        first_chunk.as_deref().unwrap_or(&[]),
        (&services.tcp_server.metrics, owf_carrier_label(protocol)),
    )
    .await
    {
        if !open_ok_sent {
            let _ =
                write_owf_mesh_frame(&mut mesh_send, &OwfFrame::Reset(OwfResetCode::Abort), budget)
                    .await;
        }
        let _ = mesh_send.finish();
        sink.finish().await;
        return DisconnectReason::ClientDisconnect;
    }

    run_owf_tcp_edge_loop(OwfTcpEdgeLoopArgs {
        uplink,
        sink,
        services,
        mesh_send,
        mesh_recv,
        mesh_buf,
        mesh_decoder,
        decoder,
        uplink_buf,
        client_fin_received: client_fin,
        tcp_eof,
        user_counters,
        device_entry,
        protocol,
        shaper,
        budget,
    })
    .await
}

pub(in crate::server) struct OwfTcpEdgeResumeArgs {
    pub(in crate::server) uplink: OwfUplinkSource,
    pub(in crate::server) sink: OwfDownlinkSink,
    pub(in crate::server) services: Arc<Services>,
    pub(in crate::server) user: OwfUser,
    pub(in crate::server) protocol: Protocol,
    pub(in crate::server) next_session_id: Option<SessionId>,
    pub(in crate::server) device_id: Option<OwfDeviceId>,
    pub(in crate::server) decoder: OwfStreamDecoder,
    pub(in crate::server) uplink_buf: BytesMut,
    pub(in crate::server) client_fin: bool,
}

pub(in crate::server) async fn relay_owf_tcp_resume_via_mesh(
    pooled: PooledRelay,
    cluster: &ClusterCtx,
    args: OwfTcpEdgeResumeArgs,
) -> DisconnectReason {
    let (mut mesh_send, mut mesh_recv, _permit) = pooled.into_parts();
    let OwfTcpEdgeResumeArgs {
        mut uplink,
        mut sink,
        services,
        user,
        protocol,
        next_session_id,
        device_id,
        mut decoder,
        mut uplink_buf,
        mut client_fin,
    } = args;

    let budget = cluster.relay_budget;
    let user_frame = UserFrame { user: user.id.to_string() }.encode();
    if mesh_send.write_all(&user_frame).await.is_err()
        || write_optional_session_id(&mut mesh_send, next_session_id.as_ref().map(|s| s.as_bytes()))
            .await
            .is_err()
    {
        send_open_error_and_finish(sink, OwfOpenStatus::ResumeMiss).await;
        return DisconnectReason::Normal;
    }

    let ack_wait = open_ack_wait(budget);
    let mut shutdown = services.shutdown_signal();
    let mut pre_open_budget = crate::server::transport::owf::relay_tcp::PreOpenBudget::default();
    let reply_res = match await_with_pre_open_uplink(
        tokio::time::timeout(ack_wait, read_owf_mesh_reply(&mut mesh_recv)),
        &mut shutdown,
        &mut uplink,
        &sink,
        &mut decoder,
        &mut uplink_buf,
        &mut client_fin,
        &mut pre_open_budget,
        |_frame| false,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => {
            let ack = if matches!(
                err,
                PreOpenAwaitError::ClientReset
                    | PreOpenAwaitError::ProtocolError
                    | PreOpenAwaitError::ResourceLimit
            ) {
                2u8
            } else {
                0u8
            };
            let _ = mesh_send.write_all(&[ack]).await;
            let _ = mesh_send.finish();
            return finish_pre_open_await_error(sink, err).await;
        },
    };
    let (up_acked, replay_len, home_client_fin) = match reply_res {
        Ok(Ok(crate::server::cluster::mesh::OwfMeshReply::ResumeTcpHit {
            up_acked,
            replay_len,
            client_fin_received,
        })) => (up_acked, replay_len, client_fin_received),
        Ok(Ok(crate::server::cluster::mesh::OwfMeshReply::OpenStatus(status))) => {
            let _ = mesh_send.finish();
            send_open_error_and_finish(sink, status).await;
            return DisconnectReason::Normal;
        },
        Ok(Ok(crate::server::cluster::mesh::OwfMeshReply::Reset(code))) => {
            let _ = mesh_send.finish();
            send_reset_and_finish(sink, code).await;
            return DisconnectReason::Error;
        },
        _ => {
            let _ = mesh_send.finish();
            send_open_error_and_finish(sink, OwfOpenStatus::ResumeMiss).await;
            return DisconnectReason::Normal;
        },
    };

    let Ok(replay_len_usize) = usize::try_from(replay_len) else {
        let _ = mesh_send.write_all(&[2u8]).await;
        let _ = mesh_send.finish();
        send_open_error_and_finish(sink, OwfOpenStatus::ResumeTruncated).await;
        return DisconnectReason::Normal;
    };
    if replay_len_usize > MAX_MESH_REPLAY_BYTES {
        let _ = mesh_send.write_all(&[2u8]).await;
        let _ = mesh_send.finish();
        send_open_error_and_finish(sink, OwfOpenStatus::ResumeTruncated).await;
        return DisconnectReason::Normal;
    }
    let mut replay_bytes = vec![0u8; replay_len_usize];
    if replay_len_usize > 0
        && tokio::time::timeout(ack_wait, mesh_recv.read_exact(&mut replay_bytes))
            .await
            .is_err()
    {
        let _ = mesh_send.write_all(&[0u8]).await;
        let _ = mesh_send.finish();
        send_open_error_and_finish(sink, OwfOpenStatus::ResumeMiss).await;
        return DisconnectReason::Normal;
    }

    let open_ok = OwfOpenOk {
        status: OwfOpenStatus::Ok,
        issued_session: next_session_id,
        resume_hit: Some(OwfResumeHit::Tcp { up_acked, replay_len }),
        dgram_ok: false,
    };
    let mut shaper = new_server_shaper(protocol);
    if let Err(open_ok_sent) = send_open_ok_with_optional_data(
        &mut sink,
        &mut shaper,
        &open_ok,
        &replay_bytes,
        (&services.tcp_server.metrics, owf_carrier_label(protocol)),
    )
    .await
    {
        // Tell home whether the client saw `next_session_id`. If not, home re-parks under
        // the original `session_id`; if yes, home parks under `next_session_id`.
        let ack_byte = if open_ok_sent { 1u8 } else { 0u8 };
        let _ = mesh_send.write_all(&[ack_byte]).await;
        let _ = mesh_send.finish();
        sink.finish().await;
        return DisconnectReason::ClientDisconnect;
    }

    if mesh_send.write_all(&[1u8]).await.is_err() {
        let _ = mesh_send.finish();
        sink.finish().await;
        return DisconnectReason::Error;
    }

    let user_counters = services.tcp_server.metrics.user_counters(&user.id);
    let device_entry = device_id.and_then(|id| {
        services
            .tcp_server
            .metrics
            .record_device_if_active(&user.id, id, protocol, || {
                services.is_active_owf_user(&user.id)
            })
    });

    if client_fin
        && !home_client_fin
        && write_owf_mesh_frame(&mut mesh_send, &OwfFrame::Fin, budget)
            .await
            .is_err()
    {
        let _ = mesh_send.finish();
        sink.finish().await;
        return DisconnectReason::Error;
    }

    run_owf_tcp_edge_loop(OwfTcpEdgeLoopArgs {
        uplink,
        sink,
        services,
        mesh_send,
        mesh_recv,
        mesh_buf: BytesMut::new(),
        mesh_decoder: OwfStreamDecoder::new_after_open(false),
        decoder,
        uplink_buf,
        client_fin_received: client_fin || home_client_fin,
        tcp_eof: false,
        user_counters,
        device_entry,
        protocol,
        shaper,
        budget,
    })
    .await
}

struct OwfTcpEdgeLoopArgs {
    uplink: OwfUplinkSource,
    sink: OwfDownlinkSink,
    services: Arc<Services>,
    mesh_send: quinn::SendStream,
    mesh_recv: quinn::RecvStream,
    mesh_buf: BytesMut,
    mesh_decoder: OwfStreamDecoder,
    decoder: OwfStreamDecoder,
    uplink_buf: BytesMut,
    client_fin_received: bool,
    tcp_eof: bool,
    user_counters: Arc<PerUserCounters>,
    device_entry: Option<Arc<DeviceEntry>>,
    protocol: Protocol,
    shaper: Option<EarlyShaper>,
    budget: Duration,
}

enum EdgeTcpExit {
    CleanMutualFin,
    CarrierBroken,
    RemoteReset,
    Aborted,
}

async fn run_owf_tcp_edge_loop(args: OwfTcpEdgeLoopArgs) -> DisconnectReason {
    let OwfTcpEdgeLoopArgs {
        mut uplink,
        mut sink,
        services,
        mut mesh_send,
        mut mesh_recv,
        mut mesh_buf,
        mut mesh_decoder,
        mut decoder,
        mut uplink_buf,
        mut client_fin_received,
        tcp_eof,
        user_counters,
        device_entry,
        protocol,
        mut shaper,
        budget,
    } = args;

    let tcp_in_counter = user_counters.tcp_in(AppProtocol::Owf, protocol);
    let tcp_out_counter = user_counters.tcp_out(AppProtocol::Owf, protocol);
    let downlink_metrics = (services.tcp_server.metrics.as_ref(), owf_carrier_label(protocol));

    let mut server_fin_sent = false;
    if tcp_eof {
        let Ok(records) = outline_wire::owf::OwfFrameEncoder::pack_h2_record(
            Some(&OwfFrame::Fin),
            &[],
            draw_owf_pad_len(),
        ) else {
            let _ = mesh_send.finish();
            sink.finish().await;
            return DisconnectReason::Error;
        };
        if sink.send_records(records).await.is_err() {
            let _ = mesh_send.finish();
            sink.finish().await;
            return DisconnectReason::ClientDisconnect;
        }
        server_fin_sent = true;
        if client_fin_received {
            let _ = mesh_send.finish();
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

    let idle_timeout = ws_keepalive_interval().saturating_mul(WS_PONG_DEADLINE_MULTIPLIER);
    let mut idle_deadline = Instant::now() + idle_timeout;
    let mut uplink_closed = false;
    let mut shutdown = services.shutdown_signal();

    let exit = loop {
        let mut pre_exit = None;
        loop {
            match mesh_decoder.decode(&mut mesh_buf) {
                Ok(Some(OwfFrame::Pad(_))) => continue,
                Ok(Some(OwfFrame::Data(d))) => {
                    idle_deadline = Instant::now() + idle_timeout;
                    let len = d.len() as u64;
                    tcp_out_counter.increment(len);
                    if let Some(dev) = device_entry.as_deref() {
                        dev.record_down(len);
                    }
                    if send_downlink_data(&mut sink, &mut shaper, &d, downlink_metrics)
                        .await
                        .is_err()
                    {
                        pre_exit = Some(EdgeTcpExit::CarrierBroken);
                        break;
                    }
                },
                Ok(Some(OwfFrame::Fin)) => {
                    let Ok(records) = outline_wire::owf::OwfFrameEncoder::pack_h2_record(
                        Some(&OwfFrame::Fin),
                        &[],
                        draw_owf_pad_len(),
                    ) else {
                        pre_exit = Some(EdgeTcpExit::CarrierBroken);
                        break;
                    };
                    if sink.send_records(records).await.is_err() {
                        pre_exit = Some(EdgeTcpExit::CarrierBroken);
                        break;
                    }
                    server_fin_sent = true;
                    idle_deadline = Instant::now() + idle_timeout;
                    if client_fin_received {
                        pre_exit = Some(EdgeTcpExit::CleanMutualFin);
                        break;
                    }
                },
                Ok(Some(OwfFrame::Reset(code))) => {
                    let _ = send_reset_bytes(&mut sink, code).await;
                    pre_exit = Some(EdgeTcpExit::RemoteReset);
                    break;
                },
                Ok(Some(_)) | Err(_) => {
                    let _ = send_reset_bytes(&mut sink, OwfResetCode::UpstreamReset).await;
                    pre_exit = Some(EdgeTcpExit::RemoteReset);
                    break;
                },
                Ok(None) => break,
            }
        }
        maybe_shrink_buf(&mut mesh_buf);
        if let Some(ex) = pre_exit {
            break ex;
        }

        tokio::select! {
            chunk_res = mesh_recv.read_chunk(MESH_HOME_SPLICE_CHUNK, true) => {
                match chunk_res {
                    Ok(Some(chunk)) => mesh_buf.extend_from_slice(&chunk.bytes),
                    // If `server_fin_sent` is already true, home finished the stream after
                    // mutual FIN (e.g. `client_fin_received` was preserved on home from a
                    // prior carrier); otherwise home closed cleanly on ShutdownSignal/GOAWAY
                    // without OwfFrame::Reset so the client can resume.
                    Ok(None) => {
                        if server_fin_sent && mesh_buf.is_empty() {
                            break EdgeTcpExit::CleanMutualFin;
                        }
                        break EdgeTcpExit::CarrierBroken;
                    },
                    Err(_) => {
                        break EdgeTcpExit::CarrierBroken;
                    },
                }
            }
            chunk_opt = uplink.next_chunk(), if !uplink_closed => {
                match chunk_opt {
                    Some(Ok(bytes)) => {
                        uplink_buf.extend_from_slice(&bytes);
                        let mut loop_exit = None;
                        let mut mutual_fin = false;
                        loop {
                            match decoder.decode(&mut uplink_buf) {
                                Ok(Some(OwfFrame::Pad(_))) => continue,
                                Ok(Some(OwfFrame::Data(d))) => {
                                    if client_fin_received {
                                        let _ = write_owf_mesh_frame(&mut mesh_send, &OwfFrame::Reset(OwfResetCode::ProtocolError), budget).await;
                                        let _ = send_reset_bytes(&mut sink, OwfResetCode::ProtocolError).await;
                                        loop_exit = Some(EdgeTcpExit::Aborted);
                                        break;
                                    }
                                    let len = d.len() as u64;
                                    if write_owf_mesh_frame(&mut mesh_send, &OwfFrame::Data(d), budget).await.is_err() {
                                        loop_exit = Some(EdgeTcpExit::CarrierBroken);
                                        break;
                                    }
                                    idle_deadline = Instant::now() + idle_timeout;
                                    tcp_in_counter.increment(len);
                                    if let Some(dev) = device_entry.as_deref() {
                                        dev.record_up(len);
                                    }
                                },
                                Ok(Some(OwfFrame::Fin)) => {
                                    if write_owf_mesh_frame(&mut mesh_send, &OwfFrame::Fin, budget).await.is_err() {
                                        loop_exit = Some(EdgeTcpExit::CarrierBroken);
                                        break;
                                    }
                                    client_fin_received = true;
                                    idle_deadline = Instant::now() + idle_timeout;
                                    if server_fin_sent {
                                        mutual_fin = true;
                                    }
                                },
                                Ok(Some(OwfFrame::Reset(code))) => {
                                    let _ = write_owf_mesh_frame(&mut mesh_send, &OwfFrame::Reset(code), budget).await;
                                    loop_exit = Some(EdgeTcpExit::Aborted);
                                    break;
                                },
                                Ok(Some(_)) | Err(_) => {
                                    let _ = write_owf_mesh_frame(&mut mesh_send, &OwfFrame::Reset(OwfResetCode::ProtocolError), budget).await;
                                    let _ = send_reset_bytes(&mut sink, OwfResetCode::ProtocolError).await;
                                    loop_exit = Some(EdgeTcpExit::Aborted);
                                    break;
                                },
                                Ok(None) => {
                                    if mutual_fin {
                                        loop_exit = Some(EdgeTcpExit::CleanMutualFin);
                                    }
                                    break;
                                },
                            }
                        }
                        maybe_shrink_buf(&mut uplink_buf);
                        if let Some(ex) = loop_exit {
                            break ex;
                        }
                    },
                    None => {
                        if client_fin_received {
                            if !uplink_buf.is_empty() {
                                let _ = write_owf_mesh_frame(
                                    &mut mesh_send,
                                    &OwfFrame::Reset(OwfResetCode::ProtocolError),
                                    budget,
                                )
                                .await;
                                let _ = send_reset_bytes(&mut sink, OwfResetCode::ProtocolError).await;
                                break EdgeTcpExit::Aborted;
                            }
                            uplink_closed = true;
                        } else {
                            break EdgeTcpExit::CarrierBroken;
                        }
                    },
                    Some(Err(())) => break EdgeTcpExit::CarrierBroken,
                }
            }
            _ = tokio::time::sleep_until(idle_deadline), if client_fin_received || server_fin_sent => {
                let _ = write_owf_mesh_frame(&mut mesh_send, &OwfFrame::Reset(OwfResetCode::Abort), budget).await;
                let _ = send_reset_bytes(&mut sink, OwfResetCode::Abort).await;
                break EdgeTcpExit::Aborted;
            }
            _ = sink.wait_closed() => {
                break EdgeTcpExit::CarrierBroken;
            }
            _ = shutdown.cancelled() => {
                break EdgeTcpExit::CarrierBroken;
            }
        }
    };

    // Note: on `CarrierBroken` we finish the QUIC send half WITHOUT sending
    // `OwfFrame::Fin` or `OwfFrame::Reset`, signalling the home to park `ParkedOwfTcp`.
    let _ = mesh_send.finish();
    sink.finish().await;
    match exit {
        EdgeTcpExit::CleanMutualFin => DisconnectReason::Normal,
        EdgeTcpExit::CarrierBroken => DisconnectReason::ClientDisconnect,
        EdgeTcpExit::RemoteReset | EdgeTcpExit::Aborted => DisconnectReason::Error,
    }
}
