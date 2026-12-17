//! OWF multi-target UDP mesh splice:
//! `u32 BE body_len | addr_flag (0x00 / 0x01) | [TargetAddr] | payload` (`body_len <= 65_600`),
//! plus control marker `body_len == 0, tag == 0x04 (FIN) | 0x05 (RESET)`.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, bail};
use bytes::{Buf, Bytes, BytesMut};
use outline_wire::TargetAddr;
use outline_wire::owf::{
    OwfDeviceId, OwfFrame, OwfFrameEncoder, OwfOpenOk, OwfOpenStatus, OwfResetCode, OwfResumeHit,
    OwfStreamDecoder, decode_owf_h3_datagram_body,
};
use tokio::sync::mpsc;
use tokio::time::Instant;
use tracing::debug;

use super::MESH_HOME_SPLICE_CHUNK;
use super::edge::open_ack_wait;
use super::splice_owf_tcp::{ResumeOpenOkAck, read_resume_open_ok_ack};
use crate::metrics::{AppProtocol, DisconnectReason, Protocol};
use crate::server::cluster::ClusterCtx;
use crate::server::cluster::mesh::{
    CloseIntent, FreshSessionKind, OwfMeshReply, PooledRelay, UserFrame, read_owf_mesh_reply,
    write_fresh_target_frame, write_optional_session_id,
};
use crate::server::nat::NatSessionSlotGuard;
use crate::server::resumption::{LiveOwfGuard, ParkShape, Parked, ParkedOwfUdp, SessionId};
use crate::server::state::Services;
use crate::server::transport::h3_datagram::{H3DatagramRoute, XHTTP_H3_CARRIER};
use crate::server::transport::owf::relay_tcp::{
    OwfDownlinkSink, OwfUplinkSource, PreOpenAwaitError, await_with_pre_open_uplink,
    draw_owf_pad_len, finish_pre_open_await_error, maybe_shrink_buf, push_pre_open_udp_frame,
    send_fin_and_finish, send_open_error_and_finish, send_reset_and_finish, send_reset_bytes,
};
use crate::server::transport::owf::relay_udp::{
    UdpResolveQueue, UdpSocketPair, owf_dgram_pad_range, recv_h3_datagram,
    send_downlink_udp_target, send_udp_to_resolved_upstream,
};
use crate::server::transport::owf::{OWF_CONNECT_BUDGET, OwfUser};

const MAX_OWF_MESH_UDP_BODY: usize = 65_600;
const OWF_MESH_UDP_ADDR_OMITTED: u8 = 0x00;
const OWF_MESH_UDP_ADDR_PRESENT: u8 = 0x01;
const OWF_MESH_UDP_TAG_FIN: u8 = 0x04;
const OWF_MESH_UDP_TAG_RESET: u8 = 0x05;
const OWF_PROTO_LABEL: &str = "owf";

enum OwfMeshUdpFrame {
    Datagram {
        target: Option<TargetAddr>,
        payload: Bytes,
    },
    Fin,
    Reset,
}

async fn write_owf_mesh_udp_datagram(
    send: &mut quinn::SendStream,
    target: Option<&TargetAddr>,
    payload: &[u8],
    budget: Duration,
) -> Result<(), ()> {
    let addr_len = match target {
        Some(t) => t.wire_len().map_err(|_| ())?,
        None => 0,
    };
    let body_len = 1usize.saturating_add(addr_len).saturating_add(payload.len());
    if body_len > MAX_OWF_MESH_UDP_BODY {
        return Ok(());
    }
    let mut buf = BytesMut::with_capacity(4 + body_len);
    buf.extend_from_slice(&(body_len as u32).to_be_bytes());
    if let Some(t) = target {
        buf.extend_from_slice(&[OWF_MESH_UDP_ADDR_PRESENT]);
        t.encode_wire_into(&mut buf).map_err(|_| ())?;
    } else {
        buf.extend_from_slice(&[OWF_MESH_UDP_ADDR_OMITTED]);
    }
    buf.extend_from_slice(payload);
    match tokio::time::timeout(budget, send.write_all(&buf)).await {
        Ok(Ok(())) => Ok(()),
        _ => Err(()),
    }
}

async fn write_owf_mesh_udp_control(
    send: &mut quinn::SendStream,
    tag: u8,
    budget: Duration,
) -> Result<(), ()> {
    let mut buf = [0u8; 5];
    buf[4] = tag;
    match tokio::time::timeout(budget, send.write_all(&buf)).await {
        Ok(Ok(())) => Ok(()),
        _ => Err(()),
    }
}

fn decode_owf_mesh_udp_frame(buf: &mut BytesMut) -> Result<Option<OwfMeshUdpFrame>> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let body_len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if body_len == 0 {
        if buf.len() < 5 {
            return Ok(None);
        }
        let tag = buf[4];
        buf.advance(5);
        return match tag {
            OWF_MESH_UDP_TAG_FIN => Ok(Some(OwfMeshUdpFrame::Fin)),
            OWF_MESH_UDP_TAG_RESET => Ok(Some(OwfMeshUdpFrame::Reset)),
            other => bail!("unknown OWF mesh UDP control tag {other:#x}"),
        };
    }
    if body_len > MAX_OWF_MESH_UDP_BODY {
        bail!("OWF mesh UDP frame body_len {body_len} exceeds {MAX_OWF_MESH_UDP_BODY}");
    }
    if buf.len() < 4 + body_len {
        return Ok(None);
    }
    buf.advance(4);
    let mut body = buf.split_to(body_len).freeze();
    let Some(&flag) = body.first() else {
        bail!("empty OWF mesh UDP body");
    };
    let (target, consumed) = match flag {
        OWF_MESH_UDP_ADDR_OMITTED => (None, 1usize),
        OWF_MESH_UDP_ADDR_PRESENT => {
            let (addr, c) = TargetAddr::from_wire_bytes(&body[1..])?;
            (Some(addr), 1 + c)
        },
        other => bail!("invalid OWF mesh UDP addr_flag {other:#x}"),
    };
    let payload = body.split_off(consumed);
    Ok(Some(OwfMeshUdpFrame::Datagram { target, payload }))
}

pub(super) struct OwfUdpHomeArgs {
    pub(super) send: quinn::SendStream,
    pub(super) recv: quinn::RecvStream,
    pub(super) park_id: Option<SessionId>,
    pub(super) original_id: Option<SessionId>,
    pub(super) owner: Arc<str>,
    pub(super) sockets: UdpSocketPair,
    pub(super) rx_upstream: mpsc::Receiver<(SocketAddr, Bytes)>,
    pub(super) nat_slot_guard: NatSessionSlotGuard,
    pub(super) default_resolved: SocketAddr,
    pub(super) queued_packets: VecDeque<(SocketAddr, Bytes)>,
    pub(super) device_entry: Option<Arc<crate::metrics::DeviceEntry>>,
    pub(super) is_resume: bool,
}

enum HomeUdpExit {
    CleanFinOrIdle,
    AbortedOrReset,
    CarrierBroken,
    ServerShutdown,
}

#[allow(clippy::too_many_arguments)]
fn park_owf_udp_on_home(
    services: &Services,
    id: SessionId,
    sockets: UdpSocketPair,
    rx_upstream: mpsc::Receiver<(SocketAddr, Bytes)>,
    nat_slot_guard: NatSessionSlotGuard,
    default_resolved: SocketAddr,
    initial_packets: VecDeque<(SocketAddr, Bytes)>,
    device_entry: Option<Arc<crate::metrics::DeviceEntry>>,
) {
    let reservation = services.orphan_registry.reserve_park(id);
    let parked = ParkedOwfUdp::spawn_parked_with_initial(
        sockets,
        rx_upstream,
        nat_slot_guard,
        default_resolved,
        Arc::clone(&services.udp_server.metrics),
        initial_packets,
    )
    .with_device_entry(device_entry);
    reservation.commit(Parked::OwfUdp(parked));
}

async fn wait_home_udp_preempt(guard: &mut Option<LiveOwfGuard<'_>>) {
    match guard.as_mut() {
        Some(g) => g.preempted().await,
        None => std::future::pending().await,
    }
}

pub(super) async fn splice_owf_udp_home(
    args: OwfUdpHomeArgs,
    cluster: &ClusterCtx,
    services: &Services,
) -> Result<()> {
    let OwfUdpHomeArgs {
        mut send,
        mut recv,
        park_id,
        original_id,
        owner,
        mut sockets,
        mut rx_upstream,
        nat_slot_guard,
        default_resolved,
        mut queued_packets,
        device_entry,
        is_resume,
    } = args;

    let budget = cluster.relay_budget;

    if is_resume {
        match read_resume_open_ok_ack(&mut recv).await {
            ResumeOpenOkAck::Delivered => {},
            ResumeOpenOkAck::NotDelivered => {
                // Edge failed to deliver OPEN_OK to the client: re-park under the original session id.
                let _ = send.finish();
                if let Some(orig) = original_id
                    && services.orphan_registry.enabled()
                {
                    park_owf_udp_on_home(
                        services,
                        orig,
                        sockets,
                        rx_upstream,
                        nat_slot_guard,
                        default_resolved,
                        queued_packets,
                        device_entry,
                    );
                }
                return Ok(());
            },
            ResumeOpenOkAck::TruncatedByEdge => {
                let _ = send.finish();
                return Ok(());
            },
        }
    }

    let up_bytes = cluster.metrics.mesh_bytes_counter("home", "up", "udp");
    let up_datagrams = cluster.metrics.mesh_datagrams_counter("home", "up");
    let down_bytes = cluster.metrics.mesh_bytes_counter("home", "down", "udp");
    let down_datagrams = cluster.metrics.mesh_datagrams_counter("home", "down");

    let drain_reservation = (!queued_packets.is_empty())
        .then_some(park_id)
        .flatten()
        .map(|id| services.orphan_registry.reserve_park(id));
    while let Some((from, payload)) = queued_packets.pop_front() {
        let target_opt = (from != default_resolved).then(|| TargetAddr::from(from));
        let len = payload.len() as u64;
        if write_owf_mesh_udp_datagram(&mut send, target_opt.as_ref(), &payload, budget)
            .await
            .is_err()
        {
            queued_packets.push_front((from, payload));
            let _ = send.finish();
            cluster
                .metrics
                .record_mesh_relay_outcome("hit", CloseIntent::CarrierEnded.metric_label());
            if let Some(res) = drain_reservation {
                let parked = ParkedOwfUdp::spawn_parked_with_initial(
                    sockets,
                    rx_upstream,
                    nat_slot_guard,
                    default_resolved,
                    Arc::clone(&services.udp_server.metrics),
                    queued_packets,
                )
                .with_device_entry(device_entry);
                res.commit(Parked::OwfUdp(parked));
            }
            return Ok(());
        }
        down_bytes.increment(len);
        down_datagrams.increment(1);
    }
    drop(drain_reservation);

    let mut live_guard = park_id.map(|id| {
        services
            .orphan_registry
            .register_live_owf(id, Arc::clone(&owner), ParkShape::OwfUdp)
    });

    let idle_timeout = services.udp_server.nat_table.idle_timeout();
    let mut last_activity = Instant::now();
    let mut shutdown = services.shutdown_signal();
    let mut mesh_buf = BytesMut::new();
    let mut pending_packet: Option<(SocketAddr, Bytes)> = None;
    let mut resolve_queue = UdpResolveQueue::new();

    let exit = loop {
        let idle_deadline = last_activity + idle_timeout;
        tokio::select! {
            Some((dst, payload, _)) = resolve_queue.recv() => {
                last_activity = Instant::now();
                let len = payload.len() as u64;
                if send_udp_to_resolved_upstream(&mut sockets, dst, &payload).await {
                    up_bytes.increment(len);
                    up_datagrams.increment(1);
                }
            }
            pkt_opt = rx_upstream.recv() => {
                let Some((from, payload)) = pkt_opt else {
                    break HomeUdpExit::CleanFinOrIdle;
                };
                last_activity = Instant::now();
                let target_opt = (from != default_resolved).then(|| TargetAddr::from(from));
                let len = payload.len() as u64;
                if write_owf_mesh_udp_datagram(&mut send, target_opt.as_ref(), &payload, budget)
                    .await
                    .is_err()
                {
                    pending_packet = Some((from, payload));
                    break HomeUdpExit::CarrierBroken;
                }
                down_bytes.increment(len);
                down_datagrams.increment(1);
            }
            chunk_res = recv.read_chunk(MESH_HOME_SPLICE_CHUNK, true) => {
                match chunk_res {
                    Ok(Some(chunk)) => {
                        mesh_buf.extend_from_slice(&chunk.bytes);
                        let mut loop_exit = None;
                        loop {
                            match decode_owf_mesh_udp_frame(&mut mesh_buf) {
                                Ok(Some(OwfMeshUdpFrame::Datagram { target, payload })) => {
                                    last_activity = Instant::now();
                                    if let Some(len) = resolve_queue
                                        .dispatch(
                                            &mut sockets,
                                            &services.udp_server,
                                            default_resolved,
                                            target,
                                            payload,
                                            true,
                                        )
                                        .await
                                    {
                                        up_bytes.increment(len as u64);
                                        up_datagrams.increment(1);
                                    }
                                },
                                Ok(Some(OwfMeshUdpFrame::Fin)) => {
                                    loop_exit = Some(HomeUdpExit::CleanFinOrIdle);
                                    break;
                                },
                                Ok(Some(OwfMeshUdpFrame::Reset)) => {
                                    loop_exit = Some(HomeUdpExit::AbortedOrReset);
                                    break;
                                },
                                Ok(None) => break,
                                Err(_) => {
                                    let _ = write_owf_mesh_udp_control(&mut send, OWF_MESH_UDP_TAG_RESET, budget).await;
                                    loop_exit = Some(HomeUdpExit::AbortedOrReset);
                                    break;
                                },
                            }
                        }
                        maybe_shrink_buf(&mut mesh_buf);
                        if let Some(ex) = loop_exit {
                            break ex;
                        }
                    },
                    Ok(None) | Err(_) => break HomeUdpExit::CarrierBroken,
                }
            }
            _ = tokio::time::sleep_until(idle_deadline) => {
                break HomeUdpExit::CleanFinOrIdle;
            }
            _ = shutdown.cancelled() => {
                break HomeUdpExit::ServerShutdown;
            }
            _ = wait_home_udp_preempt(&mut live_guard) => {
                break HomeUdpExit::CarrierBroken;
            }
        }
    };

    match exit {
        HomeUdpExit::CleanFinOrIdle => {
            resolve_queue.close_sender();
            let _ = tokio::time::timeout(Duration::from_secs(2), async {
                while let Some((dst, payload, _)) = resolve_queue.recv().await {
                    let len = payload.len() as u64;
                    if send_udp_to_resolved_upstream(&mut sockets, dst, &payload).await {
                        up_bytes.increment(len);
                        up_datagrams.increment(1);
                    }
                }
            })
            .await;
            drop(live_guard);
            cluster
                .metrics
                .record_mesh_relay_outcome("hit", CloseIntent::ClientDone.metric_label());
            let _ = write_owf_mesh_udp_control(&mut send, OWF_MESH_UDP_TAG_FIN, budget).await;
            let _ = send.finish();
        },
        HomeUdpExit::AbortedOrReset => {
            drop(live_guard);
            cluster
                .metrics
                .record_mesh_relay_outcome("hit", CloseIntent::ClientDone.metric_label());
            if let Some(id) = park_id {
                services.orphan_registry.remove_if_owned(id, &owner);
            }
            let _ = send.finish();
        },
        HomeUdpExit::CarrierBroken | HomeUdpExit::ServerShutdown => {
            cluster
                .metrics
                .record_mesh_relay_outcome("hit", CloseIntent::CarrierEnded.metric_label());
            let _ = send.finish();
            if services.orphan_registry.enabled()
                && let Some(guard) = live_guard.take()
            {
                debug!(user = %owner, "parking relayed OWF udp session on home after edge carrier ended");
                let res = guard.retire_for_park();
                let initial_packets = pending_packet.into_iter().collect();
                let parked = ParkedOwfUdp::spawn_parked_with_initial(
                    sockets,
                    rx_upstream,
                    nat_slot_guard,
                    default_resolved,
                    Arc::clone(&services.udp_server.metrics),
                    initial_packets,
                )
                .with_device_entry(device_entry);
                res.commit(Parked::OwfUdp(parked));
            } else {
                drop(live_guard);
            }
        },
    }
    Ok(())
}

pub(in crate::server) enum OwfUdpEdgeMode {
    Fresh {
        target: TargetAddr,
        issued_session: Option<SessionId>,
        dgram_capable: bool,
    },
    Resume {
        next_session_id: Option<SessionId>,
        dgram_capable: bool,
    },
}

pub(in crate::server) struct OwfUdpEdgeArgs {
    pub(in crate::server) uplink: OwfUplinkSource,
    pub(in crate::server) sink: OwfDownlinkSink,
    pub(in crate::server) services: Arc<Services>,
    pub(in crate::server) user: OwfUser,
    pub(in crate::server) protocol: Protocol,
    pub(in crate::server) mode: OwfUdpEdgeMode,
    pub(in crate::server) device_id: Option<OwfDeviceId>,
    pub(in crate::server) datagram_route: Option<H3DatagramRoute>,
    pub(in crate::server) decoder: OwfStreamDecoder,
    pub(in crate::server) uplink_buf: BytesMut,
    pub(in crate::server) initial_udps: Vec<(Option<TargetAddr>, Bytes)>,
    pub(in crate::server) client_fin: bool,
    pub(in crate::server) pre_open_budget: crate::server::transport::owf::relay_tcp::PreOpenBudget,
}

enum EdgeUdpExit {
    CleanFin,
    RemoteReset,
    CarrierBroken,
}

pub(in crate::server) async fn relay_owf_udp_via_mesh(
    pooled: PooledRelay,
    cluster: &ClusterCtx,
    args: OwfUdpEdgeArgs,
) -> DisconnectReason {
    let (mut mesh_send, mut mesh_recv, _permit) = pooled.into_parts();
    let OwfUdpEdgeArgs {
        mut uplink,
        mut sink,
        services,
        user,
        protocol,
        mode,
        device_id,
        datagram_route,
        mut decoder,
        mut uplink_buf,
        mut initial_udps,
        mut client_fin,
        mut pre_open_budget,
    } = args;

    let udp_ctx = &services.udp_server;
    let budget = cluster.relay_budget;
    let user_frame = UserFrame { user: user.id.to_string() }.encode();

    let (issued_session, resume_hit, dgram_capable, is_resume) = match mode {
        OwfUdpEdgeMode::Fresh { target, issued_session, dgram_capable } => {
            if mesh_send.write_all(&user_frame).await.is_err()
                || write_fresh_target_frame(&mut mesh_send, &FreshSessionKind::OwfUdp(target))
                    .await
                    .is_err()
                || write_optional_session_id(
                    &mut mesh_send,
                    issued_session.as_ref().map(|s| s.as_bytes()),
                )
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
                |frame| push_pre_open_udp_frame(&mut initial_udps, frame),
            )
            .await
            {
                Ok(res) => res,
                Err(err) => {
                    let _ =
                        write_owf_mesh_udp_control(&mut mesh_send, OWF_MESH_UDP_TAG_RESET, budget)
                            .await;
                    let _ = mesh_send.finish();
                    return finish_pre_open_await_error(sink, err).await;
                },
            };
            match reply_res {
                Ok(Ok(OwfMeshReply::FreshOk)) => {},
                Ok(Ok(OwfMeshReply::OpenStatus(status))) => {
                    let _ = mesh_send.finish();
                    send_open_error_and_finish(sink, status).await;
                    return DisconnectReason::Normal;
                },
                Ok(Ok(OwfMeshReply::Reset(code))) => {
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
            (issued_session, None, dgram_capable, false)
        },
        OwfUdpEdgeMode::Resume { next_session_id, dgram_capable } => {
            if mesh_send.write_all(&user_frame).await.is_err()
                || write_optional_session_id(
                    &mut mesh_send,
                    next_session_id.as_ref().map(|s| s.as_bytes()),
                )
                .await
                .is_err()
            {
                send_open_error_and_finish(sink, OwfOpenStatus::ResumeMiss).await;
                return DisconnectReason::Normal;
            }
            let ack_wait = open_ack_wait(budget);
            let mut shutdown = services.shutdown_signal();
            let ack_res = match await_with_pre_open_uplink(
                tokio::time::timeout(ack_wait, read_owf_mesh_reply(&mut mesh_recv)),
                &mut shutdown,
                &mut uplink,
                &sink,
                &mut decoder,
                &mut uplink_buf,
                &mut client_fin,
                &mut pre_open_budget,
                |frame| push_pre_open_udp_frame(&mut initial_udps, frame),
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
            match ack_res {
                Ok(Ok(OwfMeshReply::ResumeUdpHit)) => {},
                Ok(Ok(OwfMeshReply::OpenStatus(status))) => {
                    let _ = mesh_send.finish();
                    send_open_error_and_finish(sink, status).await;
                    return DisconnectReason::Normal;
                },
                Ok(Ok(OwfMeshReply::Reset(code))) => {
                    let _ = mesh_send.finish();
                    send_reset_and_finish(sink, code).await;
                    return DisconnectReason::Error;
                },
                _ => {
                    let _ = mesh_send.finish();
                    send_open_error_and_finish(sink, OwfOpenStatus::ResumeMiss).await;
                    return DisconnectReason::Normal;
                },
            }
            (next_session_id, Some(OwfResumeHit::Udp), dgram_capable, true)
        },
    };

    let mut h3_route = if dgram_capable { datagram_route } else { None };
    let dgram_ok = h3_route.is_some();
    if dgram_capable {
        udp_ctx.metrics.record_udp_h3_datagram_session(
            XHTTP_H3_CARRIER,
            if dgram_ok { "negotiated" } else { "declined" },
        );
    }

    let open_ok = OwfFrame::OpenOk(OwfOpenOk {
        status: OwfOpenStatus::Ok,
        issued_session,
        resume_hit,
        dgram_ok,
    });
    let Ok(init_records) = OwfFrameEncoder::pack_h2_frames(
        &[open_ok],
        outline_wire::owf::H2_DATA_PAYLOAD_MAX,
        draw_owf_pad_len(),
    ) else {
        if is_resume {
            let _ = mesh_send.write_all(&[0u8]).await;
        } else {
            let _ =
                write_owf_mesh_udp_control(&mut mesh_send, OWF_MESH_UDP_TAG_RESET, budget).await;
        }
        let _ = mesh_send.finish();
        sink.finish().await;
        return DisconnectReason::Error;
    };
    if sink.send_records(init_records).await.is_err() {
        if is_resume {
            let _ = mesh_send.write_all(&[0u8]).await;
        } else {
            let _ =
                write_owf_mesh_udp_control(&mut mesh_send, OWF_MESH_UDP_TAG_RESET, budget).await;
        }
        let _ = mesh_send.finish();
        sink.finish().await;
        return DisconnectReason::ClientDisconnect;
    }

    if is_resume && mesh_send.write_all(&[1u8]).await.is_err() {
        let _ = mesh_send.finish();
        sink.finish().await;
        return DisconnectReason::Error;
    }

    let user_counters = udp_ctx.metrics.user_counters(&user.id);
    let device_entry = device_id.and_then(|id| {
        udp_ctx.metrics.record_device_if_active(&user.id, id, protocol, || {
            services.is_active_owf_user(&user.id)
        })
    });
    let udp_in_counter = user_counters.udp_in(AppProtocol::Owf, protocol);
    let udp_out_counter = user_counters.udp_out(AppProtocol::Owf, protocol);
    let dgram_pad_range = owf_dgram_pad_range();

    for (target, payload) in initial_udps {
        let len = payload.len() as u64;
        if write_owf_mesh_udp_datagram(&mut mesh_send, target.as_ref(), &payload, budget)
            .await
            .is_err()
        {
            let _ = mesh_send.finish();
            sink.finish().await;
            return DisconnectReason::Error;
        }
        udp_in_counter.increment(len);
        if let Some(d) = device_entry.as_deref() {
            d.record_up(len);
        }
        if dgram_ok {
            udp_ctx.metrics.record_udp_h3_datagram_fallback(
                "up",
                XHTTP_H3_CARRIER,
                OWF_PROTO_LABEL,
                "stream",
            );
        }
    }

    if client_fin
        && write_owf_mesh_udp_control(&mut mesh_send, OWF_MESH_UDP_TAG_FIN, budget)
            .await
            .is_err()
    {
        let _ = mesh_send.finish();
        sink.finish().await;
        return DisconnectReason::Error;
    }

    let mut mesh_buf = BytesMut::new();
    let mut shutdown = services.shutdown_signal();

    let exit = loop {
        let mut pre_exit = None;
        loop {
            match decode_owf_mesh_udp_frame(&mut mesh_buf) {
                Ok(Some(OwfMeshUdpFrame::Datagram { target, payload })) => {
                    if send_downlink_udp_target(
                        &mut sink,
                        h3_route.as_ref(),
                        target,
                        payload,
                        udp_ctx,
                        udp_out_counter,
                        device_entry.as_deref(),
                        dgram_pad_range,
                    )
                    .await
                    .is_err()
                    {
                        pre_exit = Some(EdgeUdpExit::CarrierBroken);
                        break;
                    }
                },
                Ok(Some(OwfMeshUdpFrame::Fin)) => {
                    pre_exit = Some(EdgeUdpExit::CleanFin);
                    break;
                },
                Ok(Some(OwfMeshUdpFrame::Reset)) | Err(_) => {
                    pre_exit = Some(EdgeUdpExit::RemoteReset);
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
                    // Clean EOF or transport drop without RESET tag (e.g. home ShutdownSignal/GOAWAY)
                    // closes the client carrier without OwfFrame::Reset so the client can resume.
                    Ok(None) | Err(_) => break EdgeUdpExit::CarrierBroken,
                }
            }
            dgram_opt = recv_h3_datagram(&mut h3_route), if h3_route.is_some() && !client_fin => {
                let Some(raw) = dgram_opt else {
                    h3_route = None;
                    continue;
                };
                let Some(route_qsid) = h3_route.as_ref().map(|r| r.quarter_stream_id) else {
                    h3_route = None;
                    continue;
                };
                match decode_owf_h3_datagram_body(route_qsid, raw) {
                    Ok(decoded) => {
                        let len = decoded.payload.len() as u64;
                        if write_owf_mesh_udp_datagram(
                            &mut mesh_send,
                            decoded.target.as_ref(),
                            &decoded.payload,
                            budget,
                        )
                        .await
                        .is_err()
                        {
                            break EdgeUdpExit::CarrierBroken;
                        }
                        udp_in_counter.increment(len);
                        if let Some(d) = device_entry.as_deref() {
                            d.record_up(len);
                        }
                        udp_ctx.metrics.record_udp_h3_datagram(
                            "up",
                            XHTTP_H3_CARRIER,
                            OWF_PROTO_LABEL,
                        );
                    },
                    Err(_) => {
                        udp_ctx.metrics.record_udp_h3_datagram_dropped("malformed");
                    },
                }
            }
            chunk_opt = uplink.next_chunk(), if !client_fin => {
                match chunk_opt {
                    Some(Ok(bytes)) => {
                        uplink_buf.extend_from_slice(&bytes);
                        let mut loop_exit = None;
                        loop {
                            match decoder.decode(&mut uplink_buf) {
                                Ok(Some(OwfFrame::Pad(_))) => continue,
                                Ok(Some(OwfFrame::Udp { target, payload })) => {
                                    let len = payload.len() as u64;
                                    if write_owf_mesh_udp_datagram(
                                        &mut mesh_send,
                                        target.as_ref(),
                                        &payload,
                                        budget,
                                    )
                                    .await
                                    .is_err()
                                    {
                                        loop_exit = Some(EdgeUdpExit::CarrierBroken);
                                        break;
                                    }
                                    udp_in_counter.increment(len);
                                    if let Some(d) = device_entry.as_deref() {
                                        d.record_up(len);
                                    }
                                    if h3_route.is_some() {
                                        udp_ctx.metrics.record_udp_h3_datagram_fallback(
                                            "up",
                                            XHTTP_H3_CARRIER,
                                            OWF_PROTO_LABEL,
                                            "stream",
                                        );
                                    }
                                },
                                Ok(Some(OwfFrame::Fin)) => {
                                    let mut trailing_reset = false;
                                    let mut trailing_err = false;
                                    while !uplink_buf.is_empty() {
                                        match decoder.decode(&mut uplink_buf) {
                                            Ok(Some(OwfFrame::Pad(_))) => continue,
                                            Ok(None) => {
                                                if !uplink_buf.is_empty() {
                                                    trailing_err = true;
                                                }
                                                break;
                                            },
                                            Ok(Some(OwfFrame::Reset(_))) => {
                                                trailing_reset = true;
                                                break;
                                            },
                                            Ok(Some(_)) | Err(_) => {
                                                trailing_err = true;
                                                break;
                                            },
                                        }
                                    }
                                    if trailing_err {
                                        let _ = write_owf_mesh_udp_control(&mut mesh_send, OWF_MESH_UDP_TAG_RESET, budget).await;
                                        let _ = send_reset_bytes(&mut sink, OwfResetCode::ProtocolError).await;
                                        loop_exit = Some(EdgeUdpExit::CarrierBroken);
                                    } else if trailing_reset {
                                        let _ = write_owf_mesh_udp_control(&mut mesh_send, OWF_MESH_UDP_TAG_RESET, budget).await;
                                        loop_exit = Some(EdgeUdpExit::CarrierBroken);
                                    } else {
                                        let _ = write_owf_mesh_udp_control(&mut mesh_send, OWF_MESH_UDP_TAG_FIN, budget).await;
                                        loop_exit = Some(EdgeUdpExit::CleanFin);
                                    }
                                    break;
                                },
                                Ok(Some(OwfFrame::Reset(_))) => {
                                    let _ = write_owf_mesh_udp_control(&mut mesh_send, OWF_MESH_UDP_TAG_RESET, budget).await;
                                    loop_exit = Some(EdgeUdpExit::CarrierBroken);
                                    break;
                                },
                                Ok(Some(_)) | Err(_) => {
                                    let _ = write_owf_mesh_udp_control(&mut mesh_send, OWF_MESH_UDP_TAG_RESET, budget).await;
                                    let _ = send_reset_bytes(&mut sink, OwfResetCode::ProtocolError).await;
                                    loop_exit = Some(EdgeUdpExit::CarrierBroken);
                                    break;
                                },
                                Ok(None) => break,
                            }
                        }
                        maybe_shrink_buf(&mut uplink_buf);
                        if let Some(ex) = loop_exit {
                            break ex;
                        }
                    },
                    Some(Err(())) | None => {
                        break EdgeUdpExit::CarrierBroken;
                    },
                }
            }
            _ = sink.wait_closed() => {
                break EdgeUdpExit::CarrierBroken;
            }
            _ = shutdown.cancelled() => {
                break EdgeUdpExit::CarrierBroken;
            }
        }
    };

    let _ = mesh_send.finish();
    match exit {
        EdgeUdpExit::CleanFin => {
            send_fin_and_finish(sink).await;
            DisconnectReason::Normal
        },
        EdgeUdpExit::RemoteReset => {
            send_reset_and_finish(sink, OwfResetCode::UpstreamReset).await;
            DisconnectReason::Error
        },
        EdgeUdpExit::CarrierBroken => {
            sink.finish().await;
            DisconnectReason::ClientDisconnect
        },
    }
}
