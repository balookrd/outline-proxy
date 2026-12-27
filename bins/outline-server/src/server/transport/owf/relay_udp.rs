//! OWF multi-target UDP relay over HTTP/3 `DATAGRAM` (RFC 9297) and stream `0x06 UDP` frames.

use std::{collections::VecDeque, net::SocketAddr, sync::Arc, time::Duration};

use bytes::{Bytes, BytesMut};
use metrics::Counter;
use outline_net::task::AbortOnDrop;
use outline_wire::TargetAddr;
use outline_wire::owf::{
    H2_DATA_PAYLOAD_MAX, MAX_FRAME_LEN, OwfDeviceId, OwfFrame, OwfFrameEncoder, OwfOpenOk,
    OwfOpenStatus, OwfResetCode, OwfResumeHit, OwfStreamDecoder, decode_owf_h3_datagram_body,
    encode_owf_h3_datagram_bytes, udp_frame_body_len,
};
use tokio::{
    net::UdpSocket,
    sync::{Semaphore, mpsc},
    time::Instant,
};
use tracing::{debug, warn};

use super::super::UdpServerCtx;
use super::super::carrier_padding::owf_padding_range;
use super::super::h3_datagram::{H3DatagramRoute, XHTTP_H3_CARRIER};
use super::super::mesh_relay::{
    OwfUdpEdgeArgs, OwfUdpEdgeMode, open_edge_relay, relay_owf_udp_via_mesh,
};
use super::super::resume_headers::EdgeResumeAdvert;
use super::relay_tcp::{
    OwfDownlinkSink, OwfUplinkSource, draw_owf_pad_len, map_connect_error, maybe_shrink_buf,
    owf_decode_error_reason, send_fin_and_finish, send_open_error_and_finish,
    send_reset_and_finish, send_reset_bytes,
};
use super::{OWF_CONNECT_BUDGET, OwfUser};
use crate::{
    fwmark::apply_fwmark_if_needed,
    metrics::{AppProtocol, DeviceEntry, DisconnectReason, Protocol, Transport},
    outbound::OutboundIpv6,
    server::{
        cluster::{
            RouteDecision, decide,
            mesh::{MeshFraming, MeshProtocol},
        },
        connect::resolve_udp_target,
        nat::{NatSessionSlotGuard, bind_nat_udp_socket},
        resumption::{
            ActiveOwfUdpState, LiveOwfGuard, ParkQuery, ParkReservation, ParkShape, Parked,
            ParkedOwfUdp, ResumeOutcome, SessionId,
        },
        scratch::UdpRecvBuf,
        state::Services,
    },
};

const OWF_PROTO_LABEL: &str = "owf";
const MAX_INFLIGHT_UDP_RESOLVES_PER_SESSION: usize = 8;
const OWF_UDP_PACKET_RESOLVE_TIMEOUT: Duration = Duration::from_secs(3);

pub(in crate::server) fn owf_dgram_pad_range() -> (usize, usize) {
    let (min_b, max_b) = owf_padding_range();
    let min_u = usize::from(min_b);
    let max_u = usize::from(max_b).max(min_u);
    (min_u, max_u)
}

fn spawn_udp_reader(
    socket: Arc<UdpSocket>,
    tx: mpsc::Sender<(SocketAddr, Bytes)>,
) -> AbortOnDrop<()> {
    let handle = tokio::spawn(async move {
        loop {
            if socket.readable().await.is_err() {
                return;
            }
            loop {
                let pkt = {
                    let mut buf = UdpRecvBuf::take();
                    match socket.try_recv_from(&mut buf) {
                        Ok((0, _)) => continue,
                        Ok((n, from)) => Some((from, Bytes::copy_from_slice(&buf[..n]))),
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(_) => return,
                    }
                };
                if let Some(pkt) = pkt
                    && tx.send(pkt).await.is_err()
                {
                    return;
                }
            }
        }
    });
    AbortOnDrop::new(handle)
}

pub(crate) struct UdpSocketPair {
    v4: Option<(Arc<UdpSocket>, AbortOnDrop<()>)>,
    v6: Option<(Arc<UdpSocket>, AbortOnDrop<()>)>,
    tx_upstream: mpsc::Sender<(SocketAddr, Bytes)>,
    fwmark: Option<u32>,
    outbound_ipv6: Option<Arc<OutboundIpv6>>,
}

impl UdpSocketPair {
    #[allow(dead_code)] // Used by OWF UDP park tests and phase 3.3 relay handoff.
    pub(crate) fn new_empty(
        tx_upstream: mpsc::Sender<(SocketAddr, Bytes)>,
        fwmark: Option<u32>,
        outbound_ipv6: Option<Arc<OutboundIpv6>>,
    ) -> Self {
        Self {
            v4: None,
            v6: None,
            tx_upstream,
            fwmark,
            outbound_ipv6,
        }
    }

    pub(in crate::server) fn get_or_bind(
        &mut self,
        target: SocketAddr,
    ) -> anyhow::Result<&Arc<UdpSocket>> {
        let slot = if target.is_ipv4() { &mut self.v4 } else { &mut self.v6 };
        if slot.is_none() {
            let sock = bind_nat_udp_socket(target, self.outbound_ipv6.as_deref())?;
            apply_fwmark_if_needed(&sock, self.fwmark)?;
            let sock = Arc::new(sock);
            let reader = spawn_udp_reader(Arc::clone(&sock), self.tx_upstream.clone());
            *slot = Some((sock, reader));
        }
        Ok(&slot.as_ref().expect("socket slot populated").0)
    }
}

pub(in crate::server) async fn send_udp_to_resolved_upstream(
    sockets: &mut UdpSocketPair,
    dst: SocketAddr,
    payload: &[u8],
) -> bool {
    let sock = match sockets.get_or_bind(dst) {
        Ok(s) => s,
        Err(err) => {
            debug!(%dst, %err, "owf udp socket bind failed");
            return false;
        },
    };
    match sock.send_to(payload, dst).await {
        Ok(_) => true,
        Err(err) => {
            debug!(%dst, %err, "owf udp send_to failed");
            false
        },
    }
}

/// Non-blocking DNS resolution queue for OWF UDP `TargetAddr::Domain` packets so a
/// stalled DNS lookup never head-of-line blocks concurrent IPv4/IPv6 packets.
pub(in crate::server) struct UdpResolveQueue {
    sem: Arc<Semaphore>,
    tx: Option<mpsc::Sender<(SocketAddr, Bytes, bool)>>,
    rx: mpsc::Receiver<(SocketAddr, Bytes, bool)>,
    tasks: tokio::task::JoinSet<()>,
}

impl UdpResolveQueue {
    pub(in crate::server) fn new() -> Self {
        let (tx, rx) = mpsc::channel(16);
        Self {
            sem: Arc::new(Semaphore::new(MAX_INFLIGHT_UDP_RESOLVES_PER_SESSION)),
            tx: Some(tx),
            rx,
            tasks: tokio::task::JoinSet::new(),
        }
    }

    pub(in crate::server) fn close_sender(&mut self) {
        self.tx = None;
    }

    pub(in crate::server) async fn recv(&mut self) -> Option<(SocketAddr, Bytes, bool)> {
        while let Some(res) = self.tasks.try_join_next() {
            let _ = res;
        }
        self.rx.recv().await
    }

    /// Sends literal IP / omitted-target packets immediately without DNS; offloads
    /// `TargetAddr::Domain` lookups to a bounded background task on cache miss.
    /// Returns `Some(payload_len)` when sent synchronously, `None` when offloaded or dropped.
    pub(in crate::server) async fn dispatch(
        &mut self,
        sockets: &mut UdpSocketPair,
        udp_ctx: &Arc<UdpServerCtx>,
        default_resolved: SocketAddr,
        target: Option<TargetAddr>,
        payload: Bytes,
        from_stream: bool,
    ) -> Option<usize> {
        let dst = match target {
            None => default_resolved,
            Some(ref addr) => {
                if let Some(res) = crate::server::connect::resolve_literal_udp_target(
                    addr,
                    udp_ctx.prefer_ipv4_upstream,
                    &udp_ctx.outbound_filter,
                ) {
                    match res {
                        Ok(resolved) => resolved,
                        Err(err) => {
                            debug!(%addr, %err, "owf udp packet target rejected");
                            return None;
                        },
                    }
                } else if let TargetAddr::Domain(host, port) = addr
                    && let Some(resolved) =
                        udp_ctx
                            .dns_cache
                            .lookup_one(host, *port, udp_ctx.prefer_ipv4_upstream)
                    && !udp_ctx.outbound_filter.is_blocked(resolved.ip())
                {
                    resolved
                } else {
                    let tx = self.tx.clone()?;
                    let Ok(permit) = Arc::clone(&self.sem).try_acquire_owned() else {
                        debug!(%addr, "dropping OWF UDP domain packet: resolve concurrency cap reached");
                        return None;
                    };
                    let udp_ctx = Arc::clone(udp_ctx);
                    let addr = addr.clone();
                    while let Some(res) = self.tasks.try_join_next() {
                        let _ = res;
                    }
                    self.tasks.spawn(async move {
                        let _permit = permit;
                        match tokio::time::timeout(
                            OWF_UDP_PACKET_RESOLVE_TIMEOUT,
                            resolve_udp_target(
                                &udp_ctx.dns_cache,
                                &addr,
                                udp_ctx.prefer_ipv4_upstream,
                                &udp_ctx.outbound_filter,
                            ),
                        )
                        .await
                        {
                            Ok(Ok(resolved)) => {
                                let _ = tx.send((resolved, payload, from_stream)).await;
                            },
                            Ok(Err(err)) => {
                                debug!(%addr, %err, "owf udp packet target rejected or dns failed");
                            },
                            Err(_) => {
                                debug!(%addr, "owf udp packet domain resolve timed out");
                            },
                        }
                    });
                    return None;
                }
            },
        };
        let len = payload.len();
        send_udp_to_resolved_upstream(sockets, dst, &payload)
            .await
            .then_some(len)
    }
}

pub(in crate::server) async fn recv_h3_datagram(
    route: &mut Option<H3DatagramRoute>,
) -> Option<Bytes> {
    match route.as_mut() {
        Some(r) => r.registration.recv().await,
        None => std::future::pending().await,
    }
}

async fn send_stream_udp_frame(
    sink: &mut OwfDownlinkSink,
    target_opt: Option<TargetAddr>,
    payload: Bytes,
    metrics: (&crate::metrics::Metrics, &'static str),
) -> Result<(), ()> {
    if udp_frame_body_len(target_opt.as_ref(), payload.len()) > MAX_FRAME_LEN {
        debug!(
            payload_len = payload.len(),
            "dropping oversized OWF UDP response frame (> MAX_FRAME_LEN)"
        );
        return Ok(());
    }
    let payload_len = payload.len() as u64;
    let pad_len = draw_owf_pad_len();
    let frame = OwfFrame::Udp { target: target_opt, payload };
    let records =
        OwfFrameEncoder::pack_h2_frames(&[frame], H2_DATA_PAYLOAD_MAX, pad_len).map_err(|_| ())?;
    let (m, carrier) = metrics;
    for rec in &records {
        m.record_owf_record_size(carrier, "down", rec.len());
    }
    sink.send_records(records).await?;
    m.add_owf_frame_bytes(carrier, "down", "payload", payload_len);
    m.add_owf_frame_bytes(carrier, "down", "pad", pad_len as u64);
    Ok(())
}

pub(super) enum OwfUdpMode {
    Fresh {
        target: TargetAddr,
        resume_capable: bool,
        dgram_capable: bool,
        home_affinity: Option<SessionId>,
        device_id: Option<OwfDeviceId>,
    },
    Resume {
        session_id: SessionId,
        dgram_capable: bool,
        device_id: Option<OwfDeviceId>,
    },
}

#[allow(clippy::too_many_arguments)]
pub(in crate::server) async fn send_downlink_udp_packet(
    sink: &mut OwfDownlinkSink,
    h3_route: Option<&H3DatagramRoute>,
    default_resolved: SocketAddr,
    from: SocketAddr,
    payload: Bytes,
    udp_ctx: &UdpServerCtx,
    udp_out_counter: &Counter,
    device_entry: Option<&DeviceEntry>,
    dgram_pad_range: (usize, usize),
) -> Result<(), ()> {
    let target_opt = (from != default_resolved).then(|| TargetAddr::from(from));
    send_downlink_udp_target(
        sink,
        h3_route,
        target_opt,
        payload,
        &udp_ctx,
        udp_out_counter,
        device_entry,
        dgram_pad_range,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(in crate::server) async fn send_downlink_udp_target(
    sink: &mut OwfDownlinkSink,
    h3_route: Option<&H3DatagramRoute>,
    target_opt: Option<TargetAddr>,
    payload: Bytes,
    udp_ctx: &UdpServerCtx,
    udp_out_counter: &Counter,
    device_entry: Option<&DeviceEntry>,
    dgram_pad_range: (usize, usize),
) -> Result<(), ()> {
    let payload_len = payload.len() as u64;

    if let Some(route) = h3_route {
        let max_dgram = route.connection.max_datagram_size().unwrap_or(0);
        let sent_via_dgram = if max_dgram > 0
            && let Ok(encoded) = encode_owf_h3_datagram_bytes(
                route.quarter_stream_id,
                target_opt.as_ref(),
                &payload,
                dgram_pad_range,
                max_dgram,
                &mut rand::rng(),
            ) {
            match route.connection.send_datagram(encoded) {
                Ok(()) => {
                    udp_ctx.metrics.record_udp_h3_datagram(
                        "down",
                        XHTTP_H3_CARRIER,
                        OWF_PROTO_LABEL,
                    );
                    true
                },
                Err(err) => {
                    let reason = match err {
                        quinn::SendDatagramError::TooLarge => "too_large",
                        _ => "send_failed",
                    };
                    udp_ctx.metrics.record_udp_h3_datagram_fallback(
                        "down",
                        XHTTP_H3_CARRIER,
                        OWF_PROTO_LABEL,
                        reason,
                    );
                    false
                },
            }
        } else {
            udp_ctx.metrics.record_udp_h3_datagram_fallback(
                "down",
                XHTTP_H3_CARRIER,
                OWF_PROTO_LABEL,
                "too_large",
            );
            false
        };
        if sent_via_dgram {
            udp_out_counter.increment(payload_len);
            if let Some(d) = device_entry {
                d.record_down(payload_len);
            }
            return Ok(());
        }
    }

    let sink_carrier = match sink {
        OwfDownlinkSink::H3 { .. } => "h3",
        OwfDownlinkSink::H2(_) => "h2",
        OwfDownlinkSink::H1 { .. } => "h1",
    };
    send_stream_udp_frame(sink, target_opt, payload, (&udp_ctx.metrics, sink_carrier)).await?;
    udp_out_counter.increment(payload_len);
    if let Some(d) = device_entry {
        d.record_down(payload_len);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(in crate::server) async fn park_owf_udp_with_reservation(
    reservation: ParkReservation<'_>,
    is_shutdown: bool,
    sink: OwfDownlinkSink,
    sockets: UdpSocketPair,
    rx_upstream: mpsc::Receiver<(SocketAddr, Bytes)>,
    nat_slot_guard: NatSessionSlotGuard,
    default_resolved: SocketAddr,
    initial_packets: VecDeque<(SocketAddr, Bytes)>,
    metrics: Arc<crate::metrics::Metrics>,
    device_entry: Option<Arc<DeviceEntry>>,
) {
    let mut sink = Some(sink);
    if is_shutdown && let Some(s) = sink.take() {
        s.finish().await;
    }
    let parked = if initial_packets.is_empty() {
        ParkedOwfUdp::spawn_parked(sockets, rx_upstream, nat_slot_guard, default_resolved, metrics)
    } else {
        ParkedOwfUdp::spawn_parked_with_initial(
            sockets,
            rx_upstream,
            nat_slot_guard,
            default_resolved,
            metrics,
            initial_packets,
        )
    }
    .with_device_entry(device_entry);
    reservation.commit(Parked::OwfUdp(parked));
    if let Some(s) = sink {
        s.finish().await;
    }
}

#[allow(clippy::too_many_arguments)]
pub(in crate::server) async fn park_owf_udp(
    services: &Services,
    id: SessionId,
    is_shutdown: bool,
    sink: OwfDownlinkSink,
    sockets: UdpSocketPair,
    rx_upstream: mpsc::Receiver<(SocketAddr, Bytes)>,
    nat_slot_guard: NatSessionSlotGuard,
    default_resolved: SocketAddr,
    initial_packets: VecDeque<(SocketAddr, Bytes)>,
    device_entry: Option<Arc<DeviceEntry>>,
) {
    let reservation = services.orphan_registry.reserve_park(id);
    park_owf_udp_with_reservation(
        reservation,
        is_shutdown,
        sink,
        sockets,
        rx_upstream,
        nat_slot_guard,
        default_resolved,
        initial_packets,
        Arc::clone(&services.metrics),
        device_entry,
    )
    .await;
}

enum UdpRelayExit {
    CleanFinOrIdle,
    ClientReset,
    ProtocolError {
        stage: &'static str,
        reason: &'static str,
    },
    CarrierBroken,
    ServerShutdown,
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_owf_udp_session(
    mut uplink: OwfUplinkSource,
    sink: OwfDownlinkSink,
    services: Arc<Services>,
    user: OwfUser,
    peer_addr: SocketAddr,
    protocol: Protocol,
    mode: OwfUdpMode,
    datagram_route: Option<H3DatagramRoute>,
    mut decoder: OwfStreamDecoder,
    mut uplink_buf: BytesMut,
    mut initial_udps: Vec<(Option<TargetAddr>, Bytes)>,
    mut client_fin: bool,
    mut pre_open_budget: super::relay_tcp::PreOpenBudget,
) -> DisconnectReason {
    let device_id = match &mode {
        OwfUdpMode::Fresh { device_id, .. } | OwfUdpMode::Resume { device_id, .. } => *device_id,
    };
    let dgram_capable = match &mode {
        OwfUdpMode::Fresh { dgram_capable, .. } | OwfUdpMode::Resume { dgram_capable, .. } => {
            *dgram_capable
        },
    };
    if dgram_capable && protocol != Protocol::XhttpH3 {
        if let OwfUdpMode::Resume { session_id, .. } = mode {
            services.orphan_registry.remove_if_owned(session_id, &user.id);
        }
        drop(datagram_route);
        send_reset_and_finish(sink, OwfResetCode::ProtocolError).await;
        return DisconnectReason::Error;
    }

    let route_id = match &mode {
        OwfUdpMode::Fresh { home_affinity, .. } => *home_affinity,
        OwfUdpMode::Resume { session_id, .. } => Some(*session_id),
    };
    if let Some(id_to_route) = route_id
        && let Some(cluster) = services.cluster().cloned()
        && let RouteDecision::Relay(shard) =
            decide(services.orphan_registry.cluster_identity(), Some(id_to_route))
    {
        let is_home_affinity = matches!(&mode, OwfUdpMode::Fresh { .. });
        let resume_capable = match &mode {
            OwfUdpMode::Fresh { resume_capable, .. } => *resume_capable,
            OwfUdpMode::Resume { .. } => true,
        };
        let advert = EdgeResumeAdvert {
            session_id: id_to_route,
            resume_capable,
            ack_prefix: false,
            symmetric_replay: false,
            down_acked: 0,
            home_affinity: is_home_affinity,
        };
        let mut shutdown = services.shutdown_signal();
        let relay_res = super::relay_tcp::await_with_pre_open_uplink(
            open_edge_relay(
                &cluster,
                shard,
                &advert,
                MeshFraming::Udp,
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
            |frame| match frame {
                OwfFrame::Udp { target, payload } => {
                    initial_udps.push((target, payload));
                    true
                },
                _ => false,
            },
        )
        .await;
        match relay_res {
            Ok(Some((pooled, _))) => {
                let edge_mode = match mode {
                    OwfUdpMode::Fresh {
                        target, resume_capable, dgram_capable, ..
                    } => {
                        let issued_session = if resume_capable {
                            services.orphan_registry.mint_session_id_for_shard(shard)
                        } else {
                            None
                        };
                        OwfUdpEdgeMode::Fresh { target, issued_session, dgram_capable }
                    },
                    OwfUdpMode::Resume { dgram_capable, .. } => {
                        let next_session_id =
                            services.orphan_registry.mint_session_id_for_shard(shard);
                        OwfUdpEdgeMode::Resume { next_session_id, dgram_capable }
                    },
                };
                return relay_owf_udp_via_mesh(
                    pooled,
                    &cluster,
                    OwfUdpEdgeArgs {
                        uplink,
                        sink,
                        services,
                        user,
                        protocol,
                        mode: edge_mode,
                        device_id,
                        datagram_route,
                        decoder,
                        uplink_buf,
                        initial_udps,
                        client_fin,
                        pre_open_budget,
                    },
                )
                .await;
            },
            Ok(None) if !is_home_affinity => {
                send_open_error_and_finish(sink, OwfOpenStatus::ResumeMiss).await;
                return DisconnectReason::Normal;
            },
            Ok(None) => {
                debug!(
                    shard = shard.get(),
                    "home_affinity OWF UDP relay unavailable; falling back locally"
                );
            },
            Err(err) => {
                if matches!(
                    err,
                    super::relay_tcp::PreOpenAwaitError::ClientReset
                        | super::relay_tcp::PreOpenAwaitError::ProtocolError
                        | super::relay_tcp::PreOpenAwaitError::ResourceLimit
                ) && let OwfUdpMode::Resume { session_id, .. } = mode
                {
                    services.orphan_registry.remove_if_owned(session_id, &user.id);
                }
                return super::relay_tcp::finish_pre_open_await_error(sink, err).await;
            },
        }
    }

    let (mut uplink, mut sink, mut decoder, mut uplink_buf, mut initial_udps, mut client_fin) =
        (uplink, sink, decoder, uplink_buf, initial_udps, client_fin);
    let udp_ctx = services.udp_server_ctx();
    let tcp_ctx = services.tcp_server_ctx();

    let (
        mut sockets,
        mut rx_upstream,
        nat_slot_guard,
        default_resolved,
        mut h3_route,
        active_session_id,
        mut queued_packets,
        parked_device_entry,
    ) = match mode {
        OwfUdpMode::Fresh {
            target: default_target,
            resume_capable,
            dgram_capable,
            ..
        } => {
            let Some(nat_slot) =
                udp_ctx.nat_table.try_reserve_session_slot(&user.id, &udp_ctx.metrics)
            else {
                debug!(
                    user = user.log_label_for_peer(peer_addr.ip()),
                    "owf udp session rejected: NAT slot limit reached"
                );
                send_reset_and_finish(sink, OwfResetCode::ResourceLimit).await;
                return DisconnectReason::Error;
            };

            let mut shutdown = services.shutdown_signal();
            let resolve_res = match super::relay_tcp::await_with_pre_open_uplink(
                tokio::time::timeout(
                    OWF_CONNECT_BUDGET,
                    resolve_udp_target(
                        &udp_ctx.dns_cache,
                        &default_target,
                        udp_ctx.prefer_ipv4_upstream,
                        &udp_ctx.outbound_filter,
                    ),
                ),
                &mut shutdown,
                &mut uplink,
                &sink,
                &mut decoder,
                &mut uplink_buf,
                &mut client_fin,
                &mut pre_open_budget,
                |frame| super::relay_tcp::push_pre_open_udp_frame(&mut initial_udps, frame),
            )
            .await
            {
                Ok(res) => res,
                Err(err) => {
                    return super::relay_tcp::finish_pre_open_await_error(sink, err).await;
                },
            };
            let default_resolved = match resolve_res {
                Ok(Ok(addr)) => addr,
                Ok(Err(err)) => {
                    let status = map_connect_error(&err);
                    debug!(
                        user = user.log_label_for_peer(peer_addr.ip()),
                        %default_target,
                        ?status,
                        ?err,
                        "owf udp default target resolve failed"
                    );
                    send_open_error_and_finish(sink, status).await;
                    return DisconnectReason::Normal;
                },
                Err(_) => {
                    debug!(
                        user = user.log_label_for_peer(peer_addr.ip()),
                        %default_target,
                        "owf udp default target resolve timed out"
                    );
                    send_open_error_and_finish(sink, OwfOpenStatus::ConnectTimeout).await;
                    return DisconnectReason::Normal;
                },
            };

            let (tx_upstream, rx_upstream) =
                mpsc::channel::<(SocketAddr, Bytes)>(udp_ctx.ws_data_channel_capacity);
            let mut sockets = UdpSocketPair {
                v4: None,
                v6: None,
                tx_upstream,
                fwmark: user.fwmark,
                outbound_ipv6: tcp_ctx.outbound_ipv6.clone(),
            };
            if let Err(err) = sockets.get_or_bind(default_resolved) {
                debug!(
                    user = user.log_label_for_peer(peer_addr.ip()),
                    %default_resolved,
                    %err,
                    "owf udp primary socket bind failed"
                );
                send_open_error_and_finish(sink, OwfOpenStatus::TargetDeniedOrUnreachable).await;
                return DisconnectReason::Normal;
            }

            let h3_route = if dgram_capable { datagram_route } else { None };
            let dgram_ok = h3_route.is_some();
            if dgram_capable {
                udp_ctx.metrics.record_udp_h3_datagram_session(
                    XHTTP_H3_CARRIER,
                    if dgram_ok { "negotiated" } else { "declined" },
                );
            }

            let active_session_id = if resume_capable && services.orphan_registry.enabled() {
                services.orphan_registry.mint_session_id()
            } else {
                None
            };

            let open_ok = OwfFrame::OpenOk(OwfOpenOk {
                status: OwfOpenStatus::Ok,
                issued_session: active_session_id,
                resume_hit: None,
                dgram_ok,
            });
            let Ok(init_records) = OwfFrameEncoder::pack_h2_frames(
                &[open_ok],
                H2_DATA_PAYLOAD_MAX,
                draw_owf_pad_len(),
            ) else {
                sink.finish().await;
                return DisconnectReason::Error;
            };
            if sink.send_records(init_records).await.is_err() {
                sink.finish().await;
                return DisconnectReason::ClientDisconnect;
            }

            (
                sockets,
                rx_upstream,
                nat_slot,
                default_resolved,
                h3_route,
                active_session_id,
                VecDeque::new(),
                None,
            )
        },
        OwfUdpMode::Resume { session_id, dgram_capable, device_id: _ } => {
            let outcome = services
                .orphan_registry
                .take_for_resume_matching(session_id, &user.id, ParkQuery::Exact(ParkShape::OwfUdp))
                .await;
            let parked = match outcome {
                ResumeOutcome::Hit(Parked::OwfUdp(p)) => p,
                ResumeOutcome::Hit(_) | ResumeOutcome::Miss(_) => {
                    send_open_error_and_finish(sink, OwfOpenStatus::ResumeMiss).await;
                    return DisconnectReason::Normal;
                },
            };

            let ActiveOwfUdpState {
                queued_packets,
                rx_upstream,
                sockets,
                nat_slot_guard,
                default_resolved,
                device_entry: parked_device_entry,
            } = parked.into_active().await;

            let h3_route = if dgram_capable { datagram_route } else { None };
            let dgram_ok = h3_route.is_some();
            if dgram_capable {
                udp_ctx.metrics.record_udp_h3_datagram_session(
                    XHTTP_H3_CARRIER,
                    if dgram_ok { "negotiated" } else { "declined" },
                );
            }

            let active_session_id = services.orphan_registry.mint_session_id();
            let open_ok = OwfFrame::OpenOk(OwfOpenOk {
                status: OwfOpenStatus::Ok,
                issued_session: active_session_id,
                resume_hit: Some(OwfResumeHit::Udp),
                dgram_ok,
            });
            let init_records = OwfFrameEncoder::pack_h2_frames(
                &[open_ok],
                H2_DATA_PAYLOAD_MAX,
                draw_owf_pad_len(),
            )
            .ok();
            // 0 ms hold: send OPEN_OK(RESUME_HIT) immediately.
            let sent = match init_records {
                Some(records) => sink.send_records(records).await.is_ok(),
                None => false,
            };
            if !sent {
                // Client never received OPEN_OK / active_session_id: re-park under the
                // original session_id so a retry on another carrier still hits.
                park_owf_udp(
                    &services,
                    session_id,
                    false,
                    sink,
                    sockets,
                    rx_upstream,
                    nat_slot_guard,
                    default_resolved,
                    queued_packets,
                    parked_device_entry,
                )
                .await;
                return DisconnectReason::ClientDisconnect;
            }

            (
                sockets,
                rx_upstream,
                nat_slot_guard,
                default_resolved,
                h3_route,
                active_session_id,
                queued_packets,
                parked_device_entry,
            )
        },
    };

    let dgram_ok = h3_route.is_some();
    let started_at = Instant::now();
    udp_ctx.metrics.record_client_session(
        Arc::clone(&user.id),
        protocol,
        Transport::Udp,
        AppProtocol::Owf,
    );
    let user_counters = udp_ctx.metrics.user_counters(&user.id);
    let device_entry = match device_id {
        Some(id) => udp_ctx.metrics.record_device_if_active(&user.id, id, protocol, || {
            services.is_active_owf_user(&user.id)
        }),
        None => parked_device_entry,
    };
    let udp_in_counter = user_counters.udp_in(AppProtocol::Owf, protocol);
    let udp_out_counter = user_counters.udp_out(AppProtocol::Owf, protocol);
    let dgram_pad_range = owf_dgram_pad_range();

    let mut live_guard = active_session_id.map(|id| {
        services
            .orphan_registry
            .register_live_owf(id, Arc::clone(&user.id), ParkShape::OwfUdp)
    });

    while let Some((from, payload)) = queued_packets.pop_front() {
        if send_downlink_udp_packet(
            &mut sink,
            h3_route.as_ref(),
            default_resolved,
            from,
            payload.clone(),
            &&udp_ctx,
            udp_out_counter,
            device_entry.as_deref(),
            dgram_pad_range,
        )
        .await
        .is_err()
        {
            queued_packets.push_front((from, payload));
            udp_ctx.metrics.record_udp_request(
                Arc::clone(&user.id),
                protocol,
                AppProtocol::Owf,
                "ok",
                started_at.elapsed().as_secs_f64(),
            );
            if let Some(guard) = live_guard.take() {
                let res = guard.retire_for_park();
                park_owf_udp_with_reservation(
                    res,
                    false,
                    sink,
                    sockets,
                    rx_upstream,
                    nat_slot_guard,
                    default_resolved,
                    queued_packets,
                    Arc::clone(&udp_ctx.metrics),
                    device_entry,
                )
                .await;
                return DisconnectReason::ClientDisconnect;
            }
            sink.finish().await;
            return DisconnectReason::ClientDisconnect;
        }
    }

    let mut resolve_queue = UdpResolveQueue::new();
    for (target, payload) in initial_udps {
        if let Some(len) = resolve_queue
            .dispatch(&mut sockets, &udp_ctx, default_resolved, target, payload, true)
            .await
        {
            udp_in_counter.increment(len as u64);
            if let Some(d) = device_entry.as_deref() {
                d.record_up(len as u64);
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
    }

    if client_fin {
        if !uplink_buf.is_empty() {
            drop(live_guard);
            send_reset_and_finish(sink, OwfResetCode::ProtocolError).await;
            return DisconnectReason::Error;
        }
        resolve_queue.close_sender();
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            while let Some((dst, payload, from_stream)) = resolve_queue.recv().await {
                let len = payload.len();
                if send_udp_to_resolved_upstream(&mut sockets, dst, &payload).await {
                    udp_in_counter.increment(len as u64);
                    if let Some(d) = device_entry.as_deref() {
                        d.record_up(len as u64);
                    }
                    if dgram_ok && from_stream {
                        udp_ctx.metrics.record_udp_h3_datagram_fallback(
                            "up",
                            XHTTP_H3_CARRIER,
                            OWF_PROTO_LABEL,
                            "stream",
                        );
                    }
                }
            }
        })
        .await;
        drop(live_guard);
        udp_ctx.metrics.record_udp_request(
            Arc::clone(&user.id),
            protocol,
            AppProtocol::Owf,
            "ok",
            started_at.elapsed().as_secs_f64(),
        );
        send_fin_and_finish(sink).await;
        return DisconnectReason::Normal;
    }

    let idle_timeout = udp_ctx.nat_table.idle_timeout();
    let mut last_activity = Instant::now();
    let mut shutdown = services.shutdown_signal();
    let mut pending_packet: Option<(SocketAddr, Bytes)> = None;

    let exit = loop {
        let idle_deadline = last_activity + idle_timeout;
        tokio::select! {
            Some((dst, payload, from_stream)) = resolve_queue.recv() => {
                last_activity = Instant::now();
                let len = payload.len();
                if send_udp_to_resolved_upstream(&mut sockets, dst, &payload).await {
                    udp_in_counter.increment(len as u64);
                    if let Some(d) = device_entry.as_deref() {
                        d.record_up(len as u64);
                    }
                    if !from_stream {
                        udp_ctx.metrics.record_udp_h3_datagram(
                            "up",
                            XHTTP_H3_CARRIER,
                            OWF_PROTO_LABEL,
                        );
                    } else if dgram_ok {
                        udp_ctx.metrics.record_udp_h3_datagram_fallback(
                            "up",
                            XHTTP_H3_CARRIER,
                            OWF_PROTO_LABEL,
                            "stream",
                        );
                    }
                }
            }
            pkt_opt = rx_upstream.recv() => {
                let Some((from, payload)) = pkt_opt else {
                    break UdpRelayExit::CleanFinOrIdle;
                };
                last_activity = Instant::now();
                if send_downlink_udp_packet(
                    &mut sink,
                    h3_route.as_ref(),
                    default_resolved,
                    from,
                    payload.clone(),
                    &udp_ctx,
                    udp_out_counter,
                    device_entry.as_deref(),
                    dgram_pad_range,
                )
                .await
                .is_err()
                {
                    pending_packet = Some((from, payload));
                    break UdpRelayExit::CarrierBroken;
                }
            }
            dgram_opt = recv_h3_datagram(&mut h3_route), if h3_route.is_some() => {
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
                        last_activity = Instant::now();
                        if let Some(len) = resolve_queue
                            .dispatch(
                                &mut sockets,
                                &udp_ctx,
                                default_resolved,
                                decoded.target,
                                decoded.payload,
                                false,
                            )
                            .await
                        {
                            udp_in_counter.increment(len as u64);
                            if let Some(d) = device_entry.as_deref() {
                                d.record_up(len as u64);
                            }
                            udp_ctx.metrics.record_udp_h3_datagram(
                                "up",
                                XHTTP_H3_CARRIER,
                                OWF_PROTO_LABEL,
                            );
                        }
                    },
                    Err(_) => {
                        udp_ctx.metrics.record_udp_h3_datagram_dropped("malformed");
                    },
                }
            }
            chunk_opt = uplink.next_chunk() => {
                match chunk_opt {
                    Some(Ok(bytes)) => {
                        let carrier = super::relay_tcp::owf_carrier_label(protocol);
                        udp_ctx.metrics.record_owf_record_size(carrier, "up", bytes.len());
                        uplink_buf.extend_from_slice(&bytes);
                        let mut loop_exit = None;
                        loop {
                            match decoder.decode(&mut uplink_buf) {
                                Ok(Some(OwfFrame::Pad(pad_len))) => {
                                    udp_ctx.metrics.add_owf_frame_bytes(
                                        super::relay_tcp::owf_carrier_label(protocol),
                                        "up",
                                        "pad",
                                        pad_len as u64,
                                    );
                                    continue;
                                },
                                Ok(Some(OwfFrame::Udp { target, payload })) => {
                                    last_activity = Instant::now();
                                    if let Some(len) = resolve_queue
                                        .dispatch(
                                            &mut sockets,
                                            &udp_ctx,
                                            default_resolved,
                                            target,
                                            payload,
                                            true,
                                        )
                                        .await
                                    {
                                        udp_in_counter.increment(len as u64);
                                        udp_ctx.metrics.add_owf_frame_bytes(
                                            carrier,
                                            "up",
                                            "payload",
                                            len as u64,
                                        );
                                        if let Some(d) = device_entry.as_deref() {
                                            d.record_up(len as u64);
                                        }
                                        if h3_route.is_some() {
                                            udp_ctx.metrics.record_udp_h3_datagram_fallback(
                                                "up",
                                                XHTTP_H3_CARRIER,
                                                OWF_PROTO_LABEL,
                                                "stream",
                                            );
                                        }
                                    }
                                },
                                Ok(Some(OwfFrame::Fin)) => {
                                    // Ensure trailing invalid frames in the same buffer fail before closing.
                                    while !uplink_buf.is_empty() {
                                        match decoder.decode(&mut uplink_buf) {
                                            Ok(Some(OwfFrame::Pad(pad_len))) => {
                                    udp_ctx.metrics.add_owf_frame_bytes(
                                        super::relay_tcp::owf_carrier_label(protocol),
                                        "up",
                                        "pad",
                                        pad_len as u64,
                                    );
                                    continue;
                                },
                                            Ok(None) => {
                                                if !uplink_buf.is_empty() {
                                                    loop_exit = Some(UdpRelayExit::ProtocolError {
                                                        stage: "udp_after_fin",
                                                        reason: "incomplete frame after FIN",
                                                    });
                                                }
                                                break;
                                            },
                                            Ok(Some(OwfFrame::Reset(_))) => {
                                                loop_exit = Some(UdpRelayExit::ClientReset);
                                                break;
                                            },
                                            unexpected => {
                                                loop_exit = Some(UdpRelayExit::ProtocolError {
                                                    stage: "udp_after_fin",
                                                    reason: match unexpected {
                                                        Err(error) => owf_decode_error_reason(error),
                                                        _ => "unexpected frame after FIN",
                                                    },
                                                });
                                                break;
                                            },
                                        }
                                    }
                                    if loop_exit.is_none() {
                                        loop_exit = Some(UdpRelayExit::CleanFinOrIdle);
                                    }
                                    break;
                                },
                                Ok(Some(OwfFrame::Reset(_))) => {
                                    loop_exit = Some(UdpRelayExit::ClientReset);
                                    break;
                                },
                                Ok(None) => break,
                                unexpected => {
                                    loop_exit = Some(UdpRelayExit::ProtocolError {
                                        stage: "udp_stream",
                                        reason: match unexpected {
                                            Err(error) => owf_decode_error_reason(error),
                                            _ => "unexpected frame on UDP stream",
                                        },
                                    });
                                    break;
                                },
                            }
                        }
                        maybe_shrink_buf(&mut uplink_buf);
                        if let Some(ex) = loop_exit {
                            break ex;
                        }
                    },
                    Some(Err(())) | None => {
                        break UdpRelayExit::CarrierBroken;
                    },
                }
            }
            _ = tokio::time::sleep_until(idle_deadline) => {
                break UdpRelayExit::CleanFinOrIdle;
            }
            _ = shutdown.cancelled() => {
                break UdpRelayExit::ServerShutdown;
            }
            _ = sink.wait_closed() => {
                break UdpRelayExit::CarrierBroken;
            }
            _ = wait_udp_preempt(&mut live_guard) => {
                break UdpRelayExit::CarrierBroken;
            }
        }
    };

    let carrier = super::relay_tcp::owf_carrier_label(protocol);
    let owf_close_cause = match exit {
        UdpRelayExit::CleanFinOrIdle | UdpRelayExit::ServerShutdown => "clean",
        UdpRelayExit::ClientReset => "client_reset",
        UdpRelayExit::CarrierBroken => "carrier_broken",
        UdpRelayExit::ProtocolError { .. } => "protocol_error",
    };
    udp_ctx
        .metrics
        .record_owf_session_close(carrier, owf_close_cause, &user.id, "udp");
    if matches!(exit, UdpRelayExit::ClientReset) {
        debug!(
            user = %user.id,
            carrier,
            duration_ms = started_at.elapsed().as_millis() as u64,
            "OWF server UDP session reset by client"
        );
    }
    if matches!(exit, UdpRelayExit::CarrierBroken | UdpRelayExit::ProtocolError { .. }) {
        let dur = started_at.elapsed();
        udp_ctx.metrics.record_owf_broken_session(carrier, 0, 0, dur, "udp");
        if let UdpRelayExit::ProtocolError { stage, reason } = exit {
            warn!(
                user = %user.id,
                carrier,
                cause = owf_close_cause,
                stage,
                reason,
                duration_ms = dur.as_millis() as u64,
                "OWF session protocol error"
            );
        } else {
            debug!(
                user = %user.id,
                carrier,
                cause = owf_close_cause,
                duration_ms = dur.as_millis() as u64,
                "OWF server UDP session ended abnormally"
            );
        }
    }

    let result = match exit {
        UdpRelayExit::ProtocolError { .. } => "error",
        UdpRelayExit::CleanFinOrIdle
        | UdpRelayExit::ClientReset
        | UdpRelayExit::CarrierBroken
        | UdpRelayExit::ServerShutdown => "ok",
    };
    udp_ctx.metrics.record_udp_request(
        Arc::clone(&user.id),
        protocol,
        AppProtocol::Owf,
        result,
        started_at.elapsed().as_secs_f64(),
    );

    match exit {
        UdpRelayExit::CleanFinOrIdle => {
            resolve_queue.close_sender();
            let _ = tokio::time::timeout(Duration::from_secs(2), async {
                while let Some((dst, payload, from_stream)) = resolve_queue.recv().await {
                    let len = payload.len();
                    if send_udp_to_resolved_upstream(&mut sockets, dst, &payload).await {
                        udp_in_counter.increment(len as u64);
                        if let Some(d) = device_entry.as_deref() {
                            d.record_up(len as u64);
                        }
                        if !from_stream {
                            udp_ctx.metrics.record_udp_h3_datagram(
                                "up",
                                XHTTP_H3_CARRIER,
                                OWF_PROTO_LABEL,
                            );
                        } else if dgram_ok {
                            udp_ctx.metrics.record_udp_h3_datagram_fallback(
                                "up",
                                XHTTP_H3_CARRIER,
                                OWF_PROTO_LABEL,
                                "stream",
                            );
                        }
                    }
                }
            })
            .await;
            drop(live_guard);
            send_fin_and_finish(sink).await;
            DisconnectReason::Normal
        },
        UdpRelayExit::ClientReset => {
            drop(live_guard);
            if let Some(id) = active_session_id {
                services.orphan_registry.remove_if_owned(id, &user.id);
            }
            sink.finish().await;
            DisconnectReason::Normal
        },
        UdpRelayExit::ProtocolError { .. } => {
            drop(live_guard);
            let _ = send_reset_bytes(&mut sink, OwfResetCode::ProtocolError).await;
            if let Some(id) = active_session_id {
                services.orphan_registry.remove_if_owned(id, &user.id);
            }
            sink.finish().await;
            DisconnectReason::Error
        },
        UdpRelayExit::CarrierBroken | UdpRelayExit::ServerShutdown => {
            let is_shutdown = matches!(exit, UdpRelayExit::ServerShutdown);
            if let Some(guard) = live_guard.take() {
                let res = guard.retire_for_park();
                park_owf_udp_with_reservation(
                    res,
                    is_shutdown,
                    sink,
                    sockets,
                    rx_upstream,
                    nat_slot_guard,
                    default_resolved,
                    pending_packet.into_iter().collect(),
                    Arc::clone(&udp_ctx.metrics),
                    device_entry,
                )
                .await;
            } else {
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

async fn wait_udp_preempt(guard: &mut Option<LiveOwfGuard<'_>>) {
    match guard.as_mut() {
        Some(g) => g.preempted().await,
        None => std::future::pending().await,
    }
}
