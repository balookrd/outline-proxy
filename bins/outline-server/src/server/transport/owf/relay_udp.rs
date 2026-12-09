//! OWF multi-target UDP relay over HTTP/3 `DATAGRAM` (RFC 9297) and stream `0x06 UDP` frames.

use std::{net::SocketAddr, sync::Arc};

use bytes::{Bytes, BytesMut};
use outline_net::task::AbortOnDrop;
use outline_wire::TargetAddr;
use outline_wire::owf::{
    H2_DATA_PAYLOAD_MAX, MAX_FRAME_LEN, OwfFrame, OwfFrameEncoder, OwfOpenOk, OwfOpenStatus,
    OwfResetCode, OwfStreamDecoder, decode_owf_h3_datagram_body, encode_owf_h3_datagram,
    udp_frame_body_len,
};
use tokio::{net::UdpSocket, sync::mpsc, time::Instant};
use tracing::debug;

use super::super::carrier_padding::owf_padding_range;
use super::super::h3_datagram::{H3DatagramRoute, XHTTP_H3_CARRIER};
use super::relay_tcp::{
    OwfDownlinkSink, OwfUplinkSource, draw_owf_pad_len, map_connect_error, send_fin_and_finish,
    send_open_error_and_finish, send_reset_and_finish,
};
use super::{OWF_CONNECT_BUDGET, OwfUser};
use crate::{
    fwmark::apply_fwmark_if_needed,
    metrics::{AppProtocol, Protocol},
    outbound::OutboundIpv6,
    server::{
        connect::resolve_udp_target, nat::bind_nat_udp_socket, scratch::UdpRecvBuf, state::Services,
    },
};

const OWF_PROTO_LABEL: &str = "owf";

fn owf_dgram_pad_range() -> (usize, usize) {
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

    fn get_or_bind(&mut self, target: SocketAddr) -> anyhow::Result<&Arc<UdpSocket>> {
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

async fn send_udp_to_upstream(
    sockets: &mut UdpSocketPair,
    services: &Services,
    default_resolved: SocketAddr,
    target: Option<TargetAddr>,
    payload: &[u8],
) -> bool {
    let udp_ctx = &services.udp_server;
    let dst = match target {
        None => default_resolved,
        Some(ref addr) => match resolve_udp_target(
            &udp_ctx.dns_cache,
            addr,
            udp_ctx.prefer_ipv4_upstream,
            &udp_ctx.outbound_filter,
        )
        .await
        {
            Ok(resolved) => resolved,
            Err(err) => {
                debug!(%addr, %err, "owf udp packet target rejected or dns failed");
                return false;
            },
        },
    };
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

async fn recv_h3_datagram(route: &mut Option<H3DatagramRoute>) -> Option<Bytes> {
    match route.as_mut() {
        Some(r) => r.registration.recv().await,
        None => std::future::pending().await,
    }
}

async fn send_stream_udp_frame(
    sink: &mut OwfDownlinkSink,
    target_opt: Option<TargetAddr>,
    payload: Bytes,
) -> Result<(), ()> {
    if udp_frame_body_len(target_opt.as_ref(), payload.len()) > MAX_FRAME_LEN {
        debug!(
            payload_len = payload.len(),
            "dropping oversized OWF UDP response frame (> MAX_FRAME_LEN)"
        );
        return Ok(());
    }
    let frame = OwfFrame::Udp { target: target_opt, payload };
    let records =
        OwfFrameEncoder::pack_h2_frames(&[frame], H2_DATA_PAYLOAD_MAX, draw_owf_pad_len());
    sink.send_records(records).await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_owf_udp_session(
    mut uplink: OwfUplinkSource,
    mut sink: OwfDownlinkSink,
    services: Arc<Services>,
    user: OwfUser,
    peer_addr: SocketAddr,
    protocol: Protocol,
    default_target: TargetAddr,
    dgram_capable: bool,
    datagram_route: Option<H3DatagramRoute>,
    mut decoder: OwfStreamDecoder,
    mut uplink_buf: BytesMut,
    initial_udps: Vec<(Option<TargetAddr>, Bytes)>,
    client_fin: bool,
) {
    let udp_ctx = &services.udp_server;
    let tcp_ctx = &services.tcp_server;

    let Some(_nat_slot) = udp_ctx.nat_table.try_reserve_session_slot(&user.id, &udp_ctx.metrics)
    else {
        debug!(
            user = user.log_label_for_peer(peer_addr.ip()),
            "owf udp session rejected: NAT slot limit reached"
        );
        send_reset_and_finish(sink, OwfResetCode::ResourceLimit).await;
        return;
    };

    let default_resolved = match tokio::time::timeout(
        OWF_CONNECT_BUDGET,
        resolve_udp_target(
            &udp_ctx.dns_cache,
            &default_target,
            udp_ctx.prefer_ipv4_upstream,
            &udp_ctx.outbound_filter,
        ),
    )
    .await
    {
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
            return;
        },
        Err(_) => {
            debug!(
                user = user.log_label_for_peer(peer_addr.ip()),
                %default_target,
                "owf udp default target resolve timed out"
            );
            send_open_error_and_finish(sink, OwfOpenStatus::ConnectTimeout).await;
            return;
        },
    };

    let (tx_upstream, mut rx_upstream) =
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
        return;
    }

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
        issued_session: None,
        resume_hit: None,
        dgram_ok,
    });
    let init_records =
        OwfFrameEncoder::pack_h2_frames(&[open_ok], H2_DATA_PAYLOAD_MAX, draw_owf_pad_len());
    if sink.send_records(init_records).await.is_err() {
        sink.finish().await;
        return;
    }

    let user_counters = udp_ctx.metrics.user_counters(&user.id);
    let udp_in_counter = user_counters.udp_in(AppProtocol::Owf, protocol);
    let udp_out_counter = user_counters.udp_out(AppProtocol::Owf, protocol);

    for (target, payload) in initial_udps {
        let len = payload.len();
        if send_udp_to_upstream(&mut sockets, &services, default_resolved, target, &payload).await {
            udp_in_counter.increment(len as u64);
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
        send_fin_and_finish(sink).await;
        return;
    }

    let idle_timeout = udp_ctx.nat_table.idle_timeout();
    let mut last_activity = Instant::now();
    let mut dgram_encode_buf = Vec::with_capacity(1500);
    let dgram_pad_range = owf_dgram_pad_range();

    loop {
        let idle_deadline = last_activity + idle_timeout;
        tokio::select! {
            pkt_opt = rx_upstream.recv() => {
                let Some((from, payload)) = pkt_opt else {
                    send_fin_and_finish(sink).await;
                    return;
                };
                last_activity = Instant::now();
                udp_out_counter.increment(payload.len() as u64);
                let target_opt = (from != default_resolved).then(|| TargetAddr::from(from));

                if let Some(route) = h3_route.as_ref() {
                    let max_dgram = route.connection.max_datagram_size().unwrap_or(0);
                    dgram_encode_buf.clear();
                    let sent_via_dgram = if max_dgram > 0
                        && encode_owf_h3_datagram(
                            route.quarter_stream_id,
                            target_opt.as_ref(),
                            &payload,
                            dgram_pad_range,
                            max_dgram,
                            &mut dgram_encode_buf,
                        )
                        .is_ok()
                    {
                        match route.connection.send_datagram(Bytes::copy_from_slice(&dgram_encode_buf)) {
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
                        continue;
                    }
                }

                if send_stream_udp_frame(&mut sink, target_opt, payload).await.is_err() {
                    sink.finish().await;
                    return;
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
                match decode_owf_h3_datagram_body(route_qsid, &raw) {
                    Ok(decoded) => {
                        last_activity = Instant::now();
                        let len = decoded.payload.len();
                        if send_udp_to_upstream(
                            &mut sockets,
                            &services,
                            default_resolved,
                            decoded.target,
                            &decoded.payload,
                        )
                        .await
                        {
                            udp_in_counter.increment(len as u64);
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
                        uplink_buf.extend_from_slice(&bytes);
                        loop {
                            match decoder.decode(&mut uplink_buf) {
                                Ok(Some(OwfFrame::Pad(_))) => continue,
                                Ok(Some(OwfFrame::Udp { target, payload })) => {
                                    last_activity = Instant::now();
                                    let len = payload.len();
                                    if send_udp_to_upstream(
                                        &mut sockets,
                                        &services,
                                        default_resolved,
                                        target,
                                        &payload,
                                    )
                                    .await
                                    {
                                        udp_in_counter.increment(len as u64);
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
                                            Ok(Some(OwfFrame::Pad(_))) => continue,
                                            Ok(None) => break,
                                            Ok(Some(OwfFrame::Reset(_))) => {
                                                sink.finish().await;
                                                return;
                                            },
                                            Ok(Some(_)) | Err(_) => {
                                                send_reset_and_finish(sink, OwfResetCode::ProtocolError).await;
                                                return;
                                            },
                                        }
                                    }
                                    send_fin_and_finish(sink).await;
                                    return;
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
                        return;
                    },
                }
            }
            _ = tokio::time::sleep_until(idle_deadline) => {
                send_fin_and_finish(sink).await;
                return;
            }
        }
    }
}
