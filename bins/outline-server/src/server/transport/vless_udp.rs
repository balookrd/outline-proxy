use std::{net::SocketAddr, sync::Arc};

use anyhow::{Context, Result, anyhow};
use bytes::{BufMut, Bytes, BytesMut};
use tokio::{
    net::UdpSocket,
    sync::{Notify, mpsc},
};
use tracing::{debug, warn};

use outline_wire::padding::{PaddingDecoder, PaddingScheme};

use crate::{
    fwmark::apply_fwmark_if_needed,
    metrics::{AppProtocol, Metrics, PerUserCounters, Protocol, Transport},
    outbound::OutboundIpv6,
    protocol::vless::{self, VlessUser},
};

use crate::server::cluster::mesh::{MeshShape, read_datagram};

use super::carrier_padding;
use super::h3_datagram::{DatagramDownlink, DownlinkSend, VLESS_PROTO_LABEL};
use super::upstream_source::{MeshDatagramHalves, MeshUpstreamSetup, VlessUdpSink};
use outline_net::task::AbortOnDrop;

use super::{
    super::{
        connect::resolve_udp_target,
        constants::MAX_UDP_PAYLOAD_SIZE,
        nat::bind_nat_udp_socket,
        resumption::{Parked, ResumeOutcome},
        scratch::UdpRecvBuf,
    },
    vless::{
        UdpUpstream, UpstreamSession, VlessFrameError, VlessRelayOutcome, VlessRelayState,
        VlessWsOutbound, VlessWsRouteCtx, VlessWsServerCtx,
    },
};

pub(super) const MAX_VLESS_UDP_CLIENT_BUFFER: usize = MAX_UDP_PAYLOAD_SIZE + 2;

pub(super) async fn establish_vless_udp_upstream<Msg>(
    state: &mut VlessRelayState,
    request: vless::VlessRequest,
    user: VlessUser,
    server: &VlessWsServerCtx,
    route: &VlessWsRouteCtx,
    outbound: VlessWsOutbound<'_, Msg>,
) -> Result<(), VlessFrameError>
where
    Msg: Send + 'static,
{
    let target = request.target.clone();
    let target_display = target.to_string();

    // Cluster edge: the socket lives on the home, which acked this relay for a
    // single-target VLESS-UDP park and is still waiting to be told *who* it is
    // resuming. Neither the local registry nor a bind is consulted — the home
    // owns both, and the target parsed above is deliberately ignored for the
    // same reason a local resume hit ignores it: the parked target is
    // authoritative, and the parked socket is already connected to it.
    if let Some(setup) = state.mesh_upstream.take() {
        let home_affinity = setup.is_home_affinity();
        match attach_mesh_udp_upstream(
            state,
            setup,
            &request,
            user.clone(),
            server,
            route,
            &outbound,
        )
        .await
        {
            Ok(()) => return Ok(()),
            Err(error) if home_affinity => {
                debug!(
                    user = user.label(),
                    path = %route.path,
                    target = %target_display,
                    error = %format!("{:#}", error.into_inner()),
                    "home-affinity vless udp mesh relay failed at attach; falling back to local outbound"
                );
            },
            Err(error) => return Err(error),
        }
    }

    // Resume attempt: re-attach a parked single-target VLESS-UDP
    // session before doing any DNS / bind work. The target sent in
    // this VLESS request is intentionally ignored on a hit — by spec
    // the parked target is authoritative.
    let user_id_for_resume = user.label_arc();
    if let Some(resume_id) = state.pending_resume_request.take()
        && let ResumeOutcome::Hit(parked_kind) = server
            .orphan_registry
            .take_for_resume(resume_id, &user_id_for_resume)
            .await
    {
        match parked_kind {
            Parked::VlessUdpSingle(parked) => {
                debug!(
                    user = user.label(),
                    path = %route.path,
                    target = %parked.target_display,
                    "vless udp single upstream resumed from orphan registry"
                );
                // The response header rides the first response record (see
                // `relay_vless_udp_upstream_to_client`).
                let reader_socket = Arc::clone(&parked.socket);
                let tx = outbound.data_tx.clone();
                let metrics = Arc::clone(&server.metrics);
                let user_id = parked.user.label_arc();
                let protocol = route.protocol;
                let padding = route.padding;
                let cancel = Arc::new(Notify::new());
                let cancel_for_task = Arc::clone(&cancel);
                let monitor_for_task = state.throttle_monitor.clone();
                let datagram = outbound.datagram.cloned();
                let reader_task = AbortOnDrop::new(tokio::spawn(async move {
                    relay_vless_udp_upstream_to_client(
                        reader_socket,
                        tx,
                        outbound.make_binary,
                        outbound.make_close,
                        metrics,
                        protocol,
                        user_id,
                        Some(cancel_for_task),
                        padding,
                        monitor_for_task,
                        datagram,
                        Some(response_header()),
                    )
                    .await
                }));
                state.user_counters = Some(parked.user_counters);
                state.authenticated_user = Some(parked.user);
                state.upstream = UpstreamSession::Udp(UdpUpstream {
                    sink: VlessUdpSink::Socket(parked.socket),
                    reader_task,
                    cancel,
                    target_display: parked.target_display,
                    client_buffer: parked.udp_client_buffer,
                });

                // Forward any payload that piggy-backed on the resume
                // request frame.
                let leftover = state.header_buffer.split_off(request.consumed);
                state.header_buffer.clear();
                let counters = state.user_counters.as_deref();
                if !leftover.is_empty()
                    && let UpstreamSession::Udp(udp) = &mut state.upstream
                {
                    let leftover_bytes = Bytes::from(leftover);
                    forward_vless_udp_client_frames(
                        &mut udp.client_buffer,
                        &leftover_bytes,
                        &mut udp.sink,
                        counters,
                        route.protocol,
                        &route.path,
                    )
                    .await?;
                }
                return Ok(());
            },
            other => {
                warn!(
                    user = user.label(),
                    path = %route.path,
                    parked_kind = other.kind(),
                    "rejecting vless udp resume: parked entry is not single-target VLESS-UDP"
                );
                return Err(VlessFrameError::Fatal(anyhow!(
                    "cross-shape resume rejected: parked session kind is {}, not vless_udp_single",
                    other.kind(),
                )));
            },
        }
    }

    debug!(user = user.label(), path = %route.path, target = %target_display, "vless udp target");

    let resolved = match resolve_udp_target(
        server.dns_cache.as_ref(),
        &target,
        server.prefer_ipv4_upstream,
        &server.outbound_filter,
    )
    .await
    {
        Ok(addr) => addr,
        Err(error) => {
            warn!(
                user = user.label(),
                path = %route.path,
                target = %target_display,
                error = %error,
                "vless udp dns resolution failed; sending try-again close"
            );
            return Err(VlessFrameError::UpstreamConnectFailed(
                error.context("vless udp dns resolution failed"),
            ));
        },
    };

    let socket = match bind_and_connect_udp(
        resolved,
        user.fwmark(),
        server.outbound_ipv6.as_deref(),
    )
    .await
    {
        Ok(socket) => socket,
        Err(error) => {
            warn!(
                user = user.label(),
                path = %route.path,
                target = %target_display,
                error = %error,
                "vless udp bind/connect failed; sending try-again close"
            );
            return Err(VlessFrameError::UpstreamConnectFailed(
                error.context("vless udp upstream bind/connect failed"),
            ));
        },
    };

    let socket = Arc::new(socket);

    // The response header rides the first response record (see
    // `relay_vless_udp_upstream_to_client`).
    let tx = outbound.data_tx.clone();
    let metrics = Arc::clone(&server.metrics);
    let user_id = user.label_arc();
    let protocol = route.protocol;
    let padding = route.padding;
    let reader_socket = Arc::clone(&socket);
    // Cancel-notify is registered unconditionally so park-on-drop can
    // ask the reader to stop and (for UDP) signal `UdpCancelled`. When
    // resumption is disabled the notify is simply never fired.
    let cancel = Arc::new(Notify::new());
    let cancel_for_task = Arc::clone(&cancel);
    let monitor_for_task = state.throttle_monitor.clone();
    let datagram = outbound.datagram.cloned();
    let reader_task = AbortOnDrop::new(tokio::spawn(async move {
        relay_vless_udp_upstream_to_client(
            reader_socket,
            tx,
            outbound.make_binary,
            outbound.make_close,
            metrics,
            protocol,
            user_id,
            Some(cancel_for_task),
            padding,
            monitor_for_task,
            datagram,
            Some(response_header()),
        )
        .await
    }));
    state.user_counters = Some(server.metrics.user_counters(&user.label_arc()));
    state.authenticated_user = Some(user);
    state.upstream = UpstreamSession::Udp(UdpUpstream {
        sink: VlessUdpSink::Socket(socket),
        reader_task,
        cancel,
        target_display: Arc::from(target_display.as_str()),
        client_buffer: BytesMut::new(),
    });

    let leftover = state.header_buffer.split_off(request.consumed);
    state.header_buffer.clear();
    let counters = state.user_counters.as_deref();
    if !leftover.is_empty()
        && let UpstreamSession::Udp(udp) = &mut state.upstream
    {
        let leftover_bytes = Bytes::from(leftover);
        forward_vless_udp_client_frames(
            &mut udp.client_buffer,
            &leftover_bytes,
            &mut udp.sink,
            counters,
            route.protocol,
            &route.path,
        )
        .await?;
    }

    Ok(())
}

async fn bind_and_connect_udp(
    target: SocketAddr,
    fwmark: Option<u32>,
    outbound_ipv6: Option<&OutboundIpv6>,
) -> Result<UdpSocket> {
    let socket = bind_nat_udp_socket(target, outbound_ipv6)
        .context("failed to bind vless udp upstream socket")?;
    apply_fwmark_if_needed(&socket, fwmark)
        .with_context(|| format!("failed to apply fwmark {fwmark:?} to vless udp socket"))?;
    socket
        .connect(&target)
        .await
        .with_context(|| format!("failed to connect vless udp socket to {target}"))?;
    Ok(socket)
}

/// De-frames the client's `u16`-length-prefixed VLESS-UDP uplink and sends each
/// datagram whole.
///
/// One client frame is one `sink.send`, and that is the contract the whole path
/// rests on: a datagram is atomic, and two of them merged into one send arrive
/// at the target as a single corrupt packet. It holds for both sinks — a local
/// socket sends one datagram, a mesh relay writes one length-framed one.
///
/// Per-user accounting happens **here**, on the node that terminates the client
/// session; a relayed session's home deliberately counts this traffic only on
/// its `role="home"` mesh counters.
///
/// Returns how many datagrams went out.
pub(super) async fn forward_vless_udp_client_frames(
    buffer: &mut BytesMut,
    data: &Bytes,
    sink: &mut VlessUdpSink,
    user_counters: Option<&PerUserCounters>,
    protocol: Protocol,
    path: &str,
) -> Result<usize> {
    let mut sent = 0;
    buffer.extend_from_slice(data);
    loop {
        if buffer.len() < 2 {
            break;
        }
        let len = u16::from_be_bytes([buffer[0], buffer[1]]) as usize;
        if len > MAX_UDP_PAYLOAD_SIZE {
            warn!(path = %path, len, "vless udp client datagram exceeds maximum; dropping session");
            return Err(anyhow!("vless udp datagram too large: {len}"));
        }
        if buffer.len() < 2 + len {
            if buffer.capacity() < 2 + len {
                buffer.reserve(2 + len - buffer.capacity());
            }
            break;
        }
        let _ = buffer.split_to(2);
        let payload = buffer.split_to(len).freeze();
        if let Some(counters) = user_counters {
            counters
                .udp_in(AppProtocol::Vless, protocol)
                .increment(payload.len() as u64);
        }
        if let Err(error) = sink.send(&payload).await {
            let errno = error.chain().find_map(|source| {
                source
                    .downcast_ref::<std::io::Error>()
                    .and_then(std::io::Error::raw_os_error)
            });
            warn!(?protocol, errno, error = %format_args!("{error:#}"), "vless udp send failed");
            return Err(error);
        }
        sent += 1;
    }
    if buffer.len() > MAX_VLESS_UDP_CLIENT_BUFFER {
        return Err(anyhow!("vless udp client buffer overflow: {}", buffer.len()));
    }
    Ok(sent)
}

/// Cluster edge: completes the v5 mesh hand-off for a VLESS-UDP session whose
/// socket lives on the home, and wires the mesh stream in where that socket
/// would be.
///
/// Runs the second phase of the two-phase OPEN. The home acked phase 1 with
/// [`MeshShape::VlessUdpSingle`] — "I hold a single-target VLESS-UDP park under
/// this id" — before the client carrier was upgraded, and the dispatch in
/// `vless` only routes a `Udp` command here when that is what it was told. Only
/// now, with the client authenticated against **this node's** VLESS credentials,
/// can the edge name the user, so the USER frame goes out here and the home
/// answers the owner check by either splicing the park onto the stream or
/// resetting it.
///
/// The client's UUID is matched against this edge's own route, which is why the
/// home's need not be the same one: the mesh carries VLESS *payload*, not the
/// VLESS handshake, so the two nodes authenticate independently. The standard
/// `[VERSION, 0x00]` response header is therefore emitted here too.
///
/// No Ack-Prefix control frame follows it, exactly as on the direct VLESS-UDP
/// path: v1 is a byte-stream feature and a datagram session has no uplink offset
/// to be short of. The home still sends its [`UpstreamAckFrame`] when the OPEN
/// asked for one — `attach_datagrams` consumes it, or the first datagram's
/// length prefix would be read out of that frame's bytes — and its `0` is
/// discarded here.
///
/// [`MeshShape::VlessUdpSingle`]: crate::server::cluster::mesh::MeshShape::VlessUdpSingle
/// [`UpstreamAckFrame`]: crate::server::cluster::mesh::UpstreamAckFrame
async fn attach_mesh_udp_upstream<Msg>(
    state: &mut VlessRelayState,
    setup: MeshUpstreamSetup,
    request: &vless::VlessRequest,
    user: VlessUser,
    server: &VlessWsServerCtx,
    route: &VlessWsRouteCtx,
    outbound: &VlessWsOutbound<'_, Msg>,
) -> Result<(), VlessFrameError>
where
    Msg: Send + 'static,
{
    // The relay is only usable for a `Udp` command if the home acked a
    // single-target VLESS-UDP park (or is a brand-new `home_affinity` relay,
    // which commits no shape before the USER + FreshSessionKind frames arrive);
    // anything else must have been released by `vless::keep_mesh_upstream_for`.
    debug_assert!(
        setup.is_home_affinity() || setup.shape() == MeshShape::VlessUdpSingle,
        "a vless udp session may only attach to a relay acked for a vless udp park (or home_affinity)",
    );
    let user_id = user.label_arc();
    // For logs only, and deliberately the target the *client* asked for: the
    // home's parked socket is already connected to the target it was minted for,
    // and that one is authoritative.
    let target_display: Arc<str> = Arc::from(request.target.to_string().as_str());
    // A hand-off that fails here — the home refused the owner check, or the mesh
    // broke — is retryable, not a protocol fault: the client is authenticated,
    // so it gets a "try again" close and reconnects. `Fatal` would instead run
    // the anti-fingerprinting inbound sink, which exists for unauthenticated
    // probes. Mirrors the byte-stream edge's `attach_mesh_upstream`.
    let attach_res = if setup.is_home_affinity() {
        let kind = crate::server::cluster::mesh::FreshSessionKind::VlessUdp(request.target.clone());
        setup.attach_fresh_datagrams(&user_id, &kind).await
    } else {
        setup.attach_datagrams(&user_id).await
    };
    let MeshDatagramHalves {
        send,
        recv,
        budget,
        up_bytes,
        up_datagrams,
        down_bytes,
        down_datagrams,
        permit,
    } = attach_res.map_err(|error| {
        VlessFrameError::UpstreamConnectFailed(error.context("mesh relay hand-off failed"))
    })?;

    debug!(
        user = user.label(),
        path = %route.path,
        target = %target_display,
        "vless udp session relayed to its home; this node terminates the client crypto",
    );

    let tx = outbound.data_tx.clone();
    let metrics = Arc::clone(&server.metrics);
    let user_id_for_relay = Arc::clone(&user_id);
    let protocol = route.protocol;
    let padding = route.padding;
    let monitor_for_task = state.throttle_monitor.clone();
    let make_binary = outbound.make_binary;
    let make_close = outbound.make_close;
    let datagram = outbound.datagram.cloned();
    let permit_for_task = Arc::clone(&permit);
    // Present because `UdpUpstream` carries one, and deliberately never
    // notified: the only notifier is `vless::udp::try_park_vless_udp_single`,
    // which returns early on a mesh sink because a relayed session's socket
    // lives on the home and this node must not park it. So the reader here has
    // no cooperative stop — it is `AbortOnDrop`, and the carrier going away is
    // what ends it. Safe only because nothing survives that abort: there is no
    // local socket to harvest and no park to hand it to.
    let cancel = Arc::new(Notify::new());
    let cancel_for_task = Arc::clone(&cancel);
    let reader_task = AbortOnDrop::new(tokio::spawn(async move {
        relay_mesh_udp_to_client(
            recv,
            MeshUdpDownlink {
                tx,
                make_binary,
                make_close,
                metrics,
                protocol,
                user_id: user_id_for_relay,
                padding,
                monitor: monitor_for_task,
                down_bytes,
                down_datagrams,
                datagram,
                cancel: cancel_for_task,
                header: Some(response_header()),
                _permit: permit_for_task,
            },
        )
        .await
    }));
    state.user_counters = Some(server.metrics.user_counters(&user_id));
    state.authenticated_user = Some(user);
    state.upstream = UpstreamSession::Udp(UdpUpstream {
        sink: VlessUdpSink::Mesh {
            send,
            budget,
            bytes: up_bytes,
            datagrams: up_datagrams,
            _permit: permit,
        },
        reader_task,
        cancel,
        target_display,
        client_buffer: BytesMut::new(),
    });

    // Forward any payload that piggy-backed on the request frame.
    let leftover = state.header_buffer.split_off(request.consumed);
    state.header_buffer.clear();
    let counters = state.user_counters.as_deref();
    if !leftover.is_empty()
        && let UpstreamSession::Udp(udp) = &mut state.upstream
    {
        let leftover_bytes = Bytes::from(leftover);
        forward_vless_udp_client_frames(
            &mut udp.client_buffer,
            &leftover_bytes,
            &mut udp.sink,
            counters,
            route.protocol,
            &route.path,
        )
        .await
        .map_err(|error| {
            VlessFrameError::UpstreamConnectFailed(
                error.context("failed to relay the initial vless udp payload over the mesh"),
            )
        })?;
    }
    Ok(())
}

/// Everything the relayed VLESS-UDP downlink pump needs, minus the stream half
/// it reads from.
struct MeshUdpDownlink<Msg> {
    tx: mpsc::Sender<Msg>,
    make_binary: fn(Bytes) -> Msg,
    make_close: fn() -> Msg,
    metrics: Arc<Metrics>,
    protocol: Protocol,
    user_id: Arc<str>,
    /// Carrier-padding scheme for this path; disabled → plain wire.
    padding: PaddingScheme,
    /// Per-carrier downstream-throttle monitor; `Some` only on a padded path
    /// with detection on. This node owns the last mile to the client even
    /// though it owns no socket, so the detection is local exactly as on a
    /// direct carrier.
    monitor: Option<Arc<super::throughput_monitor::ThroughputMonitor>>,
    down_bytes: metrics::Counter,
    down_datagrams: metrics::Counter,
    /// HTTP/3 datagram output of an agreed stream (see [`send_downlink`]).
    datagram: Option<Arc<DatagramDownlink>>,
    /// The session's stop signal. Never notified today (see where it is
    /// built), but a send waiting on a full carrier still selects on it, as on
    /// a direct session, so a future stop cannot be held up by backpressure.
    cancel: Arc<Notify>,
    /// VLESS response header still owed to the client: it rides the first
    /// relayed record, or goes alone just before Close if none ever comes.
    header: Option<Bytes>,
    /// Keeps the relay's pool slot counted for as long as this half lives.
    _permit: Arc<tokio::sync::OwnedSemaphorePermit>,
}

/// Drains relayed datagrams off the mesh and frames each one for the client.
///
/// One datagram in is one `u16`-length-prefixed VLESS frame out: the mesh's own
/// length framing is what preserves the boundary across the hop, and coalescing
/// two would hand the client a single oversized datagram it cannot split back
/// apart. Bounded on every axis: the read caps each datagram at the framing's
/// own maximum, one reusable buffer serves the whole pump, and the client-facing
/// send rides the carrier's bounded channel.
///
/// Per-user accounting happens **here**, not on the home: this is the node that
/// terminates the client session, and the home's splice deliberately emits no
/// `user`-labelled series for a relayed one.
async fn relay_mesh_udp_to_client<Msg>(
    mut recv: quinn::RecvStream,
    mut ctx: MeshUdpDownlink<Msg>,
) -> Result<VlessRelayOutcome>
where
    Msg: Send + 'static,
{
    let user_counters = ctx.metrics.user_counters(&ctx.user_id);
    let target_to_client = user_counters.udp_out(AppProtocol::Vless, ctx.protocol);
    let mut buf = Vec::new();
    loop {
        let len = match read_datagram(&mut recv, &mut buf).await {
            // The home finished the stream: the relayed session is over.
            Ok(None) => break,
            Ok(Some(len)) => len,
            Err(error) => {
                debug!(?error, "relayed vless udp downlink read from the mesh ended");
                break;
            },
        };
        ctx.down_bytes.increment(len as u64);
        ctx.down_datagrams.increment(1);
        // The client's framing carries a `u16` length, so a datagram past the
        // UDP maximum could not be expressed to it at all — it would wrap and
        // the client would mis-frame every byte after it. Nothing this side of
        // the mesh can produce one (the home reads from a UDP socket), so this
        // guards against a peer, not against ourselves.
        if len > MAX_UDP_PAYLOAD_SIZE {
            warn!(len, "dropping an oversized relayed vless udp datagram");
            continue;
        }
        target_to_client.increment(len as u64);
        if let Some(monitor) = ctx.monitor.as_ref() {
            monitor.add_inbound(len as u64);
            let used = ctx.tx.max_capacity().saturating_sub(ctx.tx.capacity());
            if used.saturating_mul(2) >= ctx.tx.max_capacity() {
                monitor.note_backlog();
            }
        }
        // The client's own framing, rebuilt on this side of the mesh: the edge
        // terminates VLESS, so the home never sees these two bytes.
        let header = ctx.header.take();
        let mut framed = BytesMut::with_capacity(header.as_ref().map_or(0, Bytes::len) + 2 + len);
        if let Some(h) = header.as_ref() {
            framed.extend_from_slice(h);
        }
        framed.put_u16(len as u16);
        framed.extend_from_slice(&buf[..len]);
        match send_downlink_or_stop(
            &ctx.tx,
            ctx.make_binary,
            // The header-carrying record rides the stream (see `first_record_route`).
            first_record_route(ctx.datagram.as_deref(), header.is_some()),
            ctx.padding,
            framed.freeze(),
            Some(&ctx.cancel),
        )
        .await
        {
            PumpSend::Sent => {},
            PumpSend::Stopped => return Ok(VlessRelayOutcome::UdpCancelled),
            PumpSend::CarrierGone => {
                debug!("relayed vless udp response dropped: the client carrier is gone");
                return Ok(VlessRelayOutcome::Closed);
            },
        }
    }
    if let Some(h) = ctx.header.take() {
        let framed = carrier_padding::frame_message(ctx.padding, h, &mut rand::rng());
        let _ = ctx.tx.send((ctx.make_binary)(framed)).await;
    }
    let _ = ctx.tx.send((ctx.make_close)()).await;
    Ok(VlessRelayOutcome::Closed)
}

#[allow(clippy::too_many_arguments)]
async fn relay_vless_udp_upstream_to_client<Msg>(
    socket: Arc<UdpSocket>,
    tx: mpsc::Sender<Msg>,
    make_binary: fn(Bytes) -> Msg,
    make_close: fn() -> Msg,
    metrics: Arc<Metrics>,
    protocol: Protocol,
    user_id: Arc<str>,
    cancel: Option<Arc<Notify>>,
    // Carrier-padding scheme for this path; disabled → plain wire.
    padding: PaddingScheme,
    // Per-carrier downstream-throttle monitor; `Some` only on a padded path
    // with detection on. Fed inbound (from-internet) bytes + send backlog. The
    // control frame + outbound side are fed by the shared `run_frame_writer`.
    monitor: Option<Arc<super::throughput_monitor::ThroughputMonitor>>,
    // HTTP/3 datagram output of an agreed stream (see `send_downlink`).
    datagram: Option<Arc<DatagramDownlink>>,
    // VLESS response header still owed to the client: it rides the first
    // response record instead of going out as a message of its own.
    mut header: Option<Bytes>,
) -> Result<VlessRelayOutcome>
where
    Msg: Send + 'static,
{
    let user_counters = metrics.user_counters(&user_id);
    let target_to_client = user_counters.udp_out(AppProtocol::Vless, protocol);
    loop {
        let cancelled = async {
            match cancel.as_deref() {
                Some(notify) => notify.notified().await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            biased;
            _ = cancelled => {
                // Park: the `Arc<UdpSocket>` already lives in
                // `UpstreamSession::Udp` so the caller can move it into
                // the orphan registry. We do not push a Close frame —
                // a resume would race against it.
                return Ok(VlessRelayOutcome::UdpCancelled);
            }
            ready = socket.readable() => {
                if let Err(error) = ready {
                    let _ = tx.send(make_close()).await;
                    return Err(error).context("failed to await vless udp upstream");
                }
                // Allocate from the pool only once a datagram is ready, so an
                // idle UDP relay holds no per-session receive buffer; the
                // buffer returns to the pool before the next park.
                let mut buffer = UdpRecvBuf::take();
                let read = match socket.try_recv(&mut buffer) {
                    Ok(n) => n,
                    Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(error) => {
                        let _ = tx.send(make_close()).await;
                        return Err(error).context("failed to read from vless udp upstream");
                    },
                };
                // Dropped, not framed as an empty datagram — and the home's
                // relayed splice drops it too, so the same session looks the same
                // to the client whether it is served here or through the mesh.
                if read == 0 {
                    continue;
                }
                target_to_client.increment(read as u64);
                // Throttle detection: count bytes pulled from the internet
                // (inbound) and note a send backlog (data channel past
                // half-full) for this UDP carrier.
                if let Some(m) = monitor.as_ref() {
                    m.add_inbound(read as u64);
                    let used = tx.max_capacity().saturating_sub(tx.capacity());
                    if used.saturating_mul(2) >= tx.max_capacity() {
                        m.note_backlog();
                    }
                }
                let held = header.take();
                let mut record =
                    BytesMut::with_capacity(held.as_ref().map_or(0, Bytes::len) + 2 + read);
                if let Some(h) = held.as_ref() {
                    record.extend_from_slice(h);
                }
                record.put_u16(read as u16);
                record.extend_from_slice(&buffer[..read]);
                match send_downlink_or_stop(
                    &tx,
                    make_binary,
                    // The header-carrying record rides the stream.
                    first_record_route(datagram.as_deref(), held.is_some()),
                    padding,
                    record.freeze(),
                    cancel.as_deref(),
                )
                .await
                {
                    PumpSend::Sent => {},
                    // The park asked us to stop while the send waited on a full
                    // carrier: the record is dropped (UDP), the socket parks.
                    PumpSend::Stopped => return Ok(VlessRelayOutcome::UdpCancelled),
                    // The carrier went away under the send. Its relay is about
                    // to park this session or tear it down; when it can park
                    // (`cancel` is armed), wait for that instead of failing, so
                    // a carrier that died first does not cost the session its
                    // socket. A teardown aborts this wait with the task.
                    PumpSend::CarrierGone => match cancel.as_deref() {
                        Some(notify) => {
                            notify.notified().await;
                            return Ok(VlessRelayOutcome::UdpCancelled);
                        },
                        None => {
                            return Err(anyhow!(
                                "failed to queue vless udp websocket frame: channel closed"
                            ));
                        },
                    },
                }
            }
        }
    }
}

/// The `[VERSION, 0x00]` VLESS response header. Held by the downlink pump and
/// sent in front of the first response record, so it never travels as a
/// message (and TLS record) of its own — spec § 1.2 of the early-session shape.
fn response_header() -> Bytes {
    Bytes::from_static(&[vless::VERSION, 0x00])
}

/// The datagram output a record may use: none while it carries the response
/// header, which belongs to the stream (the client parses it there). In
/// practice the route is not armed yet at that point anyway — the client sends
/// its first datagram only after reading the header, and the route arms on that
/// first uplink datagram — so this is a guard, not a behaviour change, and the
/// record is counted as the `unarmed` fallback it always was.
fn first_record_route(
    datagram: Option<&DatagramDownlink>,
    carries_header: bool,
) -> Option<&DatagramDownlink> {
    if !carries_header {
        return datagram;
    }
    if let Some(datagram) = datagram {
        datagram.note_stream_only();
    }
    None
}

/// Queues one downlink record — the unpadded frame one Binary message would
/// carry — as an HTTP/3 datagram when the session agreed them and it fits (its
/// padding cut to the room left), and as that Binary message on the stream
/// otherwise, padded over the scheme's full range. The record framing is the
/// same either way, so the client reads both through one parser.
async fn send_downlink<Msg>(
    tx: &mpsc::Sender<Msg>,
    make_binary: fn(Bytes) -> Msg,
    datagram: Option<&DatagramDownlink>,
    padding: PaddingScheme,
    record: Bytes,
) -> Result<(), mpsc::error::SendError<Msg>> {
    // The pump already fed the throttle monitor the upstream bytes.
    if datagram
        .is_some_and(|datagram| datagram.send_record(padding, &record, None) == DownlinkSend::Sent)
    {
        return Ok(());
    }
    let framed = carrier_padding::frame_message(padding, record, &mut rand::rng());
    tx.send(make_binary(framed)).await
}

/// How [`send_downlink_or_stop`] ended.
enum PumpSend {
    /// Queued on the stream or sent as a datagram.
    Sent,
    /// The session's stop signal fired first; the record was dropped.
    Stopped,
    /// The carrier's channel is closed: the client carrier is gone.
    CarrierGone,
}

/// [`send_downlink`] for a pump the park may stop. The send keeps its
/// backpressure — it waits on a full carrier as before — but no longer
/// unconditionally: the stop signal (`cancel`) is selected alongside it, so a
/// park never waits on a carrier the client stopped reading. Losing the record
/// in flight is fine for UDP. `None` never stops.
async fn send_downlink_or_stop<Msg>(
    tx: &mpsc::Sender<Msg>,
    make_binary: fn(Bytes) -> Msg,
    datagram: Option<&DatagramDownlink>,
    padding: PaddingScheme,
    record: Bytes,
    cancel: Option<&Notify>,
) -> PumpSend {
    let stop = async {
        match cancel {
            Some(notify) => notify.notified().await,
            None => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        biased;
        () = stop => PumpSend::Stopped,
        sent = send_downlink(tx, make_binary, datagram, padding, record) => match sent {
            Ok(()) => PumpSend::Sent,
            Err(_) => PumpSend::CarrierGone,
        },
    }
}

/// Forwards one client HTTP/3 datagram of a plain VLESS-UDP session: exactly
/// one `len || payload` record, inside one padding frame on a padded path. It
/// bypassed the stream, so it is de-framed on its own — never through the
/// stream's reassembly buffer, which may hold the head of a record the carrier
/// split — and a malformed one (not exactly one record, or a padded datagram
/// that decodes to nothing) is dropped and counted without ending the session.
/// `Err` is a failed upstream send only.
pub(super) async fn forward_vless_udp_datagram(
    udp: &mut UdpUpstream,
    datagram: Bytes,
    user_counters: Option<&PerUserCounters>,
    metrics: &Metrics,
    route: &VlessWsRouteCtx,
    carrier: &'static str,
) -> Result<()> {
    let record = if route.padding.is_enabled() {
        // One datagram is one padding frame, so each decodes on its own and a
        // bad one cannot desync the stream's decoder.
        let mut decoded = Vec::with_capacity(datagram.len());
        PaddingDecoder::new().push(&datagram, &mut decoded);
        Bytes::from(decoded)
    } else {
        datagram
    };
    // Cover never travels as a datagram (the client's uplink sends none, and
    // downlink cover rides the stream), so a datagram that decodes to nothing —
    // a truncated padding frame, say — is malformed like any other short one.
    let whole = record.len() >= 2
        && usize::from(u16::from_be_bytes([record[0], record[1]])) == record.len() - 2
        && record.len() - 2 <= MAX_UDP_PAYLOAD_SIZE;
    if !whole {
        debug!(path = %route.path, len = record.len(), "dropping a malformed vless udp datagram");
        metrics.record_udp_h3_datagram_dropped("malformed");
        return Ok(());
    }
    metrics.record_udp_h3_datagram("up", carrier, VLESS_PROTO_LABEL);
    metrics.record_websocket_binary_frame(
        Transport::Tcp,
        route.protocol,
        AppProtocol::Vless,
        "up",
        record.len(),
    );
    // The stream's record parser over a buffer of its own: one record, one send.
    let mut buffer = BytesMut::new();
    forward_vless_udp_client_frames(
        &mut buffer,
        &record,
        &mut udp.sink,
        user_counters,
        route.protocol,
        &route.path,
    )
    .await
    .map(|_| ())
}

#[cfg(test)]
#[path = "tests/vless_udp.rs"]
mod tests;
