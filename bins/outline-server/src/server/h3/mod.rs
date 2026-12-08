use std::{collections::BTreeSet, sync::Arc};

use anyhow::{Context, Result, anyhow};
use tokio::{sync::Semaphore, time::Duration};
use tracing::{debug, warn};

use vendored::{H3Transport, H3WebSocketConfig, H3WebSocketServer};

use crate::config::{Config, H3Alpn, TuningProfile};

use super::{
    bootstrap::{IpConnectionTracker, h3_cert_paths, load_h3_tls_config, spawn_cert_reloader},
    cluster::ClusterCtx,
    constants::{
        CERT_RELOAD_POLL_INTERVAL_SECS, H3_DATAGRAM_BUFFER_BYTES, H3_DEFAULT_INITIAL_MTU,
        H3_MAX_CONCURRENT_CONNECTIONS, H3_MAX_CONCURRENT_STREAMS, H3_MAX_UDP_PAYLOAD_SIZE,
        H3_MTU_DISCOVERY_MINIMUM_CHANGE, H3_MTU_DISCOVERY_UPPER_BOUND, H3_QUIC_IDLE_TIMEOUT_SECS,
        H3_QUIC_PING_INTERVAL_SECS, H3_SERVER_CID_LEN, QUIC_VERSION_1,
    },
    state::{AuthPolicy, RoutesSnapshot, Services},
    transport::{
        HttpFallbackContext, UdpServerCtx, VlessWsServerCtx, WsTcpServerCtx, XhttpRegistry,
        is_normal_h3_shutdown,
    },
};

pub(in crate::server) mod http;
pub(in crate::server) mod vendored;

#[cfg(test)]
mod tests;

pub(in crate::server) async fn build_h3_server(
    config: &Config,
) -> Result<(H3WebSocketServer<H3Transport>, quinn::Endpoint)> {
    let listen = config
        .effective_h3_listen()
        .ok_or_else(|| anyhow!("h3 server requested without tls configuration"))?;
    let profile = &config.tuning;
    let tls_config = load_h3_tls_config(config)?;
    let ws_config = build_h3_ws_config(profile);
    let server_config = build_h3_quinn_server_config(
        tls_config,
        profile,
        config.h3_initial_mtu,
        config.h3_mtu_first_probe,
        config.h3_udp_datagrams,
    )?;
    let socket = bind_h3_udp_socket(listen, profile)?;
    let endpoint = quinn::Endpoint::new(
        build_h3_endpoint_config()?,
        Some(server_config),
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .context("failed to create HTTP/3 QUIC endpoint")?;
    // Hand back a clone of the endpoint so the cert reloader can call
    // `set_server_config` on it; `Endpoint` is a cheap `Arc` handle and
    // the server keeps the other clone.
    let server = vendored::h3_ws_server_from_endpoint(endpoint.clone(), ws_config);
    Ok((server, endpoint))
}

/// Endpoint-wide QUIC settings of the public HTTP/3 listener. The mesh cluster
/// builds its own endpoint and is not affected.
pub(in crate::server) fn build_h3_endpoint_config() -> Result<quinn::EndpointConfig> {
    let mut endpoint_config = quinn::EndpointConfig::default();
    endpoint_config
        .max_udp_payload_size(H3_MAX_UDP_PAYLOAD_SIZE)
        .context("invalid H3 max UDP payload size")?;
    // quinn's default list also names draft-29..34. A Version Negotiation
    // packet is sent to anyone who probes with an unknown version, before any
    // authentication, and that list identifies the QUIC stack. Every client we
    // serve speaks v1.
    endpoint_config.supported_versions(vec![QUIC_VERSION_1]);
    // A quic-go (Caddy) server neither advertises `grease_quic_bit` nor greases
    // the fixed bit. quinn greases its own packets only when the peer
    // advertised the parameter, so this changes the transport parameters only.
    endpoint_config.grease_quic_bit(false);
    // quic-go's `DefaultConnectionIDLength`. The server CID shows in the clear
    // in every long header it sends and in every client packet, so quinn's 8
    // bytes stand out. Nothing routes on the CID here (one endpoint, one
    // socket); the client's datagram room grows by the 4 bytes saved.
    endpoint_config.cid_generator(|| {
        Box::new(quinn_proto::RandomConnectionIdGenerator::new(H3_SERVER_CID_LEN))
    });
    Ok(endpoint_config)
}

/// Watches the HTTP/3 listener's cert/key files and installs a freshly
/// built QUIC `ServerConfig` via [`quinn::Endpoint::set_server_config`]
/// when they change, so new QUIC connections pick up renewed certificates
/// without a restart.
pub(in crate::server) fn spawn_h3_cert_reloader(
    endpoint: quinn::Endpoint,
    config: Arc<Config>,
    shutdown: super::shutdown::ShutdownSignal,
) {
    let paths = h3_cert_paths(config.as_ref());
    spawn_cert_reloader(
        "h3",
        paths,
        Duration::from_secs(CERT_RELOAD_POLL_INTERVAL_SECS),
        shutdown,
        move || {
            let tls_config = load_h3_tls_config(config.as_ref())?;
            let server_config = build_h3_quinn_server_config(
                tls_config,
                &config.tuning,
                config.h3_initial_mtu,
                config.h3_mtu_first_probe,
                config.h3_udp_datagrams,
            )?;
            endpoint.set_server_config(Some(server_config));
            Ok(())
        },
    );
}

// Compression must stay `Compression::Disabled` (the builder default; do not
// call `.compression(..)`): clients offer `permessage-deflate` like browsers
// but do not implement it, so an accepted extension would corrupt frames.
pub(in crate::server) fn build_h3_ws_config(profile: &TuningProfile) -> H3WebSocketConfig {
    H3WebSocketConfig::builder()
        // Same pre-auth message ceiling as the axum (h1/h2) upgrade paths: the
        // vendored sockudo-ws default is also 64 MiB message / 16 MiB frame.
        .max_message_size(super::transport::WS_MAX_MESSAGE_SIZE)
        .max_frame_size(super::transport::WS_MAX_MESSAGE_SIZE)
        .idle_timeout(H3_QUIC_IDLE_TIMEOUT_SECS as u32)
        .ping_interval(H3_QUIC_PING_INTERVAL_SECS as u32)
        .max_backpressure(profile.h3_max_backpressure_bytes)
        .write_buffer_size(profile.h3_write_buffer_bytes)
        .http3_idle_timeout(H3_QUIC_IDLE_TIMEOUT_SECS * 1_000)
        .http3_stream_window_size(profile.h3_stream_window_bytes)
        .http3_enable_connect_protocol(true)
        .http3_max_udp_payload_size(H3_MAX_UDP_PAYLOAD_SIZE)
        .build()
}

pub(in crate::server) fn build_h3_quinn_server_config(
    tls_config: rustls::ServerConfig,
    profile: &TuningProfile,
    pinned_initial_mtu: Option<u16>,
    mtu_first_probe: Option<u16>,
    udp_datagrams: bool,
) -> Result<quinn::ServerConfig> {
    let quic_config = quinn::crypto::rustls::QuicServerConfig::try_from(tls_config)
        .map_err(|_| anyhow!("invalid HTTP/3 TLS config"))?;
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_config));
    server_config.transport_config(Arc::new(build_h3_transport_config(
        profile,
        pinned_initial_mtu,
        mtu_first_probe,
        udp_datagrams,
    )?));
    Ok(server_config)
}

fn build_h3_transport_config(
    profile: &TuningProfile,
    pinned_initial_mtu: Option<u16>,
    mtu_first_probe: Option<u16>,
    udp_datagrams: bool,
) -> Result<quinn::TransportConfig> {
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(quinn::VarInt::from_u32(
            profile.h3_max_concurrent_bidi_streams,
        ))
        .max_concurrent_uni_streams(quinn::VarInt::from_u32(profile.h3_max_concurrent_uni_streams))
        .max_idle_timeout(Some(
            Duration::from_secs(H3_QUIC_IDLE_TIMEOUT_SECS)
                .try_into()
                .context("invalid HTTP/3 idle timeout")?,
        ))
        // Send QUIC PING frames from the server side so that NAT mappings and
        // stateful firewalls stay alive even when only the server is sending
        // data.  Without this, a one-directional idle on the client→server path
        // can expire a NAT mapping and the server's own idle timer fires after
        // H3_QUIC_IDLE_TIMEOUT_SECS, killing all multiplexed WebSocket sessions.
        .keep_alive_interval(Some(Duration::from_secs(H3_QUIC_PING_INTERVAL_SECS)))
        .stream_receive_window(quinn::VarInt::from_u32(
            u32::try_from(profile.h3_stream_window_bytes)
                .expect("h3_stream_window_bytes exceeds u32"),
        ))
        .receive_window(quinn::VarInt::from_u32(
            u32::try_from(profile.h3_connection_window_bytes)
                .expect("h3_connection_window_bytes exceeds u32"),
        ))
        .send_window(profile.h3_connection_window_bytes);
    vendored::apply_quic_go_transport_parameters(
        &mut transport,
        udp_datagrams,
        H3_DATAGRAM_BUFFER_BYTES,
    );
    // The default initial_mtu of 1200 caps the server→client QUIC
    // payload for the first few RTTs of every connection while
    // DPLPMTUD probes upward — long enough to hurt real traffic on a
    // 1500-Ethernet link. Bump the floor to 1400 (safe whenever the
    // path supports standard 1500 MTU) and let MTU discovery target
    // 1452 from there.
    //
    // On a host whose path is smaller that default backfires: the kernel
    // rejects every oversized datagram with EMSGSIZE and quinn drops to the
    // 1200-byte QUIC floor instead of the largest size that would fit, so the
    // node runs ~12% short on every packet and pays retries during each
    // handshake. `[server.h3].initial_mtu` pins the real number there, and a
    // pinned host also stops probing above it: the operator pinned it
    // precisely because larger does not get through.
    let (initial_mtu, discovery_upper_bound) = match pinned_initial_mtu {
        Some(pinned) => (pinned, pinned),
        None => (H3_DEFAULT_INITIAL_MTU, H3_MTU_DISCOVERY_UPPER_BOUND),
    };
    transport.initial_mtu(initial_mtu);
    let mut mtu = quinn::MtuDiscoveryConfig::default();
    mtu.upper_bound(discovery_upper_bound)
        .minimum_change(H3_MTU_DISCOVERY_MINIMUM_CHANGE);
    // quinn ignores a first probe that is not above the current MTU: without a
    // pinned `initial_mtu` the start is H3_DEFAULT_INITIAL_MTU (1400), so a
    // value <= 1400 has no effect, and a pinned host has upper_bound ==
    // initial_mtu, so it never probes at all. A confirmed first probe becomes
    // the connection's ceiling: a value below the real path MTU caps every
    // connection at it.
    vendored::set_mtu_first_probe(&mut mtu, mtu_first_probe);
    transport.mtu_discovery_config(Some(mtu));
    // BBR instead of quinn's default (Cubic) for the server→client (downlink)
    // sender. On a lossy / DPI-throttled international path Cubic treats loss as
    // congestion and collapses the congestion window, capping one flow (e.g. a
    // video download) far below the link and the negotiated flow-control window.
    // BBR is model-based and does not back off on loss, keeping the pipe full —
    // this is the sender-side half; the client mirrors it for the uplink.
    transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    Ok(transport)
}

fn bind_h3_udp_socket(
    listen: std::net::SocketAddr,
    profile: &TuningProfile,
) -> Result<std::net::UdpSocket> {
    let domain = if listen.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let socket = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))
        .context("failed to create HTTP/3 UDP socket")?;
    socket
        .set_recv_buffer_size(profile.h3_udp_socket_buffer_bytes)
        .context("failed to set HTTP/3 UDP receive buffer")?;
    if let Ok(actual) = socket.recv_buffer_size()
        && actual < profile.h3_udp_socket_buffer_bytes
    {
        tracing::warn!(
            requested = profile.h3_udp_socket_buffer_bytes,
            actual,
            "HTTP/3 UDP receive buffer capped by OS — increase net.core.rmem_max (Linux) \
             or kern.ipc.maxsockbuf (macOS) to reduce packet drops"
        );
    }
    socket
        .set_send_buffer_size(profile.h3_udp_socket_buffer_bytes)
        .context("failed to set HTTP/3 UDP send buffer")?;
    if let Ok(actual) = socket.send_buffer_size()
        && actual < profile.h3_udp_socket_buffer_bytes
    {
        tracing::warn!(
            requested = profile.h3_udp_socket_buffer_bytes,
            actual,
            "HTTP/3 UDP send buffer capped by OS — increase net.core.wmem_max (Linux) \
             or kern.ipc.maxsockbuf (macOS) to reduce packet drops"
        );
    }
    socket
        .bind(&socket2::SockAddr::from(listen))
        .with_context(|| format!("failed to bind HTTP/3 UDP socket {listen}"))?;
    let socket: std::net::UdpSocket = socket.into();
    socket
        .set_nonblocking(true)
        .context("failed to set HTTP/3 UDP socket nonblocking mode")?;
    Ok(socket)
}

pub(in crate::server) struct H3ConnectionCtx {
    routes: RoutesSnapshot,
    pub(in crate::server) auth: Arc<AuthPolicy>,
    tcp_paths: Arc<BTreeSet<String>>,
    udp_paths: Arc<BTreeSet<String>>,
    vless_paths: Arc<BTreeSet<String>>,
    /// XHTTP base paths (without the `{id}` suffix), for both the VLESS
    /// and the SS tables. Lookup against the request URI is a
    /// longest-prefix scan, so the set must not contain entries that
    /// prefix one another at a segment boundary — config validation
    /// enforces uniqueness. Path *registration* is startup-time, hence
    /// the frozen set; the route record behind a matched path is read
    /// from the live snapshot per request (see `resolve_xhttp_h3_route`).
    xhttp_paths: Arc<BTreeSet<String>>,
    /// Shared service bundle, needed to spawn the (VLESS or SS) relay
    /// through the common `spawn_relay` on the XHTTP path.
    pub(in crate::server) services: Arc<Services>,
    xhttp_registry: Arc<XhttpRegistry>,
    ws_config: H3WebSocketConfig,
    tcp_server: Arc<WsTcpServerCtx>,
    udp_server: Arc<UdpServerCtx>,
    vless_server: Arc<VlessWsServerCtx>,
    stream_semaphore: Arc<Semaphore>,
    alpn: Arc<[H3Alpn]>,
    /// Per-process fallback context — `Some` and active for h3 only
    /// when `[http_fallback]` is set with `apply_to_h3 = true`. The
    /// h3 dispatch in `http::handle_h3_request` checks the
    /// `apply_to_h3` flag before invoking the adapter; we keep the
    /// raw `Option` here rather than pre-filtering so a future
    /// hot-reload of `[http_fallback]` can flip the flag without
    /// having to rebuild the per-connection ctx.
    pub(in crate::server) http_fallback: Option<Arc<HttpFallbackContext>>,
    /// Mesh-cluster runtime; `Some` only when clustered. Read by the h3
    /// CONNECT accept path to relay a foreign-shard resume over the mesh.
    cluster: Option<Arc<ClusterCtx>>,
    /// `[server.h3] udp_datagrams`; consulted when agreeing UDP over DATAGRAM.
    udp_datagrams: bool,
}

fn negotiated_alpn(connection: &quinn::Connection) -> Option<H3Alpn> {
    let data = connection.handshake_data()?;
    let handshake = data.downcast::<quinn::crypto::rustls::HandshakeData>().ok()?;
    let bytes = handshake.protocol?;
    H3Alpn::parse(std::str::from_utf8(&bytes).ok()?)
}

pub(in crate::server) const H3_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Everything the HTTP/3 accept loop needs besides the endpoint
/// itself: the shared route/auth state served on the listener.
/// Bundled so [`serve_h3_server`] keeps a flat three-argument
/// signature.
pub(in crate::server) struct H3ServeCtx {
    pub(in crate::server) routes: RoutesSnapshot,
    pub(in crate::server) services: Arc<Services>,
    pub(in crate::server) auth: Arc<AuthPolicy>,
    pub(in crate::server) alpn: Arc<[H3Alpn]>,
    pub(in crate::server) http_fallback: Option<Arc<HttpFallbackContext>>,
    /// Mesh-cluster runtime; `Some` only when `[cluster]` is configured. The h3
    /// CONNECT accept path reads it to relay a foreign-shard resume.
    pub(in crate::server) cluster: Option<Arc<ClusterCtx>>,
    /// `[server.h3] udp_datagrams`: whether UDP-over-DATAGRAM may be agreed.
    pub(in crate::server) udp_datagrams: bool,
    pub(in crate::server) max_connections_per_ip: Option<usize>,
}

pub(in crate::server) async fn serve_h3_server(
    server: H3WebSocketServer<H3Transport>,
    ctx: H3ServeCtx,
    mut shutdown: super::shutdown::ShutdownSignal,
) -> Result<()> {
    let H3ServeCtx {
        routes,
        services,
        auth,
        alpn,
        http_fallback,
        cluster,
        udp_datagrams,
        max_connections_per_ip,
    } = ctx;
    let initial = routes.load();
    let tcp_paths: Arc<BTreeSet<String>> =
        Arc::new(initial.tcp.keys().cloned().collect::<BTreeSet<_>>());
    let udp_paths: Arc<BTreeSet<String>> =
        Arc::new(initial.udp.keys().cloned().collect::<BTreeSet<_>>());
    let vless_paths: Arc<BTreeSet<String>> =
        Arc::new(initial.vless.keys().cloned().collect::<BTreeSet<_>>());
    // One match set covers both XHTTP protocols; the per-base lookup
    // in `http::handle_h3_request` then picks the vless-or-ss table.
    let xhttp_paths: Arc<BTreeSet<String>> = Arc::new(
        initial
            .xhttp_vless
            .keys()
            .chain(initial.xhttp_ss.keys())
            .chain(initial.xhttp_ss_udp.keys())
            .cloned()
            .collect::<BTreeSet<_>>(),
    );
    drop(initial);
    let xhttp_registry = Arc::clone(&services.xhttp_registry);
    let (endpoint, ws_config) = vendored::h3_ws_server_into_parts(server);
    let tcp_server = Arc::clone(&services.tcp_server);
    let udp_server = Arc::clone(&services.udp_server);
    let vless_server = Arc::clone(&services.vless_server);

    let connection_semaphore = Arc::new(Semaphore::new(H3_MAX_CONCURRENT_CONNECTIONS));
    let stream_semaphore = Arc::new(Semaphore::new(H3_MAX_CONCURRENT_STREAMS));
    let ip_tracker = IpConnectionTracker::new(max_connections_per_ip);

    'accept: loop {
        // Acquire a connection permit before accepting so that at most
        // H3_MAX_CONCURRENT_CONNECTIONS connection handlers exist at once.
        // Also enforce the per-source-IP limit before launching the task.
        let (incoming, ip_guard) = loop {
            let connection_permit = tokio::select! {
                biased;
                _ = shutdown.cancelled() => {
                    debug!("HTTP/3 endpoint stopping on shutdown signal");
                    endpoint.close(quinn::VarInt::from_u32(0), b"server shutting down");
                    break 'accept;
                }
                permit = connection_semaphore.clone().acquire_owned() => {
                    permit.expect("H3 connection semaphore unexpectedly closed")
                }
            };

            let incoming = tokio::select! {
                biased;
                _ = shutdown.cancelled() => {
                    debug!("HTTP/3 endpoint stopping on shutdown signal");
                    endpoint.close(quinn::VarInt::from_u32(0), b"server shutting down");
                    break 'accept;
                }
                incoming = endpoint.accept() => match incoming {
                    Some(incoming) => incoming,
                    None => break 'accept,
                },
            };

            let remote_ip = incoming.remote_address().ip();
            match ip_tracker.try_acquire(remote_ip) {
                Ok(guard) => break ((incoming, connection_permit), guard),
                Err(current) => {
                    warn!(
                        ip = %remote_ip, current, limit = ip_tracker.limit(),
                        "rejecting H3 QUIC connection: per-IP connection limit exceeded"
                    );
                    incoming.refuse();
                    continue;
                },
            }
        };
        let (incoming, connection_permit) = incoming;

        let ctx = Arc::new(H3ConnectionCtx {
            routes: Arc::clone(&routes),
            auth: Arc::clone(&auth),
            tcp_paths: Arc::clone(&tcp_paths),
            udp_paths: Arc::clone(&udp_paths),
            vless_paths: Arc::clone(&vless_paths),
            xhttp_paths: Arc::clone(&xhttp_paths),
            services: Arc::clone(&services),
            xhttp_registry: Arc::clone(&xhttp_registry),
            ws_config: ws_config.clone(),
            tcp_server: Arc::clone(&tcp_server),
            udp_server: Arc::clone(&udp_server),
            vless_server: Arc::clone(&vless_server),
            stream_semaphore: Arc::clone(&stream_semaphore),
            alpn: Arc::clone(&alpn),
            http_fallback: http_fallback.clone(),
            cluster: cluster.clone(),
            udp_datagrams,
        });

        tokio::spawn(async move {
            let _connection_permit = connection_permit;
            let _ip_guard = ip_guard;
            if let Err(error) = handle_quic_connection(incoming, ctx).await
                && !is_normal_h3_shutdown(&error)
            {
                warn!(?error, "QUIC connection terminated with error");
            }
        });
    }

    Ok(())
}

async fn handle_quic_connection(
    incoming: quinn::Incoming,
    ctx: Arc<H3ConnectionCtx>,
) -> Result<()> {
    let connection = tokio::time::timeout(H3_HANDSHAKE_TIMEOUT, incoming)
        .await
        .context("incoming QUIC handshake timed out")?
        .context("failed to accept incoming QUIC connection")?;
    let alpn = negotiated_alpn(&connection);
    match alpn {
        Some(H3Alpn::H3) if ctx.alpn.contains(&H3Alpn::H3) => {
            http::handle_h3_connection(connection, ctx).await
        },
        other => {
            warn!(?other, "rejecting QUIC connection with unsupported or disabled ALPN");
            connection.close(quinn::VarInt::from_u32(2), b"unsupported alpn");
            Ok(())
        },
    }
}
