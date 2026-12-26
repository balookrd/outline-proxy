use std::{collections::BTreeMap, net::Ipv4Addr, sync::Arc};

use anyhow::Result;
use futures_util::{SinkExt, StreamExt};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
};
use tokio_tungstenite::{connect_async, tungstenite::Message as WsMessage};

use super::super::bootstrap::serve_listener;
use super::super::nat::NatTable;
use super::super::shutdown::ShutdownSignal;
use super::super::state::{AuthPolicy, RouteRegistry, Services, UdpServices, UserKeySlice};
use super::super::{DnsCache, build_app};
use super::sample_config;
use crate::metrics::Metrics;
use crate::protocol::TargetAddr;
use crate::protocol::vless::{
    COMMAND_MUX, COMMAND_TCP, COMMAND_UDP, VERSION, VlessUser, parse_uuid,
};
use crate::protocol::vless_mux::{
    OPTION_DATA, ParsedFrame, SessionStatus, encode_frame, parse_frame,
};
use arc_swap::ArcSwap;
use bytes::BytesMut;

#[tokio::test]
async fn vless_websocket_tcp_relay_smoke() -> Result<()> {
    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let upstream_addr = upstream.local_addr()?;
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await?;
        let mut request = [0_u8; 4];
        stream.read_exact(&mut request).await?;
        stream.write_all(b"pong").await?;
        Result::<_, anyhow::Error>::Ok(request)
    });

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let listen_addr = listener.local_addr()?;
    let config = sample_config(listen_addr);
    let metrics = Metrics::new(&config);
    let vless_user = VlessUser::new(
        "550e8400-e29b-41d4-a716-446655440000".into(),
        std::sync::Arc::from("test"),
        None,
        None,
    )?;
    let vless_routes = super::vless_ws_route_map("/vless", std::slice::from_ref(&vless_user));
    let routes = Arc::new(ArcSwap::from_pointee(RouteRegistry {
        tcp: Arc::new(BTreeMap::new()),
        udp: Arc::new(BTreeMap::new()),
        vless: vless_routes,
        xhttp_vless: Arc::new(BTreeMap::new()),
        xhttp_ss: Arc::new(std::collections::BTreeMap::new()),
        xhttp_ss_udp: Arc::new(std::collections::BTreeMap::new()),
        owf: Arc::new(BTreeMap::new()),
    }));
    let services = Arc::new(Services::new(
        metrics,
        DnsCache::new(std::time::Duration::from_secs(30)),
        false,
        None,
        UdpServices {
            nat_table: NatTable::new(std::time::Duration::from_secs(300)),
            replay_store: super::super::replay::ReplayStore::new(
                std::time::Duration::from_secs(300),
                0,
                0,
            ),
            relay_semaphore: None,
        },
        None,
        16,
        crate::server::transport::XhttpRegistryLimits::unbounded(),
        crate::server::salt_replay::SaltReplayStore::new(std::time::Duration::from_secs(60), 0),
    ));
    let auth = Arc::new(AuthPolicy::new(
        Arc::new(ArcSwap::from_pointee(UserKeySlice(Arc::from(
            Vec::<crate::crypto::UserKey>::new().into_boxed_slice(),
        )))),
        false,
        Arc::from("Authorization required"),
    ));
    let app = build_app(routes, services, auth, None, None);
    let server =
        tokio::spawn(async move { serve_listener(listener, app, ShutdownSignal::never()).await });

    let (mut socket, _) = connect_async(format!("ws://{listen_addr}/vless")).await?;
    let mut request = Vec::new();
    request.push(VERSION);
    request.extend_from_slice(&parse_uuid("550e8400-e29b-41d4-a716-446655440000")?);
    request.push(0);
    request.push(COMMAND_TCP);
    request.extend_from_slice(&upstream_addr.port().to_be_bytes());
    request.push(0x01);
    request.extend_from_slice(&[127, 0, 0, 1]);
    request.extend_from_slice(b"ping");
    socket.send(WsMessage::Binary(request.into())).await?;

    // The response header rides in the same message as the first upstream bytes.
    let Some(Ok(WsMessage::Binary(reply))) = socket.next().await else {
        anyhow::bail!("missing vless upstream reply");
    };
    assert_eq!(reply.as_ref(), &[VERSION, 0x00, b'p', b'o', b'n', b'g']);
    socket.close(None).await?;

    assert_eq!(upstream_task.await??, *b"ping");
    server.abort();
    Ok(())
}

#[tokio::test]
async fn vless_websocket_udp_relay_smoke() -> Result<()> {
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let upstream_addr = upstream.local_addr()?;
    let upstream_task = tokio::spawn(async move {
        let mut buf = [0_u8; 1500];
        let (n, peer) = upstream.recv_from(&mut buf).await?;
        let received = buf[..n].to_vec();
        upstream.send_to(b"pong", peer).await?;
        Result::<_, anyhow::Error>::Ok(received)
    });

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let listen_addr = listener.local_addr()?;
    let config = sample_config(listen_addr);
    let metrics = Metrics::new(&config);
    let vless_user = VlessUser::new(
        "550e8400-e29b-41d4-a716-446655440000".into(),
        std::sync::Arc::from("test"),
        None,
        None,
    )?;
    let vless_routes = super::vless_ws_route_map("/vless", std::slice::from_ref(&vless_user));
    let routes = Arc::new(ArcSwap::from_pointee(RouteRegistry {
        tcp: Arc::new(BTreeMap::new()),
        udp: Arc::new(BTreeMap::new()),
        vless: vless_routes,
        xhttp_vless: Arc::new(BTreeMap::new()),
        xhttp_ss: Arc::new(std::collections::BTreeMap::new()),
        xhttp_ss_udp: Arc::new(std::collections::BTreeMap::new()),
        owf: Arc::new(BTreeMap::new()),
    }));
    let services = Arc::new(Services::new(
        metrics,
        DnsCache::new(std::time::Duration::from_secs(30)),
        false,
        None,
        UdpServices {
            nat_table: NatTable::new(std::time::Duration::from_secs(300)),
            replay_store: super::super::replay::ReplayStore::new(
                std::time::Duration::from_secs(300),
                0,
                0,
            ),
            relay_semaphore: None,
        },
        None,
        16,
        crate::server::transport::XhttpRegistryLimits::unbounded(),
        crate::server::salt_replay::SaltReplayStore::new(std::time::Duration::from_secs(60), 0),
    ));
    let auth = Arc::new(AuthPolicy::new(
        Arc::new(ArcSwap::from_pointee(UserKeySlice(Arc::from(
            Vec::<crate::crypto::UserKey>::new().into_boxed_slice(),
        )))),
        false,
        Arc::from("Authorization required"),
    ));
    let app = build_app(routes, services, auth, None, None);
    let server =
        tokio::spawn(async move { serve_listener(listener, app, ShutdownSignal::never()).await });

    let (mut socket, _) = connect_async(format!("ws://{listen_addr}/vless")).await?;
    let mut frame = Vec::new();
    frame.push(VERSION);
    frame.extend_from_slice(&parse_uuid("550e8400-e29b-41d4-a716-446655440000")?);
    frame.push(0);
    frame.push(COMMAND_UDP);
    frame.extend_from_slice(&upstream_addr.port().to_be_bytes());
    frame.push(0x01);
    frame.extend_from_slice(&[127, 0, 0, 1]);
    let payload: &[u8] = b"ping";
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    socket.send(WsMessage::Binary(frame.into())).await?;

    // The response header leads the first reply, never a message of its own.
    let Some(Ok(WsMessage::Binary(reply))) = socket.next().await else {
        anyhow::bail!("missing vless upstream udp reply");
    };
    assert_eq!(&reply[..2], &[VERSION, 0x00]);
    let reply = reply.slice(2..);
    assert_eq!(reply.len(), 2 + 4);
    let reply_len = u16::from_be_bytes([reply[0], reply[1]]) as usize;
    assert_eq!(reply_len, 4);
    assert_eq!(&reply[2..], b"pong");
    socket.close(None).await?;

    assert_eq!(upstream_task.await??, b"ping");
    server.abort();
    Ok(())
}

#[tokio::test]
async fn vless_websocket_accepts_large_initial_frame() -> Result<()> {
    const PAYLOAD_LEN: usize = 2048;

    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let upstream_addr = upstream.local_addr()?;
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await?;
        let mut request = vec![0_u8; PAYLOAD_LEN];
        stream.read_exact(&mut request).await?;
        stream.write_all(b"pong").await?;
        Result::<_, anyhow::Error>::Ok(request)
    });

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let listen_addr = listener.local_addr()?;
    let config = sample_config(listen_addr);
    let metrics = Metrics::new(&config);
    let vless_user = VlessUser::new(
        "550e8400-e29b-41d4-a716-446655440000".into(),
        std::sync::Arc::from("test"),
        None,
        None,
    )?;
    let vless_routes = super::vless_ws_route_map("/vless", std::slice::from_ref(&vless_user));
    let routes = Arc::new(ArcSwap::from_pointee(RouteRegistry {
        tcp: Arc::new(BTreeMap::new()),
        udp: Arc::new(BTreeMap::new()),
        vless: vless_routes,
        xhttp_vless: Arc::new(BTreeMap::new()),
        xhttp_ss: Arc::new(std::collections::BTreeMap::new()),
        xhttp_ss_udp: Arc::new(std::collections::BTreeMap::new()),
        owf: Arc::new(BTreeMap::new()),
    }));
    let services = Arc::new(Services::new(
        metrics,
        DnsCache::new(std::time::Duration::from_secs(30)),
        false,
        None,
        UdpServices {
            nat_table: NatTable::new(std::time::Duration::from_secs(300)),
            replay_store: super::super::replay::ReplayStore::new(
                std::time::Duration::from_secs(300),
                0,
                0,
            ),
            relay_semaphore: None,
        },
        None,
        16,
        crate::server::transport::XhttpRegistryLimits::unbounded(),
        crate::server::salt_replay::SaltReplayStore::new(std::time::Duration::from_secs(60), 0),
    ));
    let auth = Arc::new(AuthPolicy::new(
        Arc::new(ArcSwap::from_pointee(UserKeySlice(Arc::from(
            Vec::<crate::crypto::UserKey>::new().into_boxed_slice(),
        )))),
        false,
        Arc::from("Authorization required"),
    ));
    let app = build_app(routes, services, auth, None, None);
    let server =
        tokio::spawn(async move { serve_listener(listener, app, ShutdownSignal::never()).await });

    let (mut socket, _) = connect_async(format!("ws://{listen_addr}/vless")).await?;
    let mut request = Vec::new();
    request.push(VERSION);
    request.extend_from_slice(&parse_uuid("550e8400-e29b-41d4-a716-446655440000")?);
    request.push(0);
    request.push(COMMAND_TCP);
    request.extend_from_slice(&upstream_addr.port().to_be_bytes());
    request.push(0x01);
    request.extend_from_slice(&[127, 0, 0, 1]);
    let payload: Vec<u8> = (0..PAYLOAD_LEN).map(|i| (i % 251) as u8).collect();
    request.extend_from_slice(&payload);
    socket.send(WsMessage::Binary(request.into())).await?;

    // The response header rides in the same message as the first upstream bytes.
    let Some(Ok(WsMessage::Binary(reply))) = socket.next().await else {
        anyhow::bail!("missing vless upstream reply");
    };
    assert_eq!(reply.as_ref(), &[VERSION, 0x00, b'p', b'o', b'n', b'g']);
    socket.close(None).await?;

    assert_eq!(upstream_task.await??, payload);
    server.abort();
    Ok(())
}

#[tokio::test]
async fn vless_websocket_mux_tcp_relay_smoke() -> Result<()> {
    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let upstream_addr = upstream.local_addr()?;
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await?;
        let mut request = [0_u8; 4];
        stream.read_exact(&mut request).await?;
        stream.write_all(b"pong").await?;
        Result::<_, anyhow::Error>::Ok(request)
    });

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let listen_addr = listener.local_addr()?;
    let mut config = sample_config(listen_addr);
    super::enable_topology(&mut config);
    let metrics = Metrics::new(&config);
    let vless_user = VlessUser::new(
        "550e8400-e29b-41d4-a716-446655440000".into(),
        std::sync::Arc::from("test"),
        None,
        None,
    )?;
    let vless_routes = super::vless_ws_route_map("/vless", std::slice::from_ref(&vless_user));
    let routes = Arc::new(ArcSwap::from_pointee(RouteRegistry {
        tcp: Arc::new(BTreeMap::new()),
        udp: Arc::new(BTreeMap::new()),
        vless: vless_routes,
        xhttp_vless: Arc::new(BTreeMap::new()),
        xhttp_ss: Arc::new(std::collections::BTreeMap::new()),
        xhttp_ss_udp: Arc::new(std::collections::BTreeMap::new()),
        owf: Arc::new(BTreeMap::new()),
    }));
    let services = Arc::new(Services::new(
        Arc::clone(&metrics),
        DnsCache::new(std::time::Duration::from_secs(30)),
        false,
        None,
        UdpServices {
            nat_table: NatTable::new(std::time::Duration::from_secs(300)),
            replay_store: super::super::replay::ReplayStore::new(
                std::time::Duration::from_secs(300),
                0,
                0,
            ),
            relay_semaphore: None,
        },
        None,
        16,
        crate::server::transport::XhttpRegistryLimits::unbounded(),
        crate::server::salt_replay::SaltReplayStore::new(std::time::Duration::from_secs(60), 0),
    ));
    let auth = Arc::new(AuthPolicy::new(
        Arc::new(ArcSwap::from_pointee(UserKeySlice(Arc::from(
            Vec::<crate::crypto::UserKey>::new().into_boxed_slice(),
        )))),
        false,
        Arc::from("Authorization required"),
    ));
    let app = build_app(routes, services, auth, None, None);
    let server =
        tokio::spawn(async move { serve_listener(listener, app, ShutdownSignal::never()).await });

    let (mut socket, _) = connect_async(format!("ws://{listen_addr}/vless")).await?;

    // VLESS MUX request header. Both Xray-core and sing-box omit the
    // port/atyp/address for the Mux command and start the mux frame stream
    // right after the command byte; real sub-connection targets ride inside
    // the mux New frames that follow.
    let mut request = Vec::new();
    request.push(VERSION);
    request.extend_from_slice(&parse_uuid("550e8400-e29b-41d4-a716-446655440000")?);
    request.push(0);
    request.push(COMMAND_MUX);

    let mut new_frame = BytesMut::new();
    let target =
        TargetAddr::from(std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, upstream_addr.port())));
    encode_frame(
        &mut new_frame,
        1,
        SessionStatus::New,
        OPTION_DATA,
        Some(crate::protocol::vless_mux::Network::Tcp),
        Some(&target),
        Some(b"ping"),
    )?;
    request.extend_from_slice(&new_frame);
    socket.send(WsMessage::Binary(request.into())).await?;

    // The response header leads the first reply, never a message of its own.
    let Some(Ok(WsMessage::Binary(reply))) = socket.next().await else {
        anyhow::bail!("missing mux upstream reply frame");
    };
    assert_eq!(&reply[..2], &[VERSION, 0x00]);
    let reply = reply.slice(2..);
    let ParsedFrame { meta, data, consumed } =
        parse_frame(&reply)?.expect("complete mux frame in single binary message");
    assert_eq!(consumed, reply.len());
    assert_eq!(meta.session_id, 1);
    assert_eq!(meta.status, SessionStatus::Keep);
    assert_eq!(data, Some(b"pong".as_ref()));

    #[cfg(feature = "control")]
    {
        let rows = super::wait_for_topology_sessions(&metrics, 1).await;
        super::assert_topology_session(&rows[0], "test", "vless", "http1", "mux", 1);
    }

    socket.close(None).await?;
    assert_eq!(upstream_task.await??, *b"ping");
    #[cfg(feature = "control")]
    {
        super::wait_for_topology_sessions(&metrics, 0).await;
    }
    server.abort();
    Ok(())
}

/// A VLESS-over-WS path the shared padding globals pad (see
/// `enable_combined_padding_globals`).
pub(in crate::server::tests) const VLESS_MUX_PADDED_PATH: &str = "/vless-mux-pad";

/// VLESS mux on a padded path: the whole downlink (response header, sub-connection
/// data, End frames) must be carrier-padded, or a padded client's decoder desyncs.
#[tokio::test]
async fn vless_websocket_mux_tcp_relay_padded() -> Result<()> {
    // Padding is a first-call-wins process global shared with the cluster tests; this
    // wires the same config, which also covers this path.
    super::resumption::cluster::enable_combined_padding_globals();
    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let upstream_addr = upstream.local_addr()?;
    let upstream_task = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await?;
        let mut request = [0_u8; 4];
        stream.read_exact(&mut request).await?;
        stream.write_all(b"pong").await?;
        Result::<_, anyhow::Error>::Ok(request)
    });

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let listen_addr = listener.local_addr()?;
    let config = sample_config(listen_addr);
    let metrics = Metrics::new(&config);
    let vless_user = VlessUser::new(
        "550e8400-e29b-41d4-a716-446655440000".into(),
        std::sync::Arc::from("test"),
        None,
        None,
    )?;
    let vless_routes =
        super::vless_ws_route_map(VLESS_MUX_PADDED_PATH, std::slice::from_ref(&vless_user));
    let routes = Arc::new(ArcSwap::from_pointee(RouteRegistry {
        tcp: Arc::new(BTreeMap::new()),
        udp: Arc::new(BTreeMap::new()),
        vless: vless_routes,
        xhttp_vless: Arc::new(BTreeMap::new()),
        xhttp_ss: Arc::new(std::collections::BTreeMap::new()),
        xhttp_ss_udp: Arc::new(std::collections::BTreeMap::new()),
        owf: Arc::new(BTreeMap::new()),
    }));
    let services = Arc::new(Services::new(
        metrics,
        DnsCache::new(std::time::Duration::from_secs(30)),
        false,
        None,
        UdpServices {
            nat_table: NatTable::new(std::time::Duration::from_secs(300)),
            replay_store: super::super::replay::ReplayStore::new(
                std::time::Duration::from_secs(300),
                0,
                0,
            ),
            relay_semaphore: None,
        },
        None,
        16,
        crate::server::transport::XhttpRegistryLimits::unbounded(),
        crate::server::salt_replay::SaltReplayStore::new(std::time::Duration::from_secs(60), 0),
    ));
    let auth = Arc::new(AuthPolicy::new(
        Arc::new(ArcSwap::from_pointee(UserKeySlice(Arc::from(
            Vec::<crate::crypto::UserKey>::new().into_boxed_slice(),
        )))),
        false,
        Arc::from("Authorization required"),
    ));
    let app = build_app(routes, services, auth, None, None);
    let server =
        tokio::spawn(async move { serve_listener(listener, app, ShutdownSignal::never()).await });

    let (mut socket, _) =
        connect_async(format!("ws://{listen_addr}{VLESS_MUX_PADDED_PATH}")).await?;

    // VLESS MUX request header. Both Xray-core and sing-box omit the
    // port/atyp/address for the Mux command and start the mux frame stream
    // right after the command byte; real sub-connection targets ride inside
    // the mux New frames that follow.
    let mut request = Vec::new();
    request.push(VERSION);
    request.extend_from_slice(&parse_uuid("550e8400-e29b-41d4-a716-446655440000")?);
    request.push(0);
    request.push(COMMAND_MUX);

    let mut new_frame = BytesMut::new();
    let target =
        TargetAddr::from(std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, upstream_addr.port())));
    encode_frame(
        &mut new_frame,
        1,
        SessionStatus::New,
        OPTION_DATA,
        Some(crate::protocol::vless_mux::Network::Tcp),
        Some(&target),
        Some(b"ping"),
    )?;
    request.extend_from_slice(&new_frame);
    let mut framed = Vec::new();
    outline_wire::padding::encode_frame_into(&mut framed, &request, &[])
        .expect("padding frame within u16 bounds");
    socket.send(WsMessage::Binary(framed.into())).await?;

    // On a padded path every downlink message is a padding frame, the mux
    // response header, the sub-connection data and End frames included.
    let mut decoder = outline_wire::padding::PaddingDecoder::new();
    let mut plain = Vec::new();
    let parsed = loop {
        let Some(Ok(WsMessage::Binary(message))) = socket.next().await else {
            anyhow::bail!("downlink ended before a complete padded mux frame");
        };
        decoder.push(&message, &mut plain);
        if plain.len() > 2
            && let Some(frame) = parse_frame(&plain[2..])?
        {
            break frame;
        }
    };
    assert_eq!(&plain[..2], &[VERSION, 0x00]);
    let ParsedFrame { meta, data, consumed } = parsed;
    assert_eq!(consumed, plain.len() - 2);
    assert_eq!(meta.session_id, 1);
    assert_eq!(meta.status, SessionStatus::Keep);
    assert_eq!(data, Some(b"pong".as_ref()));

    // The upstream closes after "pong": the End frame for the sub-connection
    // must arrive padded as well and decode as the next mux frame.
    assert_eq!(upstream_task.await??, *b"ping");
    let mut offset = 2 + consumed;
    let end = loop {
        if let Some(frame) = parse_frame(&plain[offset..])? {
            offset += frame.consumed;
            break frame;
        }
        let Some(Ok(WsMessage::Binary(message))) = socket.next().await else {
            anyhow::bail!("downlink ended before the padded End frame");
        };
        decoder.push(&message, &mut plain);
    };
    assert_eq!(end.meta.session_id, 1);
    assert_eq!(end.meta.status, SessionStatus::End);
    assert_eq!(offset, plain.len());

    socket.close(None).await?;
    server.abort();
    Ok(())
}

/// Active-probe regression: a VLESS request with the wrong version byte
/// must be answered with a graceful WebSocket Close frame, AND the close
/// must arrive only after the probe-resistance sink has held the
/// connection open for the handshake-equivalent timeout (or the byte
/// cap).  Pre-fix the writer task exited silently on parser error and
/// the peer saw an instant FIN/RST — a sharp signature that distinguishes
/// VLESS from a benign WebSocket endpoint and from a stalled SS-AEAD
/// handshake.  We override the sink timeout to ~250 ms so the test runs
/// in seconds rather than 30 s.
#[tokio::test]
async fn vless_websocket_invalid_version_sinks_then_closes() -> Result<()> {
    let _guard = super::super::transport::sink::TestTimeoutOverride::set(
        std::time::Duration::from_millis(250),
    );
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let listen_addr = listener.local_addr()?;
    let config = sample_config(listen_addr);
    let metrics = Metrics::new(&config);
    let vless_user = VlessUser::new(
        "550e8400-e29b-41d4-a716-446655440000".into(),
        std::sync::Arc::from("test"),
        None,
        None,
    )?;
    let vless_routes = super::vless_ws_route_map("/vless", std::slice::from_ref(&vless_user));
    let routes = Arc::new(ArcSwap::from_pointee(RouteRegistry {
        tcp: Arc::new(BTreeMap::new()),
        udp: Arc::new(BTreeMap::new()),
        vless: vless_routes,
        xhttp_vless: Arc::new(BTreeMap::new()),
        xhttp_ss: Arc::new(std::collections::BTreeMap::new()),
        xhttp_ss_udp: Arc::new(std::collections::BTreeMap::new()),
        owf: Arc::new(BTreeMap::new()),
    }));
    let services = Arc::new(Services::new(
        metrics,
        DnsCache::new(std::time::Duration::from_secs(30)),
        false,
        None,
        UdpServices {
            nat_table: NatTable::new(std::time::Duration::from_secs(300)),
            replay_store: super::super::replay::ReplayStore::new(
                std::time::Duration::from_secs(300),
                0,
                0,
            ),
            relay_semaphore: None,
        },
        None,
        16,
        crate::server::transport::XhttpRegistryLimits::unbounded(),
        crate::server::salt_replay::SaltReplayStore::new(std::time::Duration::from_secs(60), 0),
    ));
    let auth = Arc::new(AuthPolicy::new(
        Arc::new(ArcSwap::from_pointee(UserKeySlice(Arc::from(
            Vec::<crate::crypto::UserKey>::new().into_boxed_slice(),
        )))),
        false,
        Arc::from("Authorization required"),
    ));
    let app = build_app(routes, services, auth, None, None);
    let server =
        tokio::spawn(async move { serve_listener(listener, app, ShutdownSignal::never()).await });

    let (mut socket, _) = connect_async(format!("ws://{listen_addr}/vless")).await?;

    let mut probe = Vec::new();
    probe.push(0x01); // wrong VLESS version — parser bails on InvalidVersion
    probe.extend_from_slice(&[0_u8; 16]);
    probe.push(0); // opt_len
    probe.push(COMMAND_TCP);
    probe.extend_from_slice(&443_u16.to_be_bytes());
    probe.push(0x01);
    probe.extend_from_slice(&[127, 0, 0, 1]);
    let send_at = std::time::Instant::now();
    socket.send(WsMessage::Binary(probe.into())).await?;

    let next = tokio::time::timeout(std::time::Duration::from_secs(5), socket.next())
        .await
        .map_err(|_| anyhow::anyhow!("timeout waiting for vless close frame"))?;
    let close_after = send_at.elapsed();
    match next {
        Some(Ok(WsMessage::Close(_))) => {},
        other => {
            anyhow::bail!("expected graceful Close frame on invalid vless version, got: {other:?}")
        },
    }
    // Sink timeout was set to 250 ms; allow plenty of slack but require
    // the close arrived strictly *after* the sink held us — a regression
    // to instant-close would land here under ~50 ms.
    assert!(
        close_after >= std::time::Duration::from_millis(150),
        "close arrived after only {close_after:?}, sink-mode appears to have been bypassed"
    );

    server.abort();
    Ok(())
}

/// Companion regression: when a probe sprays more than the sink byte cap,
/// the close arrives well before the timeout — the cap must short-circuit
/// the sink so a flooding probe cannot pin server resources for the full
/// handshake-equivalent window.
#[tokio::test]
async fn vless_websocket_probe_sink_byte_cap_short_circuits() -> Result<()> {
    // Long timeout so the only way the close can come back quickly is via
    // the byte cap; if the cap is broken the test would either hang for
    // 30 s (production timeout) or fail the elapsed-time assertion.
    let _guard =
        super::super::transport::sink::TestTimeoutOverride::set(std::time::Duration::from_secs(30));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let listen_addr = listener.local_addr()?;
    let config = sample_config(listen_addr);
    let metrics = Metrics::new(&config);
    let vless_user = VlessUser::new(
        "550e8400-e29b-41d4-a716-446655440000".into(),
        std::sync::Arc::from("test"),
        None,
        None,
    )?;
    let vless_routes = super::vless_ws_route_map("/vless", std::slice::from_ref(&vless_user));
    let routes = Arc::new(ArcSwap::from_pointee(RouteRegistry {
        tcp: Arc::new(BTreeMap::new()),
        udp: Arc::new(BTreeMap::new()),
        vless: vless_routes,
        xhttp_vless: Arc::new(BTreeMap::new()),
        xhttp_ss: Arc::new(std::collections::BTreeMap::new()),
        xhttp_ss_udp: Arc::new(std::collections::BTreeMap::new()),
        owf: Arc::new(BTreeMap::new()),
    }));
    let services = Arc::new(Services::new(
        metrics,
        DnsCache::new(std::time::Duration::from_secs(30)),
        false,
        None,
        UdpServices {
            nat_table: NatTable::new(std::time::Duration::from_secs(300)),
            replay_store: super::super::replay::ReplayStore::new(
                std::time::Duration::from_secs(300),
                0,
                0,
            ),
            relay_semaphore: None,
        },
        None,
        16,
        crate::server::transport::XhttpRegistryLimits::unbounded(),
        crate::server::salt_replay::SaltReplayStore::new(std::time::Duration::from_secs(60), 0),
    ));
    let auth = Arc::new(AuthPolicy::new(
        Arc::new(ArcSwap::from_pointee(UserKeySlice(Arc::from(
            Vec::<crate::crypto::UserKey>::new().into_boxed_slice(),
        )))),
        false,
        Arc::from("Authorization required"),
    ));
    let app = build_app(routes, services, auth, None, None);
    let server =
        tokio::spawn(async move { serve_listener(listener, app, ShutdownSignal::never()).await });

    let (mut socket, _) = connect_async(format!("ws://{listen_addr}/vless")).await?;

    let mut probe = Vec::new();
    probe.push(0x01);
    probe.extend_from_slice(&[0_u8; 16]);
    probe.push(0);
    probe.push(COMMAND_TCP);
    probe.extend_from_slice(&443_u16.to_be_bytes());
    probe.push(0x01);
    probe.extend_from_slice(&[127, 0, 0, 1]);
    socket.send(WsMessage::Binary(probe.into())).await?;

    // Spam well past the 64 KiB cap so the sink trips on bytes, not time.
    let junk = bytes::Bytes::from(vec![0_u8; 16 * 1024]);
    let send_at = std::time::Instant::now();
    for _ in 0..6 {
        socket.send(WsMessage::Binary(junk.clone())).await?;
    }

    let next = tokio::time::timeout(std::time::Duration::from_secs(10), socket.next())
        .await
        .map_err(|_| anyhow::anyhow!("timeout waiting for vless close frame"))?;
    let elapsed = send_at.elapsed();
    match next {
        Some(Ok(WsMessage::Close(_))) => {},
        other => anyhow::bail!("expected Close frame after byte-cap, got: {other:?}"),
    }
    // Cap is 64 KiB; allow up to 10 s of slack for slow CI but hard-cut at
    // production timeout (30 s) — anything longer is a broken cap.
    assert!(
        elapsed < std::time::Duration::from_secs(20),
        "byte cap did not short-circuit; close arrived after {elapsed:?}"
    );

    server.abort();
    Ok(())
}
