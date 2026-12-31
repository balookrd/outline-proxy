//! A download-only relay session (no uplink frames after setup) must survive
//! past the relay keepalive `pong_deadline` on the XHTTP carrier.
//!
//! `XhttpDuplex::has_pong_liveness()` is false because XHTTP keepalive is an
//! out-of-band session touch; these tests drive the actual SS-TCP and VLESS
//! relay loops with an `XhttpDuplex` and verify that advancing virtual time
//! past the deadline neither tears the relay down nor blocks the next echo.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use bytes::{Bytes, BytesMut};
use tokio::net::TcpListener;

use crate::config::CipherKind;
use crate::crypto::{AeadStreamDecryptor, AeadStreamEncryptor, UserKey};
use crate::metrics::{Metrics, Protocol};
use crate::protocol::TargetAddr;
use crate::protocol::vless::VlessUser;
use crate::server::dns_cache::DnsCache;
use crate::server::nat::NatTable;
use crate::server::peer_user_cache::PeerUserCache;
use crate::server::replay::ReplayStore;
use crate::server::salt_replay::SaltReplayStore;
use crate::server::state::{Services, UdpServices};
use crate::server::tests::sample_config;
use crate::server::transport::XhttpRegistryLimits;
use crate::server::transport::resume_headers::ResumeContext;
use crate::server::transport::tcp::{WsTcpRouteCtx, run_tcp_relay};
use crate::server::transport::upstream_source::UpstreamSource;
use crate::server::transport::vless::{VlessWsRouteCtx, run_vless_relay};
use crate::server::transport::xhttp::{SessionSlot, XhttpDuplex, XhttpRegistry};

fn test_metrics() -> Arc<Metrics> {
    Metrics::new(&sample_config(SocketAddr::from((Ipv4Addr::LOCALHOST, 3000))))
}

fn test_services() -> Arc<Services> {
    Arc::new(Services::new(
        test_metrics(),
        DnsCache::new(Duration::from_secs(30)),
        false,
        None,
        UdpServices {
            nat_table: NatTable::new(Duration::from_secs(300)),
            replay_store: ReplayStore::new(Duration::from_secs(300), 0, 0),
            relay_semaphore: None,
        },
        None,
        16,
        XhttpRegistryLimits::unbounded(),
        SaltReplayStore::new(Duration::from_secs(60), 0),
    ))
}

fn new_session() -> Arc<crate::server::transport::xhttp::XhttpSession> {
    let registry = XhttpRegistry::with_limits(XhttpRegistryLimits::unbounded());
    match registry.get_or_create("download-only", Ipv4Addr::LOCALHOST.into(), None, None) {
        SessionSlot::Ready { session, .. } => session,
        SessionSlot::Rejected(_) => unreachable!("an unbounded registry never rejects"),
    }
}

async fn spawn_echo() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut reader, mut writer) = socket.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });
    addr
}

async fn advance_past_pong_deadline() {
    for _ in 0..40 {
        tokio::time::advance(Duration::from_secs(10)).await;
        tokio::task::yield_now().await;
    }
}

fn ss_frame(encryptor: &mut AeadStreamEncryptor, target: SocketAddr, payload: &[u8]) -> Bytes {
    let mut plaintext = TargetAddr::from(target).to_wire_bytes().unwrap();
    plaintext.extend_from_slice(payload);
    let mut buf = BytesMut::new();
    encryptor.encrypt_chunk(&plaintext, &mut buf).unwrap();
    buf.freeze()
}

fn decrypt(decryptor: &mut AeadStreamDecryptor, chunks: &[Bytes]) -> Vec<u8> {
    let mut plaintext = Vec::new();
    for chunk in chunks {
        decryptor.feed_ciphertext(chunk);
        let mut out = Vec::new();
        decryptor.drain_plaintext(&mut out).unwrap();
        plaintext.extend_from_slice(&out);
    }
    plaintext
}

#[tokio::test]
async fn ss_download_only_xhttp_relay_survives_pong_deadline() -> Result<()> {
    let target = spawn_echo().await;
    let services = test_services();
    let user = UserKey::new("alice", "secret", None, CipherKind::Aes256Gcm, None)?;
    let route = WsTcpRouteCtx {
        users: Arc::from(vec![user.clone()]),
        protocol: Protocol::XhttpH2,
        path: Arc::from("/ss"),
        candidate_users: Arc::from(vec![user.id_arc()]),
        peer_user_cache: Arc::new(PeerUserCache::with_capacity(64)),
        padding: outline_wire::padding::PaddingScheme::disabled(),
    };
    let session = new_session();
    let duplex = XhttpDuplex::with_udp_records(Arc::clone(&session), false);
    let server = services.tcp_server_ctx();
    let relay = tokio::spawn(async move {
        let _ = run_tcp_relay::<XhttpDuplex>(
            duplex,
            &server,
            &route,
            ResumeContext::default(),
            None,
            UpstreamSource::Direct,
        )
        .await;
    });

    let mut encryptor = AeadStreamEncryptor::new(&user, None).unwrap();
    let mut decryptor = AeadStreamDecryptor::new(Arc::from(vec![user.clone()]));
    session
        .ingest_uplink_inorder(ss_frame(&mut encryptor, target, b"first"))
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let first = loop {
        let mut raw = Vec::new();
        session.drain_downlink(&mut raw);
        if !raw.is_empty() {
            let plain = decrypt(&mut decryptor, &raw);
            if plain.len() >= 5 {
                break plain;
            }
        }
        assert!(tokio::time::Instant::now() < deadline, "first echo never arrived");
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    assert_eq!(&first, b"first");

    // Download-only: no uplink frames while virtual time passes the pong
    // deadline. With a wire-pong carrier this would close the relay.
    tokio::time::pause();
    advance_past_pong_deadline().await;
    assert!(
        !relay.is_finished(),
        "download-only SS XHTTP relay must not be reaped by the pong deadline"
    );
    tokio::time::resume();

    session
        .ingest_uplink_inorder(ss_frame(&mut encryptor, target, b"second"))
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut second = Vec::new();
    loop {
        let mut raw = Vec::new();
        session.drain_downlink(&mut raw);
        if !raw.is_empty() {
            let mut plain = decrypt(&mut decryptor, &raw);
            second.append(&mut plain);
            if second.len() >= 6 {
                break;
            }
        }
        assert!(tokio::time::Instant::now() < deadline, "second echo never arrived");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        second.ends_with(b"second"),
        "relay must still carry downlink after pong deadline, got {second:?}"
    );
    session.close();
    relay.abort();
    Ok(())
}

async fn wait_for_vless_echo(
    session: &crate::server::transport::xhttp::XhttpSession,
    want_suffix: &[u8],
) -> Vec<u8> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut received = Vec::new();
    let mut downlink = Vec::new();
    loop {
        session.drain_downlink(&mut downlink);
        for chunk in downlink.drain(..) {
            received.extend_from_slice(&chunk);
        }
        if received.ends_with(want_suffix) {
            return received;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "VLESS echo never arrived; got {received:?}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn vless_download_only_xhttp_relay_survives_pong_deadline() -> Result<()> {
    let target = spawn_echo().await;
    let services = test_services();
    let uuid = "11111111-1111-1111-1111-111111111111";
    let user = VlessUser::new(uuid.to_string(), Arc::from("alice"), None, None)?;
    let route = VlessWsRouteCtx {
        users: Arc::from(vec![user]),
        protocol: Protocol::XhttpH2,
        path: Arc::from("/vless"),
        candidate_users: Arc::from(Vec::new()),
        padding: outline_wire::padding::PaddingScheme::disabled(),
        peer: None,
    };
    let session = new_session();
    let duplex = XhttpDuplex::with_udp_records(Arc::clone(&session), false);
    let server = services.vless_server_ctx();
    let relay = tokio::spawn(async move {
        let _ = run_vless_relay::<XhttpDuplex>(
            duplex,
            &server,
            &route,
            ResumeContext::default(),
            UpstreamSource::Direct,
            None,
        )
        .await;
    });

    let mut header = Vec::new();
    header.push(0u8); // VLESS version
    header.extend_from_slice(&[0x11; 16]);
    header.push(0u8); // addons length
    header.push(1u8); // TCP command
    // VLESS puts the port before the address type+bytes (unlike SOCKS5).
    header.extend_from_slice(&target.port().to_be_bytes());
    header.push(1u8); // IPv4 address type
    let std::net::SocketAddr::V4(v4) = target else {
        unreachable!("echo target is IPv4");
    };
    header.extend_from_slice(&v4.ip().octets());
    header.extend_from_slice(b"first");
    session.ingest_uplink_inorder(Bytes::from(header)).await.unwrap();
    wait_for_vless_echo(&session, b"first").await;

    tokio::time::pause();
    advance_past_pong_deadline().await;
    assert!(
        !relay.is_finished(),
        "download-only VLESS XHTTP relay must not be reaped by the pong deadline"
    );
    tokio::time::resume();

    session
        .ingest_uplink_inorder(Bytes::from_static(b"second"))
        .await
        .unwrap();
    wait_for_vless_echo(&session, b"second").await;
    session.close();
    relay.abort();
    Ok(())
}
