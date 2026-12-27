//! End-to-end SS-over-XHTTP `shared_resume` over a real two-node mesh cluster.
//!
//! The WebSocket twin of this test lived in the removed
//! `server/tests/resumption/cluster.rs`. It boots an in-process home + edge
//! pair, parks an SS TCP session on the home, and drives an SS-over-XHTTP
//! relay on the edge whose upstream is taken over the mesh — proving that the
//! cluster resume path still splices the parked upstream end-to-end now that
//! the only carrier is XHTTP. (VLESS mesh splice/resume is covered at the unit
//! level in `mesh_relay/tests/mod.rs` and `transport/tests/tcp.rs`.)

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};

use outline_wire::cluster::ShardId;

use crate::config::CipherKind;
use crate::crypto::{AeadStreamDecryptor, AeadStreamEncryptor, UserKey};
use crate::metrics::Protocol;
use crate::protocol::TargetAddr;
use crate::server::cluster::ClusterCtx;
use crate::server::cluster::mesh::{
    MeshEndpoint, MeshFraming, MeshIdentity, MeshPeerPool, MeshProtocol,
};
use crate::server::peer_user_cache::PeerUserCache;
use crate::server::resumption::SessionId;
use crate::server::shutdown::ShutdownSignal;
use crate::server::state::Services;
use crate::server::transport::mesh_relay::{edge_upstream, open_edge_relay, run_mesh_listener};
use crate::server::transport::resume_headers::EdgeResumeAdvert;
use crate::server::transport::tcp::{WsTcpRouteCtx, run_tcp_relay};
use crate::server::transport::xhttp::{SessionSlot, XhttpDuplex, XhttpRegistry};

use super::{enabled_resumption, home_runtime, loopback, park_test_session, test_metrics};

/// One SS-AEAD chunk carrying the target address plus `payload`.
fn ss_frame(user: &UserKey, target: SocketAddr, payload: &[u8]) -> Bytes {
    let mut plaintext = TargetAddr::from(target).to_wire_bytes().unwrap();
    plaintext.extend_from_slice(payload);
    let mut encryptor = AeadStreamEncryptor::new(user, None).unwrap();
    let mut buf = BytesMut::new();
    encryptor.encrypt_chunk(&plaintext, &mut buf).unwrap();
    buf.freeze()
}

/// Decrypts the downlink ciphertext the edge sealed under `user`'s key.
fn decrypt(user: &UserKey, chunks: &[Bytes]) -> Vec<u8> {
    let mut decryptor = AeadStreamDecryptor::new(Arc::from(vec![user.clone()]));
    let mut plaintext = Vec::new();
    for chunk in chunks {
        decryptor.feed_ciphertext(chunk);
        let mut out = Vec::new();
        decryptor.drain_plaintext(&mut out).unwrap();
        plaintext.extend_from_slice(&out);
    }
    plaintext
}

/// The core `shared_resume` scenario on the XHTTP carrier: the edge
/// authenticates the client, opens a mesh relay to the home, and the home
/// splices the parked upstream — the client's request reaches the parked
/// socket and its echo comes back, without a fresh upstream connect.
#[tokio::test]
async fn xhttp_ss_shared_resume_splices_the_parked_upstream() {
    let psk = b"xhttp-ss-shared-resume-psk";

    // ── Home (shard 0): park an SS TCP session, serve the mesh listener. ──
    let home_registry = Arc::new(crate::server::resumption::OrphanRegistry::new(
        enabled_resumption(),
        test_metrics(),
    ));
    let (home_cluster, home_services) = home_runtime(psk, 8, Arc::clone(&home_registry));
    let home_addr = home_cluster.endpoint.local_addr().unwrap();
    tokio::spawn({
        let cluster = Arc::clone(&home_cluster);
        let services = Arc::clone(&home_services);
        async move {
            let _ = run_mesh_listener(cluster, services, ShutdownSignal::never()).await;
        }
    });

    let session_id = SessionId::from_bytes([7u8; 16]);
    // The echo target: the far end of the parked upstream socket, played by the
    // test — it reads the client's request and echoes it verbatim.
    let mut upstream = park_test_session(&home_registry, session_id, "client-b").await;
    let echo_task = tokio::spawn(async move {
        let data = tokio::time::timeout(Duration::from_secs(5), upstream.read(4))
            .await
            .expect("the parked upstream must receive the relayed request");
        upstream.write(&data).await;
    });

    // ── Edge (shard 1): cluster wired to the home, plus its own SS credentials. ──
    let edge_endpoint =
        MeshEndpoint::bind(loopback(), &MeshIdentity::derive(psk).unwrap()).unwrap();
    let edge_cluster = ClusterCtx {
        pool: Arc::new(MeshPeerPool::new(
            edge_endpoint.clone(),
            HashMap::from([(ShardId::new(0).unwrap(), home_addr)]),
            8,
        )),
        endpoint: edge_endpoint,
        relay_budget: Duration::from_secs(5),
        relay_permits: Arc::new(tokio::sync::Semaphore::new(8)),
        metrics: test_metrics(),
    };
    let edge_services = Arc::new(Services::new(
        test_metrics(),
        crate::server::dns_cache::DnsCache::new(Duration::from_secs(30)),
        false,
        None,
        crate::server::state::UdpServices {
            nat_table: crate::server::nat::NatTable::new(Duration::from_secs(300)),
            replay_store: crate::server::replay::ReplayStore::new(Duration::from_secs(300), 0, 0),
            relay_semaphore: None,
        },
        Some(Arc::new(crate::server::resumption::OrphanRegistry::new(
            enabled_resumption(),
            test_metrics(),
        ))),
        16,
        crate::server::transport::XhttpRegistryLimits::unbounded(),
        crate::server::salt_replay::SaltReplayStore::new(Duration::from_secs(60), 0),
    ));

    let user =
        UserKey::new("client-b", "relay-password", None, CipherKind::Chacha20IetfPoly1305, None)
            .unwrap();

    // Open the mesh relay: the edge routes the resume id to the home and gets
    // back the acked relay + park shape.
    let advert = EdgeResumeAdvert {
        session_id,
        resume_capable: true,
        ack_prefix: false,
        symmetric_replay: false,
        down_acked: 0,
        home_affinity: false,
    };
    let (pooled, shape) = open_edge_relay(
        &edge_cluster,
        ShardId::new(0).unwrap(),
        &advert,
        MeshFraming::Tcp,
        MeshProtocol::Ss,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 40404)),
    )
    .await
    .expect("the home holds a park, so the relay must be admitted");
    let edge = edge_upstream(
        pooled,
        shape,
        &advert,
        &edge_cluster,
        &edge_services.metrics,
        &edge_services.orphan_registry,
    );

    // Drive the SS-over-XHTTP relay on the edge.
    let registry =
        XhttpRegistry::with_limits(crate::server::transport::XhttpRegistryLimits::unbounded());
    let session = match registry.get_or_create("ss-mesh", Ipv4Addr::LOCALHOST.into(), None, None) {
        SessionSlot::Ready { session, .. } => session,
        SessionSlot::Rejected(_) => unreachable!("an unbounded registry never rejects"),
    };
    let duplex = XhttpDuplex::with_udp_records(Arc::clone(&session), false);
    let server = edge_services.tcp_server_ctx();
    let route = WsTcpRouteCtx {
        users: Arc::from(vec![user.clone()]),
        protocol: Protocol::XhttpH2,
        path: Arc::from("/ss"),
        candidate_users: Arc::from(vec![Arc::from("client-b")]),
        peer_user_cache: Arc::new(PeerUserCache::with_capacity(64)),
        padding: outline_wire::padding::PaddingScheme::disabled(),
    };
    let relay = tokio::spawn({
        let server = Arc::clone(&server);
        let resume = edge.resume;
        let upstream_src = edge.source;
        async move {
            let _ = run_tcp_relay::<XhttpDuplex>(
                duplex,
                &server,
                &route,
                resume,
                Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 40404))),
                upstream_src,
            )
            .await;
        }
    });

    // Feed the SS handshake ("ping" to an unreachable target: only the mesh
    // resume may carry it, never a fresh outbound connect).
    let handshake = ss_frame(&user, SocketAddr::from((Ipv4Addr::LOCALHOST, 1)), b"ping");
    session.ingest_uplink_inorder(handshake).await.unwrap();

    // Wait for the echoed request to come back down the edge, sealed under the
    // edge's own key. The uplink stays open so the relay does not tear the mesh
    // down before the echo arrives.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut received = Vec::new();
    let mut downlink = Vec::new();
    while received.len() < 4 {
        session.drain_downlink(&mut downlink);
        if !downlink.is_empty() {
            received = decrypt(&user, &downlink);
            downlink.clear();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the edge never delivered the echoed request; got {received:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(received, b"ping", "the resumed session must carry the echo end-to-end");

    session.close();
    echo_task.await.unwrap();
    relay.abort();
}
