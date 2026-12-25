use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use bytes::{Bytes, BytesMut};
use outline_wire::TargetAddr;
use outline_wire::cluster::{ObfuscationKey, ShardId};
use outline_wire::owf::{
    OwfAuthKey, OwfFrame, OwfOpenMode, OwfOpenOk, OwfOpenStatus, OwfResetCode, OwfResumeHit,
    OwfSecret, OwfStreamDecoder, try_encode_frame_into,
};

fn encode_frame_into(frame: &OwfFrame, out: &mut BytesMut) {
    try_encode_frame_into(frame, out).unwrap();
}
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Semaphore, mpsc};
use tokio::time::Instant;

use super::super::run_mesh_listener;
use super::{loopback, test_metrics};
use crate::metrics::Protocol;
use crate::server::cluster::ClusterCtx;
use crate::server::cluster::mesh::{
    FreshSessionKind, MeshEndpoint, MeshFraming, MeshIdentity, MeshPeerPool, MeshProtocol,
    MeshShape, OpenHeader, OwfMeshReply, read_fresh_target_frame, read_owf_mesh_reply,
    write_fresh_target_frame, write_owf_mesh_reply,
};
use crate::server::dns_cache::DnsCache;
use crate::server::nat::NatTable;
use crate::server::outbound_filter::OutboundFilter;
use crate::server::replay::ReplayStore;
use crate::server::resumption::{OrphanRegistry, ResumptionConfig, SessionId};
use crate::server::salt_replay::SaltReplayStore;
use crate::server::shutdown::{ShutdownSignal, shutdown_channel};
use crate::server::state::{Services, UdpServices};
use crate::server::transport::XhttpRegistryLimits;
use crate::server::transport::owf::{OwfDownlinkSink, OwfUplinkSource, OwfUser, run_owf_session};

fn owf_test_user(name: &str, seed: u8) -> OwfUser {
    OwfUser {
        id: Arc::from(name),
        auth_key: OwfAuthKey::derive(&OwfSecret::from_bytes([seed; 32])),
        fwmark: None,
        ip_aliases: None,
    }
}

fn owf_resumption_config() -> ResumptionConfig {
    ResumptionConfig {
        enabled: true,
        downlink_buffer_bytes: 65_536,
        ..ResumptionConfig::defaults_disabled()
    }
}

struct OwfClusterNode {
    shard: ShardId,
    key: ObfuscationKey,
    cluster: Arc<ClusterCtx>,
    services: Arc<Services>,
    registry: Arc<OrphanRegistry>,
    _listener_task: outline_net::task::AbortOnDrop<()>,
}

impl OwfClusterNode {
    fn new(
        psk: &[u8],
        shard_num: u8,
        peers: HashMap<ShardId, SocketAddr>,
        block_private_ips: bool,
    ) -> Self {
        Self::new_with_registry(psk, shard_num, peers, block_private_ips, None)
    }

    fn new_with_registry(
        psk: &[u8],
        shard_num: u8,
        peers: HashMap<ShardId, SocketAddr>,
        block_private_ips: bool,
        shared_registry: Option<Arc<OrphanRegistry>>,
    ) -> Self {
        let shard = ShardId::new(shard_num).unwrap();
        let key = ObfuscationKey::derive_from_psk(psk);
        let metrics = test_metrics();
        let registry = shared_registry.unwrap_or_else(|| {
            Arc::new(
                OrphanRegistry::new(owf_resumption_config(), Arc::clone(&metrics))
                    .with_cluster(key.clone(), shard),
            )
        });
        let endpoint = MeshEndpoint::bind(loopback(), &MeshIdentity::derive(psk).unwrap()).unwrap();
        let cluster = Arc::new(ClusterCtx {
            pool: Arc::new(MeshPeerPool::new(endpoint.clone(), peers, 16)),
            endpoint,
            relay_budget: Duration::from_secs(5),
            relay_permits: Arc::new(Semaphore::new(16)),
            metrics: Arc::clone(&metrics),
        });
        let outbound_filter = Arc::new(OutboundFilter::new(block_private_ips, &[]).unwrap());
        let services = Arc::new(Services::with_outbound_filter(
            metrics,
            DnsCache::new(Duration::from_secs(30)),
            false,
            None,
            UdpServices {
                nat_table: NatTable::new(Duration::from_secs(300)),
                replay_store: ReplayStore::new(Duration::from_secs(300), 0, 0),
                relay_semaphore: None,
            },
            Some(Arc::clone(&registry)),
            16,
            XhttpRegistryLimits::unbounded(),
            SaltReplayStore::new(Duration::from_secs(60), 0),
            outbound_filter,
        ));
        services.set_cluster(Arc::clone(&cluster));
        let listener_task = tokio::spawn({
            let cluster = Arc::clone(&cluster);
            let services = Arc::clone(&services);
            async move {
                let _ = run_mesh_listener(cluster, services, ShutdownSignal::never()).await;
            }
        });
        Self {
            shard,
            key,
            cluster,
            services,
            registry,
            _listener_task: outline_net::task::AbortOnDrop::new(listener_task),
        }
    }

    fn mesh_addr(&self) -> SocketAddr {
        self.cluster.endpoint.local_addr().unwrap()
    }
}

struct OwfClientHandle {
    up_tx: mpsc::Sender<Result<Bytes, std::io::Error>>,
    dn_rx: mpsc::Receiver<Bytes>,
    decoder: OwfStreamDecoder,
    dn_buf: BytesMut,
    session_task: tokio::task::JoinHandle<()>,
}

impl OwfClientHandle {
    fn spawn(services: &Arc<Services>, user: OwfUser, peer_port: u16, is_udp: bool) -> Self {
        let (up_tx, mut up_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(32);
        let up_stream = futures_util::stream::poll_fn(move |cx| up_rx.poll_recv(cx));
        let uplink = OwfUplinkSource::H2(Body::from_stream(up_stream).into_data_stream());
        let (dn_tx, dn_rx) = mpsc::channel::<Bytes>(32);
        let sink = OwfDownlinkSink::H2(dn_tx);
        let peer_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, peer_port));
        let services = Arc::clone(services);
        let session_task = tokio::spawn(async move {
            run_owf_session(uplink, sink, services, user, peer_addr, Protocol::XhttpH2, None).await;
        });
        Self {
            up_tx,
            dn_rx,
            decoder: OwfStreamDecoder::new_for_response(is_udp),
            dn_buf: BytesMut::new(),
            session_task,
        }
    }

    async fn send_frame(&self, frame: &OwfFrame) {
        let mut buf = BytesMut::new();
        encode_frame_into(frame, &mut buf);
        self.up_tx
            .send(Ok(buf.freeze()))
            .await
            .expect("sending OWF uplink frame");
    }

    async fn next_frame(&mut self) -> Option<OwfFrame> {
        loop {
            match self
                .decoder
                .decode(&mut self.dn_buf)
                .expect("valid OWF downlink frame")
            {
                Some(OwfFrame::Pad(_)) => continue,
                Some(frame) => return Some(frame),
                None => {},
            }
            let chunk = tokio::time::timeout(Duration::from_secs(5), self.dn_rx.recv())
                .await
                .expect("timed out waiting for OWF downlink frame")?;
            self.dn_buf.extend_from_slice(&chunk);
        }
    }

    async fn expect_open_ok(&mut self) -> OwfOpenOk {
        match self.next_frame().await.expect("expected OPEN_OK frame") {
            OwfFrame::OpenOk(ok) => {
                let is_udp = matches!(ok.resume_hit, Some(OwfResumeHit::Udp));
                if is_udp {
                    self.decoder = OwfStreamDecoder::new_after_open(true);
                }
                ok
            },
            other => panic!("expected OPEN_OK, got {other:?}"),
        }
    }

    async fn read_data_exact(&mut self, expected_len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(expected_len);
        while out.len() < expected_len {
            match self.next_frame().await.expect("expected OWF DATA frame") {
                OwfFrame::Data(chunk) => out.extend_from_slice(&chunk),
                other => panic!("expected DATA frame, got {other:?}"),
            }
        }
        out
    }

    fn abort_carrier(self) {
        drop(self.up_tx);
        drop(self.dn_rx);
    }
}

async fn wait_for_parked_session(registry: &OrphanRegistry, id: SessionId) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !registry.has_park(id) {
        assert!(Instant::now() < deadline, "session was not parked before timeout");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn owf_cluster_cancel_resume_is_idempotent_and_preserves_a_live_session() {
    let psk = b"owf-cancel-resume-test-key";
    let home = OwfClusterNode::new(psk, 0, HashMap::new(), false);
    let edge = OwfClusterNode::new(psk, 1, HashMap::from([(home.shard, home.mesh_addr())]), false);
    let target = tokio::net::TcpListener::bind(loopback()).await.unwrap();
    let port = target.local_addr().unwrap().port();
    let echo = tokio::spawn(async move {
        let (mut socket, _) = target.accept().await.unwrap();
        let (mut reader, mut writer) = socket.split();
        tokio::io::copy(&mut reader, &mut writer).await.unwrap();
    });
    let alice = owf_test_user("alice", 3);
    let bob = owf_test_user("bob", 4);
    let mut live = OwfClientHandle::spawn(&home.services, alice.clone(), 42_100, false);
    live.send_frame(&OwfFrame::Open(OwfOpenMode::Fresh {
        is_udp: false,
        resume_capable: true,
        dgram_capable: false,
        target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, port),
        home_affinity: None,
        device_id: None,
    }))
    .await;
    let id = live.expect_open_ok().await.issued_session.unwrap();

    let cancel = |user, port| {
        let services = Arc::clone(&edge.services);
        async move {
            let mut client = OwfClientHandle::spawn(&services, user, port, false);
            client
                .send_frame(&OwfFrame::Open(OwfOpenMode::CancelResume { session_id: id }))
                .await;
            let response = client.expect_open_ok().await;
            assert_eq!(response.status, OwfOpenStatus::Ok);
            assert!(response.issued_session.is_none());
            assert!(response.resume_hit.is_none());
            assert!(client.next_frame().await.is_none());
            client.session_task.await.unwrap();
        }
    };

    // The owner cannot cancel an active stream, even through the correct home.
    cancel(alice.clone(), 42_101).await;
    live.send_frame(&OwfFrame::Data(Bytes::from_static(b"still live")))
        .await;
    assert_eq!(live.read_data_exact(10).await, b"still live");
    live.abort_carrier();
    wait_for_parked_session(&home.registry, id).await;

    // An authenticated but different account gets the same acknowledgement
    // without removing the owner's park.
    cancel(bob, 42_102).await;
    assert!(home.registry.has_park(id));

    cancel(alice.clone(), 42_103).await;
    assert!(!home.registry.has_park(id));
    cancel(alice, 42_104).await;
    assert!(!home.registry.has_park(id));
    assert!(!edge.registry.has_park(id));
    tokio::time::timeout(Duration::from_secs(5), echo)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn owf_mesh_header_and_reply_roundtrip() {
    for (framing, expected_shape) in
        [(MeshFraming::Tcp, MeshShape::OwfTcp), (MeshFraming::Udp, MeshShape::OwfUdp)]
    {
        let header = OpenHeader {
            framing,
            protocol: MeshProtocol::Owf,
            session_id: [0x5A; 16],
            resume_capable: true,
            ack_prefix: false,
            symmetric_replay: false,
            client_down_acked: 42_000,
            peer_addr: Some("203.0.113.9:443".parse().unwrap()),
            home_affinity: true,
        };
        assert_eq!(header.committed_shape(), Some(expected_shape));
        assert_eq!(header.protocol.label(), "owf");
        let encoded = header.encode();
        let parsed = OpenHeader::parse(&encoded).expect("OWF OpenHeader must parse");
        assert_eq!(parsed, header);

        // Setting both FLAG_VLESS (0x10) and FLAG_OWF (0x40) must be rejected.
        let mut conflicting = encoded.clone();
        conflicting[2] |= 0x10 | 0x40;
        let err = OpenHeader::parse(&conflicting)
            .expect_err("OpenHeader setting both FLAG_VLESS and FLAG_OWF must fail");
        assert!(err.to_string().contains("FLAG_VLESS"), "unexpected error: {err}");
    }

    for kind in [
        FreshSessionKind::OwfTcp(TargetAddr::Domain("example.com".to_owned(), 443)),
        FreshSessionKind::OwfUdp(TargetAddr::IpV4(Ipv4Addr::new(198, 51, 100, 1), 53)),
    ] {
        let (mut tx, mut rx) = tokio::io::duplex(256);
        write_fresh_target_frame(&mut tx, &kind).await.unwrap();
        drop(tx);
        let parsed = read_fresh_target_frame(&mut rx).await.unwrap();
        assert_eq!(parsed, kind);
    }

    let replies = [
        OwfMeshReply::FreshOk,
        OwfMeshReply::ResumeTcpHit {
            up_acked: 1234,
            replay_len: 5678,
            client_fin_received: false,
        },
        OwfMeshReply::ResumeTcpHit {
            up_acked: 4321,
            replay_len: 8765,
            client_fin_received: true,
        },
        OwfMeshReply::ResumeUdpHit,
        OwfMeshReply::OpenStatus(OwfOpenStatus::ConnectRefused),
        OwfMeshReply::OpenStatus(OwfOpenStatus::ResumeMiss),
        OwfMeshReply::OpenStatus(OwfOpenStatus::ResumeTruncated),
        OwfMeshReply::Reset(OwfResetCode::ResourceLimit),
    ];
    for reply in replies {
        let (mut tx, mut rx) = tokio::io::duplex(128);
        write_owf_mesh_reply(&mut tx, &reply).await.unwrap();
        drop(tx);
        let parsed = read_owf_mesh_reply(&mut rx).await.unwrap();
        assert_eq!(parsed, reply);
    }
}

#[tokio::test]
async fn owf_cluster_tcp_home_affinity_and_cross_edge_resume() {
    let psk = b"owf-cluster-tcp-test-psk";
    // Home (shard 1) allows loopback targets; edge (shard 2) blocks private/loopback IPs so
    // any accidental local connect on edge fails outright instead of passing silently.
    let home = OwfClusterNode::new(psk, 1, HashMap::new(), false);
    let mut edge_peers = HashMap::new();
    edge_peers.insert(home.shard, home.mesh_addr());
    let edge = OwfClusterNode::new(psk, 2, edge_peers, true);

    let target_listener = tokio::net::TcpListener::bind(loopback()).await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let (target_tx, mut target_rx) = mpsc::channel::<tokio::net::TcpStream>(2);
    let accept_task = tokio::spawn(async move {
        if let Ok((sock, _)) = target_listener.accept().await {
            let _ = target_tx.send(sock).await;
        }
    });

    let alice = owf_test_user("alice", 0x11);
    let bob = owf_test_user("bob", 0x22);

    // 1. Open Fresh TCP session on edge with home_affinity targeting shard 1.
    let mut client1 = OwfClientHandle::spawn(&edge.services, alice.clone(), 41001, false);
    let affinity = SessionId::random_with_shard(&mut rand::rng(), &edge.key, home.shard);
    client1
        .send_frame(&OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: true,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, target_addr.port()),
            home_affinity: Some(affinity),
            device_id: None,
        }))
        .await;

    let open_ok1 = client1.expect_open_ok().await;
    assert_eq!(open_ok1.status, OwfOpenStatus::Ok);
    let session_id = open_ok1
        .issued_session
        .expect("home_affinity fresh session must issue a session id");
    assert_eq!(session_id.shard(&home.key), home.shard);

    let mut target_sock = tokio::time::timeout(Duration::from_secs(5), target_rx.recv())
        .await
        .expect("home must connect to target")
        .expect("target socket");

    client1
        .send_frame(&OwfFrame::Data(Bytes::from_static(b"req-1")))
        .await;
    let mut up1 = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(5), target_sock.read_exact(&mut up1))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&up1, b"req-1");

    target_sock.write_all(b"hello-from-target").await.unwrap();
    let dn1 = client1.read_data_exact(b"hello-from-target".len()).await;
    assert_eq!(&dn1, b"hello-from-target");

    // 2. Break client carrier on edge without FIN -> home must park Parked::OwfTcp; edge stays empty.
    client1.abort_carrier();
    wait_for_parked_session(&home.registry, session_id).await;
    assert_eq!(edge.registry.len(), 0, "edge must not park a home-owned session");

    // Buffer extra downlink bytes on home while the session is parked.
    target_sock.write_all(b"buffered-on-home").await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 3. Bob tries to resume Alice's session_id via edge -> ResumeMiss, Alice's park stays intact.
    let mut bob_client = OwfClientHandle::spawn(&edge.services, bob, 41002, false);
    bob_client
        .send_frame(&OwfFrame::Open(OwfOpenMode::Resume {
            is_udp: false,
            dgram_capable: false,
            session_id,
            down_acked: b"hello-from-target".len() as u64,
            device_id: None,
        }))
        .await;
    let bob_ok = bob_client.expect_open_ok().await;
    assert_eq!(bob_ok.status, OwfOpenStatus::ResumeMiss);
    assert!(
        home.registry.has_park(session_id),
        "Bob's ResumeMiss must leave Alice's park intact"
    );
    let _ = bob_client.session_task.await;

    // 4. Alice resumes the same session_id via edge -> ResumeHit::Tcp + replay + bidirectional relay + FIN.
    let mut client2 = OwfClientHandle::spawn(&edge.services, alice, 41003, false);
    client2
        .send_frame(&OwfFrame::Open(OwfOpenMode::Resume {
            is_udp: false,
            dgram_capable: false,
            session_id,
            down_acked: b"hello-from-target".len() as u64,
            device_id: None,
        }))
        .await;
    let open_ok2 = client2.expect_open_ok().await;
    assert_eq!(open_ok2.status, OwfOpenStatus::Ok);
    let next_id = open_ok2
        .issued_session
        .expect("resumed session must issue next session id");
    assert_eq!(next_id.shard(&home.key), home.shard);
    assert_eq!(
        open_ok2.resume_hit,
        Some(OwfResumeHit::Tcp {
            up_acked: b"req-1".len() as u64,
            replay_len: 0,
        })
    );

    let replayed = client2.read_data_exact(b"buffered-on-home".len()).await;
    assert_eq!(&replayed, b"buffered-on-home");

    client2
        .send_frame(&OwfFrame::Data(Bytes::from_static(b"req-2")))
        .await;
    let mut up2 = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(5), target_sock.read_exact(&mut up2))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&up2, b"req-2");

    target_sock.write_all(b"resp-2").await.unwrap();
    let dn2 = client2.read_data_exact(b"resp-2".len()).await;
    assert_eq!(&dn2, b"resp-2");

    client2.send_frame(&OwfFrame::Fin).await;
    let mut eof_buf = [0u8; 8];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), target_sock.read(&mut eof_buf))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    target_sock.shutdown().await.unwrap();
    assert_eq!(client2.next_frame().await, Some(OwfFrame::Fin));
    let _ = client2.session_task.await;

    assert!(!home.registry.has_park(next_id), "mutual FIN must not re-park on home");
    assert_eq!(home.registry.len(), 0);
    assert_eq!(edge.registry.len(), 0);

    let _ = accept_task.await;
}

#[tokio::test]
async fn owf_cluster_udp_cross_edge_resume_preserves_home_socket_and_buffered_packets() {
    let psk = b"owf-cluster-udp-test-psk";
    let home = OwfClusterNode::new(psk, 1, HashMap::new(), false);
    let mut edge_peers = HashMap::new();
    edge_peers.insert(home.shard, home.mesh_addr());
    // Edge blocks private/loopback IPs to ensure UDP resumes strictly over home's socket.
    let edge = OwfClusterNode::new(psk, 2, edge_peers, true);

    let target_sock = tokio::net::UdpSocket::bind(loopback()).await.unwrap();
    let target_addr = target_sock.local_addr().unwrap();

    let alice = owf_test_user("alice", 0x33);

    // 1. Create UDP session directly on home (shard 1).
    let mut client1 = OwfClientHandle::spawn(&home.services, alice.clone(), 42001, true);
    client1
        .send_frame(&OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: true,
            resume_capable: true,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, target_addr.port()),
            home_affinity: None,
            device_id: None,
        }))
        .await;
    let open_ok1 = client1.expect_open_ok().await;
    assert_eq!(open_ok1.status, OwfOpenStatus::Ok);
    let session_id = open_ok1
        .issued_session
        .expect("UDP fresh session must issue session_id");
    assert_eq!(session_id.shard(&home.key), home.shard);

    client1
        .send_frame(&OwfFrame::Udp {
            target: None,
            payload: Bytes::from_static(b"u1"),
        })
        .await;
    let mut recv_buf = [0u8; 256];
    let (n, home_src_addr) =
        tokio::time::timeout(Duration::from_secs(5), target_sock.recv_from(&mut recv_buf))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(&recv_buf[..n], b"u1");

    target_sock.send_to(b"r1", home_src_addr).await.unwrap();
    match client1.next_frame().await {
        Some(OwfFrame::Udp { target: None, payload }) => assert_eq!(payload.as_ref(), b"r1"),
        other => panic!("expected UDP r1, got {other:?}"),
    }

    // 2. Break carrier on home without FIN -> ParkedOwfUdp parked on home.
    client1.abort_carrier();
    wait_for_parked_session(&home.registry, session_id).await;

    // 3. Target sends 3 packets to home's UDP socket port while parked.
    for msg in [b"q1", b"q2", b"q3"] {
        target_sock.send_to(msg, home_src_addr).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 4. Client resumes session_id via edge (shard 2).
    let mut client2 = OwfClientHandle::spawn(&edge.services, alice, 42002, true);
    client2
        .send_frame(&OwfFrame::Open(OwfOpenMode::Resume {
            is_udp: true,
            dgram_capable: false,
            session_id,
            down_acked: 0,
            device_id: None,
        }))
        .await;
    let open_ok2 = client2.expect_open_ok().await;
    assert_eq!(open_ok2.status, OwfOpenStatus::Ok);
    assert_eq!(open_ok2.resume_hit, Some(OwfResumeHit::Udp));
    let next_id = open_ok2
        .issued_session
        .expect("resumed UDP session must issue next_id");
    assert_eq!(next_id.shard(&home.key), home.shard);

    for expected in [b"q1", b"q2", b"q3"] {
        match client2.next_frame().await {
            Some(OwfFrame::Udp { target: None, payload }) => assert_eq!(payload.as_ref(), expected),
            other => panic!("expected buffered UDP packet {expected:?}, got {other:?}"),
        }
    }

    // 5. Subsequent packet sent via edge must egress from home's original UDP port!
    client2
        .send_frame(&OwfFrame::Udp {
            target: None,
            payload: Bytes::from_static(b"u2"),
        })
        .await;
    let (n2, src2) =
        tokio::time::timeout(Duration::from_secs(5), target_sock.recv_from(&mut recv_buf))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(&recv_buf[..n2], b"u2");
    assert_eq!(src2, home_src_addr, "resumed UDP must preserve home's UDP source port");

    target_sock.send_to(b"r2", home_src_addr).await.unwrap();
    match client2.next_frame().await {
        Some(OwfFrame::Udp { target: None, payload }) => assert_eq!(payload.as_ref(), b"r2"),
        other => panic!("expected UDP r2, got {other:?}"),
    }

    client2.send_frame(&OwfFrame::Fin).await;
    assert_eq!(client2.next_frame().await, Some(OwfFrame::Fin));
    let _ = client2.session_task.await;
    assert_eq!(home.registry.len(), 0);
    assert_eq!(edge.registry.len(), 0);
}

#[tokio::test]
async fn owf_cluster_home_affinity_falls_back_to_local_when_home_unreachable() {
    let psk = b"owf-cluster-fallback-psk";
    // Bind and immediately drop a UDP socket to pick an unreachable mesh port for shard 1.
    let dead_sock = std::net::UdpSocket::bind(loopback()).unwrap();
    let dead_addr = dead_sock.local_addr().unwrap();
    drop(dead_sock);

    let mut edge_peers = HashMap::new();
    let shard1 = ShardId::new(1).unwrap();
    edge_peers.insert(shard1, dead_addr);
    let edge = OwfClusterNode::new(psk, 2, edge_peers, false);

    let target_listener = tokio::net::TcpListener::bind(loopback()).await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = target_listener.accept().await {
            let mut buf = [0u8; 16];
            if let Ok(n) = sock.read(&mut buf).await {
                let _ = sock.write_all(&buf[..n]).await;
            }
        }
    });

    let alice = owf_test_user("alice", 0x44);
    let mut client = OwfClientHandle::spawn(&edge.services, alice, 43001, false);
    let affinity = SessionId::random_with_shard(&mut rand::rng(), &edge.key, shard1);
    client
        .send_frame(&OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: true,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, target_addr.port()),
            home_affinity: Some(affinity),
            device_id: None,
        }))
        .await;

    let open_ok = client.expect_open_ok().await;
    assert_eq!(open_ok.status, OwfOpenStatus::Ok);
    let local_id = open_ok
        .issued_session
        .expect("fallback local session must issue local id");
    assert_eq!(
        local_id.shard(&edge.key),
        edge.shard,
        "local fallback must mint session_id for self shard"
    );

    client
        .send_frame(&OwfFrame::Data(Bytes::from_static(b"fallback-ping")))
        .await;
    let echoed = client.read_data_exact(b"fallback-ping".len()).await;
    assert_eq!(&echoed, b"fallback-ping");

    client.send_frame(&OwfFrame::Fin).await;
    assert_eq!(client.next_frame().await, Some(OwfFrame::Fin));
    let _ = client.session_task.await;
    let _ = target_task.await;
}

#[tokio::test]
async fn owf_cluster_tcp_resume_sink_drop_before_open_ok_keeps_original_session_id() {
    let psk = b"owf-cluster-sink-drop-psk";
    let home = OwfClusterNode::new(psk, 1, HashMap::new(), false);
    let mut edge_peers = HashMap::new();
    edge_peers.insert(home.shard, home.mesh_addr());
    let edge = OwfClusterNode::new(psk, 2, edge_peers, true);

    let target_listener = tokio::net::TcpListener::bind(loopback()).await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let accept_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = target_listener.accept().await {
            let mut buf = [0u8; 32];
            while let Ok(n) = sock.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                let _ = sock.write_all(&buf[..n]).await;
            }
        }
    });

    let alice = owf_test_user("alice", 0x55);

    // 1. Create TCP session directly on home and park it without FIN.
    let mut client1 = OwfClientHandle::spawn(&home.services, alice.clone(), 44001, false);
    client1
        .send_frame(&OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: true,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, target_addr.port()),
            home_affinity: None,
            device_id: None,
        }))
        .await;
    let open_ok1 = client1.expect_open_ok().await;
    let session_id = open_ok1.issued_session.unwrap();
    client1.abort_carrier();
    wait_for_parked_session(&home.registry, session_id).await;

    // 2. Resume via edge with an already-closed downlink sink (so OPEN_OK fails before send).
    let (up_tx, mut up_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let up_stream = futures_util::stream::poll_fn(move |cx| up_rx.poll_recv(cx));
    let uplink = OwfUplinkSource::H2(Body::from_stream(up_stream).into_data_stream());
    let (dn_tx, dn_rx) = mpsc::channel::<Bytes>(8);
    drop(dn_rx);
    let sink = OwfDownlinkSink::H2(dn_tx);
    let edge_services = Arc::clone(&edge.services);
    let alice_clone = alice.clone();
    let task2 = tokio::spawn(async move {
        run_owf_session(
            uplink,
            sink,
            edge_services,
            alice_clone,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 44002)),
            Protocol::XhttpH2,
            None,
        )
        .await;
    });
    let mut open_buf = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Resume {
            is_udp: false,
            dgram_capable: false,
            session_id,
            down_acked: 0,
            device_id: None,
        }),
        &mut open_buf,
    );
    up_tx.send(Ok(open_buf.freeze())).await.unwrap();
    let _ = task2.await;

    // Home must re-park under the original `session_id`, NOT an unknown `next_session_id`.
    wait_for_parked_session(&home.registry, session_id).await;

    // 3. Subsequent resume with the original `session_id` succeeds!
    let mut client3 = OwfClientHandle::spawn(&edge.services, alice, 44003, false);
    client3
        .send_frame(&OwfFrame::Open(OwfOpenMode::Resume {
            is_udp: false,
            dgram_capable: false,
            session_id,
            down_acked: 0,
            device_id: None,
        }))
        .await;
    let open_ok3 = client3.expect_open_ok().await;
    assert_eq!(open_ok3.status, OwfOpenStatus::Ok);
    assert!(matches!(open_ok3.resume_hit, Some(OwfResumeHit::Tcp { .. })));

    client3.send_frame(&OwfFrame::Data(Bytes::from_static(b"ok"))).await;
    assert_eq!(&client3.read_data_exact(2).await, b"ok");
    client3.send_frame(&OwfFrame::Fin).await;
    assert_eq!(client3.next_frame().await, Some(OwfFrame::Fin));
    let _ = client3.session_task.await;
    let _ = accept_task.await;
}

#[tokio::test]
async fn owf_cluster_tcp_reset_and_resume_truncated_behavior() {
    let psk = b"owf-cluster-reset-trunc-psk";
    let home = OwfClusterNode::new(psk, 1, HashMap::new(), false);
    let mut edge_peers = HashMap::new();
    edge_peers.insert(home.shard, home.mesh_addr());
    let edge = OwfClusterNode::new(psk, 2, edge_peers, true);

    let target_listener = tokio::net::TcpListener::bind(loopback()).await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let accept_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = target_listener.accept().await {
            let _ = sock.write_all(b"abcdef").await;
            let mut buf = [0u8; 32];
            while let Ok(n) = sock.read(&mut buf).await {
                if n == 0 {
                    break;
                }
            }
        }
    });

    let alice = owf_test_user("alice", 0x66);
    let mut client1 = OwfClientHandle::spawn(&edge.services, alice.clone(), 45001, false);
    let affinity = SessionId::random_with_shard(&mut rand::rng(), &edge.key, home.shard);
    client1
        .send_frame(&OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: true,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, target_addr.port()),
            home_affinity: Some(affinity),
            device_id: None,
        }))
        .await;
    let open_ok1 = client1.expect_open_ok().await;
    let session_id = open_ok1.issued_session.unwrap();
    assert_eq!(&client1.read_data_exact(6).await, b"abcdef");

    // Break without FIN to park on home.
    client1.abort_carrier();
    wait_for_parked_session(&home.registry, session_id).await;

    // 1. Resume with `down_acked` ahead of total_sent -> ResumeTruncated and park evicted.
    let mut client2 = OwfClientHandle::spawn(&edge.services, alice.clone(), 45002, false);
    client2
        .send_frame(&OwfFrame::Open(OwfOpenMode::Resume {
            is_udp: false,
            dgram_capable: false,
            session_id,
            down_acked: 999_999,
            device_id: None,
        }))
        .await;
    let open_ok2 = client2.expect_open_ok().await;
    assert_eq!(open_ok2.status, OwfOpenStatus::ResumeTruncated);
    let _ = client2.session_task.await;
    assert!(!home.registry.has_park(session_id));

    // 2. ConnectRefused via home_affinity returns ConnectRefused status.
    let closed_listener = std::net::TcpListener::bind(loopback()).unwrap();
    let closed_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);
    let mut client3 = OwfClientHandle::spawn(&edge.services, alice, 45003, false);
    client3
        .send_frame(&OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: true,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, closed_port),
            home_affinity: Some(affinity),
            device_id: None,
        }))
        .await;
    let open_ok3 = client3.expect_open_ok().await;
    assert_eq!(open_ok3.status, OwfOpenStatus::ConnectRefused);
    let _ = client3.session_task.await;

    let _ = accept_task.await;
}

#[tokio::test]
async fn owf_cluster_home_shutdown_parks_without_reset_and_allows_resume() {
    let psk = b"owf-cluster-home-shutdown-psk";
    let home = OwfClusterNode::new(psk, 1, HashMap::new(), false);
    let (home_shutdown_tx, home_shutdown_sig) = shutdown_channel();
    home.services.set_shutdown_signal(home_shutdown_sig);

    let mut edge_peers = HashMap::new();
    edge_peers.insert(home.shard, home.mesh_addr());
    let edge = OwfClusterNode::new(psk, 2, edge_peers, true);

    let target_listener = tokio::net::TcpListener::bind(loopback()).await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let accept_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = target_listener.accept().await {
            let mut buf = [0u8; 32];
            if let Ok(n) = sock.read(&mut buf).await
                && n > 0
            {
                let _ = sock.write_all(&buf[..n]).await;
            }
            // Keep target open across shutdown/park until resumed client sends again.
            if let Ok(n) = sock.read(&mut buf).await
                && n > 0
            {
                let _ = sock.write_all(&buf[..n]).await;
            }
        }
    });

    let alice = owf_test_user("alice", 0x77);
    let mut client1 = OwfClientHandle::spawn(&edge.services, alice.clone(), 46001, false);
    let affinity = SessionId::random_with_shard(&mut rand::rng(), &edge.key, home.shard);
    client1
        .send_frame(&OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: true,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, target_addr.port()),
            home_affinity: Some(affinity),
            device_id: None,
        }))
        .await;
    let open_ok1 = client1.expect_open_ok().await;
    let session_id = open_ok1.issued_session.unwrap();
    client1.send_frame(&OwfFrame::Data(Bytes::from_static(b"hi"))).await;
    assert_eq!(&client1.read_data_exact(2).await, b"hi");

    // Trigger ShutdownSignal (GOAWAY) on home while relay is active.
    home_shutdown_tx.send();

    // Edge must close the client downlink cleanly WITHOUT OwfFrame::Reset!
    assert_eq!(
        client1.next_frame().await,
        None,
        "home GOAWAY must not emit OwfFrame::Reset to client"
    );
    let _ = client1.session_task.await;
    wait_for_parked_session(&home.registry, session_id).await;

    // Resuming the parked session on a fresh shard-1 home sharing the registry succeeds.
    let home_restarted = OwfClusterNode::new_with_registry(
        psk,
        1,
        HashMap::new(),
        false,
        Some(Arc::clone(&home.registry)),
    );
    let mut edge2_peers = HashMap::new();
    edge2_peers.insert(home_restarted.shard, home_restarted.mesh_addr());
    let edge2 = OwfClusterNode::new(psk, 2, edge2_peers, true);

    let mut client2 = OwfClientHandle::spawn(&edge2.services, alice, 46002, false);
    client2
        .send_frame(&OwfFrame::Open(OwfOpenMode::Resume {
            is_udp: false,
            dgram_capable: false,
            session_id,
            down_acked: 2,
            device_id: None,
        }))
        .await;
    let open_ok2 = client2.expect_open_ok().await;
    assert_eq!(open_ok2.status, OwfOpenStatus::Ok);
    assert!(matches!(open_ok2.resume_hit, Some(OwfResumeHit::Tcp { .. })));

    client2.send_frame(&OwfFrame::Data(Bytes::from_static(b"ok"))).await;
    assert_eq!(&client2.read_data_exact(2).await, b"ok");
    client2.send_frame(&OwfFrame::Fin).await;
    assert_eq!(client2.next_frame().await, Some(OwfFrame::Fin));
    let _ = client2.session_task.await;
    let _ = accept_task.await;
}

#[tokio::test]
async fn owf_cluster_udp_first_buffer_open_udp_fin_delivers_response_and_fin() {
    let psk = b"owf-cluster-udp-oneshot-psk";
    let home = OwfClusterNode::new(psk, 1, HashMap::new(), false);
    let mut edge_peers = HashMap::new();
    edge_peers.insert(home.shard, home.mesh_addr());
    let edge = OwfClusterNode::new(psk, 2, edge_peers, true);

    let target_sock = tokio::net::UdpSocket::bind(loopback()).await.unwrap();
    let target_addr = target_sock.local_addr().unwrap();

    let alice = owf_test_user("alice", 0x88);

    // 1. Create UDP session on home and park it with one buffered downlink packet.
    let mut client1 = OwfClientHandle::spawn(&home.services, alice.clone(), 47001, true);
    client1
        .send_frame(&OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: true,
            resume_capable: true,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, target_addr.port()),
            home_affinity: None,
            device_id: None,
        }))
        .await;
    let open_ok1 = client1.expect_open_ok().await;
    let session_id = open_ok1.issued_session.unwrap();
    client1
        .send_frame(&OwfFrame::Udp {
            target: None,
            payload: Bytes::from_static(b"init"),
        })
        .await;
    let mut recv_buf = [0u8; 128];
    let (n, home_src_addr) =
        tokio::time::timeout(Duration::from_secs(5), target_sock.recv_from(&mut recv_buf))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(&recv_buf[..n], b"init");

    client1.abort_carrier();
    wait_for_parked_session(&home.registry, session_id).await;
    target_sock.send_to(b"echo:buffered", home_src_addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;

    // 2. Resume via edge sending OPEN + UDP + FIN in the very first buffer and closing uplink.
    let mut combined = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Resume {
            is_udp: true,
            dgram_capable: false,
            session_id,
            down_acked: 0,
            device_id: None,
        }),
        &mut combined,
    );
    encode_frame_into(
        &OwfFrame::Udp {
            target: None,
            payload: Bytes::from_static(b"one-shot"),
        },
        &mut combined,
    );
    encode_frame_into(&OwfFrame::Fin, &mut combined);

    let client2 = OwfClientHandle::spawn(&edge.services, alice.clone(), 47002, true);
    let OwfClientHandle {
        up_tx,
        mut dn_rx,
        mut decoder,
        mut dn_buf,
        session_task,
    } = client2;
    up_tx.send(Ok(combined.freeze())).await.unwrap();
    drop(up_tx);

    let mut read_next = async || loop {
        match decoder.decode(&mut dn_buf).expect("valid OWF downlink frame") {
            Some(OwfFrame::Pad(_)) => continue,
            Some(frame) => return Some(frame),
            None => {},
        }
        let chunk = tokio::time::timeout(Duration::from_secs(5), dn_rx.recv())
            .await
            .expect("timed out waiting for OWF UDP response")?;
        dn_buf.extend_from_slice(&chunk);
    };

    match read_next().await {
        Some(OwfFrame::OpenOk(ok)) => {
            assert_eq!(ok.status, OwfOpenStatus::Ok);
            assert_eq!(ok.resume_hit, Some(OwfResumeHit::Udp));
        },
        other => panic!("expected OPEN_OK, got {other:?}"),
    }
    match read_next().await {
        Some(OwfFrame::Udp { target: None, payload }) => {
            assert_eq!(payload.as_ref(), b"echo:buffered");
        },
        other => panic!("expected buffered UDP response from home, got {other:?}"),
    }
    assert_eq!(read_next().await, Some(OwfFrame::Fin));

    let (n2, src2) =
        tokio::time::timeout(Duration::from_secs(5), target_sock.recv_from(&mut recv_buf))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(&recv_buf[..n2], b"one-shot");
    assert_eq!(src2, home_src_addr);
    let _ = session_task.await;

    // 3. Also verify Fresh UDP with OPEN + UDP + FIN in the first buffer ends with OwfFrame::Fin.
    let affinity = SessionId::random_with_shard(&mut rand::rng(), &edge.key, home.shard);
    let mut fresh_buf = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: true,
            resume_capable: true,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, target_addr.port()),
            home_affinity: Some(affinity),
            device_id: None,
        }),
        &mut fresh_buf,
    );
    encode_frame_into(
        &OwfFrame::Udp {
            target: None,
            payload: Bytes::from_static(b"fresh-one-shot"),
        },
        &mut fresh_buf,
    );
    encode_frame_into(&OwfFrame::Fin, &mut fresh_buf);

    let client3 = OwfClientHandle::spawn(&edge.services, alice, 47003, true);
    let OwfClientHandle {
        up_tx: up_tx3,
        dn_rx: mut dn_rx3,
        decoder: mut dec3,
        dn_buf: mut dn_buf3,
        session_task: task3,
    } = client3;
    up_tx3.send(Ok(fresh_buf.freeze())).await.unwrap();
    drop(up_tx3);

    let mut read_next3 = async || loop {
        match dec3.decode(&mut dn_buf3).expect("valid OWF downlink frame") {
            Some(OwfFrame::Pad(_)) => continue,
            Some(frame) => return Some(frame),
            None => {},
        }
        let chunk = tokio::time::timeout(Duration::from_secs(5), dn_rx3.recv())
            .await
            .expect("timed out waiting for OWF UDP response")?;
        dn_buf3.extend_from_slice(&chunk);
    };

    match read_next3().await {
        Some(OwfFrame::OpenOk(ok)) => assert_eq!(ok.status, OwfOpenStatus::Ok),
        other => panic!("expected OPEN_OK, got {other:?}"),
    }
    assert_eq!(read_next3().await, Some(OwfFrame::Fin));
    let (n3, _) =
        tokio::time::timeout(Duration::from_secs(5), target_sock.recv_from(&mut recv_buf))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(&recv_buf[..n3], b"fresh-one-shot");
    let _ = task3.await;
}

#[tokio::test]
async fn owf_cluster_home_live_preemption_and_half_closed_edge_drop_park_on_home() {
    let target_listener = tokio::net::TcpListener::bind(loopback()).await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let (target_tx, mut target_rx) = mpsc::channel(2);
    let _accept_task = tokio::spawn(async move {
        if let Ok((sock, _)) = target_listener.accept().await {
            let _ = target_tx.send(sock).await;
        }
    });

    let psk = b"owf-cluster-preempt-test-psk";
    let home = OwfClusterNode::new(psk, 1, HashMap::new(), false);
    let mut edge_peers = HashMap::new();
    edge_peers.insert(home.shard, home.mesh_addr());
    let edge = OwfClusterNode::new(psk, 2, edge_peers, true);
    let alice = owf_test_user("alice", 0x11);
    let affinity = SessionId::random_with_shard(&mut rand::rng(), &edge.key, home.shard);

    // 1. Open home_affinity session via edge -> runs live inside `splice_owf_tcp_home` on home.
    let mut client1 = OwfClientHandle::spawn(&edge.services, alice.clone(), 48001, false);
    client1
        .send_frame(&OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: true,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, target_addr.port()),
            home_affinity: Some(affinity),
            device_id: None,
        }))
        .await;
    let ok1 = client1.expect_open_ok().await;
    assert_eq!(ok1.status, OwfOpenStatus::Ok);
    let id1 = ok1.issued_session.expect("id1");
    let mut target_sock = tokio::time::timeout(Duration::from_secs(5), target_rx.recv())
        .await
        .unwrap()
        .unwrap();

    client1
        .send_frame(&OwfFrame::Data(Bytes::from_static(b"hello")))
        .await;
    let mut buf5 = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(5), target_sock.read_exact(&mut buf5))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf5, b"hello");

    // 2. WITHOUT dropping `client1` (mesh stream edge -> home is still LIVE!), resume `id1` directly
    //    via edge -> home MUST preempt live `splice_owf_tcp_home`, park, and return RESUME_HIT!
    let mut client2 = OwfClientHandle::spawn(&edge.services, alice.clone(), 48002, false);
    client2
        .send_frame(&OwfFrame::Open(OwfOpenMode::Resume {
            is_udp: false,
            dgram_capable: false,
            session_id: id1,
            down_acked: 0,
            device_id: None,
        }))
        .await;
    let ok2 = client2.expect_open_ok().await;
    assert_eq!(
        ok2.status,
        OwfOpenStatus::Ok,
        "home must preempt live splice_owf_tcp_home on owner-matched resume instead of returning ResumeMiss"
    );
    assert_eq!(ok2.resume_hit, Some(OwfResumeHit::Tcp { up_acked: 5, replay_len: 0 }));
    let id2 = ok2.issued_session.expect("id2");
    client1.abort_carrier();

    // 3. Client sends FIN on client2 (c->s half-close), wait for target to observe EOF,
    //    then break client2's carrier BEFORE target sends response/FIN -> home MUST still park!
    client2.send_frame(&OwfFrame::Fin).await;
    let mut eof_probe = [0u8; 8];
    let n_eof = tokio::time::timeout(Duration::from_secs(5), target_sock.read(&mut eof_probe))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n_eof, 0, "target must see client FIN half-close");

    client2.abort_carrier();
    wait_for_parked_session(&home.registry, id2).await;

    // 4. Target sends final response + FIN while parked; client3 resumes id2 and receives response + FIN!
    target_sock.write_all(b"reply-after-fin").await.unwrap();
    target_sock.shutdown().await.unwrap();

    let mut client3 = OwfClientHandle::spawn(&edge.services, alice, 48003, false);
    client3
        .send_frame(&OwfFrame::Open(OwfOpenMode::Resume {
            is_udp: false,
            dgram_capable: false,
            session_id: id2,
            down_acked: 0,
            device_id: None,
        }))
        .await;
    let ok3 = client3.expect_open_ok().await;
    assert_eq!(ok3.status, OwfOpenStatus::Ok);
    let reply = client3.read_data_exact(b"reply-after-fin".len()).await;
    assert_eq!(&reply, b"reply-after-fin");
    assert_eq!(client3.next_frame().await, Some(OwfFrame::Fin));
    tokio::time::timeout(Duration::from_secs(5), client3.session_task)
        .await
        .expect("edge session_task must exit cleanly when home closes mesh after mutual FIN")
        .unwrap();
    assert_eq!(home.registry.len(), 0);
}

#[tokio::test]
async fn owf_udp_edge_mesh_write_error_closes_as_carrier_broken_without_upstream_reset() {
    let psk = b"owf-cluster-udp-write-err-psk";
    let home = OwfClusterNode::new(psk, 1, HashMap::new(), false);
    let mut edge_peers = HashMap::new();
    edge_peers.insert(home.shard, home.mesh_addr());
    let edge = OwfClusterNode::new(psk, 2, edge_peers, true);

    let target_sock = tokio::net::UdpSocket::bind(loopback()).await.unwrap();
    let target_addr = target_sock.local_addr().unwrap();
    let alice = owf_test_user("alice", 0x44);

    // 1. Open UDP session on home, then park it.
    let mut client1 = OwfClientHandle::spawn(&home.services, alice.clone(), 49001, true);
    client1
        .send_frame(&OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: true,
            resume_capable: true,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, target_addr.port()),
            home_affinity: None,
            device_id: None,
        }))
        .await;
    let ok1 = client1.expect_open_ok().await;
    assert_eq!(ok1.status, OwfOpenStatus::Ok);
    let sid1 = ok1.issued_session.expect("sid1");
    client1.abort_carrier();
    wait_for_parked_session(&home.registry, sid1).await;

    // 2. Resume via edge.
    let mut client2 = OwfClientHandle::spawn(&edge.services, alice, 49002, true);
    client2
        .send_frame(&OwfFrame::Open(OwfOpenMode::Resume {
            is_udp: true,
            dgram_capable: false,
            session_id: sid1,
            down_acked: 0,
            device_id: None,
        }))
        .await;
    let ok2 = client2.expect_open_ok().await;
    assert_eq!(ok2.status, OwfOpenStatus::Ok);

    // 3. Shut down home's mesh endpoint so the QUIC mesh connection breaks mid-session, then send a UDP
    //    datagram on client2 to trigger write_owf_mesh_udp_datagram failure on edge.
    home.cluster.endpoint.shutdown().await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut udp_buf = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Udp {
            target: None,
            payload: Bytes::from_static(b"after-home-drop"),
        },
        &mut udp_buf,
    );
    let _ = client2.up_tx.send(Ok(udp_buf.freeze())).await;

    // Edge must close client2's downlink WITHOUT sending OwfFrame::Reset(UpstreamReset).
    while let Some(frame) = client2.next_frame().await {
        assert!(
            !matches!(frame, OwfFrame::Reset(OwfResetCode::UpstreamReset)),
            "edge must NOT send Reset(UpstreamReset) on mesh write error (would kill client resume), got: {frame:?}"
        );
    }
    tokio::time::timeout(Duration::from_secs(5), client2.session_task)
        .await
        .expect("edge session task must exit")
        .unwrap();
}

#[tokio::test]
async fn owf_mesh_udp_home_blocks_literal_private_ip_by_outbound_filter() {
    let psk = b"owf-cluster-udp-ssrf-psk";
    let shard_home = ShardId::new(1).unwrap();
    let key = ObfuscationKey::derive_from_psk(psk);
    let metrics = test_metrics();
    let registry = Arc::new(
        OrphanRegistry::new(owf_resumption_config(), Arc::clone(&metrics))
            .with_cluster(key, shard_home),
    );
    let endpoint = MeshEndpoint::bind(loopback(), &MeshIdentity::derive(psk).unwrap()).unwrap();
    let cluster = Arc::new(ClusterCtx {
        pool: Arc::new(MeshPeerPool::new(endpoint.clone(), HashMap::new(), 16)),
        endpoint,
        relay_budget: Duration::from_secs(5),
        relay_permits: Arc::new(Semaphore::new(16)),
        metrics: Arc::clone(&metrics),
    });
    let home_filter =
        Arc::new(OutboundFilter::new(true, &["198.51.100.1/32".to_string()]).unwrap());
    let home_services = Arc::new(Services::with_outbound_filter(
        metrics,
        DnsCache::new(Duration::from_secs(30)),
        false,
        None,
        UdpServices {
            nat_table: NatTable::new(Duration::from_secs(300)),
            replay_store: ReplayStore::new(Duration::from_secs(300), 0, 0),
            relay_semaphore: None,
        },
        Some(Arc::clone(&registry)),
        16,
        XhttpRegistryLimits::unbounded(),
        SaltReplayStore::new(Duration::from_secs(60), 0),
        home_filter,
    ));
    home_services.set_cluster(Arc::clone(&cluster));
    let home_addr = cluster.endpoint.local_addr().unwrap();
    let _home_listener = tokio::spawn({
        let c = Arc::clone(&cluster);
        let s = Arc::clone(&home_services);
        async move {
            let _ = run_mesh_listener(c, s, ShutdownSignal::never()).await;
        }
    });

    let mut edge_peers = HashMap::new();
    edge_peers.insert(shard_home, home_addr);
    let edge = OwfClusterNode::new(psk, 2, edge_peers, false);

    let blocked_sock = tokio::net::UdpSocket::bind(loopback()).await.unwrap();
    let blocked_port = blocked_sock.local_addr().unwrap().port();
    let alice = owf_test_user("alice", 0x45);
    let affinity = SessionId::random_with_shard(&mut rand::rng(), &edge.key, shard_home);

    let mut client = OwfClientHandle::spawn(&edge.services, alice, 49010, true);
    client
        .send_frame(&OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: true,
            resume_capable: true,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::new(198, 51, 100, 1), 9999),
            home_affinity: Some(affinity),
            device_id: None,
        }))
        .await;
    let ok = client.expect_open_ok().await;
    assert_eq!(ok.status, OwfOpenStatus::Ok);

    client
        .send_frame(&OwfFrame::Udp {
            target: Some(TargetAddr::IpV4(Ipv4Addr::LOCALHOST, blocked_port)),
            payload: Bytes::from_static(b"mesh-ssrf-v4"),
        })
        .await;

    let mut buf = [0u8; 64];
    let got =
        tokio::time::timeout(Duration::from_millis(150), blocked_sock.recv_from(&mut buf)).await;
    assert!(
        got.is_err(),
        "home must block multi-target literal 127.0.0.1 UDP packet via OutboundFilter"
    );
    client.abort_carrier();
}

#[tokio::test]
async fn owf_mesh_edge_abort_during_pre_open_await_does_not_park_phantom_session_on_home() {
    let psk = b"owf-cluster-phantom-park-psk";
    let home = OwfClusterNode::new(psk, 1, HashMap::new(), false);
    let mut edge_peers = HashMap::new();
    edge_peers.insert(home.shard, home.mesh_addr());
    let edge = OwfClusterNode::new(psk, 2, edge_peers, false);

    let target_listener = tokio::net::TcpListener::bind(loopback()).await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
    let _accept_task = tokio::spawn(async move {
        if let Ok((sock, _)) = target_listener.accept().await {
            let _ = accepted_tx.send(sock);
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    });

    let alice = owf_test_user("alice", 0x55);
    let affinity = SessionId::random_with_shard(&mut rand::rng(), &edge.key, home.shard);
    let client = OwfClientHandle::spawn(&edge.services, alice, 49020, false);

    let mut open_buf = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: true,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, target_addr.port()),
            home_affinity: Some(affinity),
            device_id: None,
        }),
        &mut open_buf,
    );
    let _ = client.up_tx.send(Ok(open_buf.freeze())).await;

    // Wait briefly so edge enters `await_with_pre_open_uplink`, then send FIN + illegal DATA.
    tokio::time::sleep(Duration::from_millis(5)).await;
    let mut bad_buf = BytesMut::new();
    encode_frame_into(&OwfFrame::Fin, &mut bad_buf);
    encode_frame_into(&OwfFrame::Data(Bytes::from_static(b"illegal")), &mut bad_buf);
    let _ = client.up_tx.send(Ok(bad_buf.freeze())).await;

    let _ = tokio::time::timeout(Duration::from_millis(200), accepted_rx).await;
    tokio::time::timeout(Duration::from_secs(2), client.session_task)
        .await
        .expect("edge session must exit")
        .unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        home.registry.len(),
        0,
        "home must NOT park a phantom session when edge aborts during pre-open await"
    );
}

#[tokio::test]
async fn owf_mesh_udp_resume_pre_open_abort_sends_single_byte_nack() {
    use super::super::home::read_user_frame;
    use super::super::splice_owf_udp::{OwfUdpEdgeArgs, OwfUdpEdgeMode, relay_owf_udp_via_mesh};
    use crate::server::cluster::mesh::read_optional_session_id;

    let psk = b"owf-udp-resume-pre-open-nack-psk";
    let home_shard = ShardId::new(1).unwrap();
    let home_endpoint =
        MeshEndpoint::bind(loopback(), &MeshIdentity::derive(psk).unwrap()).unwrap();
    let home_addr = home_endpoint.local_addr().unwrap();

    let mut edge_peers = HashMap::new();
    edge_peers.insert(home_shard, home_addr);
    let edge = OwfClusterNode::new(psk, 2, edge_peers, false);

    let (home_bytes_tx, home_bytes_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
    let (headers_read_tx, headers_read_rx) = tokio::sync::oneshot::channel::<()>();
    let _home_task = tokio::spawn(async move {
        let conn = home_endpoint.accept().await.unwrap().unwrap();
        let (_send, mut recv) = conn.accept_bi().await.unwrap();
        let mut len_buf = [0u8; 4];
        recv.read_exact(&mut len_buf).await.unwrap();
        let hdr_len = u32::from_be_bytes(len_buf) as usize;
        let mut hdr_buf = vec![0u8; hdr_len];
        recv.read_exact(&mut hdr_buf).await.unwrap();
        let _header = OpenHeader::parse(&hdr_buf).unwrap();
        let _user = read_user_frame(&mut recv).await.unwrap();
        let _next_sid = read_optional_session_id(&mut recv).await.unwrap();
        let _ = headers_read_tx.send(());
        // Delay ResumeUdpHit while edge aborts during await_with_pre_open_uplink, then read
        // whatever trailing bytes edge writes to mesh_send.
        let trailing = recv.read_to_end(64).await.unwrap();
        let _ = home_bytes_tx.send(trailing);
    });

    let orig_sid = SessionId::random_with_shard(&mut rand::rng(), &edge.key, home_shard);
    let next_sid = SessionId::random_with_shard(&mut rand::rng(), &edge.key, home_shard);
    let header = OpenHeader {
        framing: MeshFraming::Udp,
        protocol: MeshProtocol::Owf,
        session_id: *orig_sid.as_bytes(),
        resume_capable: true,
        ack_prefix: false,
        symmetric_replay: false,
        client_down_acked: 0,
        peer_addr: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 49100))),
        home_affinity: false,
    };
    let pooled = edge.cluster.pool.open_relay(home_shard, &header).await.unwrap();

    let (up_tx, mut up_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let up_stream = futures_util::stream::poll_fn(move |cx| up_rx.poll_recv(cx));
    let uplink = OwfUplinkSource::H2(Body::from_stream(up_stream).into_data_stream());
    let (dn_tx, _dn_rx) = mpsc::channel::<Bytes>(8);
    let sink = OwfDownlinkSink::H2(dn_tx);

    let edge_cluster = Arc::clone(&edge.cluster);
    let edge_services = Arc::clone(&edge.services);
    let edge_task = tokio::spawn(async move {
        relay_owf_udp_via_mesh(
            pooled,
            &edge_cluster,
            OwfUdpEdgeArgs {
                uplink,
                sink,
                services: edge_services,
                user: owf_test_user("alice", 0x61),
                protocol: Protocol::XhttpH2,
                mode: OwfUdpEdgeMode::Resume {
                    next_session_id: Some(next_sid),
                    dgram_capable: false,
                },
                device_id: None,
                datagram_route: None,
                decoder: OwfStreamDecoder::new_after_open(true),
                uplink_buf: BytesMut::new(),
                initial_udps: Vec::new(),
                client_fin: false,
                pre_open_budget: Default::default(),
            },
        )
        .await;
    });

    tokio::time::timeout(Duration::from_secs(5), headers_read_rx)
        .await
        .expect("home must read resume headers")
        .unwrap();

    // Abort client uplink while edge is inside await_with_pre_open_uplink.
    drop(up_tx);

    tokio::time::timeout(Duration::from_secs(5), edge_task)
        .await
        .expect("edge task must exit on pre-open uplink abort")
        .unwrap();

    let trailing = tokio::time::timeout(Duration::from_secs(5), home_bytes_rx)
        .await
        .expect("home must observe EOF on recv")
        .unwrap();
    assert_eq!(
        trailing,
        vec![0u8],
        "edge must send 1-byte ResumeOpenOkAck::NotDelivered (0u8) on pre-open abort, not 5-byte RESET"
    );
}

#[tokio::test]
async fn owf_mesh_udp_initial_packet_mesh_write_failure_after_open_ok_omits_reset() {
    use super::super::home::read_user_frame;
    use super::super::splice_owf_udp::{OwfUdpEdgeArgs, OwfUdpEdgeMode, relay_owf_udp_via_mesh};
    use crate::server::cluster::mesh::read_optional_session_id;

    let psk = b"owf-udp-init-write-fail-psk";
    let home_shard = ShardId::new(1).unwrap();
    let home_endpoint =
        MeshEndpoint::bind(loopback(), &MeshIdentity::derive(psk).unwrap()).unwrap();
    let home_addr = home_endpoint.local_addr().unwrap();

    let mut edge_peers = HashMap::new();
    edge_peers.insert(home_shard, home_addr);
    let edge = OwfClusterNode::new(psk, 2, edge_peers, false);

    let _home_task = tokio::spawn(async move {
        let conn = home_endpoint.accept().await.unwrap().unwrap();
        let (mut send, mut recv) = conn.accept_bi().await.unwrap();
        let mut len_buf = [0u8; 4];
        recv.read_exact(&mut len_buf).await.unwrap();
        let hdr_len = u32::from_be_bytes(len_buf) as usize;
        let mut hdr_buf = vec![0u8; hdr_len];
        recv.read_exact(&mut hdr_buf).await.unwrap();
        let _header = OpenHeader::parse(&hdr_buf).unwrap();
        let _user = read_user_frame(&mut recv).await.unwrap();
        let _kind = read_fresh_target_frame(&mut recv).await.unwrap();
        let _issued_sid = read_optional_session_id(&mut recv).await.unwrap();
        // Reset home's recv half (STOP_SENDING) and reply FreshOk so edge sends OPEN_OK to the
        // client and then hits a mesh_send write failure on initial_udps.
        let _ = recv.stop(0u32.into());
        drop(recv);
        write_owf_mesh_reply(&mut send, &OwfMeshReply::FreshOk).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
    });

    let issued_sid = SessionId::random_with_shard(&mut rand::rng(), &edge.key, home_shard);
    let header = OpenHeader {
        framing: MeshFraming::Udp,
        protocol: MeshProtocol::Owf,
        session_id: *issued_sid.as_bytes(),
        resume_capable: true,
        ack_prefix: false,
        symmetric_replay: false,
        client_down_acked: 0,
        peer_addr: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 49101))),
        home_affinity: true,
    };
    let pooled = edge.cluster.pool.open_relay(home_shard, &header).await.unwrap();

    let (up_tx, mut up_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let up_stream = futures_util::stream::poll_fn(move |cx| up_rx.poll_recv(cx));
    let uplink = OwfUplinkSource::H2(Body::from_stream(up_stream).into_data_stream());
    let (dn_tx, mut dn_rx) = mpsc::channel::<Bytes>(8);
    let sink = OwfDownlinkSink::H2(dn_tx);

    let edge_cluster = Arc::clone(&edge.cluster);
    let edge_services = Arc::clone(&edge.services);
    let edge_task = tokio::spawn(async move {
        relay_owf_udp_via_mesh(
            pooled,
            &edge_cluster,
            OwfUdpEdgeArgs {
                uplink,
                sink,
                services: edge_services,
                user: owf_test_user("alice", 0x62),
                protocol: Protocol::XhttpH2,
                mode: OwfUdpEdgeMode::Fresh {
                    target: TargetAddr::IpV4(Ipv4Addr::new(198, 51, 100, 1), 53),
                    issued_session: Some(issued_sid),
                    dgram_capable: false,
                },
                device_id: None,
                datagram_route: None,
                decoder: OwfStreamDecoder::new_after_open(true),
                uplink_buf: BytesMut::new(),
                initial_udps: vec![(None, Bytes::from_static(b"initial-udp-payload"))],
                client_fin: false,
                pre_open_budget: Default::default(),
            },
        )
        .await;
    });

    let mut dn_decoder = OwfStreamDecoder::new_for_response(true);
    let mut dn_buf = BytesMut::new();
    let mut frames = Vec::new();
    while let Some(chunk) = tokio::time::timeout(Duration::from_secs(5), dn_rx.recv())
        .await
        .expect("timed out waiting for edge downlink")
    {
        dn_buf.extend_from_slice(&chunk);
        loop {
            match dn_decoder.decode(&mut dn_buf).expect("valid OWF downlink frame") {
                Some(OwfFrame::Pad(_)) => continue,
                Some(frame) => {
                    if matches!(frame, OwfFrame::OpenOk(_)) {
                        dn_decoder = OwfStreamDecoder::new_after_open(true);
                    }
                    let is_reset = matches!(frame, OwfFrame::Reset(_));
                    frames.push(frame);
                    if is_reset {
                        break;
                    }
                },
                None => break,
            }
        }
    }
    drop(up_tx);
    tokio::time::timeout(Duration::from_secs(5), edge_task)
        .await
        .expect("edge task must exit")
        .unwrap();

    assert!(
        matches!(frames.first(), Some(OwfFrame::OpenOk(_))),
        "first downlink frame must be OpenOk, got: {frames:?}"
    );
    assert_eq!(
        frames.len(),
        1,
        "downlink must end with clean EOF after OpenOk without Reset(UpstreamReset), got: {frames:?}"
    );
}

#[tokio::test]
async fn owf_mesh_tcp_resume_cancels_promptly_when_client_drops() {
    use super::super::home::read_user_frame;
    use super::super::splice_owf_tcp::{OwfTcpEdgeResumeArgs, relay_owf_tcp_resume_via_mesh};
    use crate::server::cluster::mesh::read_optional_session_id;

    let psk = b"owf-tcp-resume-cancel-on-drop-psk";
    let home_shard = ShardId::new(1).unwrap();
    let home_endpoint =
        MeshEndpoint::bind(loopback(), &MeshIdentity::derive(psk).unwrap()).unwrap();
    let home_addr = home_endpoint.local_addr().unwrap();

    let mut edge_peers = HashMap::new();
    edge_peers.insert(home_shard, home_addr);
    let edge = OwfClusterNode::new(psk, 2, edge_peers, false);

    let (headers_read_tx, headers_read_rx) = tokio::sync::oneshot::channel::<()>();
    let _home_task = tokio::spawn(async move {
        let conn = home_endpoint.accept().await.unwrap().unwrap();
        let (_send, mut recv) = conn.accept_bi().await.unwrap();
        let mut len_buf = [0u8; 4];
        recv.read_exact(&mut len_buf).await.unwrap();
        let hdr_len = u32::from_be_bytes(len_buf) as usize;
        let mut hdr_buf = vec![0u8; hdr_len];
        recv.read_exact(&mut hdr_buf).await.unwrap();
        let _header = OpenHeader::parse(&hdr_buf).unwrap();
        let _user = read_user_frame(&mut recv).await.unwrap();
        let _next_sid = read_optional_session_id(&mut recv).await.unwrap();
        let _ = headers_read_tx.send(());
        // Hang without sending OwfMeshReply.
        tokio::time::sleep(Duration::from_secs(30)).await;
    });

    let orig_sid = SessionId::random_with_shard(&mut rand::rng(), &edge.key, home_shard);
    let next_sid = SessionId::random_with_shard(&mut rand::rng(), &edge.key, home_shard);
    let header = OpenHeader {
        framing: MeshFraming::Tcp,
        protocol: MeshProtocol::Owf,
        session_id: *orig_sid.as_bytes(),
        resume_capable: true,
        ack_prefix: false,
        symmetric_replay: false,
        client_down_acked: 0,
        peer_addr: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 49102))),
        home_affinity: true,
    };
    let pooled = edge.cluster.pool.open_relay(home_shard, &header).await.unwrap();

    let (up_tx, mut up_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let up_stream = futures_util::stream::poll_fn(move |cx| up_rx.poll_recv(cx));
    let uplink = OwfUplinkSource::H2(Body::from_stream(up_stream).into_data_stream());
    let (dn_tx, _dn_rx) = mpsc::channel::<Bytes>(8);
    let sink = OwfDownlinkSink::H2(dn_tx);

    let edge_cluster = Arc::clone(&edge.cluster);
    let edge_services = Arc::clone(&edge.services);
    let edge_task = tokio::spawn(async move {
        relay_owf_tcp_resume_via_mesh(
            pooled,
            &edge_cluster,
            OwfTcpEdgeResumeArgs {
                uplink,
                sink,
                services: edge_services,
                user: owf_test_user("alice", 0x63),
                protocol: Protocol::XhttpH2,
                next_session_id: Some(next_sid),
                device_id: None,
                decoder: OwfStreamDecoder::new_after_open(false),
                uplink_buf: BytesMut::new(),
                client_fin: false,
            },
        )
        .await;
    });

    tokio::time::timeout(Duration::from_secs(2), headers_read_rx)
        .await
        .expect("home must read resume headers")
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;

    let started = Instant::now();
    drop(up_tx);
    tokio::time::timeout(Duration::from_millis(500), edge_task)
        .await
        .expect("TCP resume must cancel promptly (<500ms) when client uplink drops")
        .unwrap();
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "cancellation took {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn owf_mesh_udp_fresh_pre_open_abort_sends_reset_control_frame() {
    use super::super::home::read_user_frame;
    use super::super::splice_owf_udp::{OwfUdpEdgeArgs, OwfUdpEdgeMode, relay_owf_udp_via_mesh};
    use crate::server::cluster::mesh::read_optional_session_id;

    let psk = b"owf-udp-fresh-abort-psk";
    let home_shard = ShardId::new(1).unwrap();
    let home_endpoint =
        MeshEndpoint::bind(loopback(), &MeshIdentity::derive(psk).unwrap()).unwrap();
    let home_addr = home_endpoint.local_addr().unwrap();

    let mut edge_peers = HashMap::new();
    edge_peers.insert(home_shard, home_addr);
    let edge = OwfClusterNode::new(psk, 2, edge_peers, false);

    let (headers_read_tx, headers_read_rx) = tokio::sync::oneshot::channel::<()>();
    let (home_bytes_tx, home_bytes_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
    let _home_task = tokio::spawn(async move {
        let conn = home_endpoint.accept().await.unwrap().unwrap();
        let (send, mut recv) = conn.accept_bi().await.unwrap();
        let mut len_buf = [0u8; 4];
        recv.read_exact(&mut len_buf).await.unwrap();
        let hdr_len = u32::from_be_bytes(len_buf) as usize;
        let mut hdr_buf = vec![0u8; hdr_len];
        recv.read_exact(&mut hdr_buf).await.unwrap();
        let _header = OpenHeader::parse(&hdr_buf).unwrap();
        let _user = read_user_frame(&mut recv).await.unwrap();
        let _target = read_fresh_target_frame(&mut recv).await.unwrap();
        let _sid = read_optional_session_id(&mut recv).await.unwrap();
        let _ = headers_read_tx.send(());
        // Hold send open while edge aborts during await_with_pre_open_uplink, then read
        // the trailing reset control frame written by edge before closing.
        let rest = recv.read_to_end(64).await.unwrap();
        let _ = home_bytes_tx.send(rest);
        drop(send);
    });

    let issued_sid = SessionId::random_with_shard(&mut rand::rng(), &edge.key, home_shard);
    let header = OpenHeader {
        framing: MeshFraming::Udp,
        protocol: MeshProtocol::Owf,
        session_id: *issued_sid.as_bytes(),
        resume_capable: true,
        ack_prefix: false,
        symmetric_replay: false,
        client_down_acked: 0,
        peer_addr: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 49101))),
        home_affinity: false,
    };
    let pooled = edge.cluster.pool.open_relay(home_shard, &header).await.unwrap();

    let (up_tx, mut up_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    let up_stream = futures_util::stream::poll_fn(move |cx| up_rx.poll_recv(cx));
    let uplink = OwfUplinkSource::H2(Body::from_stream(up_stream).into_data_stream());
    let (dn_tx, _dn_rx) = mpsc::channel::<Bytes>(4);
    let sink = OwfDownlinkSink::H2(dn_tx);

    let edge_cluster = Arc::clone(&edge.cluster);
    let edge_services = Arc::clone(&edge.services);
    let edge_task = tokio::spawn(async move {
        relay_owf_udp_via_mesh(
            pooled,
            &edge_cluster,
            OwfUdpEdgeArgs {
                uplink,
                sink,
                services: edge_services,
                user: owf_test_user("alice", 0x62),
                protocol: Protocol::Http2,
                mode: OwfUdpEdgeMode::Fresh {
                    target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, 5353),
                    issued_session: Some(issued_sid),
                    dgram_capable: false,
                },
                device_id: None,
                datagram_route: None,
                decoder: OwfStreamDecoder::new_after_open(false),
                uplink_buf: BytesMut::new(),
                initial_udps: Vec::new(),
                client_fin: false,
                pre_open_budget: Default::default(),
            },
        )
        .await;
    });

    tokio::time::timeout(Duration::from_secs(5), headers_read_rx)
        .await
        .expect("home must read fresh headers")
        .unwrap();

    drop(up_tx);

    tokio::time::timeout(Duration::from_secs(5), edge_task)
        .await
        .expect("edge task must exit on pre-open uplink abort")
        .unwrap();

    let trailing = tokio::time::timeout(Duration::from_secs(5), home_bytes_rx)
        .await
        .expect("home must observe EOF on recv")
        .unwrap();
    assert_eq!(
        trailing,
        vec![0u8, 0, 0, 0, 0x05],
        "Fresh UDP pre-open abort must send 5-byte OWF_MESH_UDP_TAG_RESET"
    );
}

#[tokio::test]
async fn owf_mesh_tcp_resume_preserves_client_fin_for_half_closed_download() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let psk = b"owf-cluster-half-close-resume-psk";
    let home = OwfClusterNode::new(psk, 1, HashMap::new(), false);
    let mut edge_peers = HashMap::new();
    edge_peers.insert(home.shard, home.mesh_addr());
    let edge = OwfClusterNode::new(psk, 2, edge_peers, false);

    let target_listener = tokio::net::TcpListener::bind(loopback()).await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let (eof_seen_tx, eof_seen_rx) = tokio::sync::oneshot::channel::<()>();
    let (send_data_tx, send_data_rx) = tokio::sync::oneshot::channel::<()>();
    let _target_task = tokio::spawn(async move {
        let (mut sock, _) = target_listener.accept().await.unwrap();
        let mut req_buf = Vec::new();
        sock.read_to_end(&mut req_buf).await.unwrap();
        let _ = eof_seen_tx.send(());
        let _ = send_data_rx.await;
        let _ = sock.write_all(b"hello-after-resume").await;
        let _ = sock.shutdown().await;
    });

    let alice = owf_test_user("alice", 0x67);
    let mut client1 = OwfClientHandle::spawn(&home.services, alice.clone(), 49060, false);
    client1
        .send_frame(&OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: true,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, target_addr.port()),
            home_affinity: None,
            device_id: None,
        }))
        .await;
    client1.send_frame(&OwfFrame::Fin).await;
    let ok1 = client1.expect_open_ok().await;
    assert_eq!(ok1.status, OwfOpenStatus::Ok);
    let sid1 = ok1.issued_session.expect("issued session id");

    tokio::time::timeout(Duration::from_secs(2), eof_seen_rx)
        .await
        .expect("target must observe client FIN before parking")
        .unwrap();

    client1.abort_carrier();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(home.registry.len(), 1, "home must park the half-closed TCP session");

    let mut client2 = OwfClientHandle::spawn(&edge.services, alice, 49061, false);
    client2
        .send_frame(&OwfFrame::Open(OwfOpenMode::Resume {
            is_udp: false,
            dgram_capable: false,
            session_id: sid1,
            down_acked: 0,
            device_id: None,
        }))
        .await;
    let ok2 = client2.expect_open_ok().await;
    assert_eq!(ok2.status, OwfOpenStatus::Ok);
    let (dummy_tx, _dummy_rx) = mpsc::channel(1);
    drop(std::mem::replace(&mut client2.up_tx, dummy_tx));
    let _ = send_data_tx.send(());

    let mut received = Vec::new();
    let mut saw_fin = false;
    for _ in 0..8 {
        match tokio::time::timeout(Duration::from_secs(2), client2.next_frame()).await {
            Ok(Some(OwfFrame::Data(d))) => received.extend_from_slice(&d),
            Ok(Some(OwfFrame::Fin)) => {
                saw_fin = true;
                break;
            },
            Ok(Some(OwfFrame::Pad(_))) => continue,
            other => {
                panic!("unexpected downlink frame during half-closed cluster resume: {other:?}")
            },
        }
    }
    assert!(saw_fin, "edge must deliver server FIN instead of aborting as CarrierBroken");
    assert_eq!(received, b"hello-after-resume");
}

#[tokio::test]
async fn owf_mesh_tcp_resume_client_reset_drops_parked_session_on_home() {
    use super::super::home::read_user_frame;
    use super::super::splice_owf_tcp::{OwfTcpEdgeResumeArgs, relay_owf_tcp_resume_via_mesh};
    use crate::server::cluster::mesh::{OpenHeader, read_optional_session_id};

    let psk = b"owf-tcp-resume-client-reset-psk";
    let home_shard = ShardId::new(1).unwrap();
    let home_endpoint =
        MeshEndpoint::bind(loopback(), &MeshIdentity::derive(psk).unwrap()).unwrap();
    let home_addr = home_endpoint.local_addr().unwrap();

    let mut edge_peers = HashMap::new();
    edge_peers.insert(home_shard, home_addr);
    let edge = OwfClusterNode::new(psk, 2, edge_peers, false);

    let (home_bytes_tx, home_bytes_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
    let (headers_read_tx, headers_read_rx) = tokio::sync::oneshot::channel::<()>();
    let _home_task = tokio::spawn(async move {
        let conn = home_endpoint.accept().await.unwrap().unwrap();
        let (_send, mut recv) = conn.accept_bi().await.unwrap();
        let mut len_buf = [0u8; 4];
        recv.read_exact(&mut len_buf).await.unwrap();
        let hdr_len = u32::from_be_bytes(len_buf) as usize;
        let mut hdr_buf = vec![0u8; hdr_len];
        recv.read_exact(&mut hdr_buf).await.unwrap();
        let _header = OpenHeader::parse(&hdr_buf).unwrap();
        let _user = read_user_frame(&mut recv).await.unwrap();
        let _next_sid = read_optional_session_id(&mut recv).await.unwrap();
        let _ = headers_read_tx.send(());
        let trailing = recv.read_to_end(64).await.unwrap();
        let _ = home_bytes_tx.send(trailing);
    });

    let orig_sid = SessionId::random_with_shard(&mut rand::rng(), &edge.key, home_shard);
    let next_sid = SessionId::random_with_shard(&mut rand::rng(), &edge.key, home_shard);
    let header = OpenHeader {
        framing: MeshFraming::Tcp,
        protocol: MeshProtocol::Owf,
        session_id: *orig_sid.as_bytes(),
        resume_capable: true,
        ack_prefix: false,
        symmetric_replay: false,
        client_down_acked: 0,
        peer_addr: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 49101))),
        home_affinity: false,
    };
    let pooled = edge.cluster.pool.open_relay(home_shard, &header).await.unwrap();

    let (up_tx, mut up_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let up_stream = futures_util::stream::poll_fn(move |cx| up_rx.poll_recv(cx));
    let uplink = OwfUplinkSource::H2(Body::from_stream(up_stream).into_data_stream());
    let (dn_tx, _dn_rx) = mpsc::channel::<Bytes>(8);
    let sink = OwfDownlinkSink::H2(dn_tx);

    let edge_cluster = Arc::clone(&edge.cluster);
    let edge_services = Arc::clone(&edge.services);
    let edge_task = tokio::spawn(async move {
        relay_owf_tcp_resume_via_mesh(
            pooled,
            &edge_cluster,
            OwfTcpEdgeResumeArgs {
                uplink,
                sink,
                services: edge_services,
                user: owf_test_user("alice", 0x68),
                protocol: Protocol::XhttpH2,
                next_session_id: Some(next_sid),
                device_id: None,
                decoder: OwfStreamDecoder::new_after_open(false),
                uplink_buf: BytesMut::new(),
                client_fin: false,
            },
        )
        .await;
    });

    tokio::time::timeout(Duration::from_secs(5), headers_read_rx)
        .await
        .expect("home must read resume headers")
        .unwrap();

    let mut reset_pkt = BytesMut::new();
    encode_frame_into(&OwfFrame::Reset(OwfResetCode::Abort), &mut reset_pkt);
    up_tx.send(Ok(reset_pkt.freeze())).await.unwrap();

    tokio::time::timeout(Duration::from_secs(5), edge_task)
        .await
        .expect("edge task must exit on client reset")
        .unwrap();

    let trailing = tokio::time::timeout(Duration::from_secs(5), home_bytes_rx)
        .await
        .expect("home must observe EOF on recv")
        .unwrap();
    assert_eq!(
        trailing,
        vec![2u8],
        "ClientReset during TCP resume pre-open await must send 2u8 (drop parked) to home"
    );
}

#[tokio::test]
async fn owf_mesh_udp_resume_client_reset_drops_parked_session_on_home() {
    use super::super::home::read_user_frame;
    use super::super::splice_owf_udp::{OwfUdpEdgeArgs, OwfUdpEdgeMode, relay_owf_udp_via_mesh};
    use crate::server::cluster::mesh::{OpenHeader, read_optional_session_id};

    let psk = b"owf-udp-resume-client-reset-psk";
    let home_shard = ShardId::new(1).unwrap();
    let home_endpoint =
        MeshEndpoint::bind(loopback(), &MeshIdentity::derive(psk).unwrap()).unwrap();
    let home_addr = home_endpoint.local_addr().unwrap();

    let mut edge_peers = HashMap::new();
    edge_peers.insert(home_shard, home_addr);
    let edge = OwfClusterNode::new(psk, 2, edge_peers, false);

    let (home_bytes_tx, home_bytes_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
    let (headers_read_tx, headers_read_rx) = tokio::sync::oneshot::channel::<()>();
    let _home_task = tokio::spawn(async move {
        let conn = home_endpoint.accept().await.unwrap().unwrap();
        let (_send, mut recv) = conn.accept_bi().await.unwrap();
        let mut len_buf = [0u8; 4];
        recv.read_exact(&mut len_buf).await.unwrap();
        let hdr_len = u32::from_be_bytes(len_buf) as usize;
        let mut hdr_buf = vec![0u8; hdr_len];
        recv.read_exact(&mut hdr_buf).await.unwrap();
        let _header = OpenHeader::parse(&hdr_buf).unwrap();
        let _user = read_user_frame(&mut recv).await.unwrap();
        let _next_sid = read_optional_session_id(&mut recv).await.unwrap();
        let _ = headers_read_tx.send(());
        let trailing = recv.read_to_end(64).await.unwrap();
        let _ = home_bytes_tx.send(trailing);
    });

    let orig_sid = SessionId::random_with_shard(&mut rand::rng(), &edge.key, home_shard);
    let next_sid = SessionId::random_with_shard(&mut rand::rng(), &edge.key, home_shard);
    let header = OpenHeader {
        framing: MeshFraming::Udp,
        protocol: MeshProtocol::Owf,
        session_id: *orig_sid.as_bytes(),
        resume_capable: true,
        ack_prefix: false,
        symmetric_replay: false,
        client_down_acked: 0,
        peer_addr: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 49102))),
        home_affinity: false,
    };
    let pooled = edge.cluster.pool.open_relay(home_shard, &header).await.unwrap();

    let (up_tx, mut up_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let up_stream = futures_util::stream::poll_fn(move |cx| up_rx.poll_recv(cx));
    let uplink = OwfUplinkSource::H2(Body::from_stream(up_stream).into_data_stream());
    let (dn_tx, _dn_rx) = mpsc::channel::<Bytes>(8);
    let sink = OwfDownlinkSink::H2(dn_tx);

    let edge_cluster = Arc::clone(&edge.cluster);
    let edge_services = Arc::clone(&edge.services);
    let edge_task = tokio::spawn(async move {
        relay_owf_udp_via_mesh(
            pooled,
            &edge_cluster,
            OwfUdpEdgeArgs {
                uplink,
                sink,
                services: edge_services,
                user: owf_test_user("alice", 0x69),
                protocol: Protocol::XhttpH2,
                mode: OwfUdpEdgeMode::Resume {
                    next_session_id: Some(next_sid),
                    dgram_capable: false,
                },
                device_id: None,
                datagram_route: None,
                decoder: OwfStreamDecoder::new_after_open(true),
                uplink_buf: BytesMut::new(),
                initial_udps: Vec::new(),
                client_fin: false,
                pre_open_budget: Default::default(),
            },
        )
        .await;
    });

    tokio::time::timeout(Duration::from_secs(5), headers_read_rx)
        .await
        .expect("home must read resume headers")
        .unwrap();

    let mut reset_pkt = BytesMut::new();
    encode_frame_into(&OwfFrame::Reset(OwfResetCode::Abort), &mut reset_pkt);
    up_tx.send(Ok(reset_pkt.freeze())).await.unwrap();

    tokio::time::timeout(Duration::from_secs(5), edge_task)
        .await
        .expect("edge task must exit on client reset")
        .unwrap();

    let trailing = tokio::time::timeout(Duration::from_secs(5), home_bytes_rx)
        .await
        .expect("home must observe EOF on recv")
        .unwrap();
    assert_eq!(
        trailing,
        vec![2u8],
        "ClientReset during UDP resume pre-open await must send 2u8 (drop parked) to home"
    );
}

#[tokio::test]
async fn authenticated_diagnostic_batches_are_counted_once_and_rate_limited() {
    use outline_wire::owf::diagnostics::DiagnosticBatch;

    let node = OwfClusterNode::new(b"diagnostic-test-psk", 0, HashMap::new(), false);
    let alice = owf_test_user("alice", 3);
    let batch = DiagnosticBatch::from_labels([1; 16], &[("h3", "timeout"), ("h2", "tls")]).unwrap();
    let another = DiagnosticBatch::from_labels([2; 16], &[("h3", "timeout")]).unwrap();
    for (batch, expected) in [
        (batch.clone(), OwfOpenStatus::Ok),
        (batch, OwfOpenStatus::Ok),
        (another, OwfOpenStatus::TargetDeniedOrUnreachable),
    ] {
        let mut client = OwfClientHandle::spawn(&node.services, alice.clone(), 42_120, false);
        client
            .send_frame(&OwfFrame::Open(OwfOpenMode::Diagnostics(batch)))
            .await;
        assert_eq!(client.expect_open_ok().await.status, expected);
        client.session_task.await.unwrap();
    }
    let rendered = node.cluster.metrics.render_prometheus();
    assert!(rendered.lines().any(|line| {
        line.starts_with("outline_ss_client_diagnostic_events_total")
            && line.contains("user=\"alice\"")
            && line.contains("family=\"h3\"")
            && line.contains("stage=\"timeout\"")
            && line.ends_with(" 1")
    }));
}

#[tokio::test]
async fn delayed_diagnostics_do_not_trigger_fresh_failure_counters() {
    use outline_wire::owf::diagnostics::DiagnosticBatch;
    let node = OwfClusterNode::new(b"diagnostic-test-psk", 0, HashMap::new(), false);
    let batch = DiagnosticBatch::from_labels([9; 16], &[("h3", "timeout")])
        .unwrap()
        .with_timestamps(vec![1])
        .unwrap();
    let mut client =
        OwfClientHandle::spawn(&node.services, owf_test_user("alice", 3), 42_121, false);
    client
        .send_frame(&OwfFrame::Open(OwfOpenMode::Diagnostics(batch)))
        .await;
    assert_eq!(client.expect_open_ok().await.status, OwfOpenStatus::Ok);
    client.session_task.await.unwrap();
    let rendered = node.cluster.metrics.render_prometheus();
    assert!(
        rendered
            .lines()
            .any(|l| l.starts_with("outline_ss_client_diagnostic_events_total")
                && l.contains("user=\"alice\""))
    );
    assert!(
        !rendered
            .lines()
            .any(|l| l.starts_with("outline_ss_client_diagnostic_recent_events_total")
                && l.ends_with(" 1"))
    );
    let fresh = DiagnosticBatch::from_labels([10; 16], &[("h3", "timeout")])
        .unwrap()
        .with_timestamps(vec![
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as u32,
        ])
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    let mut client =
        OwfClientHandle::spawn(&node.services, owf_test_user("alice", 3), 42_122, false);
    client
        .send_frame(&OwfFrame::Open(OwfOpenMode::Diagnostics(fresh)))
        .await;
    assert_eq!(client.expect_open_ok().await.status, OwfOpenStatus::Ok);
    client.session_task.await.unwrap();
    assert!(node.cluster.metrics.render_prometheus().lines().any(|l| {
        l.starts_with("outline_ss_client_diagnostic_recent_events_total")
            && l.contains("user=\"alice\"")
            && l.ends_with(" 1")
    }));
}
