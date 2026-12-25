use std::{net::SocketAddr, sync::Arc, time::Duration};

use bytes::Bytes;
use tokio::{net::TcpListener, sync::mpsc};

use crate::{
    metrics::{AppProtocol, Metrics, Protocol},
    server::{
        nat::{NatLimits, NatTable},
        resumption::{
            ActiveOwfUdpState, MAX_PARKED_UDP_BYTES, MAX_PARKED_UDP_PACKETS, OrphanRegistry,
            ParkProbe, ParkQuery, ParkShape, Parked, ParkedOwfTcp, ParkedOwfUdp, ParkedProtocol,
            ParkedTcp, ResumeMiss, ResumeOutcome, ResumptionConfig,
            downlink_ring::{DownlinkRing, ReplayOutcome},
            registry::tests::test_config,
        },
        transport::owf::relay_udp::UdpSocketPair,
    },
};

fn test_registry() -> (Arc<Metrics>, OrphanRegistry) {
    let metrics = Metrics::new(&test_config());
    let mut cfg = ResumptionConfig::defaults_disabled();
    cfg.enabled = true;
    cfg.downlink_buffer_bytes = 0; // verify OWF still gets >= 64 KiB effective buffer
    let reg = OrphanRegistry::new(cfg, Arc::clone(&metrics));
    (metrics, reg)
}

#[tokio::test]
async fn owf_tcp_park_enforces_owner_and_shape_isolation_and_reset_removal() {
    let (metrics, reg) = test_registry();
    assert_eq!(reg.effective_owf_downlink_buffer_bytes(), 65_536);

    let disabled_reg =
        OrphanRegistry::new(ResumptionConfig::defaults_disabled(), Arc::clone(&metrics));
    assert_eq!(disabled_reg.effective_owf_downlink_buffer_bytes(), 0);

    let large_cfg = ResumptionConfig {
        enabled: true,
        downlink_buffer_bytes: 131_072,
        ..ResumptionConfig::defaults_disabled()
    };
    let large_reg = OrphanRegistry::new(large_cfg, Arc::clone(&metrics));
    assert_eq!(large_reg.effective_owf_downlink_buffer_bytes(), 131_072);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client_fut = tokio::net::TcpStream::connect(addr);
    let (stream, _) = tokio::join!(client_fut, listener.accept());
    let (read_half, write_half) = stream.unwrap().into_split();

    let mut ring = DownlinkRing::new(reg.effective_owf_downlink_buffer_bytes());
    ring.push(b"hello-owf");

    let alice: Arc<str> = Arc::from("alice");
    let id = reg.mint_session_id().unwrap();
    reg.park(
        id,
        Parked::OwfTcp(ParkedOwfTcp {
            read_half,
            write_half,
            up_acked: 42,
            downlink_ring: ring,
            client_fin_received: false,
            server_fin_sent: false,
            target_host: Arc::from("example.com:443"),
            owner: Arc::clone(&alice),
            user_counters: metrics.user_counters(&alice),
            device_entry: None,
            upstream_guard: metrics.open_tcp_upstream_connection(
                Arc::clone(&alice),
                Protocol::Http3,
                AppProtocol::Owf,
            ),
        }),
    );

    assert!(!reg.cancel_owf_tcp(id, "bob").await);

    // Probe isolation: only Exact(OwfTcp) admits an OwfTcp park.
    assert_eq!(
        reg.probe_park(id, ParkQuery::Exact(ParkShape::OwfTcp)),
        ParkProbe::Splicable(Some(ParkShape::OwfTcp))
    );
    assert_eq!(reg.probe_park(id, ParkQuery::Exact(ParkShape::OwfUdp)), ParkProbe::OtherShape);
    assert_eq!(reg.probe_park(id, ParkQuery::LegacyNonOwf), ParkProbe::OtherShape);
    assert_eq!(reg.probe_park(id, ParkQuery::AnyVless), ParkProbe::OtherShape);

    // Legacy SS/VLESS take_for_resume MUST NOT consume an OWF park.
    assert!(matches!(
        reg.take_for_resume(id, "alice").await,
        ResumeOutcome::Miss(ResumeMiss::Unknown)
    ));
    // OWF UDP query MUST NOT consume an OWF TCP park.
    assert!(matches!(
        reg.take_for_resume_matching(id, "alice", ParkQuery::Exact(ParkShape::OwfUdp))
            .await,
        ResumeOutcome::Miss(ResumeMiss::Unknown)
    ));
    // Wrong user MUST NOT consume alice's OWF TCP park.
    assert!(matches!(
        reg.take_for_resume_matching(id, "bob", ParkQuery::Exact(ParkShape::OwfTcp))
            .await,
        ResumeOutcome::Miss(ResumeMiss::OwnerMismatch)
    ));
    // Wrong user RESET removal MUST fail cleanly without evicting alice's park.
    assert!(!reg.remove_if_owned(id, "bob"));

    // Rightful owner + Exact(ParkShape::OwfTcp) succeeds.
    match reg
        .take_for_resume_matching(id, "alice", ParkQuery::Exact(ParkShape::OwfTcp))
        .await
    {
        ResumeOutcome::Hit(Parked::OwfTcp(parked)) => {
            assert_eq!(parked.up_acked, 42);
            assert_eq!(
                parked.downlink_ring.replay_from(0),
                ReplayOutcome::Available(b"hello-owf".to_vec())
            );
        },
        _ => panic!("expected OwfTcp hit"),
    }

    let resumed = reg.register_live_owf(id, Arc::clone(&alice), ParkShape::OwfTcp);
    assert!(!reg.cancel_owf_tcp(id, "alice").await);
    assert!(!resumed.is_preempted());
    drop(resumed);

    // Legacy TCP park MUST NOT be consumed by an OWF query, and MUST remain for LegacyNonOwf.
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let client_fut2 = tokio::net::TcpStream::connect(addr2);
    let (stream2, _) = tokio::join!(client_fut2, listener2.accept());
    let (r2, w2) = stream2.unwrap().into_split();
    let legacy_id = reg.mint_session_id().unwrap();
    reg.park(
        legacy_id,
        Parked::Tcp(ParkedTcp {
            upstream_writer: w2,
            upstream_reader: r2,
            target_display: Arc::from("example.com:443"),
            owner: Arc::clone(&alice),
            protocol: ParkedProtocol::Ss,
            user_counters: metrics.user_counters(&alice),
            upstream_guard: metrics.open_tcp_upstream_connection(
                Arc::clone(&alice),
                Protocol::Http2,
                AppProtocol::Shadowsocks,
            ),
            upstream_bytes_acked: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            downlink_ring: None,
        }),
    );
    assert!(matches!(
        reg.take_for_resume_matching(legacy_id, "alice", ParkQuery::Exact(ParkShape::OwfTcp))
            .await,
        ResumeOutcome::Miss(ResumeMiss::Unknown)
    ));
    assert!(!reg.cancel_owf_tcp(legacy_id, "alice").await);
    assert!(matches!(
        reg.take_for_resume(legacy_id, "alice").await,
        ResumeOutcome::Hit(Parked::Tcp(_))
    ));

    // An owner cancellation waits for an in-flight park and removes it once.
    let listener3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr3 = listener3.local_addr().unwrap();
    let client_fut3 = tokio::net::TcpStream::connect(addr3);
    let (stream3, _) = tokio::join!(client_fut3, listener3.accept());
    let (r3, w3) = stream3.unwrap().into_split();
    let reset_id = reg.mint_session_id().unwrap();
    let reservation = reg.reserve_park(reset_id);
    let parked = Parked::OwfTcp(ParkedOwfTcp {
        read_half: r3,
        write_half: w3,
        up_acked: 0,
        downlink_ring: DownlinkRing::new(reg.effective_owf_downlink_buffer_bytes()),
        client_fin_received: false,
        server_fin_sent: false,
        target_host: Arc::from("example.com:443"),
        owner: Arc::clone(&alice),
        user_counters: metrics.user_counters(&alice),
        device_entry: None,
        upstream_guard: metrics.open_tcp_upstream_connection(
            Arc::clone(&alice),
            Protocol::Http3,
            AppProtocol::Owf,
        ),
    });
    let (removed, ()) =
        tokio::join!(reg.cancel_owf_tcp(reset_id, "alice"), async { reservation.commit(parked) },);
    assert!(removed);
    assert!(!reg.cancel_owf_tcp(reset_id, "alice").await);
    assert!(matches!(
        reg.take_for_resume_matching(reset_id, "alice", ParkQuery::Exact(ParkShape::OwfTcp))
            .await,
        ResumeOutcome::Miss(ResumeMiss::Unknown)
    ));
}

#[tokio::test]
async fn parked_owf_udp_caps_at_32_packets_and_64kib_evicting_oldest() {
    let (metrics, reg) = test_registry();
    let nat = NatTable::with_outbound_ipv6(
        Duration::from_secs(60),
        NatLimits {
            max_entries: 64,
            max_entries_per_user: 16,
        },
        None,
    );
    let alice: Arc<str> = Arc::from("alice");
    let guard = nat.try_reserve_session_slot(&alice, &metrics).unwrap();
    let (tx, rx) = mpsc::channel(128);
    let sockets = UdpSocketPair::new_empty(tx.clone(), None, None);
    let peer: SocketAddr = "127.0.0.1:5353".parse().unwrap();

    let id = reg.mint_session_id().unwrap();
    let parked = ParkedOwfUdp::spawn_parked(sockets, rx, guard, peer, Arc::clone(&metrics));
    reg.park(id, Parked::OwfUdp(parked));

    // LegacyNonOwf and OwfTcp queries MUST NOT consume an OwfUdp park.
    assert!(matches!(
        reg.take_for_resume(id, "alice").await,
        ResumeOutcome::Miss(ResumeMiss::Unknown)
    ));
    assert!(matches!(
        reg.take_for_resume_matching(id, "alice", ParkQuery::Exact(ParkShape::OwfTcp))
            .await,
        ResumeOutcome::Miss(ResumeMiss::Unknown)
    ));

    // Push 35 small packets -> 3 oldest must be evicted (cap = 32 packets).
    for seq in 0u32..35 {
        tx.send((peer, Bytes::copy_from_slice(&seq.to_be_bytes())))
            .await
            .unwrap();
    }
    tokio::task::yield_now().await;
    tokio::time::sleep(Duration::from_millis(20)).await;

    let hit = match reg
        .take_for_resume_matching(id, "alice", ParkQuery::Exact(ParkShape::OwfUdp))
        .await
    {
        ResumeOutcome::Hit(Parked::OwfUdp(p)) => p,
        _ => panic!("expected OwfUdp hit"),
    };
    let ActiveOwfUdpState {
        queued_packets,
        mut rx_upstream,
        sockets,
        nat_slot_guard,
        default_resolved,
        device_entry: _,
    } = hit.into_active().await;
    assert_eq!(queued_packets.len(), MAX_PARKED_UDP_PACKETS);
    assert_eq!(&queued_packets[0].1[..], &3u32.to_be_bytes());
    assert_eq!(&queued_packets[31].1[..], &34u32.to_be_bytes());
    assert_eq!(metrics.orphan_udp_dropped(), 3);

    // Re-park and push two 40 KiB packets -> first 40 KiB evicted to stay <= 65_536 B,
    // plus one oversized (> 64 KiB) packet that is dropped directly.
    let id2 = reg.mint_session_id().unwrap();
    let parked2 = ParkedOwfUdp::spawn_parked(
        sockets,
        rx_upstream,
        nat_slot_guard,
        default_resolved,
        Arc::clone(&metrics),
    );
    reg.park(id2, Parked::OwfUdp(parked2));
    tx.send((peer, Bytes::from(vec![0xAA; 40_000]))).await.unwrap();
    tx.send((peer, Bytes::from(vec![0xBB; 40_000]))).await.unwrap();
    tx.send((peer, Bytes::from(vec![0xCC; MAX_PARKED_UDP_BYTES + 1])))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;

    let hit2 = match reg
        .take_for_resume_matching(id2, "alice", ParkQuery::Exact(ParkShape::OwfUdp))
        .await
    {
        ResumeOutcome::Hit(Parked::OwfUdp(p)) => p,
        _ => panic!("expected OwfUdp hit"),
    };
    let active2 = hit2.into_active().await;
    let total_bytes: usize = active2.queued_packets.iter().map(|(_, b)| b.len()).sum();
    assert!(total_bytes <= MAX_PARKED_UDP_BYTES);
    assert_eq!(active2.queued_packets.len(), 1);
    assert_eq!(active2.queued_packets[0].1[0], 0xBB);
    assert_eq!(metrics.orphan_udp_dropped(), 5);
    rx_upstream = active2.rx_upstream;
    drop(rx_upstream);
}

#[tokio::test]
async fn live_owf_session_is_preempted_only_on_matching_owner_and_shape() {
    let (metrics, reg) = test_registry();
    let reg = Arc::new(reg);
    let alice: Arc<str> = Arc::from("alice");
    let id = reg.mint_session_id().unwrap();

    let mut live = reg.register_live_owf(id, Arc::clone(&alice), ParkShape::OwfTcp);
    assert!(!reg.cancel_owf_tcp(id, "alice").await);
    assert!(!live.is_preempted());

    assert_eq!(
        reg.probe_park(id, ParkQuery::Exact(ParkShape::OwfTcp)),
        ParkProbe::Splicable(Some(ParkShape::OwfTcp))
    );
    assert_eq!(reg.probe_park(id, ParkQuery::Exact(ParkShape::OwfUdp)), ParkProbe::OtherShape);
    assert_eq!(reg.probe_park(id, ParkQuery::LegacyNonOwf), ParkProbe::OtherShape);

    // Wrong user or wrong shape MUST miss without preempting alice's live session.
    assert!(matches!(
        reg.take_for_resume_matching(id, "bob", ParkQuery::Exact(ParkShape::OwfTcp))
            .await,
        ResumeOutcome::Miss(ResumeMiss::OwnerMismatch)
    ));
    assert!(!live.is_preempted());

    assert!(matches!(
        reg.take_for_resume_matching(id, "alice", ParkQuery::Exact(ParkShape::OwfUdp))
            .await,
        ResumeOutcome::Miss(ResumeMiss::Unknown)
    ));
    assert!(!live.is_preempted());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client_fut = tokio::net::TcpStream::connect(addr);
    let (stream, _) = tokio::join!(client_fut, listener.accept());
    let (read_half, write_half) = stream.unwrap().into_split();

    let mut ring = DownlinkRing::new(reg.effective_owf_downlink_buffer_bytes());
    ring.push(b"preempt-ok");

    let metrics_bg = Arc::clone(&metrics);
    let alice_bg = Arc::clone(&alice);
    let park_fut = async move {
        live.preempted().await;
        let reservation = live.retire_for_park();
        reservation.commit(Parked::OwfTcp(ParkedOwfTcp {
            read_half,
            write_half,
            up_acked: 77,
            downlink_ring: ring,
            client_fin_received: false,
            server_fin_sent: false,
            target_host: Arc::from("example.com:443"),
            owner: Arc::clone(&alice_bg),
            user_counters: metrics_bg.user_counters(&alice_bg),
            device_entry: None,
            upstream_guard: metrics_bg.open_tcp_upstream_connection(
                alice_bg,
                Protocol::Http3,
                AppProtocol::Owf,
            ),
        }));
    };

    let ((), outcome) = tokio::join!(
        park_fut,
        reg.take_for_resume_matching(id, "alice", ParkQuery::Exact(ParkShape::OwfTcp))
    );
    match outcome {
        ResumeOutcome::Hit(Parked::OwfTcp(parked)) => {
            assert_eq!(parked.up_acked, 77);
            assert_eq!(
                parked.downlink_ring.replay_from(0),
                ReplayOutcome::Available(b"preempt-ok".to_vec())
            );
        },
        _ => panic!("expected preempted OwfTcp hit"),
    }
}
