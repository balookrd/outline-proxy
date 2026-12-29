use super::*;

async fn setup(status: TcpFlowStatus) -> (super::super::TunTcpEngine, TunCapture, TcpFlowKey) {
    let manager = build_test_manager(Url::parse("http://127.0.0.1:9/tcp").unwrap()).await;
    let (writer, capture) = TunCapture::new().await;
    let engine = super::super::TunTcpEngine::new(
        writer,
        crate::TunRouting::from_single_manager(manager.clone()),
        128,
        Duration::from_secs(60),
        false,
        test_tun_tcp_config(),
        Arc::new(outline_transport::DnsCache::default()),
    );
    let key = test_flow_key(40000);
    let mut state = eviction_test_flow_state(&engine, &manager, key.clone(), 777, Instant::now());
    state.status = status;
    state.rcv_nxt = 1001;
    state.timestamps_enabled = true;
    state.recent_client_timestamp = Some(20);
    engine.inner.flows.insert(key.clone(), Arc::new(Mutex::new(state)));
    (engine, capture, key)
}

fn syn() -> Vec<u8> {
    build_client_packet_with_options(
        Ipv4Addr::new(10, 0, 0, 2),
        Ipv4Addr::new(8, 8, 8, 8),
        40000,
        443,
        50000,
        0,
        4096,
        TCP_FLAG_SYN,
        &[8, 10, 0, 0, 0, 21, 0, 0, 0, 0, 1, 1],
        &[],
    )
}

#[tokio::test]
async fn newer_timestamp_syn_can_reopen_time_wait() {
    let (engine, mut capture, key) = setup(TcpFlowStatus::TimeWait).await;
    engine.handle_packet_unverified(&syn()).await.unwrap();
    let packet = capture
        .try_next_packet()
        .await
        .expect("eligible TIME-WAIT SYN must receive SYNACK");
    let parsed = parse_tcp_packet_unverified(&packet).unwrap();
    assert_eq!(parsed.flags, TCP_FLAG_SYN | TCP_FLAG_ACK);
    assert_eq!(parsed.acknowledgement_number, 50001);
    assert_ne!(engine.lookup_flow(&key).await.unwrap().lock().await.id, 777);
}

#[tokio::test]
async fn unexpected_syn_cannot_replace_established_flow() {
    let (engine, mut capture, key) = setup(TcpFlowStatus::Established).await;
    let original = engine.lookup_flow(&key).await.unwrap();
    engine.handle_packet_unverified(&syn()).await.unwrap();
    let current = engine.lookup_flow(&key).await.unwrap();
    assert!(Arc::ptr_eq(&original, &current));
    assert_eq!(current.lock().await.id, 777);
    if let Some(packet) = capture.try_next_packet().await {
        let parsed = parse_tcp_packet_unverified(&packet).unwrap();
        assert_eq!(parsed.flags, TCP_FLAG_ACK);
    }
}

#[tokio::test]
async fn stale_timestamp_syn_does_not_replace_time_wait() {
    let (engine, _capture, key) = setup(TcpFlowStatus::TimeWait).await;
    let original = engine.lookup_flow(&key).await.unwrap();
    let packet = build_client_packet_with_options(
        Ipv4Addr::new(10, 0, 0, 2),
        Ipv4Addr::new(8, 8, 8, 8),
        40000,
        443,
        50000,
        0,
        4096,
        TCP_FLAG_SYN,
        &[8, 10, 0, 0, 0, 19, 0, 0, 0, 0, 1, 1],
        &[],
    );
    engine.handle_packet_unverified(&packet).await.unwrap();
    let current = engine.lookup_flow(&key).await.unwrap();
    assert!(Arc::ptr_eq(&original, &current));
    assert_eq!(current.lock().await.status, TcpFlowStatus::TimeWait);
}

#[tokio::test]
async fn retired_incarnation_cannot_write_or_close_replacement() {
    let (engine, mut capture, key) = setup(TcpFlowStatus::TimeWait).await;
    let old = engine.lookup_flow(&key).await.unwrap();
    let scoped = engine.for_flow(key.clone(), Arc::clone(&old)).await;
    let manager = old.lock().await.routing.manager.clone();
    let packet = parse_tcp_packet_unverified(&syn()).unwrap();
    assert!(engine.reopen_time_wait(&key, &old, &packet).await);

    let mut replacement =
        eviction_test_flow_state(&engine, &manager, key.clone(), 888, Instant::now());
    replacement.status = TcpFlowStatus::Established;
    let replacement = Arc::new(Mutex::new(replacement));
    engine.inner.flows.insert(key.clone(), Arc::clone(&replacement));

    scoped.write_scoped_packet(&syn()).await.unwrap();
    scoped.close_flow(&key, "late_close").await;
    scoped.abort_flow_with_rst(&key, "late_abort").await;
    assert!(capture.try_next_packet().await.is_none());
    assert!(Arc::ptr_eq(&engine.lookup_flow(&key).await.unwrap(), &replacement));
    assert_eq!(replacement.lock().await.status, TcpFlowStatus::Established);
}

#[tokio::test]
async fn time_wait_timestamp_comparison_handles_wrap_and_missing_values() {
    let (engine, _capture, key) = setup(TcpFlowStatus::TimeWait).await;
    let old = engine.lookup_flow(&key).await.unwrap();
    old.lock().await.recent_client_timestamp = Some(u32::MAX - 2);
    let mut packet = parse_tcp_packet_unverified(&syn()).unwrap();
    packet.timestamp_value = None;
    assert!(!engine.reopen_time_wait(&key, &old, &packet).await);
    packet.timestamp_value = Some(u32::MAX - 2);
    assert!(!engine.reopen_time_wait(&key, &old, &packet).await);
    packet.timestamp_value = Some(2);
    assert!(engine.reopen_time_wait(&key, &old, &packet).await);
}

#[tokio::test]
async fn reopening_preserves_the_old_pump_half_close_state_and_pending_bytes() {
    let (engine, mut capture, key) = setup(TcpFlowStatus::TimeWait).await;
    let old = engine.lookup_flow(&key).await.unwrap();
    old.lock()
        .await
        .pending_client_data
        .push_back(bytes::Bytes::from_static(b"tail"));
    let packet = parse_tcp_packet_unverified(&syn()).unwrap();
    assert!(engine.reopen_time_wait(&key, &old, &packet).await);
    let state = old.lock().await;
    assert_eq!(state.status, TcpFlowStatus::TimeWait);
    assert_eq!(state.pending_client_data.front().unwrap().as_ref(), b"tail");
    assert!(capture.try_next_packet().await.is_none());
}

#[tokio::test]
async fn reopening_does_not_interrupt_an_in_flight_migration() {
    let (engine, _capture, key) = setup(TcpFlowStatus::TimeWait).await;
    let old = engine.lookup_flow(&key).await.unwrap();
    old.lock().await.resume.begin_migration(Instant::now());
    let packet = parse_tcp_packet_unverified(&syn()).unwrap();
    assert!(!engine.reopen_time_wait(&key, &old, &packet).await);
    assert!(Arc::ptr_eq(&engine.lookup_flow(&key).await.unwrap(), &old));
}

#[tokio::test]
async fn reopening_respects_the_detached_pump_limit() {
    let (engine, _capture, key) = setup(TcpFlowStatus::TimeWait).await;
    let old = engine.lookup_flow(&key).await.unwrap();
    let slots = Arc::clone(&engine.inner.retired_slots);
    let all = Arc::clone(&slots).try_acquire_many_owned(128).unwrap();
    let packet = parse_tcp_packet_unverified(&syn()).unwrap();
    assert!(!engine.reopen_time_wait(&key, &old, &packet).await);
    drop(all);
    assert!(engine.reopen_time_wait(&key, &old, &packet).await);
    assert_eq!(slots.available_permits(), 127);
    drop(old);
    assert_eq!(slots.available_permits(), 128);
}

#[tokio::test]
async fn detached_time_wait_pump_sends_pending_bytes_before_fin() {
    use tokio::io::AsyncReadExt;
    use tokio::net::{TcpListener, TcpStream};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stream = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
    let (mut peer, _) = listener.accept().await.unwrap();
    let (_, write_half) = stream.into_split();
    let carrier = Arc::new(Mutex::new(crate::tcp::UpstreamCarrier::new(
        crate::tcp::UpstreamWriter::Direct(write_half),
    )));
    let (engine, mut capture, key) = setup(TcpFlowStatus::TimeWait).await;
    let old = engine.lookup_flow(&key).await.unwrap();
    let scoped = engine.for_flow(key.clone(), Arc::clone(&old)).await;
    let (manager, notify, close_rx, group, uplink) = {
        let mut state = old.lock().await;
        state
            .pending_client_data
            .push_back(bytes::Bytes::from_static(b"tail"));
        state.routing.upstream_carrier = Some(Arc::clone(&carrier));
        (
            state.routing.manager.clone(),
            state.signals.upstream_pump.clone(),
            state.signals.close_signal.subscribe(),
            state.routing.group_name.clone(),
            state.routing.uplink_name.clone(),
        )
    };
    let packet = parse_tcp_packet_unverified(&syn()).unwrap();
    assert!(engine.reopen_time_wait(&key, &old, &packet).await);
    assert!(!*close_rx.borrow());
    scoped.spawn_upstream_pump(
        key,
        Arc::clone(&old),
        carrier,
        manager,
        usize::MAX,
        group,
        uplink,
        notify,
        close_rx,
    );
    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), peer.read_to_end(&mut received))
        .await
        .expect("pump must send FIN")
        .unwrap();
    assert_eq!(received, b"tail");
    assert!(capture.try_next_packet().await.is_none());
}
