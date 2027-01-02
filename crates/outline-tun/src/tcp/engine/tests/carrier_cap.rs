//! `[tun] max_carrier_flows` on the TCP path.
//!
//! The cap used to bind on the UDP table alone, so tunnelled TCP flows were
//! priced like direct ones and the two paths together could hold roughly twice
//! the configured number of carriers (256 UDP alongside 318 TCP was measured in
//! production, on a box whose cgroup limit the carriers were what exhausted).

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Mutex;

use super::{
    TunCapture, build_test_manager, eviction_test_flow_state, test_flow_key, test_tun_tcp_config,
};
use crate::carrier_slots::CarrierSlots;

/// Engine wired with a carrier budget, mirroring what `spawn_tun_loop` does.
async fn engine_with_carrier_cap(
    cap: usize,
    max_flows: usize,
) -> (super::super::TunTcpEngine, outline_uplink::UplinkManager, Arc<CarrierSlots>) {
    let manager = build_test_manager("http://127.0.0.1:1/".parse().unwrap()).await;
    let (writer, _capture) = TunCapture::new().await;
    let engine = super::super::TunTcpEngine::new(
        writer,
        crate::TunRouting::from_single_manager(manager.clone()),
        max_flows,
        Duration::from_secs(60),
        false,
        test_tun_tcp_config(),
        Arc::new(outline_transport::DnsCache::default()),
    );
    let slots = Arc::new(CarrierSlots::new(cap));
    engine.set_carrier_slots(Arc::clone(&slots));
    (engine, manager, slots)
}

/// The whole point of the cap: carriers run out before the flow table does.
#[tokio::test]
async fn carrier_cap_binds_before_the_flow_table_limit() {
    let (engine, manager, slots) = engine_with_carrier_cap(2, 8).await;
    let now = Instant::now();

    for (index, port) in [40110u16, 40111].iter().enumerate() {
        let key = test_flow_key(*port);
        engine
            .insert_flow(
                key.clone(),
                Arc::new(Mutex::new(eviction_test_flow_state(
                    &engine,
                    &manager,
                    key,
                    index as u64 + 1,
                    now + Duration::from_millis(index as u64),
                ))),
            )
            .await
            .unwrap();
    }
    assert_eq!(slots.in_use(), 2, "both tunnelled flows hold a carrier slot");
    assert_eq!(engine.inner.flows.len(), 2);

    // Third flow: the table has room (max_flows = 8), the carriers do not.
    let third = test_flow_key(40112);
    engine
        .insert_flow(
            third.clone(),
            Arc::new(Mutex::new(eviction_test_flow_state(
                &engine,
                &manager,
                third.clone(),
                3,
                now + Duration::from_millis(10),
            ))),
        )
        .await
        .unwrap();

    assert!(engine.inner.flows.contains_key(&third), "the newcomer was admitted");
    assert!(
        !engine.inner.flows.contains_key(&test_flow_key(40110)),
        "the oldest tunnelled flow was evicted to make room for the carrier"
    );
}

#[tokio::test]
async fn carrier_admission_skips_stale_lru_candidate() {
    let (engine, manager, _slots) = engine_with_carrier_cap(1, 8).await;
    let now = Instant::now();
    let victim = test_flow_key(40115);
    engine
        .insert_flow(
            victim.clone(),
            Arc::new(Mutex::new(eviction_test_flow_state(
                &engine,
                &manager,
                victim.clone(),
                2,
                now,
            ))),
        )
        .await
        .unwrap();
    engine.inner.carrier_eviction_index.upsert(
        test_flow_key(40114),
        1,
        now - Duration::from_secs(1),
    );

    let newcomer = test_flow_key(40116);
    engine
        .insert_flow(
            newcomer.clone(),
            Arc::new(Mutex::new(eviction_test_flow_state(
                &engine,
                &manager,
                newcomer.clone(),
                3,
                now,
            ))),
        )
        .await
        .unwrap();
    assert!(engine.inner.flows.contains_key(&newcomer));
    assert!(!engine.inner.flows.contains_key(&victim));
}

/// Direct flows are ~28× cheaper and deliberately outside the budget: charging
/// them would make the cap bind on traffic that owns no carrier at all.
#[tokio::test]
async fn direct_flows_do_not_take_carrier_slots() {
    let (engine, manager, slots) = engine_with_carrier_cap(1, 8).await;
    let now = Instant::now();

    let key = test_flow_key(40120);
    let mut state = eviction_test_flow_state(&engine, &manager, key.clone(), 1, now);
    state.routing.route = crate::TunRoute::Direct { fwmark: None, dscp: None };
    engine.insert_flow(key, Arc::new(Mutex::new(state))).await.unwrap();

    assert_eq!(slots.in_use(), 0, "a direct flow holds no carrier slot");

    // The single slot is still free for a tunnelled flow.
    let tunnelled = test_flow_key(40121);
    engine
        .insert_flow(
            tunnelled.clone(),
            Arc::new(Mutex::new(eviction_test_flow_state(
                &engine,
                &manager,
                tunnelled.clone(),
                2,
                now + Duration::from_millis(1),
            ))),
        )
        .await
        .unwrap();
    assert_eq!(slots.in_use(), 1);
}

/// Every teardown path has to give the slot back; `Drop` on the flow state is
/// what guarantees it, so tearing a flow down by any route must free capacity.
#[tokio::test]
async fn tearing_a_flow_down_returns_its_carrier_slot() {
    let (engine, manager, slots) = engine_with_carrier_cap(1, 8).await;
    let now = Instant::now();

    let key = test_flow_key(40130);
    engine
        .insert_flow(
            key.clone(),
            Arc::new(Mutex::new(eviction_test_flow_state(&engine, &manager, key.clone(), 1, now))),
        )
        .await
        .unwrap();
    assert_eq!(slots.in_use(), 1);

    engine.abort_flow_with_rst(&key, "test").await;
    assert_eq!(slots.in_use(), 0, "the slot came back when the flow was dropped");
}

#[tokio::test]
async fn scoped_sni_reroute_can_evict_a_different_carrier_flow() {
    let (engine, manager, slots) = engine_with_carrier_cap(1, 8).await;
    let victim = test_flow_key(40131);
    let newcomer = test_flow_key(40132);
    let now = Instant::now();
    let mut direct = eviction_test_flow_state(&engine, &manager, newcomer.clone(), 2, now);
    direct.routing.route = crate::TunRoute::Direct { fwmark: None, dscp: None };
    let direct = Arc::new(Mutex::new(direct));
    engine
        .insert_flow(newcomer.clone(), Arc::clone(&direct))
        .await
        .unwrap();
    engine
        .insert_flow(
            victim.clone(),
            Arc::new(Mutex::new(eviction_test_flow_state(
                &engine,
                &manager,
                victim.clone(),
                1,
                now,
            ))),
        )
        .await
        .unwrap();
    let scoped = engine.for_flow(newcomer.clone(), direct).await;
    assert!(scoped.abort_flow_with_rst_if_id(&victim, 1, "carrier_cap").await);
    assert!(!engine.inner.flows.contains_key(&victim));
    assert!(engine.inner.flows.contains_key(&newcomer));
    assert_eq!(slots.in_use(), 0);
}

#[tokio::test]
async fn sni_reroute_carrier_eviction_does_not_block_an_incoming_rst() {
    use tokio::net::TcpListener;

    use super::super::super::state_machine::TcpFlowStatus;
    use super::super::super::{TCP_FLAG_ACK, TCP_FLAG_RST, UpstreamCarrier, UpstreamWriter};
    use super::{build_client_packet, open_flow, tls_client_hello_with_sni};

    let manager = build_test_manager("http://127.0.0.1:1/".parse().unwrap()).await;
    let (writer, mut capture) = TunCapture::new().await;
    let table = outline_routing::SharedRoutingTable::new(
        outline_routing::RoutingTable::compile(&outline_routing::RoutingTableConfig {
            rules: vec![outline_routing::RouteRule {
                inline_prefixes: Vec::new(),
                files: Vec::new(),
                inline_domains: vec!["example.com".to_string()],
                domain_files: Vec::new(),
                file_poll: Duration::from_secs(60),
                target: outline_routing::RouteTarget::Group("test".into()),
                fallback: None,
                invert: false,
            }],
            default_target: outline_routing::RouteTarget::Direct,
            default_fallback: None,
        })
        .await
        .unwrap(),
    );
    let registry = outline_uplink::UplinkRegistry::from_single_manager(manager.clone());
    let dispatch = crate::TunRouting::new(registry, Some(table), None, None, false);
    let config = crate::config::TunTcpConfig {
        route_by_sni: true,
        ..test_tun_tcp_config()
    };
    let engine = super::super::TunTcpEngine::new(
        writer,
        dispatch,
        8,
        Duration::from_secs(60),
        false,
        config,
        Arc::new(outline_transport::DnsCache::default()),
    );
    let slots = Arc::new(CarrierSlots::new(1));
    engine.set_carrier_slots(Arc::clone(&slots));

    // Occupy the only carrier slot with a flow whose writer mutex is held, so
    // evicting it parks in the bounded writer teardown.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accept = tokio::spawn(async move { listener.accept().await.unwrap().0 });
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let _peer = accept.await.unwrap();
    let (_read_half, write_half) = stream.into_split();
    let busy_carrier =
        Arc::new(Mutex::new(UpstreamCarrier::new(UpstreamWriter::Direct(write_half))));
    let _busy = busy_carrier.lock().await;

    let victim = test_flow_key(40141);
    let mut victim_state =
        eviction_test_flow_state(&engine, &manager, victim.clone(), 1, Instant::now());
    victim_state.routing.upstream_carrier = Some(Arc::clone(&busy_carrier));
    engine
        .insert_flow(victim.clone(), Arc::new(Mutex::new(victim_state)))
        .await
        .unwrap();
    assert_eq!(slots.in_use(), 1);

    let client_ip = std::net::Ipv4Addr::new(10, 0, 0, 2);
    let remote_ip = std::net::Ipv4Addr::new(8, 8, 8, 8);
    let (client_port, remote_port) = (40142u16, 443u16);
    let server_next_seq =
        open_flow(&engine, &mut capture, client_ip, remote_ip, client_port, remote_port, 700).await;

    // The literal IP route is direct; the ClientHello's SNI re-routes the flow
    // to the tunnelled group and triggers carrier-budget eviction.
    let hello = tls_client_hello_with_sni("example.com");
    engine
        .handle_packet_unverified(&build_client_packet(
            client_ip,
            remote_ip,
            client_port,
            remote_port,
            701,
            server_next_seq,
            4096,
            TCP_FLAG_ACK,
            &hello,
        ))
        .await
        .unwrap();

    let victim_flow = engine.lookup_flow(&victim).await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if victim_flow.lock().await.status == TcpFlowStatus::Closed {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("victim flow must enter retirement");

    // While the victim's writer teardown is parked, an RST for the rerouting
    // flow must still be processed by the shared packet loop.
    let rst_seq = 701 + hello.len() as u32;
    let engine = &engine;
    tokio::time::timeout(
        Duration::from_millis(500),
        engine.handle_packet_unverified(&build_client_packet(
            client_ip,
            remote_ip,
            client_port,
            remote_port,
            rst_seq,
            server_next_seq,
            4096,
            TCP_FLAG_RST | TCP_FLAG_ACK,
            &[],
        )),
    )
    .await
    .expect("processing a client RST must not wait for another flow's writer teardown")
    .unwrap();

    let key = test_flow_key(client_port);
    assert!(!engine.inner.flows.contains_key(&key), "the reset flow was retired");
}

#[tokio::test]
async fn stalled_retirements_cannot_grow_the_flow_table_without_bound() {
    let (engine, manager, _slots) = engine_with_carrier_cap(0, 1).await;
    let now = Instant::now();
    let mut retirements = Vec::new();
    for (index, port) in [40520, 40521].into_iter().enumerate() {
        let key = test_flow_key(port);
        let flow = eviction_test_flow_state(&engine, &manager, key.clone(), index as u64 + 1, now);
        engine
            .insert_flow(key.clone(), Arc::new(Mutex::new(flow)))
            .await
            .unwrap();
        retirements.push(engine.begin_retire_flow(&key).await.unwrap());
    }

    let key = test_flow_key(40522);
    let flow =
        Arc::new(Mutex::new(eviction_test_flow_state(&engine, &manager, key.clone(), 3, now)));
    assert!(engine.insert_flow(key.clone(), Arc::clone(&flow)).await.is_err());
    assert_eq!(engine.inner.flows.len(), 2);
    drop(retirements.pop());
    engine.insert_flow(key, flow).await.unwrap();
}

#[tokio::test]
async fn retiring_flow_does_not_block_admission_at_max_flows() {
    let manager = build_test_manager("http://127.0.0.1:1/".parse().unwrap()).await;
    let (writer, _capture) = TunCapture::new().await;
    let engine = super::super::TunTcpEngine::new(
        writer,
        crate::TunRouting::from_single_manager(manager.clone()),
        1,
        Duration::from_secs(60),
        false,
        test_tun_tcp_config(),
        Arc::new(outline_transport::DnsCache::default()),
    );
    let now = Instant::now();

    let first = test_flow_key(40500);
    engine
        .insert_flow(
            first.clone(),
            Arc::new(Mutex::new(eviction_test_flow_state(
                &engine,
                &manager,
                first.clone(),
                1,
                now,
            ))),
        )
        .await
        .unwrap();

    // Hold the retirement guard: the old flow stays in `flows` while its final
    // carrier teardown is in flight, but must not consume a `max_flows` slot.
    let (_flow, retirement) = engine
        .begin_retire_flow(&first)
        .await
        .expect("retiring the live first flow must succeed");

    let second = test_flow_key(40501);
    engine
        .insert_flow(
            second.clone(),
            Arc::new(Mutex::new(eviction_test_flow_state(
                &engine,
                &manager,
                second.clone(),
                2,
                now + Duration::from_millis(1),
            ))),
        )
        .await
        .expect("a retiring flow must not block admission to the freed slot");

    assert!(engine.inner.flows.contains_key(&second));
    drop(retirement);
    assert!(!engine.inner.flows.contains_key(&first));
}

#[tokio::test]
async fn reusing_key_while_old_flow_retires_keeps_active_flow_count_accurate() {
    let manager = build_test_manager("http://127.0.0.1:1/".parse().unwrap()).await;
    let (writer, _capture) = TunCapture::new().await;
    let engine = super::super::TunTcpEngine::new(
        writer,
        crate::TunRouting::from_single_manager(manager.clone()),
        2,
        Duration::from_secs(60),
        false,
        test_tun_tcp_config(),
        Arc::new(outline_transport::DnsCache::default()),
    );
    let now = Instant::now();

    let key_a = test_flow_key(40510);
    engine
        .insert_flow(
            key_a.clone(),
            Arc::new(Mutex::new(eviction_test_flow_state(
                &engine,
                &manager,
                key_a.clone(),
                1,
                now,
            ))),
        )
        .await
        .unwrap();

    // Retire key_a and keep its guard alive while a new incarnation reuses key_a.
    let (_old_flow, retirement) = engine
        .begin_retire_flow(&key_a)
        .await
        .expect("retiring first incarnation must succeed");

    engine
        .insert_flow(
            key_a.clone(),
            Arc::new(Mutex::new(eviction_test_flow_state(
                &engine,
                &manager,
                key_a.clone(),
                2,
                now + Duration::from_millis(1),
            ))),
        )
        .await
        .unwrap();

    // A stale eviction (old id) must not retire the replacement incarnation.
    assert!(
        !engine.abort_flow_with_rst_if_id(&key_a, 1, "evicted").await,
        "stale LRU id must not evict the new incarnation on the same tuple"
    );
    assert!(engine.inner.flows.contains_key(&key_a));
    assert!(
        *engine
            .lookup_flow(&key_a)
            .await
            .unwrap()
            .lock()
            .await
            .write_active
            .try_read()
            .unwrap(),
        "the replacement flow must remain writable"
    );

    let key_b = test_flow_key(40511);
    engine
        .insert_flow(
            key_b.clone(),
            Arc::new(Mutex::new(eviction_test_flow_state(
                &engine,
                &manager,
                key_b.clone(),
                3,
                now + Duration::from_millis(2),
            ))),
        )
        .await
        .unwrap();

    assert_eq!(
        engine.active_flow_count(),
        2,
        "overwritten retiring flow must not undercount live flows"
    );

    let key_c = test_flow_key(40512);
    engine
        .insert_flow(
            key_c.clone(),
            Arc::new(Mutex::new(eviction_test_flow_state(
                &engine,
                &manager,
                key_c.clone(),
                4,
                now + Duration::from_millis(3),
            ))),
        )
        .await
        .unwrap();

    assert_eq!(
        engine.inner.flows.len(),
        2,
        "max_flows=2 must evict when a 3rd live flow arrives"
    );
    assert!(engine.inner.flows.contains_key(&key_c));
    drop(retirement);
    assert_eq!(engine.active_flow_count(), 2);
}
