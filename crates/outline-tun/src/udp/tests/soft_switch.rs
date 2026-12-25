//! A live TUN UDP flow surviving a strict-active-uplink repoint.
//!
//! # What is being preserved
//!
//! Not bytes. A parked UDP session keeps no back-buffer — the kernel receive
//! buffer fills and overflow drops, because UDP is loss-tolerant by design
//! (`bins/outline-server/src/server/resumption/parked.rs`). What a resume hit
//! preserves is the **session**: the server re-points the parked NAT entries at
//! the new carrier, so the exit keeps the same source port and the peer's NAT
//! binding survives. These tests therefore assert on *which Session ID reaches
//! the server and whether it hits*, not on a byte stream.
//!
//! # The mock's park model
//!
//! The mock does not treat "an id was once issued" as resumable. It parks an id
//! only once the connection that was issued it has **closed**, exactly as the
//! server does (`docs/SESSION-RESUMPTION.md` § Park sequence). Without that, a
//! redial arriving before the old carrier had gone would still be scored a hit
//! and the tests would pass against a client that never retired anything —
//! which is precisely the bug the retire-before-redial ordering exists to stop.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use parking_lot::Mutex as SyncMutex;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::handshake::server::{
    ErrorResponse, Request as HandshakeRequest, Response as HandshakeResponse,
};
use url::Url;

use outline_uplink::{
    CipherKind, LoadBalancingConfig, LoadBalancingMode, ProbeConfig, RoutingScope, TransportMode,
    UplinkConfig, UplinkManager, UplinkRegistry, UplinkTransport, VlessUdpMuxLimits, WsProbeConfig,
};

use crate::tcp::engine::tests::build_test_cluster_udp_manager;
use crate::udp::{TunUdpEngine, UdpFlowKey};
use crate::wire::IpVersion;
use crate::{SharedTunWriter, TunRouting};

const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const REMOTE_IP: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);
const REMOTE_PORT: u16 = 443;

// ---------------------------------------------------------------------------
// Mock upstream with a park model
// ---------------------------------------------------------------------------

/// What one WebSocket dial presented and what the server made of it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ObservedDial {
    /// Request path (`/udp`, `/udp-a`, `/udp-b`, …) to distinguish uplinks sharing a mock.
    path: String,
    /// `X-Outline-Resume` value the client sent, if any.
    presented: Option<String>,
    /// Whether that id named a session this server currently holds parked.
    hit: bool,
    /// `X-Outline-Session` value this dial was issued.
    issued: String,
}

#[derive(Default)]
struct UpstreamState {
    next_id: u64,
    /// Ids that were issued and whose connection has since closed — the only
    /// ones a resume can hit. An id whose connection is still live is NOT here,
    /// which is what makes a redial-before-retire score a miss.
    parked: HashSet<String>,
    /// Live connections by the id they were issued, so closing one can park it.
    live: HashMap<String, ()>,
    dials: Vec<ObservedDial>,
}

struct ResumableUdpUpstream {
    url: Url,
    state: Arc<SyncMutex<UpstreamState>>,
    dialled_tx: mpsc::UnboundedSender<()>,
    dialled_rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<()>>,
    listener_task: SyncMutex<Option<tokio::task::JoinHandle<()>>>,
}

impl ResumableUdpUpstream {
    async fn start() -> Arc<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (dialled_tx, dialled_rx) = mpsc::unbounded_channel();
        let upstream = Arc::new(Self {
            url: Url::parse(&format!("ws://{addr}/udp")).unwrap(),
            state: Arc::new(SyncMutex::new(UpstreamState::default())),
            dialled_tx,
            dialled_rx: tokio::sync::Mutex::new(dialled_rx),
            listener_task: SyncMutex::new(None),
        });
        let state = Arc::clone(&upstream.state);
        let notify = upstream.dialled_tx.clone();
        let listener_task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let state = Arc::clone(&state);
                let notify = notify.clone();
                tokio::spawn(async move {
                    let issued_slot: Arc<SyncMutex<Option<String>>> =
                        Arc::new(SyncMutex::new(None));
                    let issued_for_handshake = Arc::clone(&issued_slot);
                    let state_for_handshake = Arc::clone(&state);
                    #[allow(clippy::result_large_err)]
                    let callback =
                        move |request: &HandshakeRequest,
                              mut response: HandshakeResponse|
                              -> Result<HandshakeResponse, ErrorResponse> {
                            let path = request.uri().path().to_owned();
                            let presented = request
                                .headers()
                                .get("x-outline-resume")
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_owned);
                            let mut guard = state_for_handshake.lock();
                            guard.next_id += 1;
                            let issued = format!("{:032x}", guard.next_id);
                            // The park model: a hit requires the presented id to
                            // have been *parked*, which only happens once its own
                            // connection closed.
                            let hit = presented
                                .as_ref()
                                .is_some_and(|id| guard.parked.remove(id.as_str()));
                            guard.live.insert(issued.clone(), ());
                            guard.dials.push(ObservedDial {
                                path,
                                presented,
                                hit,
                                issued: issued.clone(),
                            });
                            drop(guard);
                            *issued_for_handshake.lock() = Some(issued.clone());
                            response
                                .headers_mut()
                                .insert("x-outline-session", issued.parse().unwrap());
                            Ok(response)
                        };
                    let Ok(ws) = accept_hdr_async(stream, callback).await else {
                        return;
                    };
                    let _ = notify.send(());
                    let (_sink, mut read) = ws.split();
                    // Drain until the client goes away; the datagram contents
                    // are irrelevant here — this suite is about which id the
                    // dial presents and whether the park is there to hit.
                    while read.next().await.transpose().ok().flatten().is_some() {}
                    // The connection is gone: park whatever it was issued, so a
                    // later redial presenting that id can hit.
                    if let Some(issued) = issued_slot.lock().take() {
                        let mut guard = state.lock();
                        guard.live.remove(&issued);
                        guard.parked.insert(issued);
                    }
                });
            }
        });
        *upstream.listener_task.lock() = Some(listener_task);
        upstream
    }

    fn stop(&self) {
        if let Some(handle) = self.listener_task.lock().take() {
            handle.abort();
        }
    }

    fn url(&self) -> Url {
        self.url.clone()
    }

    fn url_for_path(&self, path: &str) -> Url {
        let mut url = self.url.clone();
        url.set_path(path);
        url
    }

    fn dials(&self) -> Vec<ObservedDial> {
        self.state.lock().dials.clone()
    }

    /// Wait until `count` dials have completed their handshake.
    async fn wait_for_dials(&self, count: usize) {
        let mut rx = self.dialled_rx.lock().await;
        while self.state.lock().dials.len() < count {
            tokio::time::timeout(Duration::from_secs(5), rx.recv())
                .await
                .unwrap_or_else(|_| panic!("timed out waiting for dial #{count}"))
                .expect("upstream accept loop ended");
        }
    }
}

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

fn test_tun_writer() -> SharedTunWriter {
    let path = std::env::temp_dir()
        .join(format!("outline-tun-udp-softswitch-{}.bin", rand::random::<u64>()));
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    SharedTunWriter::new(file)
}

async fn build_engine(manager: outline_uplink::UplinkManager) -> TunUdpEngine {
    TunUdpEngine::new(
        test_tun_writer(),
        TunRouting::new(UplinkRegistry::from_single_manager(manager), None, None, None, false),
        128,
        // No carrier cap: these tests exercise other limits.
        0,
        Duration::from_secs(60),
        false,
        true,
        false,
        crate::empty_sniff_override(),
        crate::empty_sniff_override(),
        false,
    )
}

fn flow_key(client_port: u16) -> UdpFlowKey {
    UdpFlowKey {
        version: IpVersion::V4,
        local_ip: IpAddr::V4(CLIENT_IP),
        local_port: client_port,
        remote_ip: IpAddr::V4(REMOTE_IP),
        remote_port: REMOTE_PORT,
    }
}

async fn send_client_datagram(engine: &TunUdpEngine, client_port: u16, payload: &[u8]) {
    let bytes =
        crate::udp::build_ipv4_udp_packet(CLIENT_IP, REMOTE_IP, client_port, REMOTE_PORT, payload)
            .unwrap();
    let parsed = crate::udp::parse_udp_packet(&bytes).unwrap();
    engine.handle_packet(parsed).await.unwrap();
}

/// The flow's `(id, uplink_index)`, or `None` if it is not in the table.
async fn flow_state(engine: &TunUdpEngine, key: &UdpFlowKey) -> Option<(u64, usize)> {
    let handle = engine.inner.flows.read().await.get(key).map(Arc::clone)?;
    let guard = handle.lock().await;
    Some((guard.id, guard.uplink_index))
}

/// Wait until the flow reports `uplink_index == target` without ever leaving
/// the table. Returns `false` if it was torn down instead — the two outcomes
/// this suite has to tell apart.
async fn wait_for_migration(engine: &TunUdpEngine, key: &UdpFlowKey, target: usize) -> bool {
    for _ in 0..600 {
        match flow_state(engine, key).await {
            Some((_, index)) if index == target => return true,
            Some(_) => {},
            None => return false,
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
}

async fn wait_until_bound(engine: &TunUdpEngine, key: &UdpFlowKey) -> (u64, usize) {
    for _ in 0..600 {
        if let Some((id, index)) = flow_state(engine, key).await
            && index != usize::MAX
        {
            return (id, index);
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the flow never bound to an uplink");
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// An operator soft switch must carry a live TUN UDP flow over to the new
/// active uplink. Before this, the flow was torn down under `global_switch` —
/// the UDP twin of the TCP RST, and just as blind to the switch's intent.
///
/// The assertion that matters is not merely "the flow moved": it is that the
/// redial presented **this flow's own** id and that the server scored it a
/// **hit**, which under the mock's park model can only happen if the client
/// closed the old carrier before dialling.
#[tokio::test]
async fn an_operator_soft_switch_migrates_a_live_udp_flow() {
    let upstream = ResumableUdpUpstream::start().await;
    let manager =
        build_test_cluster_udp_manager(&[("a", upstream.url()), ("b", upstream.url())]).await;
    manager.set_active_uplink_by_name("a", None, false).await.unwrap();
    let engine = build_engine(manager.clone()).await;

    let key = flow_key(42001);
    send_client_datagram(&engine, 42001, b"hello").await;
    upstream.wait_for_dials(1).await;
    let (flow_id, index) = wait_until_bound(&engine, &key).await;
    assert_eq!(index, 0, "the flow was born on \"a\"");

    let (_index, applied_soft) = manager.set_active_uplink_by_name("b", None, true).await.unwrap();
    assert!(applied_soft, "a shared_resume group must honour the soft bit");

    assert!(
        wait_for_migration(&engine, &key, 1).await,
        "a soft switch must carry the UDP flow to the new active uplink, not tear it down",
    );
    assert_eq!(
        flow_state(&engine, &key).await.map(|(id, _)| id),
        Some(flow_id),
        "the flow record survived: this is a migration, not a teardown and a fresh flow",
    );

    upstream.wait_for_dials(2).await;
    let dials = upstream.dials();
    assert_eq!(dials[0].presented, None, "the first dial resumes nothing");
    assert_eq!(
        dials[1].presented.as_deref(),
        Some(dials[0].issued.as_str()),
        "the redial must present the id the server issued to THIS flow",
    );
    assert!(
        dials[1].hit,
        "the old carrier must be retired before the redial, or the server has \
         nothing parked and the session's source port is lost",
    );
}

/// Negative control for the park model itself.
///
/// If the mock scored a hit on any id it had ever issued, the test above would
/// pass against a client that dialled first and closed afterwards — the very
/// ordering bug it exists to catch. Here the same id is presented while its
/// connection is still live, and the server must score it a miss.
#[tokio::test]
async fn a_resume_presented_against_a_live_session_is_a_miss() {
    let upstream = ResumableUdpUpstream::start().await;
    let manager =
        build_test_cluster_udp_manager(&[("a", upstream.url()), ("b", upstream.url())]).await;
    manager.set_active_uplink_by_name("a", None, false).await.unwrap();
    let engine = build_engine(manager.clone()).await;

    // One live flow, holding its carrier open.
    send_client_datagram(&engine, 42002, b"hello").await;
    upstream.wait_for_dials(1).await;
    wait_until_bound(&engine, &flow_key(42002)).await;
    let issued = upstream.dials()[0].issued.clone();

    // Present that id by hand while its connection is still up.
    let mut request =
        tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(
            upstream.url().as_str(),
        )
        .unwrap();
    request
        .headers_mut()
        .insert("x-outline-resume", issued.parse().unwrap());
    let (_ws, _response) = tokio_tungstenite::connect_async(request).await.unwrap();
    upstream.wait_for_dials(2).await;

    let dials = upstream.dials();
    assert_eq!(dials[1].presented.as_deref(), Some(issued.as_str()));
    assert!(
        !dials[1].hit,
        "an id whose session is still live is not parked, so it must miss — \
         this is what makes the hit in the soft-switch test meaningful",
    );
}

/// A hard switch still tears the flow down. Strict `active_passive` means one
/// active uplink at a time, and an operator draining a node did not ask for the
/// sessions to be relayed back to it through the mesh.
#[tokio::test]
async fn a_hard_switch_still_tears_the_udp_flow_down() {
    let upstream = ResumableUdpUpstream::start().await;
    let manager =
        build_test_cluster_udp_manager(&[("a", upstream.url()), ("b", upstream.url())]).await;
    manager.set_active_uplink_by_name("a", None, false).await.unwrap();
    let engine = build_engine(manager.clone()).await;

    let key = flow_key(42003);
    send_client_datagram(&engine, 42003, b"hello").await;
    upstream.wait_for_dials(1).await;
    wait_until_bound(&engine, &key).await;

    manager.set_active_uplink_by_name("b", None, false).await.unwrap();
    // The verdict is consulted when the flow next has something to do.
    send_client_datagram(&engine, 42003, b"more").await;

    for _ in 0..600 {
        if flow_state(&engine, &key).await.is_none() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("a hard switch must remove the flow from the table");
}

/// A **fresh** flow must never present another flow's Session ID.
///
/// TUN dials one carrier per flow, but the SS-UDP resume id used to live in a
/// process-wide cache keyed `<scope>#udp` — one slot for every flow in the
/// group. So a new flow presented whatever the last closed flow had parked, and
/// a hit there is not a missed resume but a hit on **someone else's session**:
/// the server re-points that flow's NAT entries at this carrier, and
/// `build_client_response_packet` then re-sources its peer's datagrams from
/// *this* flow's remote — one flow's traffic delivered to the client wearing
/// another flow's address.
#[tokio::test]
async fn a_fresh_udp_flow_never_presents_another_flows_session_id() {
    let upstream = ResumableUdpUpstream::start().await;
    let manager =
        build_test_cluster_udp_manager(&[("a", upstream.url()), ("b", upstream.url())]).await;
    manager.set_active_uplink_by_name("a", None, false).await.unwrap();
    let engine = build_engine(manager.clone()).await;

    // Flow one, then torn down — so its id is parked and available to steal.
    let first = flow_key(42004);
    send_client_datagram(&engine, 42004, b"one").await;
    upstream.wait_for_dials(1).await;
    let (first_id, _) = wait_until_bound(&engine, &first).await;
    engine.close_flow_if_current(&first, first_id, "read_error").await;

    // A different 5-tuple: a genuinely new session.
    let second = flow_key(42005);
    send_client_datagram(&engine, 42005, b"two").await;
    upstream.wait_for_dials(2).await;
    wait_until_bound(&engine, &second).await;

    let dials = upstream.dials();
    assert_eq!(
        dials[1].presented, None,
        "a fresh flow has no id of its own and must present none — presenting \
         the previous flow's parked id splices it onto that flow's session",
    );
    assert!(!dials[1].hit);
}

async fn build_test_cluster_udp_manager_with_standby(
    group: &str,
    uplinks: &[(&str, Url)],
    warm_standby_udp: usize,
) -> UplinkManager {
    let configs = uplinks
        .iter()
        .map(|(name, url)| UplinkConfig {
            name: (*name).to_string(),
            transport: UplinkTransport::Ss,
            tcp_ws_url: None,
            tcp_xhttp_url: None,
            tcp_mode: TransportMode::WsH1,
            udp_ws_url: Some(url.clone()),
            udp_xhttp_url: None,
            udp_mode: TransportMode::WsH1,
            vless_ws_url: None,
            vless_xhttp_url: None,
            vless_mode: TransportMode::WsH1,
            ss_ws_url: None,
            ss_xhttp_url: None,
            ss_mode: None,
            owf_secret: None,
            owf_url: None,
            owf_mode: outline_uplink::TransportMode::XhttpH3,
            owf_cookie_name: String::new(),
            cipher: CipherKind::Chacha20IetfPoly1305,
            password: "Secret0".to_string(),
            weight: 1.0,
            fwmark: None,
            dscp: None,
            disable_udp_gso: false,
            ipv6_first: false,
            ipv4_only: false,
            vless_id: None,
            fingerprint_profile: None,
            fallbacks: Vec::new(),
            shuffle_wires: false,
            carrier_downgrade: true,
            padding: None,
            shuffle_timer: None,
            allow_exit: true,
        })
        .collect();
    build_test_cluster_udp_manager_with_configs(group, configs, warm_standby_udp)
}

fn build_test_cluster_udp_manager_with_configs(
    group: &str,
    configs: Vec<UplinkConfig>,
    warm_standby_udp: usize,
) -> UplinkManager {
    build_test_udp_manager_with_configs(group, configs, warm_standby_udp, true)
}

fn test_udp_lb(warm_standby_udp: usize, shared_resume: bool) -> LoadBalancingConfig {
    LoadBalancingConfig {
        mode: LoadBalancingMode::ActivePassive,
        routing_scope: RoutingScope::Global,
        shared_resume,
        single_exit: false,
        sticky_ttl: Duration::from_secs(300),
        hysteresis: Duration::from_millis(50),
        failure_cooldown: Duration::from_secs(10),
        tcp_chunk0_failover_timeout: Duration::from_secs(10),
        warm_standby_tcp: 0,
        warm_standby_udp,
        rtt_ewma_alpha: 0.3,
        rtt_ewma_halflife: Duration::from_secs(300),
        loss_latency_penalty_k: 0.0,
        loss_latency_inflation_max: 4.0,
        loss_sample_interval: Duration::from_secs(30),
        loss_sample_min_packets: 50,
        loss_ewma_alpha: 0.2,
        failure_penalty: Duration::from_millis(500),
        failure_penalty_max: Duration::from_secs(30),
        failure_penalty_halflife: Duration::from_secs(60),
        mode_downgrade_duration: Duration::from_secs(60),
        carrier_degraded_failover: None,
        mode_downgrade_max_duration: Duration::from_secs(900),
        loss_downgrade_ratio: 0.0,
        loss_downgrade_duration: None,
        loss_failover_ratio: 0.0,
        loss_failover_duration: None,
        latency_failover_delta: None,
        latency_failover_ratio: 1.0,
        latency_failover_duration: None,
        runtime_failure_window: Duration::from_secs(60),
        chunk0_failure_window: Duration::from_secs(300),
        global_udp_strict_health: false,
        udp_ws_keepalive_interval: None,
        tcp_ws_keepalive_interval: None,
        tcp_ws_standby_keepalive_interval: None,
        tcp_active_keepalive_interval: None,
        warm_probe_keepalive_interval: None,
        auto_failback: false,
        health_weighted_selection: false,
        tun_wire_dial: false,
        health_weight_floor: 0.05,
        vless_udp_mux_limits: VlessUdpMuxLimits::default(),
        tcp_mid_session_retry_buffer_bytes: 256 * 1024,
        tcp_mid_session_retry_budget: 1,
        tcp_mid_session_retry_overflow_policy: outline_uplink::OverflowPolicy::Soft,
        tcp_mid_session_retry_consume_timeout: Duration::from_secs(5),
        tcp_symmetric_replay_enabled: true,
        tcp_symmetric_replay_max_bytes: 1_048_576,
        tun_suppress_icmp_reply_when_down: false,
        tun_icmp_liveness_window: None,
        bypass_when_down: false,
        reselect_at: Vec::new(),
        reselect_interval: None,
        reselect_sync: false,
    }
}

fn build_test_udp_manager_with_configs(
    group: &str,
    configs: Vec<UplinkConfig>,
    warm_standby_udp: usize,
    shared_resume: bool,
) -> UplinkManager {
    let probe = ProbeConfig {
        interval: Duration::from_secs(30),
        timeout: Duration::from_secs(5),
        max_concurrent: 2,
        max_dials: 1,
        min_failures: 1,
        attempts: 1,
        skip_when_active: true,
        liveness_interval: Duration::from_secs(300),
        standby_interval: Duration::ZERO,
        endpoint_check: false,
        endpoint_check_timeout: Duration::from_millis(2000),
        ws: WsProbeConfig { enabled: false },
        http: None,
        dns: None,
        tcp: None,
        tls: None,
    };
    let lb = test_udp_lb(warm_standby_udp, shared_resume);

    UplinkManager::new_for_test(group, configs, probe, lb).unwrap()
}

/// Regression test for the live `gw-1` bug: when `warm_standby_udp > 0`, an
/// operator soft switch of a live SS-UDP flow must bypass the target uplink's
/// pre-warmed pool and send the flow's `SessionId` in an on-demand resume
/// dial — leaving the target's pooled socket untouched so a subsequent fresh
/// flow can still reuse it with 0-RTT.
#[tokio::test]
async fn an_operator_soft_switch_with_warm_standby_udp_bypasses_pool_and_hits_resume() {
    let upstream = ResumableUdpUpstream::start().await;
    let manager = build_test_cluster_udp_manager_with_standby(
        "tun-udp-standby-softswitch",
        &[("ss-a", upstream.url_for_path("/udp-a")), ("ss-b", upstream.url_for_path("/udp-b"))],
        1,
    )
    .await;
    manager.set_active_uplink_by_name("ss-a", None, false).await.unwrap();
    manager.run_standby_maintenance().await;
    upstream.wait_for_dials(2).await;

    let initial_dials = upstream.dials();
    let initial_a_id = initial_dials
        .iter()
        .find(|d| d.path == "/udp-a")
        .expect("pool refill for ss-a")
        .issued
        .clone();
    assert_eq!(manager.snapshot().await.uplinks[0].standby_udp_ready, 1);
    assert_eq!(manager.snapshot().await.uplinks[1].standby_udp_ready, 1);

    let engine = build_engine(manager.clone()).await;

    // Flow 1 starts on ss-a, consuming ss-a's pooled socket (and retaining its SessionId).
    let key = flow_key(42010);
    send_client_datagram(&engine, 42010, b"hello").await;
    let (flow_id, index) = wait_until_bound(&engine, &key).await;
    assert_eq!(index, 0, "the flow was born on \"ss-a\"");

    // Soft switch ss-a -> ss-b while ss-b's warm_standby_udp pool has 1 socket ready.
    let (_index, applied_soft) =
        manager.set_active_uplink_by_name("ss-b", None, true).await.unwrap();
    assert!(applied_soft, "a shared_resume group must honour the soft bit");

    assert!(
        wait_for_migration(&engine, &key, 1).await,
        "a soft switch must carry the UDP flow to ss-b",
    );
    assert_eq!(flow_state(&engine, &key).await.map(|(id, _)| id), Some(flow_id));

    // ss-b must have received an on-demand resume dial presenting `initial_a_id`
    // and hitting the parked session, while leaving ss-b's pooled socket intact.
    let mut migrated_dial = None;
    for _ in 0..100 {
        let dials = upstream.dials();
        if let Some(d) = dials
            .iter()
            .find(|d| d.path == "/udp-b" && d.presented.as_deref() == Some(initial_a_id.as_str()))
        {
            migrated_dial = Some(d.clone());
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let migrated_dial = migrated_dial.expect(
        "soft switch with warm_standby_udp > 0 must bypass the warm pool and present the flow's SessionId on /udp-b",
    );
    assert!(
        migrated_dial.hit,
        "old carrier on ss-a must be closed before the resume redial hits ss-b",
    );
    assert_eq!(
        manager.snapshot().await.uplinks[1].standby_udp_ready,
        1,
        "ss-b's pre-warmed UDP standby socket must remain untouched in the pool",
    );

    // Flow 2 starts fresh on ss-b with no SessionId: it must still reuse ss-b's
    // pre-warmed socket (presenting no X-Outline-Resume).
    let fresh_key = flow_key(42011);
    send_client_datagram(&engine, 42011, b"fresh").await;
    let (_, fresh_index) = wait_until_bound(&engine, &fresh_key).await;
    assert_eq!(fresh_index, 1);

    let b_dials: Vec<_> = upstream.dials().into_iter().filter(|d| d.path == "/udp-b").collect();
    assert!(
        b_dials.iter().all(|d| {
            d.presented.is_none() || d.presented.as_deref() == Some(initial_a_id.as_str())
        }),
        "fresh flow must never present another flow's SessionId: {b_dials:?}",
    );

    let rendered = outline_metrics::render_prometheus(&[]).expect("metrics render");
    let migrated_count: u64 = rendered
        .lines()
        .filter(|line| line.starts_with("outline_ws_tun_udp_events_total{"))
        .filter(|line| line.contains("group=\"tun-udp-standby-softswitch\""))
        .filter(|line| line.contains("uplink=\"ss-b\""))
        .filter(|line| line.contains("event=\"soft_switch_migrated\""))
        .filter_map(|line| line.rsplit(' ').next())
        .filter_map(|v| v.parse::<u64>().ok())
        .sum();
    assert_eq!(
        migrated_count, 1,
        "soft switch of an SS-UDP flow carrying a SessionId must record soft_switch_migrated",
    );
}

/// Carrier redial (`select_candidate_and_connect` after send error) must also
/// bypass `warm_standby_udp` when the flow's private `resume_store` already
/// holds a `SessionId`.
#[tokio::test]
async fn a_carrier_redial_with_warm_standby_udp_bypasses_pool_and_hits_resume() {
    let upstream = ResumableUdpUpstream::start().await;
    let manager = build_test_cluster_udp_manager_with_standby(
        "tun-udp-standby-redial",
        &[("redial-a", upstream.url_for_path("/udp-ra"))],
        1,
    )
    .await;
    manager
        .set_active_uplink_by_name("redial-a", None, false)
        .await
        .unwrap();
    manager.run_standby_maintenance().await;
    upstream.wait_for_dials(1).await;

    let initial_id = upstream.dials()[0].issued.clone();
    let resume_store = outline_transport::UdpResumeStore::private();
    let remote_target = socks5_proto::TargetAddr::IpV4(REMOTE_IP, REMOTE_PORT);

    // First connect consumes the pooled carrier and records `initial_id`.
    let (_cand1, transport1) = crate::udp::lifecycle::select_candidate_and_connect(
        &manager,
        &remote_target,
        None,
        &resume_store,
    )
    .await
    .expect("initial select_candidate_and_connect must succeed");
    // Wait for background refill triggered by `try_take_alive`, and retire the old carrier so the server parks it.
    transport1.close().await.unwrap();
    upstream.wait_for_dials(2).await;
    manager.run_standby_maintenance().await;
    assert_eq!(manager.snapshot().await.uplinks[0].standby_udp_ready, 1);

    // Carrier redial with `initial_id` in `resume_store` must bypass the pool and resume.
    let (_cand2, _transport2) = crate::udp::lifecycle::select_candidate_and_connect(
        &manager,
        &remote_target,
        None,
        &resume_store,
    )
    .await
    .expect("carrier redial must succeed");

    upstream.wait_for_dials(3).await;
    let dials = upstream.dials();
    let redial = dials.last().expect("redial recorded");
    assert_eq!(
        redial.presented.as_deref(),
        Some(initial_id.as_str()),
        "carrier redial with warm_standby_udp > 0 must present the stored SessionId",
    );
    assert!(redial.hit, "carrier redial must hit the parked session");
    assert_eq!(
        manager.snapshot().await.uplinks[0].standby_udp_ready,
        1,
        "pooled socket must stay intact during carrier redial",
    );
}

#[tokio::test]
async fn owf_udp_soft_switch_retire_for_migration_and_resume_store_work_end_to_end() {
    use outline_transport::owf::{DialSource, OwfUdpTransport};
    use outline_transport::{OwfUdpResumeEntry, SessionId, UdpResumeStore, UdpSessionTransport};
    use socks5_proto::TargetAddr;

    let store = UdpResumeStore::private();
    assert_eq!(store.holds_any_id(), Some(false));
    let entry = OwfUdpResumeEntry {
        session_id: SessionId::from_bytes([0x77u8; 16]),
        default_target: TargetAddr::IpV4(Ipv4Addr::new(8, 8, 8, 8), 53),
    };
    store.owf().store_owf_udp("cluster:test#owf-udp", entry.clone());
    assert_eq!(store.holds_any_id(), Some(true));
    assert_eq!(store.owf().load_owf_udp("cluster:test#owf-udp"), Some(entry));

    // `UdpSessionTransport::Owf::retire_for_migration` succeeds without sending Fin.
    let owf_transport = UdpSessionTransport::Owf(OwfUdpTransport::new(
        Arc::new(outline_transport::DnsCache::default()),
        "http://127.0.0.1:1/owf".parse().unwrap(),
        TransportMode::XhttpH2,
        outline_transport::DialNetworkOptions::default(),
        outline_wire::owf::OwfAuthKey::derive(&outline_wire::owf::OwfSecret::from_bytes(
            [0x11; 32],
        )),
        "sid".to_owned(),
        None,
        DialSource::Traffic,
    ));
    owf_transport
        .retire_for_migration()
        .await
        .expect("UdpSessionTransport::Owf::retire_for_migration");

    // Verify `acquire_udp_on_wire` handles UplinkTransport::Owf with `UdpResumeStore`.
    let owf_uplink = test_owf_uplink_config("owf-udp");
    let manager = build_test_cluster_udp_manager_with_configs("test", vec![owf_uplink.clone()], 0);
    let candidate = outline_uplink::UplinkCandidate { index: 0, uplink: owf_uplink.into() };
    let err = manager
        .acquire_udp_on_wire(&candidate, 0, "tun_udp", &store)
        .await
        .err()
        .expect("dial to closed port must fail");
    let msg = format!("{err:#}");
    assert!(
        !msg.contains("no udp dial URL"),
        "UplinkTransport::Owf must enter OWF UDP dial branch: {msg}"
    );
}

fn test_owf_uplink_config(name: &str) -> UplinkConfig {
    UplinkConfig {
        name: name.to_string(),
        transport: UplinkTransport::Owf,
        tcp_ws_url: None,
        tcp_xhttp_url: None,
        tcp_mode: TransportMode::WsH1,
        udp_ws_url: None,
        udp_xhttp_url: None,
        udp_mode: TransportMode::WsH1,
        vless_ws_url: None,
        vless_xhttp_url: None,
        vless_mode: TransportMode::WsH1,
        ss_ws_url: None,
        ss_xhttp_url: None,
        ss_mode: None,
        owf_secret: Some(outline_wire::owf::OwfSecret::from_bytes([0x11; 32])),
        owf_url: Some("http://127.0.0.1:1/owf".parse().unwrap()),
        owf_mode: TransportMode::XhttpH2,
        owf_cookie_name: "sid".to_string(),
        cipher: CipherKind::Chacha20IetfPoly1305,
        password: String::new(),
        weight: 1.0,
        fwmark: None,
        dscp: None,
        disable_udp_gso: false,
        ipv6_first: false,
        ipv4_only: false,
        vless_id: None,
        fingerprint_profile: None,
        fallbacks: Vec::new(),
        shuffle_wires: false,
        carrier_downgrade: true,
        padding: None,
        shuffle_timer: None,
        allow_exit: true,
    }
}

#[test]
fn owf_udp_carried_an_id_uses_per_uplink_key_when_shared_resume_is_false() {
    use outline_transport::{OwfUdpResumeEntry, SessionId, UdpResumeStore};
    use socks5_proto::TargetAddr;

    let up_a = test_owf_uplink_config("owf-a");
    let up_b = test_owf_uplink_config("owf-b");
    let manager =
        build_test_udp_manager_with_configs("grp", vec![up_a.clone(), up_b.clone()], 0, false);
    let cand_a = outline_uplink::UplinkCandidate { index: 0, uplink: up_a.clone().into() };
    let cand_b = outline_uplink::UplinkCandidate { index: 1, uplink: up_b.clone().into() };

    assert_eq!(manager.owf_udp_resume_key("owf-a"), "uplink:owf-a#owf-udp");
    assert_eq!(manager.owf_udp_resume_key("owf-b"), "uplink:owf-b#owf-udp");

    let store = UdpResumeStore::private();
    let entry = OwfUdpResumeEntry {
        session_id: SessionId::from_bytes([0xAA; 16]),
        default_target: TargetAddr::IpV4(Ipv4Addr::new(8, 8, 8, 8), 53),
    };
    store
        .owf()
        .store_owf_udp(manager.owf_udp_resume_key("owf-a"), entry.clone());

    assert!(
        crate::udp::lifecycle::target_wire_carried_resume_id(&manager, &cand_a, 0, &store),
        "target uplink with its own OWF UDP resume entry must report carried_an_id = true"
    );
    assert!(
        !crate::udp::lifecycle::target_wire_carried_resume_id(&manager, &cand_b, 0, &store),
        "other OWF uplink without an entry under !shared_resume() must report carried_an_id = false"
    );

    // With shared_resume = true, both uplinks share `cluster:<group>#owf-udp`.
    let shared_mgr = build_test_udp_manager_with_configs("grp", vec![up_a, up_b], 0, true);
    assert_eq!(shared_mgr.owf_udp_resume_key("owf-a"), "cluster:grp#owf-udp");
    assert_eq!(shared_mgr.owf_udp_resume_key("owf-b"), "cluster:grp#owf-udp");
    let shared_store = UdpResumeStore::private();
    shared_store
        .owf()
        .store_owf_udp(shared_mgr.owf_udp_resume_key("owf-a"), entry);
    assert!(
        crate::udp::lifecycle::target_wire_carried_resume_id(
            &shared_mgr,
            &cand_b,
            0,
            &shared_store
        ),
        "shared_resume = true must share the OWF UDP resume key across uplinks"
    );
}

fn udp_ss_uplink(name: &str, url: Url, weight: f64) -> UplinkConfig {
    UplinkConfig {
        name: name.to_string(),
        transport: UplinkTransport::Ss,
        tcp_ws_url: None,
        tcp_xhttp_url: None,
        tcp_mode: TransportMode::WsH1,
        udp_ws_url: Some(url),
        udp_xhttp_url: None,
        udp_mode: TransportMode::WsH1,
        vless_ws_url: None,
        vless_xhttp_url: None,
        vless_mode: TransportMode::WsH1,
        ss_ws_url: None,
        ss_xhttp_url: None,
        ss_mode: None,
        owf_secret: None,
        owf_url: None,
        owf_mode: TransportMode::XhttpH3,
        owf_cookie_name: String::new(),
        cipher: CipherKind::Chacha20IetfPoly1305,
        password: "Secret0".to_string(),
        weight,
        fwmark: None,
        dscp: None,
        disable_udp_gso: false,
        ipv6_first: false,
        ipv4_only: false,
        vless_id: None,
        fingerprint_profile: None,
        fallbacks: Vec::new(),
        shuffle_wires: false,
        carrier_downgrade: true,
        padding: None,
        shuffle_timer: None,
        allow_exit: true,
    }
}

fn build_test_per_flow_shared_udp_manager(uplinks: &[(&str, Url, f64)]) -> UplinkManager {
    build_test_per_flow_shared_udp_manager_with_configs(
        uplinks
            .iter()
            .map(|(name, url, weight)| udp_ss_uplink(name, url.clone(), *weight))
            .collect(),
        false,
    )
}

fn build_test_per_flow_shared_udp_manager_with_configs(
    configs: Vec<UplinkConfig>,
    tun_wire_dial: bool,
) -> UplinkManager {
    let probe = ProbeConfig {
        interval: Duration::from_secs(30),
        timeout: Duration::from_secs(5),
        max_concurrent: 2,
        max_dials: 1,
        min_failures: 1,
        attempts: 1,
        skip_when_active: true,
        liveness_interval: Duration::from_secs(300),
        standby_interval: Duration::ZERO,
        endpoint_check: false,
        endpoint_check_timeout: Duration::from_millis(2000),
        ws: WsProbeConfig { enabled: false },
        http: None,
        dns: None,
        tcp: None,
        tls: None,
    };
    let lb = LoadBalancingConfig {
        mode: LoadBalancingMode::ActiveActive,
        routing_scope: RoutingScope::PerFlow,
        shared_resume: true,
        tun_wire_dial,
        ..test_udp_lb(0, true)
    };
    UplinkManager::new_for_test("test", configs, probe, lb).unwrap()
}

fn udp_fallback_ws(url: Url) -> outline_uplink::FallbackTransport {
    outline_uplink::FallbackTransport {
        transport: UplinkTransport::Ss,
        tcp_ws_url: None,
        tcp_xhttp_url: None,
        tcp_mode: TransportMode::WsH1,
        udp_ws_url: Some(url),
        udp_xhttp_url: None,
        udp_mode: TransportMode::WsH1,
        vless_ws_url: None,
        vless_xhttp_url: None,
        vless_mode: TransportMode::WsH1,
        ss_ws_url: None,
        ss_xhttp_url: None,
        ss_mode: None,
        owf_secret: None,
        owf_url: None,
        owf_mode: TransportMode::XhttpH3,
        owf_cookie_name: String::new(),
        vless_id: None,
        cipher: CipherKind::Chacha20IetfPoly1305,
        password: "Secret0".to_string(),
        fwmark: None,
        dscp: None,
        disable_udp_gso: false,
        ipv6_first: false,
        ipv4_only: false,
        fingerprint_profile: None,
    }
}

#[tokio::test]
async fn h1_udp_offload_pins_target_wire_selected_by_picker() {
    let source = ResumableUdpUpstream::start().await;
    let primary = ResumableUdpUpstream::start().await;
    let fallback = ResumableUdpUpstream::start().await;
    let mut src_cfg = udp_ss_uplink("a", source.url(), 10.0);
    src_cfg.weight = 10.0;
    let mut target_cfg = udp_ss_uplink("b", primary.url(), 1.0);
    target_cfg.weight = 1.0;
    target_cfg.fallbacks = vec![udp_fallback_ws(fallback.url())];
    let manager =
        build_test_per_flow_shared_udp_manager_with_configs(vec![src_cfg, target_cfg], true);
    for _ in 0..2 {
        manager.record_wire_outcome(1, outline_uplink::TransportKind::Udp, 0, false, 2);
    }
    assert_eq!(manager.active_wire(1, outline_uplink::TransportKind::Udp), 1);
    manager.test_set_udp_health(0, true, 10).await;
    manager.test_set_udp_health(1, true, 20).await;
    let engine = build_engine(manager.clone()).await;
    let key = flow_key(42107);
    send_client_datagram(&engine, 42107, b"hello").await;
    source.wait_for_dials(1).await;
    let (_, index) = wait_until_bound(&engine, &key).await;
    assert_eq!(index, 0);

    manager.test_set_udp_health(0, false, 10).await;
    mark_udp_h1_offload_due(&engine, &key).await;
    assert!(wait_for_migration(&engine, &key, 1).await);
    fallback.wait_for_dials(1).await;
    assert_eq!(primary.dials().len(), 0, "pinned wire 1 must not dial the primary wire 0");
}

async fn mark_udp_h1_offload_due(engine: &TunUdpEngine, key: &UdpFlowKey) {
    let handle = engine
        .inner
        .flows
        .read()
        .await
        .get(key)
        .map(Arc::clone)
        .expect("flow");
    let mut state = handle.lock().await;
    state.carrier_mode = Some(TransportMode::XhttpH1);
    state.created_at = std::time::Instant::now() - Duration::from_secs(10);
    state.last_h1_offload_at = None;
}

async fn wait_for_udp_dials(upstream: &ResumableUdpUpstream, expected: usize) {
    for _ in 0..300 {
        if upstream.dials().len() >= expected {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("upstream never reached {expected} dials (got {})", upstream.dials().len());
}

#[tokio::test]
async fn long_h1_udp_flow_offloads_to_non_h1_uplink() {
    let upstream = ResumableUdpUpstream::start().await;
    let manager = build_test_per_flow_shared_udp_manager(&[
        ("a", upstream.url(), 10.0),
        ("b", upstream.url(), 1.0),
    ]);
    let engine = build_engine(manager.clone()).await;
    let key = flow_key(42101);
    send_client_datagram(&engine, 42101, b"hello").await;
    upstream.wait_for_dials(1).await;
    let (flow_id, index) = wait_until_bound(&engine, &key).await;
    assert_eq!(index, 0, "flow born on a");

    manager.test_set_udp_health(0, false, 10).await;
    mark_udp_h1_offload_due(&engine, &key).await;

    assert!(
        wait_for_migration(&engine, &key, 1).await,
        "long H1 UDP flow must be offloaded to the target uplink"
    );
    assert_eq!(
        flow_state(&engine, &key).await.map(|(id, _)| id),
        Some(flow_id),
        "flow record must survive offload"
    );
    wait_for_udp_dials(&upstream, 2).await;
    let dials = upstream.dials();
    assert_eq!(dials[1].presented.as_deref(), Some(dials[0].issued.as_str()));
    assert!(dials[1].hit, "old carrier must be retired before the offload redial");
}

#[tokio::test]
async fn h1_udp_offload_target_failure_falls_back_to_source() {
    let upstream = ResumableUdpUpstream::start().await;
    let dead = Url::parse("ws://127.0.0.1:1/udp").unwrap();
    let manager =
        build_test_per_flow_shared_udp_manager(&[("a", upstream.url(), 10.0), ("b", dead, 1.0)]);
    let engine = build_engine(manager.clone()).await;
    let key = flow_key(42102);
    send_client_datagram(&engine, 42102, b"hello").await;
    upstream.wait_for_dials(1).await;
    let (flow_id, index) = wait_until_bound(&engine, &key).await;
    assert_eq!(index, 0);

    manager.test_set_udp_health(0, false, 10).await;
    mark_udp_h1_offload_due(&engine, &key).await;

    wait_for_udp_dials(&upstream, 2).await;
    let (id, idx) = flow_state(&engine, &key)
        .await
        .expect("flow must survive source fallback");
    assert_eq!(id, flow_id);
    assert_eq!(idx, 0, "fallback must keep the flow on its source");
    let dials = upstream.dials();
    assert_eq!(dials[1].presented.as_deref(), Some(dials[0].issued.as_str()));
    assert!(dials[1].hit);
}

#[tokio::test]
async fn h1_udp_offload_both_failures_closes_flow() {
    let upstream = ResumableUdpUpstream::start().await;
    let dead = Url::parse("ws://127.0.0.1:1/udp").unwrap();
    let manager =
        build_test_per_flow_shared_udp_manager(&[("a", upstream.url(), 10.0), ("b", dead, 1.0)]);
    let engine = build_engine(manager.clone()).await;
    let key = flow_key(42103);
    send_client_datagram(&engine, 42103, b"hello").await;
    upstream.wait_for_dials(1).await;
    let _ = wait_until_bound(&engine, &key).await;

    // Source also goes away: the fallback dial cannot connect either.
    upstream.stop();
    tokio::time::sleep(Duration::from_millis(50)).await;
    manager.test_set_udp_health(0, false, 10).await;
    mark_udp_h1_offload_due(&engine, &key).await;

    let mut gone = false;
    for _ in 0..300 {
        if flow_state(&engine, &key).await.is_none() {
            gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(gone, "both offload dials failing must close the flow");
}

#[tokio::test]
async fn h1_udp_offload_without_target_skips_and_keeps_flow() {
    let upstream = ResumableUdpUpstream::start().await;
    let manager = build_test_per_flow_shared_udp_manager(&[("a", upstream.url(), 1.0)]);
    let engine = build_engine(manager.clone()).await;
    let key = flow_key(42104);
    send_client_datagram(&engine, 42104, b"hello").await;
    upstream.wait_for_dials(1).await;
    let (flow_id, _) = wait_until_bound(&engine, &key).await;

    manager.test_set_udp_health(0, false, 10).await;
    mark_udp_h1_offload_due(&engine, &key).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;

    assert_eq!(flow_state(&engine, &key).await.map(|(id, _)| id), Some(flow_id));
    assert_eq!(upstream.dials().len(), 1, "skip must not dial any target");
}

#[tokio::test]
async fn h1_udp_offload_respects_retry_cooldown() {
    let upstream = ResumableUdpUpstream::start().await;
    let manager = build_test_per_flow_shared_udp_manager(&[
        ("a", upstream.url(), 10.0),
        ("b", upstream.url(), 1.0),
    ]);
    let engine = build_engine(manager.clone()).await;
    let key = flow_key(42105);
    send_client_datagram(&engine, 42105, b"hello").await;
    upstream.wait_for_dials(1).await;
    let _ = wait_until_bound(&engine, &key).await;

    manager.test_set_udp_health(0, false, 10).await;
    mark_udp_h1_offload_due(&engine, &key).await;
    let handle = engine
        .inner
        .flows
        .read()
        .await
        .get(&key)
        .map(Arc::clone)
        .expect("flow");
    handle.lock().await.last_h1_offload_at = Some(std::time::Instant::now());

    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(upstream.dials().len(), 1, "cooldown blocks offload");
    handle.lock().await.last_h1_offload_at = None;
    assert!(wait_for_migration(&engine, &key, 1).await, "offload fires once cooldown clears");
    assert_eq!(upstream.dials().len(), 2);
}

#[tokio::test]
async fn h1_udp_offload_triggers_by_bytes_without_age() {
    let upstream = ResumableUdpUpstream::start().await;
    let manager = build_test_per_flow_shared_udp_manager(&[
        ("a", upstream.url(), 10.0),
        ("b", upstream.url(), 1.0),
    ]);
    let engine = build_engine(manager.clone()).await;
    let key = flow_key(42106);
    send_client_datagram(&engine, 42106, b"hello").await;
    upstream.wait_for_dials(1).await;
    let (flow_id, index) = wait_until_bound(&engine, &key).await;
    assert_eq!(index, 0);

    // Send enough bytes to cross the 512 KiB threshold while the flow is still
    // fresh (created_at is untouched, so only bytes can make it due).
    for _ in 0..600 {
        send_client_datagram(&engine, 42106, &[0u8; 1024]).await;
    }
    manager.test_set_udp_health(0, false, 10).await;
    {
        let handle = engine.inner.flows.read().await.get(&key).map(Arc::clone).unwrap();
        let mut state = handle.lock().await;
        state.carrier_mode = Some(TransportMode::XhttpH1);
        state.last_h1_offload_at = None;
    }
    assert!(
        wait_for_migration(&engine, &key, 1).await,
        "a fresh H1 UDP flow over the byte threshold must be offloaded"
    );
    assert_eq!(flow_state(&engine, &key).await.map(|(id, _)| id), Some(flow_id));
    wait_for_udp_dials(&upstream, 2).await;
}

#[test]
fn udp_offload_snapshot_restores_owf_resume_entry_after_target_miss() {
    use outline_transport::resumption::{OwfUdpResumeEntry, SessionId, UdpResumeStore};

    let manager = build_test_per_flow_shared_udp_manager(&[(
        "a",
        Url::parse("ws://127.0.0.1:1/udp").unwrap(),
        1.0,
    )]);
    let store = UdpResumeStore::private();
    let entry = OwfUdpResumeEntry {
        session_id: SessionId::from_bytes([0x77u8; 16]),
        default_target: socks5_proto::TargetAddr::IpV4(Ipv4Addr::new(9, 9, 9, 9), 5353),
    };
    store
        .owf()
        .store_owf_udp(manager.owf_udp_resume_key("a"), entry.clone());
    let (key, snapshot) = crate::udp::lifecycle::snapshot_owf_resume(&store, &manager, "a");
    assert_eq!(snapshot, Some(entry.clone()));
    // Simulate a resume-only target dial: the old entry is taken and, on a
    // miss, no fresh id is committed.
    let _ = store.owf().take_owf_udp(&key);
    crate::udp::lifecycle::restore_owf_resume_snapshot(&store, &key, snapshot);
    assert_eq!(
        store.owf().load_owf_udp(&key),
        Some(entry),
        "source fallback must see the parked session id after a target miss"
    );
}
