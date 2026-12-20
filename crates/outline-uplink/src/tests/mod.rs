pub(crate) mod fallback;
mod owf_share_link;
mod resume;
mod standby_refill;
mod switch_intent;

use anyhow::anyhow;
use futures_util::StreamExt;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::{accept_async, tungstenite::protocol::Message};
use url::Url;

use crate::config::{
    CipherKind, FallbackTransport, LoadBalancingConfig, LoadBalancingMode, ProbeConfig,
    RoutingScope, TargetAddr, TransportMode, UplinkConfig, UplinkTransport, VlessUdpMuxLimits,
    WsProbeConfig,
};
use crate::manager::status::{PenaltyState, PerTransportStatus, UplinkStatus};
use crate::probe::build_http_probe_request;
use crate::selection::{effective_latency, score_latency};
use crate::types::{ActiveUplinksSnapshot, TransportKind, UplinkManager};
use outline_transport::{DialNetworkOptions, TransportDialOptions, connect_transport};
use tokio::time::Instant;

pub(crate) fn lb() -> LoadBalancingConfig {
    LoadBalancingConfig {
        mode: LoadBalancingMode::ActiveActive,
        routing_scope: RoutingScope::PerFlow,
        shared_resume: false,
        single_exit: false,
        sticky_ttl: Duration::from_secs(300),
        hysteresis: Duration::from_millis(50),
        failure_cooldown: Duration::from_secs(10),
        tcp_chunk0_failover_timeout: Duration::from_secs(10),
        warm_standby_tcp: 0,
        warm_standby_udp: 0,
        rtt_ewma_alpha: 0.25,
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
        mode_downgrade_max_duration: std::time::Duration::from_secs(900),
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
        tcp_mid_session_retry_overflow_policy: crate::OverflowPolicy::Soft,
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

#[test]
fn weighted_score_prefers_higher_weight_for_same_latency() {
    let now = Instant::now();
    let status = UplinkStatus {
        tcp: PerTransportStatus {
            latency: Some(Duration::from_millis(100)),
            rtt_ewma: crate::rtt::RttEwma::measured(
                Duration::from_millis(100),
                tokio::time::Instant::now(),
            ),
            ..PerTransportStatus::default()
        },
        ..UplinkStatus::default()
    };
    let light = score_latency(&status, 1.0, TransportKind::Tcp, now, &lb()).unwrap();
    let heavy = score_latency(&status, 2.0, TransportKind::Tcp, now, &lb()).unwrap();
    assert!(heavy < light);
    assert_eq!(
        effective_latency(&status, TransportKind::Tcp, now, &lb()),
        Some(Duration::from_millis(100))
    );
}

pub(crate) fn probe_disabled() -> ProbeConfig {
    ProbeConfig {
        interval: Duration::from_secs(30),
        timeout: Duration::from_secs(5),
        max_concurrent: 1,
        max_dials: 1,
        min_failures: 1,
        attempts: 1,
        skip_when_active: true,
        liveness_interval: std::time::Duration::from_secs(300),
        standby_interval: std::time::Duration::ZERO,
        endpoint_check: false,
        endpoint_check_timeout: Duration::from_millis(2000),
        ws: WsProbeConfig { enabled: false },
        http: None,
        dns: None,
        tcp: None,
        tls: None,
    }
}

fn probe_enabled() -> ProbeConfig {
    ProbeConfig {
        ws: WsProbeConfig { enabled: true },
        ..probe_disabled()
    }
}

#[test]
fn http_probe_uses_head_request() {
    let request = build_http_probe_request("example.com", 80, "/healthz?full=1");
    assert!(request.starts_with("HEAD /healthz?full=1 HTTP/1.1\r\n"));
    assert!(request.contains("\r\nHost: example.com\r\n"));
    assert!(request.ends_with("\r\nConnection: keep-alive\r\n\r\n"));
}

#[test]
fn http_probe_formats_ipv6_host_header() {
    let request = build_http_probe_request("2001:db8::1", 8080, "/");
    assert!(request.contains("\r\nHost: [2001:db8::1]:8080\r\n"));
}

pub(crate) fn make_uplink(name: &str, url: &str) -> UplinkConfig {
    UplinkConfig {
        name: name.to_string(),
        transport: UplinkTransport::Ss,
        tcp_ws_url: Some(Url::parse(url).unwrap()),
        tcp_xhttp_url: None,
        tcp_mode: TransportMode::WsH1,
        udp_ws_url: Some(Url::parse(&(url.to_string() + "/udp")).unwrap()),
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
        password: "secret".to_string(),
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

/// A minimal VLESS uplink for wire-projection tests: one primary carrier, no
/// fallbacks. Callers push their own fallbacks.
pub(crate) fn sample_uplink_config() -> UplinkConfig {
    UplinkConfig {
        name: "exit-a".to_string(),
        transport: UplinkTransport::Vless,
        tcp_ws_url: None,
        tcp_xhttp_url: None,
        tcp_mode: TransportMode::WsH1,
        udp_ws_url: None,
        udp_xhttp_url: None,
        udp_mode: TransportMode::WsH1,
        vless_ws_url: None,
        vless_xhttp_url: Some(Url::parse("https://example.test/x").unwrap()),
        vless_mode: TransportMode::XhttpH3,
        ss_ws_url: None,
        ss_xhttp_url: None,
        ss_mode: None,
        owf_secret: None,
        owf_url: None,
        owf_mode: TransportMode::XhttpH3,
        owf_cookie_name: String::new(),
        cipher: CipherKind::Chacha20IetfPoly1305,
        password: "secret".to_string(),
        weight: 1.0,
        fwmark: None,
        dscp: None,
        disable_udp_gso: false,
        ipv6_first: false,
        ipv4_only: false,
        vless_id: Some([7u8; 16]),
        fingerprint_profile: None,
        fallbacks: Vec::new(),
        shuffle_wires: false,
        carrier_downgrade: true,
        padding: None,
        shuffle_timer: None,
        allow_exit: true,
    }
}

async fn start_keepalive_observer() -> (
    Url,
    mpsc::UnboundedReceiver<Message>,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (message_tx, message_rx) = mpsc::unbounded_channel();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut ws = accept_async(stream).await.unwrap();
        if let Some(Ok(message)) = ws.next().await {
            message_tx.send(message).unwrap();
        }
        let _ = shutdown_rx.await;
    });
    (Url::parse(&format!("ws://{addr}/tcp")).unwrap(), message_rx, shutdown_tx, task)
}

async fn set_tcp_status(manager: &UplinkManager, index: usize, healthy: bool, rtt_ms: u64) {
    manager.inner.with_status_mut(index, |status| {
        status.tcp.healthy = Some(healthy);
        status.tcp.latency = Some(Duration::from_millis(rtt_ms));
        status.tcp.rtt_ewma = crate::rtt::RttEwma::measured(
            Duration::from_millis(rtt_ms),
            tokio::time::Instant::now(),
        );
    });
}

async fn set_udp_status(manager: &UplinkManager, index: usize, healthy: bool, rtt_ms: u64) {
    manager.inner.with_status_mut(index, |status| {
        status.udp.healthy = Some(healthy);
        status.udp.latency = Some(Duration::from_millis(rtt_ms));
        status.udp.rtt_ewma = crate::rtt::RttEwma::measured(
            Duration::from_millis(rtt_ms),
            tokio::time::Instant::now(),
        );
    });
}

/// End-to-end regression for the 2026-08-02 field incident, at the layer
/// that actually decides which uplink gets picked: with a carrier-loss
/// coefficient configured, `tcp_candidates` — the entry point every dispatch
/// path calls — must rank a lossy-but-fast uplink behind a clean-but-slower
/// one.
///
/// Unit-testing `base_latency_with` in isolation (see `manager::status::tests`)
/// is not sufficient to prove this: a real bug slipped through that coverage
/// because `build_candidate_states` computed `CandidateState.score` — the
/// sort key `primary_order` actually reads — from the *raw*, uninflated
/// status, and only built the loss-inflated `SelectionView` as a side
/// channel nothing scored from. This test pins the fix at the comparator,
/// not just at the helper method.
#[tokio::test]
async fn candidate_ordering_ranks_a_lossy_fast_uplink_behind_a_clean_slower_one() {
    let mut config = lb();
    config.loss_latency_penalty_k = 20.0;
    config.loss_latency_inflation_max = 4.0;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("lossy", "wss://lossy.example.com/tcp"),
            make_uplink("clean", "wss://clean.example.com/tcp"),
        ],
        probe_disabled(),
        config,
    )
    .unwrap();

    set_tcp_status(&manager, 0, true, 210).await;
    manager.inner.with_status_mut(0, |status| {
        // 3% loss: multiplier = 1 + 20*0.03 = 1.6, inflating 210ms to 336ms —
        // past the clean path's raw 300ms.
        status.tcp.record_wire_loss_window(0, 10_000, 300, 200, 1.0);
    });
    set_tcp_status(&manager, 1, true, 300).await;

    let target = TargetAddr::Domain("example.com".to_string(), 443);
    let candidates = manager.tcp_candidates(&target).await;
    assert_eq!(
        candidates[0].uplink.name, "clean",
        "a 336ms loss-inflated path must rank behind a clean 300ms path"
    );
}

#[tokio::test]
async fn active_passive_keeps_current_healthy_uplink() {
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("primary", "wss://primary.example.com/tcp"),
            make_uplink("backup", "wss://backup.example.com/tcp"),
        ],
        probe_disabled(),
        config,
    )
    .unwrap();

    set_tcp_status(&manager, 0, true, 50).await;
    set_tcp_status(&manager, 1, true, 100).await;
    let target = TargetAddr::Domain("example.com".to_string(), 443);
    let first = manager.tcp_candidates(&target).await;
    assert_eq!(first[0].uplink.name, "primary");

    set_tcp_status(&manager, 0, true, 150).await;
    set_tcp_status(&manager, 1, true, 10).await;
    let second = manager.tcp_candidates(&target).await;
    assert_eq!(second[0].uplink.name, "primary");
}

#[tokio::test]
async fn cold_start_active_active_prefers_higher_weight_without_probe_data() {
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("light", "wss://light.example.com/tcp"),
            UplinkConfig {
                weight: 2.0,
                ..make_uplink("heavy", "wss://heavy.example.com/tcp")
            },
        ],
        probe_disabled(),
        lb(),
    )
    .unwrap();

    let target = TargetAddr::Domain("example.com".to_string(), 443);
    let first = manager.tcp_candidates(&target).await;
    assert_eq!(first[0].uplink.name, "heavy");
}

#[tokio::test]
async fn cold_start_active_passive_prefers_higher_weight_without_probe_data() {
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::Global;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("light", "wss://light.example.com/tcp"),
            UplinkConfig {
                weight: 2.0,
                ..make_uplink("heavy", "wss://heavy.example.com/tcp")
            },
        ],
        probe_disabled(),
        config,
    )
    .unwrap();

    let target = TargetAddr::Domain("example.com".to_string(), 443);
    let first = manager.tcp_candidates(&target).await;
    assert_eq!(first[0].uplink.name, "heavy");
    assert_eq!(manager.global_active_uplink_index().await, Some(1));
}

#[tokio::test]
async fn cold_start_active_passive_prefers_higher_weight_over_better_rtt() {
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::Global;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("light", "wss://light.example.com/tcp"),
            UplinkConfig {
                weight: 2.0,
                ..make_uplink("heavy", "wss://heavy.example.com/tcp")
            },
        ],
        probe_disabled(),
        config,
    )
    .unwrap();

    set_tcp_status(&manager, 0, true, 10).await;
    set_tcp_status(&manager, 1, true, 50).await;
    let target = TargetAddr::Domain("example.com".to_string(), 443);
    let first = manager.tcp_candidates(&target).await;
    assert_eq!(first[0].uplink.name, "heavy");
    assert_eq!(manager.global_active_uplink_index().await, Some(1));
}

#[tokio::test]
async fn global_failover_respects_weight_against_extreme_rtt_gap() {
    // Reproduces the user's observation: a deliberately de-prioritised
    // uplink (weight=0.1) that happens to also have a much smaller probe
    // RTT can still take over after the primary fails.
    //
    // Uplinks:
    //   primary  weight=2.0 ewma=100ms — active, fails
    //   low      weight=0.1 ewma=2ms   — fast LAN-ish backup, deliberately downranked
    //   regular  weight=1.0 ewma=50ms  — normal backup, wanted as the failover target
    //
    // failover_order's primary key is score = (ewma + penalty) / weight:
    //   low.score     = 2 / 0.1   = 20ms
    //   regular.score = 50 / 1.0  = 50ms
    // → low wins by raw score even though regular is a 10x higher-weight candidate.
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::Global;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            UplinkConfig {
                weight: 2.0,
                ..make_uplink("primary", "wss://primary.example.com/tcp")
            },
            UplinkConfig {
                weight: 0.1,
                ..make_uplink("low", "wss://low.example.com/tcp")
            },
            UplinkConfig {
                weight: 1.0,
                ..make_uplink("regular", "wss://regular.example.com/tcp")
            },
        ],
        probe_enabled(),
        config,
    )
    .unwrap();

    set_tcp_status(&manager, 0, true, 100).await; // primary
    set_tcp_status(&manager, 1, true, 2).await; // low (much faster)
    set_tcp_status(&manager, 2, true, 50).await; // regular

    let target = TargetAddr::Domain("example.com".to_string(), 443);
    let _ = manager.tcp_candidates(&target).await;

    // Primary fails — failover should pick "regular" (the deliberately
    // weighted-up backup), NOT "low" despite its faster RTT.
    set_tcp_status(&manager, 0, false, 100).await;
    let after = manager.tcp_candidates(&target).await;
    assert_eq!(
        after[0].uplink.name, "regular",
        "global failover should respect weight as a hard priority, got {}",
        after[0].uplink.name
    );
}

#[tokio::test]
async fn global_failover_prefers_higher_weight_over_better_rtt() {
    // Stronger version of the user's report: the low-weight uplink also
    // has the *lowest* probe RTT.  That's the case the user actually hits
    // in production — a cheap fast backup link they don't want to fail
    // over to except as a last resort.
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::Global;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            UplinkConfig {
                weight: 2.0,
                ..make_uplink("primary", "wss://primary.example.com/tcp")
            },
            UplinkConfig {
                weight: 0.1,
                ..make_uplink("low", "wss://low.example.com/tcp")
            },
            UplinkConfig {
                weight: 1.0,
                ..make_uplink("regular", "wss://regular.example.com/tcp")
            },
        ],
        probe_enabled(),
        config,
    )
    .unwrap();

    set_tcp_status(&manager, 0, true, 100).await; // primary, 100ms
    set_tcp_status(&manager, 1, true, 10).await; // low, 10ms (fastest!)
    set_tcp_status(&manager, 2, true, 50).await; // regular, 50ms

    let target = TargetAddr::Domain("example.com".to_string(), 443);
    let initial = manager.tcp_candidates(&target).await;
    assert_eq!(initial[0].uplink.name, "primary");

    // Primary fails. Among healthy alternatives:
    //   regular: weight=1.0, ewma=50ms  → score = 50 / 1.0 = 50ms
    //   low:     weight=0.1, ewma=10ms  → score = 10 / 0.1 = 100ms
    // We want "regular" — its weight is 10x higher, so a 5x EWMA
    // disadvantage should still leave it preferred.
    set_tcp_status(&manager, 0, false, 100).await;
    let after = manager.tcp_candidates(&target).await;
    assert_eq!(
        after[0].uplink.name, "regular",
        "global failover must prefer higher-weight uplink even when low-weight has better RTT, got {}",
        after[0].uplink.name
    );
}

#[tokio::test]
async fn global_failover_prefers_higher_weight_uplink() {
    // Repro for "weight is ignored in global mode": when the active uplink
    // dies we want the *highest-weight* healthy alternative, not whichever
    // uplink has slightly lower index or raw RTT.
    //
    // Probe is enabled because that is the realistic setup — with probes
    // disabled, healthy=false alone does not flip the active uplink (only
    // runtime cooldown does in that mode).
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::Global;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            UplinkConfig {
                weight: 2.0,
                ..make_uplink("primary", "wss://primary.example.com/tcp")
            },
            UplinkConfig {
                weight: 0.1,
                ..make_uplink("low", "wss://low.example.com/tcp")
            },
            UplinkConfig {
                weight: 1.0,
                ..make_uplink("regular", "wss://regular.example.com/tcp")
            },
        ],
        probe_enabled(),
        config,
    )
    .unwrap();

    // Same RTT across the three uplinks — only weight differs.
    set_tcp_status(&manager, 0, true, 50).await;
    set_tcp_status(&manager, 1, true, 50).await;
    set_tcp_status(&manager, 2, true, 50).await;

    let target = TargetAddr::Domain("example.com".to_string(), 443);
    let initial = manager.tcp_candidates(&target).await;
    assert_eq!(initial[0].uplink.name, "primary");

    // Primary dies; expect failover to "regular" (weight=1.0), NOT to
    // "low" (weight=0.1) even though both are healthy and "low" is at a
    // lower config index.
    set_tcp_status(&manager, 0, false, 50).await;
    let after = manager.tcp_candidates(&target).await;
    assert_eq!(
        after[0].uplink.name, "regular",
        "global failover must prefer higher-weight uplink, got {}",
        after[0].uplink.name
    );
}

#[tokio::test]
async fn per_uplink_scope_shares_selected_uplink_across_targets() {
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::PerUplink;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("primary", "wss://primary.example.com/tcp"),
            make_uplink("backup", "wss://backup.example.com/tcp"),
        ],
        probe_disabled(),
        config,
    )
    .unwrap();

    set_tcp_status(&manager, 0, true, 50).await;
    set_tcp_status(&manager, 1, true, 100).await;
    let target_one = TargetAddr::Domain("example.com".to_string(), 443);
    let first = manager.tcp_candidates(&target_one).await;
    assert_eq!(first[0].uplink.name, "primary");

    set_tcp_status(&manager, 0, true, 200).await;
    set_tcp_status(&manager, 1, true, 10).await;
    let target_two = TargetAddr::Domain("github.com".to_string(), 443);
    let second = manager.tcp_candidates(&target_two).await;
    assert_eq!(second[0].uplink.name, "primary");
}

#[tokio::test]
async fn strict_tcp_failover_candidates_include_backup_before_failure_is_recorded() {
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::Global;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("primary", "wss://primary.example.com/tcp"),
            make_uplink("backup", "wss://backup.example.com/tcp"),
        ],
        probe_disabled(),
        config,
    )
    .unwrap();

    set_tcp_status(&manager, 0, true, 20).await;
    set_tcp_status(&manager, 1, true, 40).await;
    let target = TargetAddr::Domain("example.com".to_string(), 443);

    let first = manager.tcp_candidates(&target).await;
    assert_eq!(first[0].uplink.name, "primary");
    assert_eq!(manager.active_uplink_index_for_transport(TransportKind::Tcp).await, Some(0));

    let failover_candidates = manager.tcp_failover_candidates(&target, 0).await;
    let backup = failover_candidates
        .into_iter()
        .find(|candidate| candidate.index != 0)
        .expect("backup candidate should be available for failover");

    assert_eq!(backup.uplink.name, "backup");
    assert_eq!(
        manager.active_uplink_index_for_transport(TransportKind::Tcp).await,
        Some(0),
        "candidate discovery for failover must not switch the active uplink before reconnect succeeds"
    );
}

#[tokio::test]
async fn per_uplink_scope_does_not_expire_with_sticky_ttl() {
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::PerUplink;
    config.sticky_ttl = Duration::ZERO;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("primary", "wss://primary.example.com/tcp"),
            make_uplink("backup", "wss://backup.example.com/tcp"),
        ],
        probe_disabled(),
        config,
    )
    .unwrap();

    set_tcp_status(&manager, 0, true, 60).await;
    set_tcp_status(&manager, 1, true, 10).await;
    set_udp_status(&manager, 0, true, 10).await;
    set_udp_status(&manager, 1, true, 60).await;

    let tcp_target = TargetAddr::Domain("example.com".to_string(), 443);
    let udp_target = TargetAddr::IpV4("1.1.1.1".parse().unwrap(), 53);

    let first_tcp = manager.tcp_candidates(&tcp_target).await;
    let first_udp = manager.udp_candidates(Some(&udp_target)).await;
    assert_eq!(first_tcp[0].uplink.name, "backup");
    assert_eq!(first_udp[0].uplink.name, "primary");

    set_tcp_status(&manager, 0, true, 1).await;
    set_tcp_status(&manager, 1, true, 100).await;
    set_udp_status(&manager, 0, true, 100).await;
    set_udp_status(&manager, 1, true, 1).await;

    let second_tcp = manager.tcp_candidates(&tcp_target).await;
    let second_udp = manager.udp_candidates(Some(&udp_target)).await;
    assert_eq!(second_tcp[0].uplink.name, "backup");
    assert_eq!(second_udp[0].uplink.name, "primary");
    assert_eq!(manager.active_uplink_index_for_transport(TransportKind::Tcp).await, Some(1));
    assert_eq!(manager.active_uplink_index_for_transport(TransportKind::Udp).await, Some(0));
}

#[tokio::test]
async fn per_uplink_scope_ignores_penalty_in_selection_score() {
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::PerUplink;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("primary", "wss://primary.example.com/tcp"),
            make_uplink("backup", "wss://backup.example.com/tcp"),
        ],
        probe_disabled(),
        config,
    )
    .unwrap();

    set_tcp_status(&manager, 0, true, 20).await;
    set_tcp_status(&manager, 1, true, 30).await;
    manager.inner.with_status_mut(0, |status| {
        status.tcp.penalty = PenaltyState {
            value_secs: 20.0,
            updated_at: Some(Instant::now()),
        };
    });

    let target = TargetAddr::Domain("example.com".to_string(), 443);
    let candidates = manager.tcp_candidates(&target).await;
    assert_eq!(candidates[0].uplink.name, "primary");
}

#[tokio::test]
async fn global_scope_shares_selected_uplink_across_tcp_and_udp() {
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::Global;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("primary", "wss://primary.example.com/tcp"),
            make_uplink("backup", "wss://backup.example.com/tcp"),
        ],
        probe_disabled(),
        config,
    )
    .unwrap();

    set_tcp_status(&manager, 0, true, 50).await;
    set_tcp_status(&manager, 1, true, 10).await;
    set_udp_status(&manager, 0, true, 200).await;
    set_udp_status(&manager, 1, true, 20).await;

    let tcp_target = TargetAddr::Domain("example.com".to_string(), 443);
    let tcp_candidates = manager.tcp_candidates(&tcp_target).await;
    assert_eq!(tcp_candidates[0].uplink.name, "backup");

    let udp_target = TargetAddr::IpV4("1.1.1.1".parse().unwrap(), 53);
    let udp_candidates = manager.udp_candidates(Some(&udp_target)).await;
    assert_eq!(udp_candidates[0].uplink.name, "backup");
}

#[tokio::test]
async fn global_scope_keeps_tcp_available_when_udp_is_down() {
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::Global;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("primary", "wss://primary.example.com/tcp"),
            make_uplink("backup", "wss://backup.example.com/tcp"),
        ],
        probe_disabled(),
        config,
    )
    .unwrap();

    set_tcp_status(&manager, 0, true, 20).await;
    set_tcp_status(&manager, 1, true, 50).await;
    set_udp_status(&manager, 0, false, 0).await;
    set_udp_status(&manager, 1, false, 0).await;

    let tcp_target = TargetAddr::Domain("example.com".to_string(), 443);
    let tcp_candidates = manager.tcp_candidates(&tcp_target).await;
    assert!(!tcp_candidates.is_empty());
    assert_eq!(tcp_candidates[0].uplink.name, "primary");
}

#[tokio::test]
async fn global_scope_prioritizes_tcp_quality_over_udp_quality() {
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::Global;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("primary", "wss://primary.example.com/tcp"),
            make_uplink("backup", "wss://backup.example.com/tcp"),
        ],
        probe_disabled(),
        config,
    )
    .unwrap();

    set_tcp_status(&manager, 0, true, 20).await;
    set_tcp_status(&manager, 1, true, 60).await;
    set_udp_status(&manager, 0, true, 200).await;
    set_udp_status(&manager, 1, true, 10).await;

    let udp_target = TargetAddr::IpV4("1.1.1.1".parse().unwrap(), 53);
    let udp_candidates = manager.udp_candidates(Some(&udp_target)).await;
    assert_eq!(udp_candidates[0].uplink.name, "primary");

    let tcp_target = TargetAddr::Domain("example.com".to_string(), 443);
    let tcp_candidates = manager.tcp_candidates(&tcp_target).await;
    assert_eq!(tcp_candidates[0].uplink.name, "primary");
}

#[tokio::test]
async fn global_scope_with_strict_udp_switches_udp_away_from_tcp_selected_uplink_when_udp_is_down()
{
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::Global;
    config.global_udp_strict_health = true;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("primary", "wss://primary.example.com/tcp"),
            make_uplink("backup", "wss://backup.example.com/tcp"),
        ],
        probe_disabled(),
        config,
    )
    .unwrap();

    set_tcp_status(&manager, 0, true, 20).await;
    set_tcp_status(&manager, 1, true, 60).await;
    set_udp_status(&manager, 0, false, 500).await;
    set_udp_status(&manager, 1, true, 10).await;

    let udp_target = TargetAddr::IpV4("1.1.1.1".parse().unwrap(), 53);
    let udp_candidates = manager.udp_candidates(Some(&udp_target)).await;
    assert_eq!(udp_candidates[0].uplink.name, "backup");
}

// Default lenient behaviour: in global scope, UDP-unhealthy on the active
// uplink does NOT kick the active out as long as TCP remains healthy. UDP
// traffic still routes through the active (and surfaces failures naturally
// at the data plane), but the active uplink does not flap through the pool
// because of UDP probe noise.
#[tokio::test]
async fn global_scope_keeps_active_when_udp_unhealthy_by_default() {
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::Global;
    // global_udp_strict_health defaults to false in lb().
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("primary", "wss://primary.example.com/tcp"),
            make_uplink("backup", "wss://backup.example.com/tcp"),
        ],
        probe_disabled(),
        config,
    )
    .unwrap();

    set_tcp_status(&manager, 0, true, 20).await;
    set_tcp_status(&manager, 1, true, 60).await;
    set_udp_status(&manager, 0, false, 500).await;
    set_udp_status(&manager, 1, true, 10).await;

    let udp_target = TargetAddr::IpV4("1.1.1.1".parse().unwrap(), 53);
    let udp_candidates = manager.udp_candidates(Some(&udp_target)).await;
    assert_eq!(
        udp_candidates[0].uplink.name, "primary",
        "lenient default: TCP-healthy active stays selected for UDP even when its UDP probe is unhealthy"
    );
}

#[tokio::test]
async fn global_scope_with_strict_udp_switches_when_active_udp_probe_is_unhealthy() {
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::Global;
    config.global_udp_strict_health = true;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("primary", "wss://primary.example.com/tcp"),
            make_uplink("backup", "wss://backup.example.com/tcp"),
        ],
        ProbeConfig {
            interval: Duration::from_secs(30),
            timeout: Duration::from_secs(5),
            max_concurrent: 1,
            max_dials: 1,
            min_failures: 1,
            attempts: 1,
            skip_when_active: true,
            liveness_interval: std::time::Duration::from_secs(300),
            standby_interval: std::time::Duration::ZERO,
            endpoint_check: false,
            endpoint_check_timeout: Duration::from_millis(2000),
            ws: WsProbeConfig { enabled: true },
            http: None,
            dns: None,
            tcp: None,
            tls: None,
        },
        config,
    )
    .unwrap();

    set_tcp_status(&manager, 0, true, 20).await;
    set_udp_status(&manager, 0, true, 20).await;
    set_tcp_status(&manager, 1, true, 60).await;
    set_udp_status(&manager, 1, true, 60).await;

    let target = TargetAddr::Domain("example.com".to_string(), 443);
    let first = manager.tcp_candidates(&target).await;
    assert_eq!(first[0].uplink.name, "primary");

    set_udp_status(&manager, 0, false, 20).await;

    let second = manager.tcp_candidates(&target).await;
    assert_eq!(second[0].uplink.name, "backup");
}

#[tokio::test]
async fn global_scope_with_strict_udp_switches_when_active_udp_runtime_cooldown_is_active() {
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::Global;
    config.global_udp_strict_health = true;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("primary", "wss://primary.example.com/tcp"),
            make_uplink("backup", "wss://backup.example.com/tcp"),
        ],
        probe_disabled(),
        config,
    )
    .unwrap();

    set_tcp_status(&manager, 0, true, 20).await;
    set_udp_status(&manager, 0, true, 20).await;
    set_tcp_status(&manager, 1, true, 60).await;
    set_udp_status(&manager, 1, true, 60).await;

    let target = TargetAddr::Domain("example.com".to_string(), 443);
    let first = manager.tcp_candidates(&target).await;
    assert_eq!(first[0].uplink.name, "primary");

    manager.inner.with_status_mut(0, |status| {
        status.udp.cooldown_until = Some(Instant::now() + Duration::from_secs(10));
    });

    let second = manager.tcp_candidates(&target).await;
    assert_eq!(second[0].uplink.name, "backup");
}

// When probe is disabled, the global scope falls back to cooldown-based gating:
// the active uplink is kept even if tcp_healthy flips to false, as long as no
// cooldown has been set by a runtime failure.
#[tokio::test]
async fn global_scope_keeps_current_active_uplink_until_cooldown_when_probe_disabled() {
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::Global;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("primary", "wss://primary.example.com/tcp"),
            make_uplink("backup", "wss://backup.example.com/tcp"),
        ],
        probe_disabled(),
        config,
    )
    .unwrap();

    set_tcp_status(&manager, 0, true, 20).await;
    set_tcp_status(&manager, 1, true, 60).await;

    let target = TargetAddr::Domain("example.com".to_string(), 443);
    let first = manager.tcp_candidates(&target).await;
    assert_eq!(first[0].uplink.name, "primary");

    set_tcp_status(&manager, 0, false, 20).await;
    set_tcp_status(&manager, 1, true, 5).await;

    let second = manager.tcp_candidates(&target).await;
    assert_eq!(second[0].uplink.name, "primary");
}

// When probe is enabled, the global scope switches only when the probe confirms
// the active uplink is down (tcp_healthy == Some(false)).  A transient runtime
// cooldown alone must not trigger a failover.
#[tokio::test]
async fn global_scope_switches_only_on_probe_confirmed_failure_when_probe_enabled() {
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::Global;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("primary", "wss://primary.example.com/tcp"),
            make_uplink("backup", "wss://backup.example.com/tcp"),
        ],
        ProbeConfig {
            interval: Duration::from_secs(30),
            timeout: Duration::from_secs(5),
            max_concurrent: 1,
            max_dials: 1,
            min_failures: 1,
            attempts: 1,
            skip_when_active: true,
            liveness_interval: std::time::Duration::from_secs(300),
            standby_interval: std::time::Duration::ZERO,
            endpoint_check: false,
            endpoint_check_timeout: Duration::from_millis(2000),
            ws: WsProbeConfig { enabled: true },
            http: None,
            dns: None,
            tcp: None,
            tls: None,
        },
        config.clone(),
    )
    .unwrap();

    set_tcp_status(&manager, 0, true, 20).await;
    set_tcp_status(&manager, 1, true, 60).await;

    let target = TargetAddr::Domain("example.com".to_string(), 443);
    let first = manager.tcp_candidates(&target).await;
    assert_eq!(first[0].uplink.name, "primary");

    // Runtime failure sets cooldown but probe has not confirmed the server is down.
    // Simulate: cooldown set but tcp_healthy still Some(true).
    manager.inner.with_status_mut(0, |status| {
        status.tcp.cooldown_until = Some(Instant::now() + Duration::from_secs(10));
        // tcp_healthy is still Some(true) — probe has not fired yet
    });

    // Must keep primary: probe hasn't confirmed it is down.
    let second = manager.tcp_candidates(&target).await;
    assert_eq!(second[0].uplink.name, "primary", "should not switch on cooldown alone");

    // Now the probe confirms primary is down.
    set_tcp_status(&manager, 0, false, 20).await;

    // Must switch to backup.
    let third = manager.tcp_candidates(&target).await;
    assert_eq!(third[0].uplink.name, "backup", "should switch when probe confirms failure");
}

#[tokio::test]
async fn global_scope_ignores_penalty_in_selection_score_when_auto_failback() {
    // With auto_failback=true, the global selection score uses raw EWMA so
    // that an inflated active-uplink EWMA does not starve failback.  A large
    // decayed penalty on the primary must NOT push selection to the backup.
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::Global;
    config.auto_failback = true;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("primary", "wss://primary.example.com/tcp"),
            make_uplink("backup", "wss://backup.example.com/tcp"),
        ],
        probe_disabled(),
        config,
    )
    .unwrap();

    set_tcp_status(&manager, 0, true, 20).await;
    set_tcp_status(&manager, 1, true, 30).await;
    set_udp_status(&manager, 0, true, 40).await;
    set_udp_status(&manager, 1, true, 50).await;
    manager.inner.with_status_mut(0, |status| {
        status.tcp.penalty = PenaltyState {
            value_secs: 20.0,
            updated_at: Some(Instant::now()),
        };
        status.udp.penalty = PenaltyState {
            value_secs: 20.0,
            updated_at: Some(Instant::now()),
        };
    });

    let target = TargetAddr::Domain("example.com".to_string(), 443);
    let candidates = manager.tcp_candidates(&target).await;
    assert_eq!(candidates[0].uplink.name, "primary");
}

#[tokio::test]
async fn global_scope_includes_penalty_in_selection_score_without_auto_failback() {
    // With auto_failback=false (default), the global selection score includes
    // the decayed failure penalty so that initial selection / failover does
    // not bounce onto an uplink that just failed.  Primary has a large penalty
    // and must lose to a clean backup.
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::Global;
    config.auto_failback = false;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("primary", "wss://primary.example.com/tcp"),
            make_uplink("backup", "wss://backup.example.com/tcp"),
        ],
        probe_disabled(),
        config,
    )
    .unwrap();

    set_tcp_status(&manager, 0, true, 20).await;
    set_tcp_status(&manager, 1, true, 30).await;
    set_udp_status(&manager, 0, true, 40).await;
    set_udp_status(&manager, 1, true, 50).await;
    manager.inner.with_status_mut(0, |status| {
        status.tcp.penalty = PenaltyState {
            value_secs: 20.0,
            updated_at: Some(Instant::now()),
        };
        status.udp.penalty = PenaltyState {
            value_secs: 20.0,
            updated_at: Some(Instant::now()),
        };
    });

    let target = TargetAddr::Domain("example.com".to_string(), 443);
    let candidates = manager.tcp_candidates(&target).await;
    assert_eq!(candidates[0].uplink.name, "backup");
}

#[tokio::test]
async fn global_scope_does_not_expire_with_sticky_ttl() {
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::Global;
    config.sticky_ttl = Duration::ZERO;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("primary", "wss://primary.example.com/tcp"),
            make_uplink("backup", "wss://backup.example.com/tcp"),
        ],
        probe_disabled(),
        config,
    )
    .unwrap();

    set_tcp_status(&manager, 0, true, 50).await;
    set_tcp_status(&manager, 1, true, 10).await;
    let tcp_target = TargetAddr::Domain("example.com".to_string(), 443);
    let first = manager.tcp_candidates(&tcp_target).await;
    assert_eq!(first[0].uplink.name, "backup");

    set_tcp_status(&manager, 0, true, 1).await;
    set_tcp_status(&manager, 1, true, 100).await;
    let second = manager.tcp_candidates(&tcp_target).await;
    assert_eq!(second[0].uplink.name, "backup");
    assert_eq!(manager.global_active_uplink_index().await, Some(1));
}

#[tokio::test]
async fn confirm_selected_uplink_updates_global_sticky_route() {
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::Global;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("primary", "wss://primary.example.com/tcp"),
            make_uplink("backup", "wss://backup.example.com/tcp"),
        ],
        probe_disabled(),
        config,
    )
    .unwrap();

    let tcp_target = TargetAddr::Domain("example.com".to_string(), 443);
    manager
        .confirm_selected_uplink(TransportKind::Tcp, Some(&tcp_target), 1)
        .await;

    let snapshot = manager.snapshot().await;
    assert_eq!(snapshot.global_active_uplink.as_deref(), Some("backup"));
}

#[tokio::test]
async fn snapshot_reports_fingerprint_profile_name_per_strategy() {
    use outline_transport::FingerprintProfileStrategy;
    // Four uplinks, four strategies — none / per_host_stable /
    // process_stable / random — each one through a per-uplink
    // override (we can't flip the process-wide global from a test
    // because `init_strategy` wraps a `OnceLock`, and other tests
    // in this binary may have already set it).
    let mut none = make_uplink("none-uplink", "wss://none.example.com/tcp");
    none.fingerprint_profile = None;
    let mut per_host = make_uplink("per-host-uplink", "wss://per-host.example.com/tcp");
    per_host.fingerprint_profile = Some(FingerprintProfileStrategy::PerHostStable);
    let mut process = make_uplink("process-uplink", "wss://process.example.com/tcp");
    process.fingerprint_profile = Some(FingerprintProfileStrategy::ProcessStable);
    let mut random = make_uplink("random-uplink", "wss://random.example.com/tcp");
    random.fingerprint_profile = Some(FingerprintProfileStrategy::Random);

    let manager = UplinkManager::new_for_test(
        "test",
        vec![none, per_host, process, random],
        probe_disabled(),
        lb(),
    )
    .unwrap();

    let snapshot = manager.snapshot().await;
    let pool: Vec<&str> = outline_transport::fingerprint_profile::PROFILES
        .iter()
        .filter(|p| p.os == outline_transport::fingerprint_profile::host_os())
        .map(|p| p.name)
        .collect();

    let u_none = &snapshot.uplinks[0];
    assert_eq!(u_none.fingerprint_profile_strategy, "none");
    assert!(
        u_none.fingerprint_profile_name.is_none(),
        "strategy=none must not surface a profile name; got {:?}",
        u_none.fingerprint_profile_name,
    );

    let u_per_host = &snapshot.uplinks[1];
    assert_eq!(u_per_host.fingerprint_profile_strategy, "per_host_stable");
    let per_host_name = u_per_host
        .fingerprint_profile_name
        .as_deref()
        .expect("strategy=per_host_stable must surface a profile name");
    assert!(pool.contains(&per_host_name), "expected pool member, got {per_host_name:?}",);

    let u_process = &snapshot.uplinks[2];
    assert_eq!(u_process.fingerprint_profile_strategy, "process_stable");
    let process_name = u_process
        .fingerprint_profile_name
        .as_deref()
        .expect("strategy=process_stable must surface a profile name");
    assert!(pool.contains(&process_name), "expected pool member, got {process_name:?}",);

    let u_random = &snapshot.uplinks[3];
    assert_eq!(u_random.fingerprint_profile_strategy, "random");
    // `random` is intentionally surfaced as the literal token rather
    // than a per-snapshot pick — a snapshot can't pin "the" active
    // profile when the strategy rotates per dial.
    assert_eq!(u_random.fingerprint_profile_name.as_deref(), Some("random"));
}

#[tokio::test]
async fn snapshot_reports_owf_url_fp_pin_over_strategy() {
    use outline_transport::FingerprintProfileStrategy;

    let mut pinned_over_random = make_uplink("owf-ff", "wss://edge-a.example.com/unused");
    pinned_over_random.transport = UplinkTransport::Owf;
    pinned_over_random.owf_url =
        Some(Url::parse("https://edge-a.example.com:443/api/v1/sync?fp=firefox").unwrap());
    pinned_over_random.fingerprint_profile = Some(FingerprintProfileStrategy::Random);

    let mut pinned_over_none = make_uplink("owf-chrome", "wss://edge-b.example.com/unused");
    pinned_over_none.transport = UplinkTransport::Owf;
    pinned_over_none.owf_url =
        Some(Url::parse("https://edge-b.example.com:443/api/v1/sync?fp=chrome").unwrap());
    pinned_over_none.fingerprint_profile = None;

    let mut unpinned = make_uplink("owf-auto", "wss://edge-c.example.com/unused");
    unpinned.transport = UplinkTransport::Owf;
    unpinned.owf_url = Some(Url::parse("https://edge-c.example.com:443/api/v1/sync").unwrap());
    unpinned.fingerprint_profile = Some(FingerprintProfileStrategy::Random);

    let manager = UplinkManager::new_for_test(
        "test",
        vec![pinned_over_random, pinned_over_none, unpinned],
        probe_disabled(),
        lb(),
    )
    .unwrap();

    let snapshot = manager.snapshot().await;
    let expected_chrome = outline_transport::resolve_fingerprint_profile_pin("chrome")
        .unwrap()
        .name;
    let expected_firefox = outline_transport::resolve_fingerprint_profile_pin("firefox")
        .ok()
        .map(|p| p.name);

    if let Some(ff) = expected_firefox {
        assert_eq!(
            snapshot.uplinks[0].fingerprint_profile_name.as_deref(),
            Some(ff),
            "OWF ?fp=firefox pin must supersede strategy=random in topology snapshot"
        );
    }
    assert_eq!(
        snapshot.uplinks[1].fingerprint_profile_name.as_deref(),
        Some(expected_chrome),
        "OWF ?fp=chrome pin must supersede strategy=none in topology snapshot"
    );
    assert_eq!(
        snapshot.uplinks[2].fingerprint_profile_name.as_deref(),
        Some("random"),
        "OWF link without ?fp= must fall back to the configured strategy"
    );
}

#[tokio::test]
async fn snapshot_process_stable_yields_same_profile_for_all_uplinks() {
    use outline_transport::FingerprintProfileStrategy;
    // The whole point of ProcessStable: one identity for the entire
    // process, regardless of which uplink dials. A previous user
    // report showed four uplinks under `Stable` (PerHostStable)
    // surfacing four distinct browsers from the same source IP —
    // an instant red flag for any global on-path observer.
    // ProcessStable must collapse those to one.
    let mut a = make_uplink("edge-a", "wss://edge-a.example.com/SECRET/tcp");
    a.fingerprint_profile = Some(FingerprintProfileStrategy::ProcessStable);
    let mut b = make_uplink("garage", "wss://garage.example.com/SECRET/tcp");
    b.fingerprint_profile = Some(FingerprintProfileStrategy::ProcessStable);
    let mut c = make_uplink("exit-a", "wss://exit-a.example.com/different/tcp");
    c.fingerprint_profile = Some(FingerprintProfileStrategy::ProcessStable);

    let manager =
        UplinkManager::new_for_test("test", vec![a, b, c], probe_disabled(), lb()).unwrap();
    let snapshot = manager.snapshot().await;

    let names: Vec<_> = snapshot
        .uplinks
        .iter()
        .map(|u| u.fingerprint_profile_name.as_deref())
        .collect();
    assert!(
        names.iter().all(|n| n.is_some()),
        "process_stable must populate name on every uplink: {names:?}"
    );
    let first = names[0];
    assert!(
        names.iter().all(|n| *n == first),
        "process_stable must yield the same identity for every uplink in this process; got {names:?}",
    );
}

#[tokio::test]
async fn snapshot_fingerprint_profile_name_is_stable_for_same_host() {
    use outline_transport::FingerprintProfileStrategy;
    // Two uplinks pointing at the same `host:port` must land on the
    // same profile under PerHostStable — that's the point of the
    // strategy. The dashboard chip would lie if a refresh moved the
    // identity around.
    let mut a = make_uplink("a", "wss://shared.example.com/tcp");
    a.fingerprint_profile = Some(FingerprintProfileStrategy::PerHostStable);
    let mut b = make_uplink("b", "wss://shared.example.com/udp");
    b.fingerprint_profile = Some(FingerprintProfileStrategy::PerHostStable);

    let manager = UplinkManager::new_for_test("test", vec![a, b], probe_disabled(), lb()).unwrap();
    let snapshot = manager.snapshot().await;

    let name_a = snapshot.uplinks[0].fingerprint_profile_name.as_deref();
    let name_b = snapshot.uplinks[1].fingerprint_profile_name.as_deref();
    assert!(name_a.is_some());
    assert_eq!(name_a, name_b, "same host:port must yield the same profile under PerHostStable",);
}

#[tokio::test]
async fn runtime_failover_does_not_promote_global_active_when_probe_enabled() {
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::Global;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("primary", "wss://primary.example.com/tcp"),
            make_uplink("backup", "wss://backup.example.com/tcp"),
        ],
        ProbeConfig {
            interval: Duration::from_secs(30),
            timeout: Duration::from_secs(5),
            max_concurrent: 1,
            max_dials: 1,
            min_failures: 1,
            attempts: 1,
            skip_when_active: true,
            liveness_interval: std::time::Duration::from_secs(300),
            standby_interval: std::time::Duration::ZERO,
            endpoint_check: false,
            endpoint_check_timeout: Duration::from_millis(2000),
            ws: WsProbeConfig { enabled: true },
            http: None,
            dns: None,
            tcp: None,
            tls: None,
        },
        config,
    )
    .unwrap();

    let target = TargetAddr::Domain("example.com".to_string(), 443);
    // Seed the global active explicitly: in strict_global + probe-enabled,
    // `confirm_selected_uplink` deliberately no longer writes `active_uplinks`
    // (the operator/probe own that bit), so we set it directly to mirror the
    // post-dispatch state this test cares about.
    manager
        .set_active_uplink_index_for_transport(
            TransportKind::Tcp,
            0,
            "test seed",
            crate::types::SwitchIntent::Failover,
        )
        .await;
    manager
        .confirm_runtime_failover_uplink(TransportKind::Tcp, Some(&target), 1)
        .await;

    assert_eq!(
        manager.global_active_uplink_index().await,
        Some(0),
        "runtime failover should stay session-local while probe remains authoritative for the global active uplink"
    );
}

#[tokio::test]
async fn runtime_failover_promotes_global_active_when_probe_disabled() {
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::Global;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("primary", "wss://primary.example.com/tcp"),
            make_uplink("backup", "wss://backup.example.com/tcp"),
        ],
        probe_disabled(),
        config,
    )
    .unwrap();

    let target = TargetAddr::Domain("example.com".to_string(), 443);
    manager
        .confirm_selected_uplink(TransportKind::Tcp, Some(&target), 0)
        .await;
    manager
        .confirm_runtime_failover_uplink(TransportKind::Tcp, Some(&target), 1)
        .await;

    assert_eq!(manager.global_active_uplink_index().await, Some(1));
}

#[tokio::test]
async fn initialize_strict_global_active_selection_sets_initial_active_before_traffic() {
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::Global;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("primary", "wss://primary.example.com/tcp"),
            make_uplink("backup", "wss://backup.example.com/tcp"),
        ],
        probe_disabled(),
        config,
    )
    .unwrap();

    set_tcp_status(&manager, 0, true, 80).await;
    set_udp_status(&manager, 0, true, 80).await;
    set_tcp_status(&manager, 1, true, 20).await;
    set_udp_status(&manager, 1, true, 20).await;

    manager.initialize_strict_active_selection().await;

    assert_eq!(
        manager.global_active_uplink_index().await,
        Some(1),
        "strict global mode should choose a deterministic initial active uplink before first traffic"
    );
}

#[tokio::test]
async fn initialize_strict_global_active_selection_does_not_override_existing_active() {
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::Global;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("primary", "wss://primary.example.com/tcp"),
            make_uplink("backup", "wss://backup.example.com/tcp"),
        ],
        probe_disabled(),
        config,
    )
    .unwrap();

    let target = TargetAddr::Domain("example.com".to_string(), 443);
    manager
        .confirm_selected_uplink(TransportKind::Tcp, Some(&target), 0)
        .await;
    set_tcp_status(&manager, 0, true, 80).await;
    set_udp_status(&manager, 0, true, 80).await;
    set_tcp_status(&manager, 1, true, 20).await;
    set_udp_status(&manager, 1, true, 20).await;

    manager.initialize_strict_active_selection().await;

    assert_eq!(manager.global_active_uplink_index().await, Some(0));
}

// Regression: on a low-traffic strict_global+probe-enabled uplink, two
// transient runtime failures spaced beyond `runtime_failure_window` must not
// stack into a `consecutive_runtime_failures = 2` health-flip escalation.
// Without the time-decay reset, sparse errors accumulate indefinitely (the
// counter only resets on real data transfer or a successful probe), and the
// active uplink flaps through the entire pool every few minutes even when
// each individual error is transient.
#[tokio::test]
async fn sparse_runtime_failures_do_not_escalate_to_health_flip() {
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::Global;
    // Short window so the test can wait past it without artificial clocks.
    config.runtime_failure_window = Duration::from_millis(50);
    // Cooldown shorter than the window to prove cooldown-gating is not what
    // suppresses the second failure — only the decay reset is.
    config.failure_cooldown = Duration::from_millis(10);
    let mut probe = probe_disabled();
    probe.ws.enabled = true;
    probe.min_failures = 2;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("primary", "wss://primary.example.com/tcp"),
            make_uplink("backup", "wss://backup.example.com/tcp"),
        ],
        probe,
        config,
    )
    .unwrap();
    set_tcp_status(&manager, 0, true, 20).await;
    set_tcp_status(&manager, 1, true, 30).await;
    manager
        .set_active_uplink_index_for_transport(
            TransportKind::Tcp,
            0,
            "test seed",
            crate::types::SwitchIntent::Failover,
        )
        .await;

    // First failure starts a fresh streak.
    manager
        .report_runtime_failure(0, TransportKind::Tcp, &anyhow!("first failure"))
        .await;

    // Sleep past `runtime_failure_window` AND past `failure_cooldown` so the
    // second failure is observed outside both windows.
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Second failure arrives outside the window — counter must reset to 1
    // instead of climbing to 2, so health must NOT flip.
    manager
        .report_runtime_failure(0, TransportKind::Tcp, &anyhow!("second failure"))
        .await;

    let status = manager.inner.read_status(0);
    assert_eq!(
        status.tcp.consecutive_runtime_failures, 1,
        "stale streak older than runtime_failure_window must reset to a fresh start, not stack"
    );
    assert_eq!(
        status.tcp.healthy,
        Some(true),
        "two sparse failures must not escalate to a probe-authoritative health flip"
    );
}

// Counter-regression: the legacy behaviour (no decay) is preserved when
// `runtime_failure_window` is zero — two failures, no matter how spaced, do
// stack and trigger the health flip after `min_failures` of them.
#[tokio::test]
async fn sparse_runtime_failures_still_escalate_when_window_is_zero() {
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::Global;
    config.runtime_failure_window = Duration::ZERO; // legacy behaviour
    config.failure_cooldown = Duration::from_millis(10);
    let mut probe = probe_disabled();
    probe.ws.enabled = true;
    probe.min_failures = 2;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("primary", "wss://primary.example.com/tcp"),
            make_uplink("backup", "wss://backup.example.com/tcp"),
        ],
        probe,
        config,
    )
    .unwrap();
    set_tcp_status(&manager, 0, true, 20).await;
    set_tcp_status(&manager, 1, true, 30).await;
    manager
        .set_active_uplink_index_for_transport(
            TransportKind::Tcp,
            0,
            "test seed",
            crate::types::SwitchIntent::Failover,
        )
        .await;

    manager
        .report_runtime_failure(0, TransportKind::Tcp, &anyhow!("first failure"))
        .await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    manager
        .report_runtime_failure(0, TransportKind::Tcp, &anyhow!("second failure"))
        .await;

    let status = manager.inner.read_status(0);
    assert_eq!(status.tcp.consecutive_runtime_failures, 2);
    assert_eq!(
        status.tcp.healthy,
        Some(false),
        "with decay disabled, two sparse failures still flip health to false"
    );
}

// Regression: chunk-0 timeouts on a silently-degraded upstream arrive too
// far apart to clear `probe.min_failures` inside `runtime_failure_window`,
// but must still escalate via the dedicated `chunk0_failure_window` streak
// — that is the whole point of routing this signal separately.
#[tokio::test]
async fn sparse_chunk0_timeouts_escalate_via_dedicated_window() {
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::Global;
    // Generic window short enough that the second chunk-0 timeout falls
    // outside it and the generic counter resets.
    config.runtime_failure_window = Duration::from_millis(50);
    // Dedicated chunk-0 window wide enough to span the inter-arrival gap
    // (real-world default is 5 min; here scaled to test cadence).
    config.chunk0_failure_window = Duration::from_millis(500);
    config.failure_cooldown = Duration::from_millis(10);
    let mut probe = probe_disabled();
    probe.ws.enabled = true;
    probe.min_failures = 2;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("primary", "wss://primary.example.com/tcp"),
            make_uplink("backup", "wss://backup.example.com/tcp"),
        ],
        probe,
        config,
    )
    .unwrap();
    set_tcp_status(&manager, 0, true, 20).await;
    set_tcp_status(&manager, 1, true, 30).await;
    manager
        .set_active_uplink_index_for_transport(
            TransportKind::Tcp,
            0,
            "test seed",
            crate::types::SwitchIntent::Failover,
        )
        .await;

    let chunk0_err = || anyhow!("upstream did not respond within 10s (chunk 0)");
    manager
        .report_runtime_failure(0, TransportKind::Tcp, &chunk0_err())
        .await;
    // Sleep past `runtime_failure_window` but within `chunk0_failure_window`.
    tokio::time::sleep(Duration::from_millis(80)).await;
    manager
        .report_runtime_failure(0, TransportKind::Tcp, &chunk0_err())
        .await;

    let status = manager.inner.read_status(0);
    assert_eq!(
        status.tcp.consecutive_runtime_failures, 1,
        "generic counter still decays — only the chunk-0 streak should escalate"
    );
    assert_eq!(
        status.tcp.chunk0_consecutive_failures, 2,
        "two chunk-0 timeouts inside chunk0_failure_window must accumulate"
    );
    assert_eq!(
        status.tcp.healthy,
        Some(false),
        "dedicated streak must flip health to false at the same threshold"
    );
}

// Counter-regression: zeroing `chunk0_failure_window` disables the
// dedicated counter — chunk-0 timeouts then only feed the generic
// counter, so spaced-out ones decay away just like any other failure
// and never escalate health to false.
#[tokio::test]
async fn sparse_chunk0_timeouts_do_not_escalate_when_window_is_zero() {
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::Global;
    config.runtime_failure_window = Duration::from_millis(50);
    config.chunk0_failure_window = Duration::ZERO;
    config.failure_cooldown = Duration::from_millis(10);
    let mut probe = probe_disabled();
    probe.ws.enabled = true;
    probe.min_failures = 2;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("primary", "wss://primary.example.com/tcp"),
            make_uplink("backup", "wss://backup.example.com/tcp"),
        ],
        probe,
        config,
    )
    .unwrap();
    set_tcp_status(&manager, 0, true, 20).await;
    set_tcp_status(&manager, 1, true, 30).await;
    manager
        .set_active_uplink_index_for_transport(
            TransportKind::Tcp,
            0,
            "test seed",
            crate::types::SwitchIntent::Failover,
        )
        .await;

    let chunk0_err = || anyhow!("upstream did not respond within 10s (chunk 0)");
    manager
        .report_runtime_failure(0, TransportKind::Tcp, &chunk0_err())
        .await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    manager
        .report_runtime_failure(0, TransportKind::Tcp, &chunk0_err())
        .await;

    let status = manager.inner.read_status(0);
    assert_eq!(
        status.tcp.chunk0_consecutive_failures, 0,
        "dedicated counter must stay at zero when window is disabled"
    );
    assert_eq!(
        status.tcp.healthy,
        Some(true),
        "without the dedicated counter, sparse chunk-0 timeouts cannot escalate"
    );
}

// Successful traffic on the same uplink/transport must clear both the
// generic runtime-failure streak and the chunk-0 streak — otherwise a
// previous bad run would carry over and a subsequent chunk-0 burst could
// flip health on the very first new error.
#[tokio::test]
async fn active_traffic_clears_both_runtime_and_chunk0_streaks() {
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::Global;
    config.runtime_failure_window = Duration::from_secs(60);
    config.chunk0_failure_window = Duration::from_secs(300);
    config.failure_cooldown = Duration::from_millis(10);
    let mut probe = probe_disabled();
    probe.ws.enabled = true;
    probe.min_failures = 5;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![make_uplink("primary", "wss://primary.example.com/tcp")],
        probe,
        config,
    )
    .unwrap();
    set_tcp_status(&manager, 0, true, 20).await;

    manager
        .report_runtime_failure(
            0,
            TransportKind::Tcp,
            &anyhow!("upstream did not respond within 10s (chunk 0)"),
        )
        .await;
    manager
        .report_runtime_failure(0, TransportKind::Tcp, &anyhow!("generic timeout"))
        .await;
    let pre = manager.inner.read_status(0);
    assert!(pre.tcp.consecutive_runtime_failures > 0);
    assert!(pre.tcp.chunk0_consecutive_failures > 0);

    manager.report_active_traffic(0, TransportKind::Tcp).await;

    let post = manager.inner.read_status(0);
    assert_eq!(post.tcp.consecutive_runtime_failures, 0);
    assert_eq!(post.tcp.chunk0_consecutive_failures, 0);
}

#[tokio::test]
async fn repeated_runtime_failure_during_cooldown_does_not_extend_penalty_or_cooldown() {
    let manager = UplinkManager::new_for_test(
        "test",
        vec![make_uplink("primary", "wss://primary.example.com/tcp")],
        probe_disabled(),
        lb(),
    )
    .unwrap();

    let first_error = anyhow!("first failure");
    manager
        .report_runtime_failure(0, TransportKind::Udp, &first_error)
        .await;
    let (cooldown_first, penalty_first) =
        manager.runtime_failure_debug_state(0, TransportKind::Udp).await;

    tokio::time::sleep(Duration::from_millis(20)).await;

    let second_error = anyhow!("second failure");
    manager
        .report_runtime_failure(0, TransportKind::Udp, &second_error)
        .await;
    let (cooldown_second, penalty_second) =
        manager.runtime_failure_debug_state(0, TransportKind::Udp).await;

    assert_eq!(penalty_second, penalty_first);
    assert!(cooldown_second <= cooldown_first);
}

#[tokio::test]
async fn probe_wakeup_is_rate_limited_across_fresh_cooldowns() {
    let mut probe = probe_disabled();
    probe.ws.enabled = true;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![make_uplink("primary", "wss://primary.example.com/tcp")],
        probe,
        lb(),
    )
    .unwrap();

    let first_error = anyhow!("first failure");
    manager
        .report_runtime_failure(0, TransportKind::Udp, &first_error)
        .await;
    let first_wakeup_age = manager
        .runtime_failure_probe_wakeup_debug_state(0, TransportKind::Udp)
        .await;
    assert!(first_wakeup_age.is_some());

    manager.inner.with_status_mut(0, |status| {
        status.udp.cooldown_until = None;
    });

    let second_error = anyhow!("second failure");
    manager
        .report_runtime_failure(0, TransportKind::Udp, &second_error)
        .await;
    let second_wakeup_age = manager
        .runtime_failure_probe_wakeup_debug_state(0, TransportKind::Udp)
        .await;

    // Rate limit means the timestamp wasn't refreshed, so the age can only
    // grow.  An age that DROPS would imply the wakeup re-fired and the
    // timestamp was reset to a more recent instant.
    let first = first_wakeup_age.expect("first wakeup recorded");
    let second = second_wakeup_age.expect("second wakeup observed");
    assert!(
        second >= first,
        "fresh cooldown should not refresh the wakeup timestamp inside the rate-limit window (first={first}, second={second})"
    );
}

// Regression: Global+ActiveActive must not switch back to primary the moment the
// cooldown expires. global_selection_score_latency ignores penalty, so without the
// fix in preferred_sticky_index the system would immediately re-select primary on
// base latency alone, causing oscillation every ~failure_cooldown seconds.
#[tokio::test]
async fn global_active_active_does_not_switch_back_during_penalty_window() {
    let mut config = lb();
    config.routing_scope = RoutingScope::Global;
    // Keep mode as ActiveActive (default in lb()).
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("primary", "wss://primary.example.com/tcp"),
            make_uplink("backup", "wss://backup.example.com/tcp"),
        ],
        probe_disabled(),
        config,
    )
    .unwrap();

    // Primary is faster (20 ms), backup is slower (80 ms).
    set_tcp_status(&manager, 0, true, 20).await;
    set_tcp_status(&manager, 1, true, 80).await;
    set_udp_status(&manager, 0, true, 20).await;
    set_udp_status(&manager, 1, true, 80).await;

    let target = TargetAddr::Domain("example.com".to_string(), 443);
    let first = manager.tcp_candidates(&target).await;
    assert_eq!(first[0].uplink.name, "primary");

    // Runtime failure on primary: sets cooldown + penalty.
    let err = anyhow!("connection reset");
    manager.report_runtime_failure(0, TransportKind::Tcp, &err).await;

    // Cooldown makes primary unhealthy → switch to backup.
    let second = manager.tcp_candidates(&target).await;
    assert_eq!(second[0].uplink.name, "backup", "should switch to backup on failure");

    // Simulate cooldown expiry (probe cleared it) while penalty is still large.
    // Before the fix, global_selection_score_latency ignored the penalty so
    // primary (20ms base) would beat backup (80ms base) + hysteresis and switch back.
    manager.inner.with_status_mut(0, |status| {
        status.tcp.cooldown_until = None;
        status.tcp.healthy = Some(true); // probe confirmed it is up again
        // penalty remains high (500 ms, just added)
    });

    // Must stay on backup: penalty on primary is still 500 ms, much larger than
    // the 60 ms gap that would be needed to beat backup + hysteresis.
    let third = manager.tcp_candidates(&target).await;
    assert_eq!(
        third[0].uplink.name, "backup",
        "must not switch back to primary while failure penalty is elevated"
    );
}

// Regression test: in global mode with 3+ uplinks, when the current active
// enters cooldown the penalty-aware fallback must prefer a fresh uplink over
// the one that recently failed, even if the recently-failed uplink has a
// marginally better raw EWMA. With only 2 uplinks the recently-failed one is
// the only healthy option, so this only matters with 3 or more uplinks.
#[tokio::test]
async fn global_scope_avoids_oscillation_via_penalty_aware_fallback() {
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::Global;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("primary", "wss://primary.example.com/tcp"),
            make_uplink("backup1", "wss://backup1.example.com/tcp"),
            make_uplink("backup2", "wss://backup2.example.com/tcp"),
        ],
        probe_disabled(),
        config,
    )
    .unwrap();

    let tcp_target = TargetAddr::Domain("example.com".to_string(), 443);

    // Initial state: primary fastest (no active set yet), backup1 middle, backup2 slowest.
    set_tcp_status(&manager, 0, true, 15).await;
    set_tcp_status(&manager, 1, true, 20).await;
    set_tcp_status(&manager, 2, true, 30).await;
    set_udp_status(&manager, 0, true, 15).await;
    set_udp_status(&manager, 1, true, 20).await;
    set_udp_status(&manager, 2, true, 30).await;

    let first = manager.tcp_candidates(&tcp_target).await;
    assert_eq!(first[0].uplink.name, "primary");

    // Primary fails → switch to backup1 (next best by EWMA).
    let err = anyhow!("connection refused");
    manager.report_runtime_failure(0, TransportKind::Tcp, &err).await;
    let second = manager.tcp_candidates(&tcp_target).await;
    assert_eq!(second[0].uplink.name, "backup1", "should switch to backup1");

    // Probe clears primary's cooldown but leaves the penalty intact.
    // Primary now looks like: healthy, EWMA=15ms (best), but tcp_penalty≈500ms.
    manager.inner.with_status_mut(0, |status| {
        status.tcp.cooldown_until = None;
        status.tcp.healthy = Some(true);
    });

    // Backup1 (current active) enters cooldown due to runtime failure.
    manager.report_runtime_failure(1, TransportKind::Tcp, &err).await;

    // Without penalty-aware fallback the sort is by EWMA alone:
    //   primary 15ms < backup2 30ms → primary selected (oscillation back).
    // With penalty-aware fallback the sort includes tcp_penalty:
    //   primary effective ≈ 515ms > backup2 30ms → backup2 selected.
    let third = manager.tcp_candidates(&tcp_target).await;
    assert_eq!(
        third[0].uplink.name, "backup2",
        "penalty-aware fallback must prefer fresh backup2 over recently-failed primary"
    );
}

#[tokio::test]
async fn standby_tcp_keepalive_sends_ping_and_preserves_pool_entry() {
    let mut config = lb();
    config.warm_standby_tcp = 1;
    let (url, mut message_rx, shutdown_tx, observer_task) = start_keepalive_observer().await;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![make_uplink("primary", url.as_str())],
        probe_disabled(),
        config,
    )
    .unwrap();

    let ws = connect_transport(
        TransportDialOptions::new(manager.dns_cache(), &url, TransportMode::WsH1, "test_standby")
            .with_network(DialNetworkOptions {
                fwmark: None,
                dscp: None,
                disable_udp_gso: false,
                ipv6_first: false,
                ipv4_only: false,
            }),
    )
    .await
    .unwrap();
    // `usize::MAX` capacity: this seeds a specific stream (connected to the
    // keepalive observer) rather than staging generic pool depth, so the
    // configured `desired` must not gate it.
    manager.inner.standby_pools[0]
        .tcp
        .lock()
        .await
        .push_for_wire(0, usize::MAX, ws);

    manager.run_tcp_standby_keepalive(0).await;

    let message = tokio::time::timeout(Duration::from_secs(2), message_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(message, Message::Ping(_)));
    assert_eq!(manager.inner.standby_pools[0].tcp.len_hint(), 1);

    let _ = shutdown_tx.send(());
    observer_task.await.unwrap();
}

#[test]
fn deduplicate_attempted_uplink_names_preserves_order_without_duplicates() {
    use crate::manager::deduplicate_attempted_uplink_names;

    let result = deduplicate_attempted_uplink_names(
        ["exit-a", "edge-a", "exit-a"].iter().copied(),
        "edge-a",
    );
    assert_eq!(result, vec!["exit-a", "edge-a"]);
}

#[test]
fn deduplicate_attempted_uplink_names_includes_current_when_not_seen() {
    use crate::manager::deduplicate_attempted_uplink_names;

    let result = deduplicate_attempted_uplink_names(["exit-a"].iter().copied(), "edge-a");
    assert_eq!(result, vec!["exit-a", "edge-a"]);
}

// ── Silent transport fallback wiring ────────────────────────────────────────
// These cover the uplink-side cross-crate wiring of the
// `TransportStream::downgraded_from()` machinery added in earlier commits:
// after a fresh-dial / refill / probe path observes a host-level
// `ws_mode_cache` clamp, it calls `note_silent_transport_fallback`, which must
// flip `effective_*_ws_mode` to H2 — but only for Ws/Vless uplinks whose
// configured dial mode is H3 or Quic. The transport-crate unit tests prove the
// marker propagates; these tests prove the manager honours it correctly across
// transport kinds and uplink kinds.

fn make_ws_uplink_with_modes(
    name: &str,
    url: &str,
    tcp_mode: TransportMode,
    udp_mode: TransportMode,
) -> UplinkConfig {
    UplinkConfig {
        name: name.to_string(),
        transport: UplinkTransport::Ss,
        tcp_ws_url: Some(Url::parse(url).unwrap()),
        tcp_xhttp_url: None,
        tcp_mode,
        udp_ws_url: Some(Url::parse(&(url.to_string() + "/udp")).unwrap()),
        udp_xhttp_url: None,
        udp_mode,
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
        password: "secret".to_string(),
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

fn make_vless_h3_uplink(name: &str, url: &str) -> UplinkConfig {
    UplinkConfig {
        name: name.to_string(),
        transport: UplinkTransport::Vless,
        tcp_ws_url: None,
        tcp_xhttp_url: None,
        tcp_mode: TransportMode::WsH1,
        udp_ws_url: None,
        udp_xhttp_url: None,
        udp_mode: TransportMode::WsH1,
        vless_ws_url: Some(Url::parse(url).unwrap()),
        vless_xhttp_url: None,
        vless_mode: TransportMode::WsH3,
        ss_ws_url: None,
        ss_xhttp_url: None,
        ss_mode: None,
        owf_secret: None,
        owf_url: None,
        owf_mode: TransportMode::XhttpH3,
        owf_cookie_name: String::new(),
        cipher: CipherKind::Chacha20IetfPoly1305,
        password: "secret".to_string(),
        weight: 1.0,
        fwmark: None,
        dscp: None,
        disable_udp_gso: false,
        ipv6_first: false,
        ipv4_only: false,
        vless_id: Some([0u8; 16]),
        fingerprint_profile: None,
        fallbacks: Vec::new(),
        shuffle_wires: false,
        carrier_downgrade: true,
        padding: None,
        shuffle_timer: None,
        allow_exit: true,
    }
}

/// Shadowsocks-over-WebSocket uplink (`transport = "ws"`). The plain
/// direct-socket Shadowsocks transport was removed; SS now always rides
/// a WS carrier, so this helper builds a `Ws` uplink with both TCP and
/// UDP WS URLs set.
fn make_ss_over_ws_uplink(name: &str) -> UplinkConfig {
    UplinkConfig {
        name: name.to_string(),
        transport: UplinkTransport::Ss,
        tcp_ws_url: Some(Url::parse("wss://ss.example.com/tcp").unwrap()),
        tcp_xhttp_url: None,
        tcp_mode: TransportMode::WsH1,
        udp_ws_url: Some(Url::parse("wss://ss.example.com/udp").unwrap()),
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
        password: "secret".to_string(),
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

#[tokio::test]
async fn note_silent_transport_fallback_clamps_effective_tcp_mode_to_h2() {
    let manager = UplinkManager::new_for_test(
        "test",
        vec![make_ws_uplink_with_modes(
            "primary",
            "wss://primary.example.com/tcp",
            TransportMode::WsH3,
            TransportMode::WsH1,
        )],
        probe_disabled(),
        lb(),
    )
    .unwrap();

    assert_eq!(manager.effective_tcp_mode(0).await, TransportMode::WsH3);

    manager.note_silent_transport_fallback(0, TransportKind::Tcp, TransportMode::WsH3);
    assert_eq!(manager.effective_tcp_mode(0).await, TransportMode::WsH1);
    // UDP polosa is independent — only TCP got the marker.
    assert_eq!(manager.effective_udp_mode(0).await, TransportMode::WsH1);
}

#[tokio::test]
async fn note_silent_transport_fallback_clamps_effective_udp_mode_to_h2() {
    let manager = UplinkManager::new_for_test(
        "test",
        vec![make_ws_uplink_with_modes(
            "primary",
            "wss://primary.example.com/tcp",
            TransportMode::WsH1,
            TransportMode::WsH3,
        )],
        probe_disabled(),
        lb(),
    )
    .unwrap();

    manager.note_silent_transport_fallback(0, TransportKind::Udp, TransportMode::WsH3);
    assert_eq!(manager.effective_udp_mode(0).await, TransportMode::WsH1);
    // TCP polosa is untouched.
    assert_eq!(manager.effective_tcp_mode(0).await, TransportMode::WsH1);
}

#[tokio::test]
async fn note_silent_transport_fallback_works_for_vless_uplink() {
    // VLESS uplinks share the same `vless_mode` for both TCP and UDP, so a
    // TCP-side marker only flips the TCP polosa — `effective_udp_mode` stays
    // on H3 until UDP also reports its own downgrade.
    let manager = UplinkManager::new_for_test(
        "test",
        vec![make_vless_h3_uplink("vless1", "wss://vless.example.com/v")],
        probe_disabled(),
        lb(),
    )
    .unwrap();

    assert_eq!(manager.effective_tcp_mode(0).await, TransportMode::WsH3);
    assert_eq!(manager.effective_udp_mode(0).await, TransportMode::WsH3);

    manager.note_silent_transport_fallback(0, TransportKind::Tcp, TransportMode::WsH3);
    assert_eq!(manager.effective_tcp_mode(0).await, TransportMode::WsH1);
    assert_eq!(manager.effective_udp_mode(0).await, TransportMode::WsH3);

    manager.note_silent_transport_fallback(0, TransportKind::Udp, TransportMode::WsH3);
    assert_eq!(manager.effective_udp_mode(0).await, TransportMode::WsH1);
}

#[tokio::test]
async fn note_silent_transport_fallback_is_noop_when_mode_is_not_advanced() {
    // The guard also suppresses the window when the configured mode is below
    // H3/Quic — there is nothing to "downgrade from". A spurious call from a
    // mis-wired callsite must not park the uplink at a mode lower than asked.
    let manager = UplinkManager::new_for_test(
        "test",
        vec![make_ws_uplink_with_modes(
            "h2_only",
            "wss://h2.example.com/tcp",
            TransportMode::WsH2,
            TransportMode::WsH1,
        )],
        probe_disabled(),
        lb(),
    )
    .unwrap();

    manager.note_silent_transport_fallback(0, TransportKind::Tcp, TransportMode::WsH3);
    manager.note_silent_transport_fallback(0, TransportKind::Udp, TransportMode::WsH3);
    assert_eq!(manager.effective_tcp_mode(0).await, TransportMode::WsH2);
    assert_eq!(manager.effective_udp_mode(0).await, TransportMode::WsH1);
}

fn make_vless_xhttp_uplink_with_mode(
    name: &str,
    url: &str,
    vless_mode: TransportMode,
) -> UplinkConfig {
    UplinkConfig {
        name: name.to_string(),
        transport: UplinkTransport::Vless,
        tcp_ws_url: None,
        tcp_xhttp_url: None,
        tcp_mode: TransportMode::WsH1,
        udp_ws_url: None,
        udp_xhttp_url: None,
        udp_mode: TransportMode::WsH1,
        vless_ws_url: None,
        vless_xhttp_url: Some(Url::parse(url).unwrap()),
        vless_mode,
        ss_ws_url: None,
        ss_xhttp_url: None,
        ss_mode: None,
        owf_secret: None,
        owf_url: None,
        owf_mode: TransportMode::XhttpH3,
        owf_cookie_name: String::new(),
        cipher: CipherKind::Chacha20IetfPoly1305,
        password: "secret".to_string(),
        weight: 1.0,
        fwmark: None,
        dscp: None,
        disable_udp_gso: false,
        ipv6_first: false,
        ipv4_only: false,
        vless_id: Some([0u8; 16]),
        fingerprint_profile: None,
        fallbacks: Vec::new(),
        shuffle_wires: false,
        carrier_downgrade: true,
        padding: None,
        shuffle_timer: None,
        allow_exit: true,
    }
}

#[tokio::test]
async fn note_silent_transport_fallback_xhttp_h3_caps_to_xhttp_h2() {
    // Mirror of the WsH3 → WsH2 case but for the XHTTP family. A
    // single fallback observation on a `vless_mode = "xhttp_h3"`
    // uplink must park `effective_tcp_mode` at `XhttpH2` for the
    // window — `effective_*_mode` is now family-aware via
    // `mode_downgrade_capped_to`, so the dispatcher can skip the
    // doomed h3 handshake on the next dial.
    let manager = UplinkManager::new_for_test(
        "test",
        vec![make_vless_xhttp_uplink_with_mode(
            "vless-xhttp-h3",
            "https://xhttp.example.com/SECRET/xhttp",
            TransportMode::XhttpH3,
        )],
        probe_disabled(),
        lb(),
    )
    .unwrap();

    manager.note_silent_transport_fallback(0, TransportKind::Tcp, TransportMode::XhttpH3);
    manager.note_silent_transport_fallback(0, TransportKind::Udp, TransportMode::XhttpH3);
    assert_eq!(manager.effective_tcp_mode(0).await, TransportMode::XhttpH2);
    assert_eq!(manager.effective_udp_mode(0).await, TransportMode::XhttpH2);
}

#[tokio::test]
async fn note_silent_transport_fallback_xhttp_multi_step_caps_to_xhttp_h1() {
    // Multi-step convergence: after the first XhttpH3 fallback the
    // cap is XhttpH2; the dispatcher then dials XhttpH2 directly. If
    // h2 also fails, the inline fallback in `connect_transport`
    // lands at XhttpH1 and emits a second `SilentTransportFallback`,
    // this time carrying `XhttpH2`. The cap must descend to
    // `XhttpH1` — never raise back to XhttpH2 inside the same window.
    let manager = UplinkManager::new_for_test(
        "test",
        vec![make_vless_xhttp_uplink_with_mode(
            "vless-xhttp-h3",
            "https://xhttp.example.com/SECRET/xhttp",
            TransportMode::XhttpH3,
        )],
        probe_disabled(),
        lb(),
    )
    .unwrap();

    manager.note_silent_transport_fallback(0, TransportKind::Tcp, TransportMode::XhttpH3);
    assert_eq!(manager.effective_tcp_mode(0).await, TransportMode::XhttpH2);
    manager.note_silent_transport_fallback(0, TransportKind::Tcp, TransportMode::XhttpH2);
    assert_eq!(manager.effective_tcp_mode(0).await, TransportMode::XhttpH1);

    // A late XhttpH3 trigger inside the same window must NOT raise
    // the cap back to XhttpH2 — the deepest observed failure wins.
    manager.note_silent_transport_fallback(0, TransportKind::Tcp, TransportMode::XhttpH3);
    assert_eq!(manager.effective_tcp_mode(0).await, TransportMode::XhttpH1);
}

#[tokio::test]
async fn note_silent_transport_fallback_xhttp_h2_uplink_caps_to_xhttp_h1_directly() {
    // An uplink configured at `xhttp_h2` (no h3 attempt) that hits
    // an inline h2→h1 fallback must cap to `xhttp_h1` straight away,
    // not wait for a second observation. This is the single-hop
    // shape, mirroring how the existing WsH3 → WsH2 fallback caps
    // immediately on the first observation.
    let manager = UplinkManager::new_for_test(
        "test",
        vec![make_vless_xhttp_uplink_with_mode(
            "vless-xhttp-h2",
            "https://xhttp.example.com/SECRET/xhttp",
            TransportMode::XhttpH2,
        )],
        probe_disabled(),
        lb(),
    )
    .unwrap();

    manager.note_silent_transport_fallback(0, TransportKind::Tcp, TransportMode::XhttpH2);
    assert_eq!(manager.effective_tcp_mode(0).await, TransportMode::XhttpH1);
}

#[tokio::test]
async fn note_silent_transport_fallback_marker_expires_after_window() {
    // After the configured `mode_downgrade_duration` elapses, `effective_*_ws_mode`
    // must return the originally-requested mode again so a recovered H3 path
    // is actually exercised on the next dial cycle.
    let mut config = lb();
    config.mode_downgrade_duration = Duration::from_millis(50);
    let manager = UplinkManager::new_for_test(
        "test",
        vec![make_ws_uplink_with_modes(
            "primary",
            "wss://primary.example.com/tcp",
            TransportMode::WsH3,
            TransportMode::WsH1,
        )],
        probe_disabled(),
        config,
    )
    .unwrap();

    manager.note_silent_transport_fallback(0, TransportKind::Tcp, TransportMode::WsH3);
    assert_eq!(manager.effective_tcp_mode(0).await, TransportMode::WsH1);

    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(manager.effective_tcp_mode(0).await, TransportMode::WsH3);
}

#[tokio::test]
async fn note_udp_blocked_h3_fallback_caps_both_planes_and_same_fwmark_and_resets() {
    let mut u0 = make_ws_uplink_with_modes(
        "primary",
        "wss://primary.example.com/tcp",
        TransportMode::XhttpH3,
        TransportMode::XhttpH3,
    );
    u0.fallbacks.push(crate::config::FallbackTransport {
        transport: UplinkTransport::Ss,
        tcp_ws_url: Some("wss://primary.example.com/fb".parse().unwrap()),
        tcp_xhttp_url: Some("https://primary.example.com/fb".parse().unwrap()),
        tcp_mode: TransportMode::XhttpH3,
        udp_ws_url: Some("wss://primary.example.com/fb".parse().unwrap()),
        udp_xhttp_url: Some("https://primary.example.com/fb".parse().unwrap()),
        udp_mode: TransportMode::XhttpH3,
        vless_ws_url: None,
        vless_xhttp_url: None,
        vless_mode: TransportMode::XhttpH3,
        ss_ws_url: None,
        ss_xhttp_url: None,
        ss_mode: None,
        vless_id: None,
        owf_secret: None,
        owf_url: None,
        owf_mode: TransportMode::XhttpH3,
        owf_cookie_name: String::new(),
        cipher: CipherKind::Chacha20IetfPoly1305,
        password: "secret".to_string(),
        fwmark: None,
        dscp: None,
        disable_udp_gso: false,
        ipv6_first: false,
        ipv4_only: false,
        fingerprint_profile: None,
    });
    let u1 = make_ws_uplink_with_modes(
        "sibling",
        "wss://sibling.example.com/tcp",
        TransportMode::XhttpH3,
        TransportMode::XhttpH3,
    );
    let mut u2 = make_ws_uplink_with_modes(
        "other-isp",
        "wss://isp2.example.com/tcp",
        TransportMode::XhttpH3,
        TransportMode::XhttpH3,
    );
    u2.fwmark = Some(18);

    let manager =
        UplinkManager::new_for_test("test", vec![u0, u1, u2], probe_disabled(), lb()).unwrap();

    manager.note_udp_blocked_h3_fallback(0);

    // Primary wire and fallback wire on both planes are capped to XhttpH2.
    assert_eq!(manager.effective_tcp_mode_for_wire(0, 0).await, TransportMode::XhttpH2);
    assert_eq!(manager.effective_udp_mode_for_wire(0, 0).await, TransportMode::XhttpH2);
    assert_eq!(manager.effective_tcp_mode_for_wire(0, 1).await, TransportMode::XhttpH2);
    assert_eq!(manager.effective_udp_mode_for_wire(0, 1).await, TransportMode::XhttpH2);
    // Sibling uplink sharing fwmark=None is capped on both planes too.
    assert_eq!(manager.effective_tcp_mode(1).await, TransportMode::XhttpH2);
    assert_eq!(manager.effective_udp_mode(1).await, TransportMode::XhttpH2);
    // Uplink with a different fwmark (different ISP) stays on XhttpH3.
    assert_eq!(manager.effective_tcp_mode(2).await, TransportMode::XhttpH3);
    assert_eq!(manager.effective_udp_mode(2).await, TransportMode::XhttpH3);

    // Network change clears the H3 downgrade caps so a new network tries H3 again.
    manager.reset_for_network_change().await;
    assert_eq!(manager.effective_tcp_mode_for_wire(0, 0).await, TransportMode::XhttpH3);
    assert_eq!(manager.effective_udp_mode_for_wire(0, 0).await, TransportMode::XhttpH3);
    assert_eq!(manager.effective_tcp_mode_for_wire(0, 1).await, TransportMode::XhttpH3);
    assert_eq!(manager.effective_tcp_mode(1).await, TransportMode::XhttpH3);
}

#[tokio::test]
async fn tcp_candidates_are_grouped_by_transport_kind() {
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_vless_h3_uplink("vless1", "wss://vless1.example.com/v"),
            make_uplink("ws1", "wss://ws1.example.com/tcp"),
            make_vless_h3_uplink("vless2", "wss://vless2.example.com/v"),
            make_ss_over_ws_uplink("ss1"),
            make_uplink("ws2", "wss://ws2.example.com/tcp"),
        ],
        probe_disabled(),
        lb(),
    )
    .unwrap();

    for index in 0..5 {
        set_tcp_status(&manager, index, true, 50).await;
    }

    let target = TargetAddr::Domain("example.com".to_string(), 443);
    let candidates = manager.tcp_candidates(&target).await;
    let names: Vec<_> = candidates.iter().map(|c| c.uplink.name.as_str()).collect();
    // Two transport groups in first-seen order: Vless (vless1, vless2)
    // then Ws (ws1, ss1, ws2). `ss1` is Shadowsocks-over-WS, i.e. a `Ws`
    // transport, so it groups with the other WS wires in its original
    // relative position.
    assert_eq!(names, vec!["vless1", "vless2", "ws1", "ss1", "ws2"]);
}

#[tokio::test]
async fn udp_candidates_are_grouped_by_transport_kind() {
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("ws1", "wss://ws1.example.com/tcp"),
            make_ss_over_ws_uplink("ss1"),
            make_vless_h3_uplink("vless1", "wss://vless1.example.com/v"),
            make_uplink("ws2", "wss://ws2.example.com/tcp"),
        ],
        probe_disabled(),
        lb(),
    )
    .unwrap();

    for index in 0..4 {
        set_udp_status(&manager, index, true, 50).await;
    }

    let target = TargetAddr::Domain("example.com".to_string(), 443);
    let candidates = manager.udp_candidates(Some(&target)).await;
    let names: Vec<_> = candidates.iter().map(|c| c.uplink.name.as_str()).collect();
    // Two transport groups in first-seen order: Ws (ws1, ss1, ws2) then
    // Vless (vless1). `ss1` is Shadowsocks-over-WS, i.e. a `Ws`
    // transport, so it stays inside the WS group in its original
    // relative position.
    assert_eq!(names, vec!["ws1", "ss1", "ws2", "vless1"]);
}

#[tokio::test]
async fn active_uplinks_watch_publishes_snapshot_on_set() {
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::Global;
    let manager = UplinkManager::new_for_test(
        "watch-test",
        vec![
            make_uplink("primary", "wss://primary.example.com/tcp"),
            make_uplink("backup", "wss://backup.example.com/tcp"),
        ],
        probe_disabled(),
        config,
    )
    .unwrap();

    let mut rx = manager.subscribe_active_uplinks();
    // The initial snapshot has no active set yet.
    let initial = *rx.borrow_and_update();
    assert_eq!(initial.global, None);

    manager
        .set_active_uplink_index_for_transport(
            TransportKind::Tcp,
            0,
            "test seed",
            crate::types::SwitchIntent::Failover,
        )
        .await;
    rx.changed().await.expect("watch must fire after setting active");
    let after_seed = *rx.borrow_and_update();
    assert_eq!(after_seed.global, Some(0));

    // Setting the same active again is a no-op for subscribers
    // (`send_if_modified` only wakes when the snapshot actually changed).
    manager
        .set_active_uplink_index_for_transport(
            TransportKind::Tcp,
            0,
            "duplicate set",
            crate::types::SwitchIntent::Failover,
        )
        .await;
    let no_change = tokio::time::timeout(std::time::Duration::from_millis(50), rx.changed()).await;
    assert!(
        no_change.is_err(),
        "watch must not fire when active index does not actually change",
    );

    // A real switch wakes subscribers.
    manager
        .set_active_uplink_index_for_transport(
            TransportKind::Tcp,
            1,
            "switch",
            crate::types::SwitchIntent::Failover,
        )
        .await;
    rx.changed().await.expect("watch must fire on switch");
    let after_switch = *rx.borrow_and_update();
    assert_eq!(after_switch.global, Some(1));
}

#[tokio::test]
async fn active_uplinks_snapshot_helpers_pick_correct_field() {
    let snapshot = ActiveUplinksSnapshot {
        global: Some(7),
        tcp: Some(3),
        udp: Some(9),
        intent: crate::types::SwitchIntent::OperatorHard,
    };
    assert_eq!(snapshot.tcp_for(true), Some(7), "strict global must consult `global`");
    assert_eq!(snapshot.tcp_for(false), Some(3), "per-uplink mode must consult `tcp`");
    assert_eq!(snapshot.udp_for(true), Some(7), "strict global must also serve UDP");
    assert_eq!(snapshot.udp_for(false), Some(9), "per-uplink mode must consult `udp`");
}

fn per_client_manager() -> UplinkManager {
    let mut config = lb();
    config.routing_scope = RoutingScope::PerClient;
    UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("primary", "wss://primary.example.com/tcp"),
            make_uplink("backup", "wss://backup.example.com/tcp"),
        ],
        probe_disabled(),
        config,
    )
    .unwrap()
}

/// `per_client` keys the sticky route on the ingress client, so the SAME target
/// is served by DIFFERENT uplinks for different clients: each client pins the
/// uplink that was fastest when it first connected and stays there.
#[tokio::test]
async fn per_client_pins_distinct_clients_to_distinct_uplinks() {
    let manager = per_client_manager();
    let target = TargetAddr::Domain("example.com".to_string(), 443);

    // primary is fastest — client A lands on it and gets pinned.
    set_tcp_status(&manager, 0, true, 50).await;
    set_tcp_status(&manager, 1, true, 100).await;
    let a_first = manager.tcp_candidates_for(&target, Some("10.0.0.1")).await;
    assert_eq!(a_first[0].uplink.name, "primary");

    // Conditions flip so backup is now faster, but by less than `hysteresis`
    // (50 ms) — not enough to migrate an already-pinned client.
    set_tcp_status(&manager, 0, true, 100).await;
    set_tcp_status(&manager, 1, true, 70).await;

    // A fresh client B selects the now-fastest uplink for the SAME target...
    let b_first = manager.tcp_candidates_for(&target, Some("10.0.0.2")).await;
    assert_eq!(b_first[0].uplink.name, "backup");

    // ...while client A stays on its original uplink. One target, two uplinks,
    // chosen purely by client identity — the whole point of per-client affinity.
    let a_second = manager.tcp_candidates_for(&target, Some("10.0.0.1")).await;
    assert_eq!(a_second[0].uplink.name, "primary");
}

/// Same per-client separation must hold on the UDP candidate path.
#[tokio::test]
async fn per_client_udp_affinity_is_keyed_per_client() {
    let manager = per_client_manager();
    let target = TargetAddr::Domain("example.com".to_string(), 443);

    set_udp_status(&manager, 0, true, 50).await;
    set_udp_status(&manager, 1, true, 100).await;
    let a_first = manager.udp_candidates_for(Some(&target), Some("10.0.0.1")).await;
    assert_eq!(a_first[0].uplink.name, "primary");

    set_udp_status(&manager, 0, true, 100).await;
    set_udp_status(&manager, 1, true, 70).await;
    let b_first = manager.udp_candidates_for(Some(&target), Some("10.0.0.2")).await;
    assert_eq!(b_first[0].uplink.name, "backup");
    let a_second = manager.udp_candidates_for(Some(&target), Some("10.0.0.1")).await;
    assert_eq!(a_second[0].uplink.name, "primary");
}

/// A flow with no attributable client identity must not be dropped: per-client
/// degrades to one shared default key, still selecting and pinning normally.
#[tokio::test]
async fn per_client_without_identity_uses_shared_default_key() {
    let manager = per_client_manager();
    let target = TargetAddr::Domain("example.com".to_string(), 443);
    set_tcp_status(&manager, 0, true, 50).await;
    set_tcp_status(&manager, 1, true, 100).await;

    let first = manager.tcp_candidates_for(&target, None).await;
    assert_eq!(first[0].uplink.name, "primary");
    let second = manager.tcp_candidates_for(&target, None).await;
    assert_eq!(second[0].uplink.name, "primary");
}

// ── Loss-driven failover for a pinned active uplink ─────────────────────────
//
// Reproduces what `carrier_degraded_switch_target` already proved for a
// silently-downgraded carrier, for the 2026-08-02 incident's actual signal
// instead: a probe-healthy active uplink whose RTT stays unremarkable while
// its data path drops packets. In `active_passive` + `routing_scope =
// "global"` with `auto_failback = false` (the fleet's shape),
// `strict_transport_candidates` returns the active the instant probe calls it
// healthy — `score`, and therefore `loss_latency_penalty_k`, is never
// consulted on that path. These tests exercise `tcp_candidates`, the entry
// point every dispatch path calls, end to end.

fn loss_failover_manager(ratio: f64, duration: Option<Duration>) -> (UplinkManager, TargetAddr) {
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::Global;
    config.loss_failover_ratio = ratio;
    config.loss_failover_duration = duration;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("primary", "wss://primary.example.com/tcp"),
            make_uplink("backup", "wss://backup.example.com/tcp"),
        ],
        probe_enabled(),
        config,
    )
    .unwrap();
    (manager, TargetAddr::Domain("example.com".to_string(), 443))
}

/// Pins the active uplink so the loss check has something to move away from,
/// without relying on the ordering-only comparison the ranking task pins.
async fn pin_primary_active(manager: &UplinkManager, target: &TargetAddr) {
    set_tcp_status(manager, 0, true, 30).await;
    set_udp_status(manager, 0, true, 30).await;
    set_tcp_status(manager, 1, true, 30).await;
    set_udp_status(manager, 1, true, 30).await;
    let first = manager.tcp_candidates(target).await;
    assert_eq!(first[0].uplink.name, "primary", "sanity: primary is the pinned active");
}

/// Stage a proven TCP probe-success streak on `index` — the bar
/// `loss_failover_switch_target` (and, identically, `carrier_degraded_
/// switch_target`) requires of a candidate before it may take the strict
/// active slot: `probe.min_failures` (1 in `probe_enabled()`) consecutive
/// successes.
async fn stage_tcp_probe_streak(manager: &UplinkManager, index: usize, successes: u32) {
    manager.inner.with_status_mut(index, |status| {
        status.tcp.consecutive_successes = successes;
    });
}

/// A minimal fallback wire, distinct enough from the primary's dial URL to
/// be identifiable, but otherwise irrelevant — only its *presence*
/// (`UplinkConfig::fallbacks` non-empty) matters for these tests: it is
/// what makes `fallback_bootstrap_allowed` eligible to admit the parent
/// uplink into Global-scope candidacy without any probe verdict at all.
fn dead_fallback() -> FallbackTransport {
    FallbackTransport {
        transport: UplinkTransport::Ss,
        tcp_ws_url: Some(Url::parse("wss://dead-standby.example.com/fallback/tcp").unwrap()),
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

/// A continuously-lossy active, past the configured duration, with a clean,
/// probe-stable backup of equal weight → the leg must move.
#[tokio::test]
async fn loss_failover_moves_the_leg_once_the_episode_crosses_the_duration_threshold() {
    let (manager, target) = loss_failover_manager(0.05, Some(Duration::from_secs(60)));
    pin_primary_active(&manager, &target).await;
    stage_tcp_probe_streak(&manager, 1, 2).await;

    // Primary has been running 90% loss continuously for 120 s — well past
    // the 60 s threshold. Backup has no loss verdict at all: unmeasured, so
    // clean by the "absence is not evidence of loss" rule.
    let now = Instant::now();
    manager.inner.with_status_mut(0, |status| {
        status.tcp.record_wire_loss_window(0, 10_000, 9_000, 1, 1.0);
        status.tcp.loss_elevated_since = Some(now - Duration::from_secs(120));
    });

    let second = manager.tcp_candidates(&target).await;
    assert_eq!(
        second[0].uplink.name, "backup",
        "a continuously lossy active past the threshold must yield to the clean, stable backup"
    );
}

/// A clean, equal-weight candidate that has not yet proven
/// `probe.min_failures` consecutive probe successes is not stable enough to
/// take the leg — mirrors `unstable_candidate_does_not_take_the_leg` for the
/// carrier-degraded check. This is the general form of the exploit closed by
/// the `consecutive_successes >= min_streak` gate: `c.healthy` alone is not
/// proof of a *live* candidate (see the bootstrap-admitted regression below
/// for the concrete case where it is satisfied by a dead standby).
#[tokio::test]
async fn loss_failover_does_not_move_to_an_unstable_candidate() {
    let (manager, target) = loss_failover_manager(0.05, Some(Duration::from_secs(60)));
    pin_primary_active(&manager, &target).await;
    // Deliberately NOT staging a probe-success streak on backup: it is
    // healthy and clean, but has proven nothing yet.

    let now = Instant::now();
    manager.inner.with_status_mut(0, |status| {
        status.tcp.record_wire_loss_window(0, 10_000, 9_000, 1, 1.0);
        status.tcp.loss_elevated_since = Some(now - Duration::from_secs(120));
    });

    let second = manager.tcp_candidates(&target).await;
    assert_eq!(
        second[0].uplink.name, "primary",
        "a candidate without a proven probe-success streak must not take the leg"
    );
}

/// Regression: in `Global` scope, `selection_health` also admits a
/// candidate via `fallback_bootstrap_allowed` when probe has never rendered
/// a verdict for it (or has marked it down) AND it has a fallback wire
/// configured AND it has never recorded a single successful dial — probe
/// failures set no cooldown, so nothing else excludes it. Before the
/// `consecutive_successes >= min_streak` gate, a dead standby in exactly
/// this state — no health ever confirmed, no loss verdict (unmeasured reads
/// as clean) — would take the leg from a lossy-but-working primary, the very
/// next dispatch's `should_keep` would reject it and fail back to the lossy
/// primary, and the following tick would re-trigger: a switch every
/// connection on a group that was previously just stuck on a
/// working-but-lossy path.
#[tokio::test]
async fn loss_failover_does_not_move_to_a_bootstrap_admitted_dead_standby() {
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::Global;
    config.loss_failover_ratio = 0.05;
    config.loss_failover_duration = Some(Duration::from_secs(60));
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("primary", "wss://primary.example.com/tcp"),
            UplinkConfig {
                fallbacks: vec![dead_fallback()],
                ..make_uplink("dead-standby", "wss://dead-standby.example.com/tcp")
            },
        ],
        probe_enabled(),
        config,
    )
    .unwrap();
    let target = TargetAddr::Domain("example.com".to_string(), 443);

    // Only primary is ever confirmed healthy, pinning the initial active.
    // "dead-standby" gets NO probe verdict at all (healthy stays `None`)
    // and NO successful dial is ever recorded — the exact bootstrap-
    // admitted, never-proven state.
    set_tcp_status(&manager, 0, true, 30).await;
    set_udp_status(&manager, 0, true, 30).await;
    let first = manager.tcp_candidates(&target).await;
    assert_eq!(first[0].uplink.name, "primary", "sanity: primary is the pinned active");

    let now = Instant::now();
    manager.inner.with_status_mut(0, |status| {
        status.tcp.record_wire_loss_window(0, 10_000, 9_000, 1, 1.0);
        status.tcp.loss_elevated_since = Some(now - Duration::from_secs(120));
    });

    let second = manager.tcp_candidates(&target).await;
    assert_eq!(
        second[0].uplink.name, "primary",
        "a bootstrap-admitted standby with zero proven probe successes must not take the leg, \
         even though it is otherwise 'healthy' and has no loss verdict"
    );
}

/// The same staging, but the episode is shorter than `loss_failover_duration`
/// — a brief spike must not move the leg.
#[tokio::test]
async fn loss_failover_does_not_move_before_the_duration_threshold_is_crossed() {
    let (manager, target) = loss_failover_manager(0.05, Some(Duration::from_secs(60)));
    pin_primary_active(&manager, &target).await;
    // Give backup a full probe-success streak so this test isolates the
    // duration condition alone — the streak gate must not be the
    // (accidental) reason the switch is refused here.
    stage_tcp_probe_streak(&manager, 1, 2).await;

    let now = Instant::now();
    manager.inner.with_status_mut(0, |status| {
        status.tcp.record_wire_loss_window(0, 10_000, 9_000, 1, 1.0);
        status.tcp.loss_elevated_since = Some(now - Duration::from_secs(10));
    });

    let second = manager.tcp_candidates(&target).await;
    assert_eq!(
        second[0].uplink.name, "primary",
        "a loss episode shorter than the configured duration must not switch"
    );
}

/// Both uplinks are lossy — the active stays, because a lossy uplink still
/// carrying traffic beats none, and moving to an equally-lossy sibling would
/// be churn, not recovery.
#[tokio::test]
async fn loss_failover_keeps_the_active_when_no_candidate_is_clean() {
    let (manager, target) = loss_failover_manager(0.05, Some(Duration::from_secs(60)));
    pin_primary_active(&manager, &target).await;
    // Give backup a full probe-success streak so this test isolates "no
    // clean candidate" as the sole reason for staying put.
    stage_tcp_probe_streak(&manager, 1, 2).await;

    let now = Instant::now();
    manager.inner.with_status_mut(0, |status| {
        status.tcp.record_wire_loss_window(0, 10_000, 9_000, 1, 1.0);
        status.tcp.loss_elevated_since = Some(now - Duration::from_secs(120));
    });
    // Backup is lossy too — not a refuge.
    manager.inner.with_status_mut(1, |status| {
        status.tcp.record_wire_loss_window(0, 10_000, 9_000, 1, 1.0);
    });

    let second = manager.tcp_candidates(&target).await;
    assert_eq!(
        second[0].uplink.name, "primary",
        "with no clean candidate, the lossy active must stay rather than churn to another lossy path"
    );
}

/// A clean candidate with lower weight must not win the leg on loss quality
/// alone — operator priority still stands, mirroring
/// `lower_weight_candidate_does_not_take_the_leg` for the carrier-degraded
/// check.
#[tokio::test]
async fn loss_failover_does_not_move_to_a_lower_weight_candidate() {
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::Global;
    config.loss_failover_ratio = 0.05;
    config.loss_failover_duration = Some(Duration::from_secs(60));
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("primary", "wss://primary.example.com/tcp"),
            UplinkConfig {
                weight: 0.5,
                ..make_uplink("backup", "wss://backup.example.com/tcp")
            },
        ],
        probe_enabled(),
        config,
    )
    .unwrap();
    let target = TargetAddr::Domain("example.com".to_string(), 443);
    pin_primary_active(&manager, &target).await;
    // Give backup a full probe-success streak so this test isolates the
    // weight condition alone — the streak gate must not be the (accidental)
    // reason the switch is refused here.
    stage_tcp_probe_streak(&manager, 1, 2).await;

    let now = Instant::now();
    manager.inner.with_status_mut(0, |status| {
        status.tcp.record_wire_loss_window(0, 10_000, 9_000, 1, 1.0);
        status.tcp.loss_elevated_since = Some(now - Duration::from_secs(120));
    });

    let second = manager.tcp_candidates(&target).await;
    assert_eq!(
        second[0].uplink.name, "primary",
        "a lower-weight clean candidate must not take the leg on loss quality alone"
    );
}

/// A candidate whose own loss ratio is fresh (confirmed by a qualifying
/// sampling tick on its currently-active wire, within `3 ×
/// loss_sample_interval`) and at or below the threshold still qualifies as
/// a switch target — the freshness gate closed by the final whole-branch
/// review must not collapse into "only ever-unmeasured candidates ever
/// qualify". See `PerTransportStatus::loss_ratio_fresh` /
/// `PerTransportStatus::loss_is_fresh`.
#[tokio::test]
async fn loss_failover_moves_to_a_fresh_clean_candidate() {
    let (manager, target) = loss_failover_manager(0.05, Some(Duration::from_secs(60)));
    pin_primary_active(&manager, &target).await;
    stage_tcp_probe_streak(&manager, 1, 2).await;

    let now = Instant::now();
    manager.inner.with_status_mut(0, |status| {
        status.tcp.record_wire_loss_window(0, 10_000, 9_000, 1, 1.0);
        status.tcp.loss_elevated_since = Some(now - Duration::from_secs(120));
    });
    // Backup: a freshly-confirmed 1% loss ratio, comfortably under the 5%
    // threshold, stamped as qualifying on wire 0 (its active wire) right now.
    manager.inner.with_status_mut(1, |status| {
        status.tcp.record_wire_loss_window(0, 10_000, 100, 1, 1.0);
        status.tcp.loss_last_qualifying_at = Some((0, Instant::now()));
    });

    let second = manager.tcp_candidates(&target).await;
    assert_eq!(
        second[0].uplink.name, "backup",
        "a candidate with a fresh, clean loss verdict must still qualify as a switch target"
    );
}

/// The defect the final whole-branch review found: a candidate's ratio is
/// read frozen, with no equivalent of `update_loss_elevated_since`'s
/// wire-tagged staleness test for the active. Backup's loss ratio here is
/// numerically clean (1%, under the 5% threshold) but was last confirmed an
/// hour ago — far past `3 × loss_sample_interval` (30 s in this fixture) —
/// the signature of a warm-standby carrier pinged too lightly to ever clear
/// `loss_sample_min_packets` again. A stale reading, however low the frozen
/// number, must not be trusted as proof the candidate is *currently* clean:
/// admitting it on that number alone is the same mistake as the active side
/// trusting a frozen ratio to still be "elevated" — just applied to the
/// opposite verdict.
#[tokio::test]
async fn loss_failover_does_not_move_to_a_stale_looking_clean_candidate() {
    let (manager, target) = loss_failover_manager(0.05, Some(Duration::from_secs(60)));
    pin_primary_active(&manager, &target).await;
    stage_tcp_probe_streak(&manager, 1, 2).await;

    let now = Instant::now();
    manager.inner.with_status_mut(0, |status| {
        status.tcp.record_wire_loss_window(0, 10_000, 9_000, 1, 1.0);
        status.tcp.loss_elevated_since = Some(now - Duration::from_secs(120));
    });
    // Backup: a numerically clean 1% ratio, but confirmed an hour ago —
    // stale by any sampling interval this fixture could plausibly configure.
    manager.inner.with_status_mut(1, |status| {
        status.tcp.record_wire_loss_window(0, 10_000, 100, 1, 1.0);
        status.tcp.loss_last_qualifying_at = Some((0, now - Duration::from_secs(3600)));
    });

    let second = manager.tcp_candidates(&target).await;
    assert_eq!(
        second[0].uplink.name, "primary",
        "a stale loss reading must not be trusted as proof the candidate is currently clean, \
         even when the frozen number itself reads under the threshold"
    );
}

/// `loss_failover_ratio = 0.0` is the default and must disable the check
/// entirely, independently of `loss_failover_duration` — existing
/// strict-mode behaviour (keep a healthy pinned active) is unchanged even
/// with a long-running, heavily-lossy episode staged.
#[tokio::test]
async fn loss_failover_ratio_zero_disables_the_check_by_default() {
    let (manager, target) = loss_failover_manager(0.0, Some(Duration::from_secs(60)));
    pin_primary_active(&manager, &target).await;

    let now = Instant::now();
    manager.inner.with_status_mut(0, |status| {
        status.tcp.record_wire_loss_window(0, 10_000, 9_000, 1, 1.0);
        status.tcp.loss_elevated_since = Some(now - Duration::from_secs(120));
    });

    let second = manager.tcp_candidates(&target).await;
    assert_eq!(
        second[0].uplink.name, "primary",
        "loss_failover_ratio = 0.0 must disable the check regardless of the episode staged"
    );
}

/// `loss_failover_duration` unset (the default) must independently disable
/// the check, even with a ratio configured and a fully-qualifying episode
/// staged.
#[tokio::test]
async fn loss_failover_duration_unset_disables_the_check() {
    let (manager, target) = loss_failover_manager(0.05, None);
    pin_primary_active(&manager, &target).await;

    let now = Instant::now();
    manager.inner.with_status_mut(0, |status| {
        status.tcp.record_wire_loss_window(0, 10_000, 9_000, 1, 1.0);
        status.tcp.loss_elevated_since = Some(now - Duration::from_secs(120));
    });

    let second = manager.tcp_candidates(&target).await;
    assert_eq!(
        second[0].uplink.name, "primary",
        "loss_failover_duration unset must disable the check regardless of loss_failover_ratio"
    );
}

fn latency_failover_manager(
    delta_ms: Option<u64>,
    ratio: f64,
    duration: Option<Duration>,
) -> (UplinkManager, TargetAddr) {
    let mut config = lb();
    config.mode = LoadBalancingMode::ActivePassive;
    config.routing_scope = RoutingScope::Global;
    config.latency_failover_delta = delta_ms.map(Duration::from_millis);
    config.latency_failover_ratio = ratio;
    config.latency_failover_duration = duration;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![
            make_uplink("primary", "wss://primary.example.com/tcp"),
            make_uplink("slow_backup", "wss://slow.example.com/tcp"),
            make_uplink("fast_backup", "wss://fast.example.com/tcp"),
        ],
        probe_enabled(),
        config,
    )
    .unwrap();
    (manager, TargetAddr::Domain("example.com".to_string(), 443))
}

#[tokio::test]
async fn latency_failover_moves_to_fastest_healthy_sibling_after_duration() {
    let (manager, target) = latency_failover_manager(Some(100), 1.5, Some(Duration::from_secs(60)));
    set_tcp_status(&manager, 0, true, 50).await;
    set_udp_status(&manager, 0, true, 50).await;
    set_tcp_status(&manager, 1, true, 120).await;
    set_udp_status(&manager, 1, true, 120).await;
    set_tcp_status(&manager, 2, true, 80).await;
    set_udp_status(&manager, 2, true, 80).await;
    stage_tcp_probe_streak(&manager, 1, 2).await;
    stage_tcp_probe_streak(&manager, 2, 2).await;

    let first = manager.tcp_candidates(&target).await;
    assert_eq!(first[0].uplink.name, "primary");

    // Primary degrades to 300ms (>= 80 + 100 and >= 80 * 1.5 = 120).
    set_tcp_status(&manager, 0, true, 300).await;
    let now = Instant::now();
    manager
        .evaluate_latency_failover_episodes(now - Duration::from_secs(70))
        .await;
    manager.evaluate_latency_failover_episodes(now).await;

    let second = manager.tcp_candidates(&target).await;
    assert_eq!(second[0].uplink.name, "fast_backup");
    assert_eq!(manager.active_uplinks_snapshot().intent, crate::types::SwitchIntent::Failover);

    // Episode timestamp must be cleared on both old and new active to prevent ping-pong.
    let old_elevated = manager.inner.with_status(0, |s| s.tcp.latency_elevated_since);
    let new_elevated = manager.inner.with_status(2, |s| s.tcp.latency_elevated_since);
    assert_eq!(old_elevated, None);
    assert_eq!(new_elevated, None);
}

#[tokio::test]
async fn latency_failover_does_not_move_before_duration_threshold() {
    let (manager, target) = latency_failover_manager(Some(100), 1.5, Some(Duration::from_secs(60)));
    set_tcp_status(&manager, 0, true, 50).await;
    set_tcp_status(&manager, 1, true, 120).await;
    set_tcp_status(&manager, 2, true, 80).await;
    stage_tcp_probe_streak(&manager, 2, 2).await;
    assert_eq!(manager.tcp_candidates(&target).await[0].uplink.name, "primary");

    set_tcp_status(&manager, 0, true, 300).await;
    let now = Instant::now();
    manager
        .evaluate_latency_failover_episodes(now - Duration::from_secs(20))
        .await;
    manager.evaluate_latency_failover_episodes(now).await;

    assert_eq!(manager.tcp_candidates(&target).await[0].uplink.name, "primary");
}

#[tokio::test]
async fn latency_failover_clears_episode_when_active_recovers_or_all_degrade() {
    let (manager, target) = latency_failover_manager(Some(100), 1.5, Some(Duration::from_secs(60)));
    set_tcp_status(&manager, 0, true, 50).await;
    set_tcp_status(&manager, 1, true, 80).await;
    set_tcp_status(&manager, 2, true, 80).await;
    stage_tcp_probe_streak(&manager, 1, 2).await;
    stage_tcp_probe_streak(&manager, 2, 2).await;
    assert_eq!(manager.tcp_candidates(&target).await[0].uplink.name, "primary");

    let t0 = Instant::now();
    set_tcp_status(&manager, 0, true, 300).await;
    manager.evaluate_latency_failover_episodes(t0).await;
    assert!(
        manager
            .inner
            .with_status(0, |s| s.tcp.latency_elevated_since)
            .is_some()
    );

    // All siblings also degrade -> episode clears.
    set_tcp_status(&manager, 1, true, 260).await;
    set_tcp_status(&manager, 2, true, 260).await;
    manager
        .evaluate_latency_failover_episodes(t0 + Duration::from_secs(10))
        .await;
    assert_eq!(manager.inner.with_status(0, |s| s.tcp.latency_elevated_since), None);
}

#[tokio::test]
async fn latency_failover_ignores_unstable_candidates() {
    let (manager, target) = latency_failover_manager(Some(100), 1.5, Some(Duration::from_secs(60)));
    set_tcp_status(&manager, 0, true, 50).await;
    set_tcp_status(&manager, 1, true, 80).await;
    set_tcp_status(&manager, 2, true, 80).await;
    // Do NOT stage consecutive_successes >= min_failures (1) on backups.
    assert_eq!(manager.tcp_candidates(&target).await[0].uplink.name, "primary");

    set_tcp_status(&manager, 0, true, 300).await;
    let now = Instant::now();
    manager
        .evaluate_latency_failover_episodes(now - Duration::from_secs(90))
        .await;
    assert_eq!(manager.inner.with_status(0, |s| s.tcp.latency_elevated_since), None);
    assert_eq!(manager.tcp_candidates(&target).await[0].uplink.name, "primary");
}

#[tokio::test]
async fn latency_failover_enforces_both_delta_and_ratio() {
    let (manager, target) = latency_failover_manager(Some(100), 2.0, Some(Duration::from_secs(60)));
    set_tcp_status(&manager, 0, true, 50).await;
    set_tcp_status(&manager, 1, true, 150).await;
    set_tcp_status(&manager, 2, true, 150).await;
    stage_tcp_probe_streak(&manager, 1, 2).await;
    stage_tcp_probe_streak(&manager, 2, 2).await;
    assert_eq!(manager.tcp_candidates(&target).await[0].uplink.name, "primary");

    // 260ms >= 150 + 100 (delta ok), but 260 < 150 * 2.0 = 300 (ratio not met).
    set_tcp_status(&manager, 0, true, 260).await;
    let now = Instant::now();
    manager
        .evaluate_latency_failover_episodes(now - Duration::from_secs(90))
        .await;
    assert_eq!(manager.inner.with_status(0, |s| s.tcp.latency_elevated_since), None);
    assert_eq!(manager.tcp_candidates(&target).await[0].uplink.name, "primary");

    // 320ms >= 150 + 100 and >= 150 * 2.0 -> episode starts and switches after duration.
    set_tcp_status(&manager, 0, true, 320).await;
    manager
        .evaluate_latency_failover_episodes(now - Duration::from_secs(90))
        .await;
    assert!(
        manager
            .inner
            .with_status(0, |s| s.tcp.latency_elevated_since)
            .is_some()
    );
    assert_eq!(manager.tcp_candidates(&target).await[0].uplink.name, "slow_backup");
}

#[tokio::test]
async fn latency_failover_ignores_expired_rtt() {
    let (manager, target) = latency_failover_manager(Some(100), 1.0, Some(Duration::from_secs(60)));
    set_tcp_status(&manager, 0, true, 50).await;
    set_tcp_status(&manager, 1, true, 80).await;
    stage_tcp_probe_streak(&manager, 1, 2).await;
    assert_eq!(manager.tcp_candidates(&target).await[0].uplink.name, "primary");

    set_tcp_status(&manager, 0, true, 300).await;
    // Advance far past rtt_ewma_halflife * EXPIRY_HALFLIVES so RTT slots expire.
    let future = Instant::now() + Duration::from_secs(10_000);
    manager.evaluate_latency_failover_episodes(future).await;
    assert_eq!(manager.inner.with_status(0, |s| s.tcp.latency_elevated_since), None);
}
