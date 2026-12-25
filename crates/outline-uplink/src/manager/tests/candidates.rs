//! Global active-passive failover regression.
//!
//! Reproduces the field failure where, in `routing_scope = "global"` +
//! `active_passive`, an active uplink whose server has died keeps the global
//! active slot forever and traffic never moves to a healthy standby.
//!
//! The dead server fails in the "front alive, back dead" mode: every wire of
//! the uplink dials the same host, whose edge still completes the WebSocket
//! handshake intermittently but immediately closes the data path
//! (`Close 1013 Try Again Later`). That intermittent transport-level success,
//! combined with `shuffle_wires` round-gating and active-wire stickiness,
//! suppresses the `healthy = Some(false)` flip that global failover relies on
//! (see `strict_transport_candidates`: in global + probe mode `should_keep`
//! ignores cooldown and only reacts to a probe-confirmed health flip).

use std::time::Duration;

use anyhow::anyhow;
use socks5_proto::TargetAddr;
use url::Url;

use crate::config::{
    CipherKind, FallbackTransport, LoadBalancingConfig, LoadBalancingMode, ProbeConfig,
    RoutingScope, TransportMode, UplinkConfig, UplinkTransport, VlessUdpMuxLimits, WsProbeConfig,
};
use crate::manager::probe::outcome::ProbeOutcome;
use crate::types::{TransportKind, UplinkManager};

fn ss_fallback(tag: &str) -> FallbackTransport {
    FallbackTransport {
        transport: UplinkTransport::Ss,
        tcp_ws_url: Some(Url::parse(&format!("wss://dead.example.com/{tag}/tcp")).unwrap()),
        tcp_xhttp_url: None,
        tcp_mode: TransportMode::WsH1,
        udp_ws_url: Some(Url::parse(&format!("wss://dead.example.com/{tag}/udp")).unwrap()),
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

/// Multi-wire SS uplink (primary + two fallbacks), `shuffle_wires` on — the
/// exact shape of the field uplink whose three wires all point at one host.
fn dead_uplink(name: &str, weight: f64) -> UplinkConfig {
    UplinkConfig {
        name: name.to_string(),
        transport: UplinkTransport::Ss,
        tcp_ws_url: Some(Url::parse("wss://dead.example.com/primary/tcp").unwrap()),
        tcp_xhttp_url: None,
        tcp_mode: TransportMode::WsH1,
        udp_ws_url: Some(Url::parse("wss://dead.example.com/primary/udp").unwrap()),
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
        fallbacks: vec![ss_fallback("fb1"), ss_fallback("fb2")],
        shuffle_wires: true,
        carrier_downgrade: true,
        padding: None,
        shuffle_timer: None,
        allow_exit: true,
    }
}

/// Plain single-wire healthy standby.
fn healthy_uplink(name: &str, weight: f64) -> UplinkConfig {
    let mut u = dead_uplink(name, weight);
    u.tcp_ws_url = Some(Url::parse("wss://live.example.com/primary/tcp").unwrap());
    u.udp_ws_url = Some(Url::parse("wss://live.example.com/primary/udp").unwrap());
    u.fallbacks = Vec::new();
    u.shuffle_wires = false;
    u
}

fn lb_global() -> LoadBalancingConfig {
    LoadBalancingConfig {
        mode: LoadBalancingMode::ActivePassive,
        routing_scope: RoutingScope::Global,
        shared_resume: false,
        single_exit: false,
        sticky_ttl: Duration::from_secs(300),
        hysteresis: Duration::from_millis(50),
        failure_cooldown: Duration::from_secs(10),
        tcp_chunk0_failover_timeout: Duration::from_secs(10),
        warm_standby_tcp: 0,
        warm_standby_udp: 0,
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
        carrier_degraded_failover: Some(Duration::from_secs(180)),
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

fn probe_enabled() -> ProbeConfig {
    ProbeConfig {
        interval: Duration::from_secs(10),
        timeout: Duration::from_secs(10),
        max_concurrent: 1,
        max_dials: 1,
        min_failures: 2,
        attempts: 1,
        skip_when_active: true,
        liveness_interval: Duration::from_secs(300),
        standby_interval: Duration::ZERO,
        endpoint_check: false,
        endpoint_check_timeout: Duration::from_millis(2000),
        ws: WsProbeConfig { enabled: true },
        http: None,
        dns: None,
        tcp: None,
        tls: None,
    }
}

fn probe_ok() -> ProbeOutcome {
    ProbeOutcome {
        tcp_ok: true,
        tcp_carrier_ok: true,
        udp_ok: true,
        udp_carrier_ok: true,
        udp_applicable: true,
        tcp_latency: Some(Duration::from_millis(30)),
        udp_latency: Some(Duration::from_millis(30)),
        tcp_downgraded_from: None,
        udp_downgraded_from: None,
    }
}

fn ws_close_1013() -> anyhow::Error {
    anyhow!("websocket read failed: IO error: Invalid close code: 1013: Invalid close code: 1013")
}

fn manager() -> UplinkManager {
    UplinkManager::new_for_test(
        "main",
        vec![dead_uplink("up-a", 2.0), healthy_uplink("up-b", 1.0)],
        probe_enabled(),
        lb_global(),
    )
    .unwrap()
}

/// In `routing_scope = "global"` + `active_passive`, when the active uplink's
/// server dies (handshake intermittently succeeds, data path dead) the global
/// active slot MUST move to the healthy standby.
#[tokio::test]
async fn global_active_fails_over_when_active_uplink_server_dies() {
    let manager = manager();

    // Both healthy at first; up-a (higher weight) wins the initial selection.
    manager.test_apply_probe_outcome_for_test(0, probe_ok());
    manager.test_apply_probe_outcome_for_test(1, probe_ok());
    let _ = manager
        .strict_transport_candidates(TransportKind::Tcp, None, None, true)
        .await;
    assert_eq!(
        manager.global_active_uplink_index().await,
        Some(0),
        "up-a should win the initial global selection on weight",
    );

    // up-a's server degrades: every wire dials the same host, whose edge keeps
    // completing the WS handshake but the data path is dead (Close 1013). Each
    // cycle models the real signals the manager sees:
    //   * the primary probe fails (data path through primary is dead);
    //   * a real flow's dial handshake succeeds, so the dispatcher confirms the
    //     selection (`confirm_selected_uplink` resets the runtime streak on a
    //     dial that is NOT end-to-end), then the read returns Close 1013;
    //   * every few cycles the edge also completes a bare *wire* dial handshake
    //     (`record_wire_outcome(success=true)` — see udp/transport.rs and
    //     tcp/failover.rs). Before the fix this stamped `last_any_wire_success`
    //     and reset the `shuffle_wires` round counter, masking the data-plane
    //     death so the health flip never fired — the heart of the bug. The fix
    //     makes a bare dial advance only the wire-rotation streak, so the round
    //     counter still reaches exhaustion and the uplink flips unhealthy.
    let target = TargetAddr::Domain("example.com".to_string(), 443);
    for i in 0..40 {
        manager.test_apply_probe_err_for_test(0, anyhow!("tcp probe timed out after 10s"));
        let _ = manager.tcp_candidates(&target).await;
        manager
            .confirm_selected_uplink(TransportKind::Tcp, Some(&target), 0)
            .await;
        manager
            .report_runtime_failure(0, TransportKind::Tcp, &ws_close_1013())
            .await;
        if i % 3 == 2 {
            let active = manager.active_wire(0, TransportKind::Tcp);
            manager.record_wire_outcome(0, TransportKind::Tcp, active, true, 3);
        }
        // up-b stays fully healthy the whole time.
        manager.test_apply_probe_outcome_for_test(1, probe_ok());
    }

    assert_eq!(
        manager.global_active_uplink_index().await,
        Some(1),
        "global active must fail over from dead up-a to healthy up-b; \
         tcp_healthy(0)={:?}, active_wire(0)={}",
        manager.test_tcp_healthy(0).await,
        manager.active_wire(0, TransportKind::Tcp),
    );
}

/// Variant where the **probe keeps succeeding** while the data path is dead.
///
/// This is the field case behind "a server reboot does not fail the client
/// over": the active uplink's edge answers the lightweight probe handshake on
/// every cycle (front alive) while every real flow dials fine and is then
/// closed with `Close 1013` (back dead). Each probe success used to call
/// `record_transport_success`, which reset `consecutive_runtime_failures`, the
/// shuffle round counter (`wires_failed_in_round`) and the runtime cooldown and
/// re-armed `healthy = Some(true)`. Since the probe runs far more often than the
/// sparse data-plane failures, it erased the death signal every interval, the
/// shuffle round never exhausted, `healthy` never flipped to `Some(false)`, and
/// the global active slot stuck to the dead uplink forever.
///
/// With the fix a probe success no longer overwrites a freshly-recorded
/// data-plane death (it is a handshake, not delivery), so the runtime failures
/// drive the shuffle round to exhaustion, `healthy` flips, and global failover
/// moves to the healthy standby.
#[tokio::test]
async fn global_active_fails_over_when_probe_passes_but_data_path_is_dead() {
    let manager = manager();

    // Both healthy at first; up-a (higher weight) wins the initial selection.
    manager.test_apply_probe_outcome_for_test(0, probe_ok());
    manager.test_apply_probe_outcome_for_test(1, probe_ok());
    let _ = manager
        .strict_transport_candidates(TransportKind::Tcp, None, None, true)
        .await;
    assert_eq!(
        manager.global_active_uplink_index().await,
        Some(0),
        "up-a should win the initial global selection on weight",
    );

    // up-a's edge stays handshake-alive but data-dead: a real flow dials fine
    // (selection confirmed), then the read fails with Close 1013, and the probe
    // still reports the edge as alive on every cycle.
    let target = TargetAddr::Domain("example.com".to_string(), 443);
    for _ in 0..40 {
        let _ = manager.tcp_candidates(&target).await;
        manager
            .confirm_selected_uplink(TransportKind::Tcp, Some(&target), 0)
            .await;
        manager
            .report_runtime_failure(0, TransportKind::Tcp, &ws_close_1013())
            .await;
        // The probe keeps succeeding on the dead uplink the entire time.
        manager.test_apply_probe_outcome_for_test(0, probe_ok());
        // up-b stays fully healthy.
        manager.test_apply_probe_outcome_for_test(1, probe_ok());
    }

    // A fresh dispatch now that up-a is data-plane-confirmed dead.
    let _ = manager.tcp_candidates(&target).await;
    assert_eq!(
        manager.global_active_uplink_index().await,
        Some(1),
        "global active must fail over to healthy up-b even though up-a's probe \
         keeps passing; tcp_healthy(0)={:?}, active_wire(0)={}",
        manager.test_tcp_healthy(0).await,
        manager.active_wire(0, TransportKind::Tcp),
    );
}

/// Probe-driven failover WITHOUT client traffic: when the probe cycle marks the
/// strict active uplink unhealthy, the active slot must move to a healthy
/// standby at the END of that cycle — not only when a client dial happens to
/// re-run selection. Models an idle TUN client right after a restart that
/// restored a now-dead active uplink from the state store: nothing dials, so the
/// per-probe-cycle re-selection (`reselect_strict_active_after_probe`) is the
/// only failover driver. Regression for "the dead active uplink never fails
/// over" on an idle client.
#[tokio::test]
async fn strict_active_fails_over_on_probe_cycle_without_client_traffic() {
    let manager = manager();

    // Both healthy; up-a (higher weight) wins the initial global selection.
    manager.test_apply_probe_outcome_for_test(0, probe_ok());
    manager.test_apply_probe_outcome_for_test(1, probe_ok());
    let _ = manager
        .strict_transport_candidates(TransportKind::Tcp, None, None, true)
        .await;
    assert_eq!(manager.global_active_uplink_index().await, Some(0));

    // The probe cycle confirms up-a dead on both legs (unhealthy + cooldown, the
    // state a runtime/probe failure leaves behind) while up-b stays healthy.
    // Crucially, NO `tcp_candidates` / client dial happens here.
    manager.test_set_tcp_health(0, false, 0).await;
    manager.test_set_udp_health(0, false, 0).await;
    manager.inner.with_status_mut(0, |s| {
        let until = tokio::time::Instant::now() + Duration::from_secs(10);
        s.tcp.cooldown_until = Some(until);
        s.udp.cooldown_until = Some(until);
    });
    manager.test_set_tcp_health(1, true, 30).await;
    manager.test_set_udp_health(1, true, 30).await;

    // The end-of-probe-cycle re-selection (the fix) must promote the healthy
    // standby with no client traffic. Before the fix, selection only re-ran on a
    // dial, so an idle client kept the dead active pinned indefinitely.
    manager.reselect_strict_active_after_probe().await;
    assert_eq!(
        manager.global_active_uplink_index().await,
        Some(1),
        "probe-driven failover must promote healthy up-b without any client dial; \
         tcp_healthy(0)={:?}",
        manager.test_tcp_healthy(0).await,
    );
}

/// Operator on/off: administratively disabling the active uplink must take it
/// out of selection immediately (failing over to the enabled standby) and keep
/// it out of the candidate set until it is re-enabled.
#[tokio::test]
async fn disabling_active_uplink_fails_over_and_excludes_it_from_selection() {
    let manager = manager();
    let target = TargetAddr::Domain("example.com".to_string(), 443);

    // Both healthy; up-a (higher weight) wins the initial global selection.
    manager.test_apply_probe_outcome_for_test(0, probe_ok());
    manager.test_apply_probe_outcome_for_test(1, probe_ok());
    let _ = manager
        .strict_transport_candidates(TransportKind::Tcp, None, None, true)
        .await;
    assert_eq!(manager.global_active_uplink_index().await, Some(0));

    // Disable the active uplink → it must drop out and traffic move to up-b.
    let idx = manager.set_uplink_enabled_by_name("up-a", false).await.unwrap();
    assert_eq!(idx, 0);
    assert_eq!(
        manager.global_active_uplink_index().await,
        Some(1),
        "disabling the active uplink must fail over to the enabled standby",
    );

    // up-a must not appear in any candidate set while disabled.
    let cands = manager.tcp_candidates(&target).await;
    assert!(
        cands.iter().all(|c| c.index != 0),
        "a disabled uplink must be excluded from candidates",
    );
    assert!(
        manager.test_admin_disabled(0),
        "snapshot must report the uplink as admin-disabled",
    );

    // Re-enable up-a, then disable up-b (the current active). Failover must
    // land on the re-enabled up-a — proving it is selectable again. (In strict
    // global with auto_failback off, a healthy active is sticky, so we force the
    // move by disabling up-b rather than expecting an automatic failback.)
    manager.set_uplink_enabled_by_name("up-a", true).await.unwrap();
    manager.test_apply_probe_outcome_for_test(0, probe_ok());
    assert!(!manager.test_admin_disabled(0));
    manager.set_uplink_enabled_by_name("up-b", false).await.unwrap();
    assert_eq!(
        manager.global_active_uplink_index().await,
        Some(0),
        "after re-enabling up-a and disabling up-b, the active slot must move to up-a",
    );
}

/// A 1013 "try again later" is a per-target upstream failure (the server could
/// not reach THIS destination), not an uplink/tunnel fault. It must NOT stamp an
/// uplink cooldown — otherwise a routine per-destination 1013 drives
/// `health_effective` DOWN for the cooldown window and flaps the uplink
/// indicator even though the tunnel is fine. It MUST still feed the
/// consecutive-runtime-failure counter, so a genuinely dead backend (1013 on
/// everything) still escalates to a health flip and failover.
#[tokio::test]
async fn try_again_1013_skips_cooldown_but_still_counts() {
    let manager = manager();

    // 1013 try-again on up-a: no cooldown, but the streak advances.
    manager
        .report_runtime_failure(0, TransportKind::Tcp, &ws_close_1013())
        .await;
    let st = manager.read_status_for_test(0);
    assert!(
        st.tcp.cooldown_until.is_none(),
        "a 1013 try-again must NOT set an uplink cooldown (would flap health_effective)",
    );
    assert_eq!(
        st.tcp.consecutive_runtime_failures, 1,
        "a 1013 try-again must still count toward the escalation threshold",
    );

    // A genuine transport error DOES take the cooldown path (unchanged).
    manager
        .report_runtime_failure(1, TransportKind::Tcp, &anyhow!("connection reset by peer"))
        .await;
    let st1 = manager.read_status_for_test(1);
    assert!(
        st1.tcp.cooldown_until.is_some(),
        "a real transport error must still set the runtime cooldown",
    );
}

/// A server-initiated downstream-throttle signal is the OPPOSITE of a 1013: the
/// tunnel itself is the problem (the carrier toward this client is throttled),
/// so it MUST stamp an uplink cooldown and advance the streak — that is what
/// drives health-weighted selection to migrate traffic to another uplink.
#[tokio::test]
async fn downstream_throttle_sets_cooldown_and_counts() {
    let manager = manager();

    manager.report_downstream_throttle(0, TransportKind::Tcp).await;
    let st = manager.read_status_for_test(0);
    assert!(
        st.tcp.cooldown_until.is_some(),
        "a downstream-throttle signal MUST set an uplink cooldown so selection migrates away",
    );
    assert_eq!(
        st.tcp.consecutive_runtime_failures, 1,
        "a downstream-throttle signal must advance the runtime-failure streak",
    );
    // The dashboard counter ticks on the signalled transport only.
    assert_eq!(
        st.tcp.downstream_throttle_count, 1,
        "the throttle counter must tick for the dashboard chip",
    );
    assert!(
        st.tcp.last_downstream_throttle_at.is_some(),
        "the last-throttle timestamp is set"
    );
    assert_eq!(
        st.udp.downstream_throttle_count, 0,
        "the other transport's counter is untouched"
    );
}

fn lb_per_flow() -> LoadBalancingConfig {
    LoadBalancingConfig {
        mode: LoadBalancingMode::ActiveActive,
        routing_scope: RoutingScope::PerFlow,
        ..lb_global()
    }
}

/// up-a is multi-wire (its status can move `active_wire` onto a fallback), up-b
/// is single-wire; equal weight, so the order is decided by score alone.
fn per_flow_manager() -> UplinkManager {
    UplinkManager::new_for_test(
        "main",
        vec![dead_uplink("up-a", 1.0), healthy_uplink("up-b", 1.0)],
        probe_enabled(),
        lb_per_flow(),
    )
    .unwrap()
}

/// Candidate ordering ranks uplinks by the RTT of the wire that is **actually
/// carrying traffic**: once `active_wire` has moved to a fallback, that
/// fallback's EWMA — not primary's — is the uplink's score.
///
/// Guards the candidate-building fast path: it now copies a scoring projection
/// out from under the status lock instead of cloning the whole `UplinkStatus`,
/// and the per-wire EWMA slots (a `Vec` on the status) are exactly the input a
/// projection is most likely to drop. Dropping it would score up-a by primary's
/// stale 10 ms and hand it every flow, even though its live wire measures 200 ms.
#[tokio::test]
async fn candidate_order_ranks_by_active_wire_rtt() {
    let target = TargetAddr::Domain("example.com".to_string(), 443);

    let manager = per_flow_manager();
    manager.test_set_tcp_health(0, true, 10).await;
    manager.test_set_tcp_health(1, true, 50).await;
    // up-a has descended onto its first fallback wire, which measures 200 ms.
    manager.inner.with_status_mut(0, |s| {
        s.tcp.active_wire = 1;
        s.tcp.fallback_rtt_ewma = vec![crate::rtt::RttEwma::measured(
            Duration::from_millis(200),
            tokio::time::Instant::now(),
        )];
    });

    let order: Vec<usize> = manager
        .tcp_candidates(&target)
        .await
        .iter()
        .map(|c| c.index)
        .collect();
    assert_eq!(
        order.first().copied(),
        Some(1),
        "up-a rides a 200 ms fallback wire, so the 50 ms up-b must be preferred; got {order:?}",
    );

    // Same statuses, except up-a is back on its primary wire (10 ms) — it must
    // win the flow again. A fresh manager keeps the earlier sticky route from
    // masking the re-ranking.
    let manager = per_flow_manager();
    manager.test_set_tcp_health(0, true, 10).await;
    manager.test_set_tcp_health(1, true, 50).await;
    manager.inner.with_status_mut(0, |s| {
        s.tcp.active_wire = 0;
        s.tcp.fallback_rtt_ewma = vec![crate::rtt::RttEwma::measured(
            Duration::from_millis(200),
            tokio::time::Instant::now(),
        )];
    });

    let order: Vec<usize> = manager
        .tcp_candidates(&target)
        .await
        .iter()
        .map(|c| c.index)
        .collect();
    assert_eq!(
        order.first().copied(),
        Some(0),
        "with up-a back on its 10 ms primary wire it must outrank up-b; got {order:?}",
    );
}

/// Operator-driven changes must leave a *stored* probe wakeup, not one that is
/// only delivered to whoever happens to be parked on `notified()` right now.
/// The probe loop spends nearly all of its time inside `probe_all()`, so a
/// wakeup with no stored permit is dropped and the freshly cleared health
/// stays `None` until the next scheduled interval.
#[tokio::test]
async fn manual_switch_stores_a_probe_wakeup_permit() {
    let manager = manager();
    manager.set_active_uplink_by_name("up-b", None, false).await.unwrap();

    let woken =
        tokio::time::timeout(Duration::from_millis(200), manager.inner.probe_wakeup.notified())
            .await;
    assert!(
        woken.is_ok(),
        "a manual switch must store a probe wakeup permit for a probe loop busy in probe_all()",
    );
}

/// Same invariant for the operator on/off toggle: both edges (enable and
/// disable) wake the probe loop, and both must survive nobody waiting.
#[tokio::test]
async fn enable_toggle_stores_a_probe_wakeup_permit_on_both_edges() {
    let manager = manager();

    manager.set_uplink_enabled_by_name("up-a", false).await.unwrap();
    let woken =
        tokio::time::timeout(Duration::from_millis(200), manager.inner.probe_wakeup.notified())
            .await;
    assert!(woken.is_ok(), "disabling an uplink must store a probe wakeup permit");

    // The await above consumed the stored permit, so the re-enable edge is
    // observed on its own.
    manager.set_uplink_enabled_by_name("up-a", true).await.unwrap();
    let woken =
        tokio::time::timeout(Duration::from_millis(200), manager.inner.probe_wakeup.notified())
            .await;
    assert!(woken.is_ok(), "re-enabling an uplink must store a probe wakeup permit");
}

// ── Carrier-quality failover ─────────────────────────────────────────────────
//
// An uplink that is probe-healthy but continuously carrier-degraded (every
// dial silently falling back below the configured carrier, e.g.
// `ws_h3 → ws_h2` = TCP-over-TCP) used to keep the strict active slot
// forever: `should_keep` only consults probe health, so a group would never
// prefer a sibling with a working QUIC carrier. These tests pin the
// carrier-quality failover that moves the leg once the degradation has been
// continuous for `carrier_degraded_failover` and a clean, stable,
// equal-or-higher-weight candidate exists.

const DEGRADED_LONG: Duration = Duration::from_secs(200); // over the 180 s default

/// Two healthy uplinks; the active one continuously degraded beyond the
/// threshold, the standby clean and probe-stable → the leg must move.
#[tokio::test]
async fn carrier_degraded_active_fails_over_to_clean_candidate() {
    let manager = UplinkManager::new_for_test(
        "grp",
        vec![healthy_uplink("up-a", 1.0), healthy_uplink("up-b", 1.0)],
        probe_enabled(),
        lb_global(),
    )
    .unwrap();
    manager.test_set_tcp_health(0, true, 30).await;
    manager.test_set_udp_health(0, true, 30).await;
    manager.test_set_tcp_health(1, true, 30).await;
    manager.test_set_udp_health(1, true, 30).await;

    let _ = manager
        .strict_transport_candidates(TransportKind::Tcp, None, None, true)
        .await;
    assert_eq!(manager.global_active_uplink_index().await, Some(0), "up-a selected initially");

    // Stage: up-a continuously degraded for longer than the threshold,
    // up-b stable for `min_failures` consecutive probe cycles.
    manager.test_seed_mode_downgrade_with_episode_for_test(
        0,
        TransportKind::Tcp,
        TransportMode::WsH2,
        DEGRADED_LONG,
    );
    manager.test_apply_probe_outcome_for_test(1, probe_ok());
    manager.test_apply_probe_outcome_for_test(1, probe_ok());

    let ranked = manager
        .strict_transport_candidates(TransportKind::Tcp, None, None, true)
        .await;
    assert_eq!(
        manager.global_active_uplink_index().await,
        Some(1),
        "carrier-degraded active must yield to the clean candidate"
    );
    assert_eq!(ranked.first().map(|c| c.index), Some(1));
}

/// The same staging but with the degradation episode shorter than the
/// threshold: an isolated flap must not move the leg.
#[tokio::test]
async fn short_carrier_degradation_keeps_the_active() {
    let manager = UplinkManager::new_for_test(
        "grp",
        vec![healthy_uplink("up-a", 1.0), healthy_uplink("up-b", 1.0)],
        probe_enabled(),
        lb_global(),
    )
    .unwrap();
    manager.test_set_tcp_health(0, true, 30).await;
    manager.test_set_udp_health(0, true, 30).await;
    manager.test_set_tcp_health(1, true, 30).await;
    manager.test_set_udp_health(1, true, 30).await;
    let _ = manager
        .strict_transport_candidates(TransportKind::Tcp, None, None, true)
        .await;

    manager.test_seed_mode_downgrade_with_episode_for_test(
        0,
        TransportKind::Tcp,
        TransportMode::WsH2,
        Duration::from_secs(30), // well under the 180 s threshold
    );
    manager.test_apply_probe_outcome_for_test(1, probe_ok());
    manager.test_apply_probe_outcome_for_test(1, probe_ok());

    let _ = manager
        .strict_transport_candidates(TransportKind::Tcp, None, None, true)
        .await;
    assert_eq!(
        manager.global_active_uplink_index().await,
        Some(0),
        "short flap must not switch"
    );
}

/// A candidate that is itself carrier-degraded is no refuge — keep the active.
#[tokio::test]
async fn degraded_candidate_is_not_a_switch_target() {
    let manager = UplinkManager::new_for_test(
        "grp",
        vec![healthy_uplink("up-a", 1.0), healthy_uplink("up-b", 1.0)],
        probe_enabled(),
        lb_global(),
    )
    .unwrap();
    manager.test_set_tcp_health(0, true, 30).await;
    manager.test_set_udp_health(0, true, 30).await;
    manager.test_set_tcp_health(1, true, 30).await;
    manager.test_set_udp_health(1, true, 30).await;
    let _ = manager
        .strict_transport_candidates(TransportKind::Tcp, None, None, true)
        .await;

    manager.test_seed_mode_downgrade_with_episode_for_test(
        0,
        TransportKind::Tcp,
        TransportMode::WsH2,
        DEGRADED_LONG,
    );
    manager.test_apply_probe_outcome_for_test(1, probe_ok());
    manager.test_apply_probe_outcome_for_test(1, probe_ok());
    // ...but up-b is degraded too (freshly — duration does not matter for a
    // candidate: any active window disqualifies it).
    manager.test_seed_mode_downgrade_for_test(1, TransportKind::Tcp, TransportMode::WsH2);

    let _ = manager
        .strict_transport_candidates(TransportKind::Tcp, None, None, true)
        .await;
    assert_eq!(manager.global_active_uplink_index().await, Some(0));
}

/// A clean candidate with lower weight must not win the leg on carrier
/// quality alone — operator priority still stands.
#[tokio::test]
async fn lower_weight_candidate_does_not_take_the_leg() {
    let manager = UplinkManager::new_for_test(
        "grp",
        vec![healthy_uplink("up-a", 1.0), healthy_uplink("up-b", 0.5)],
        probe_enabled(),
        lb_global(),
    )
    .unwrap();
    manager.test_set_tcp_health(0, true, 30).await;
    manager.test_set_udp_health(0, true, 30).await;
    manager.test_set_tcp_health(1, true, 30).await;
    manager.test_set_udp_health(1, true, 30).await;
    let _ = manager
        .strict_transport_candidates(TransportKind::Tcp, None, None, true)
        .await;

    manager.test_seed_mode_downgrade_with_episode_for_test(
        0,
        TransportKind::Tcp,
        TransportMode::WsH2,
        DEGRADED_LONG,
    );
    manager.test_apply_probe_outcome_for_test(1, probe_ok());
    manager.test_apply_probe_outcome_for_test(1, probe_ok());

    let _ = manager
        .strict_transport_candidates(TransportKind::Tcp, None, None, true)
        .await;
    assert_eq!(manager.global_active_uplink_index().await, Some(0));
}

/// A clean candidate that has not yet proven `min_failures` consecutive
/// probe successes is not stable enough to take the leg.
#[tokio::test]
async fn unstable_candidate_does_not_take_the_leg() {
    let manager = UplinkManager::new_for_test(
        "grp",
        vec![healthy_uplink("up-a", 1.0), healthy_uplink("up-b", 1.0)],
        probe_enabled(),
        lb_global(),
    )
    .unwrap();
    manager.test_set_tcp_health(0, true, 30).await;
    manager.test_set_udp_health(0, true, 30).await;
    manager.test_set_tcp_health(1, true, 30).await;
    manager.test_set_udp_health(1, true, 30).await;
    let _ = manager
        .strict_transport_candidates(TransportKind::Tcp, None, None, true)
        .await;

    manager.test_seed_mode_downgrade_with_episode_for_test(
        0,
        TransportKind::Tcp,
        TransportMode::WsH2,
        DEGRADED_LONG,
    );
    // Only one probe success — min_failures is 2.
    manager.test_apply_probe_outcome_for_test(1, probe_ok());

    let _ = manager
        .strict_transport_candidates(TransportKind::Tcp, None, None, true)
        .await;
    assert_eq!(manager.global_active_uplink_index().await, Some(0));
}

/// `carrier_degraded_failover = None` disables the whole check.
#[tokio::test]
async fn disabled_carrier_failover_keeps_the_active() {
    let lb = LoadBalancingConfig {
        carrier_degraded_failover: None,
        ..lb_global()
    };
    let manager = UplinkManager::new_for_test(
        "grp",
        vec![healthy_uplink("up-a", 1.0), healthy_uplink("up-b", 1.0)],
        probe_enabled(),
        lb,
    )
    .unwrap();
    manager.test_set_tcp_health(0, true, 30).await;
    manager.test_set_udp_health(0, true, 30).await;
    manager.test_set_tcp_health(1, true, 30).await;
    manager.test_set_udp_health(1, true, 30).await;
    let _ = manager
        .strict_transport_candidates(TransportKind::Tcp, None, None, true)
        .await;

    manager.test_seed_mode_downgrade_with_episode_for_test(
        0,
        TransportKind::Tcp,
        TransportMode::WsH2,
        DEGRADED_LONG,
    );
    manager.test_apply_probe_outcome_for_test(1, probe_ok());
    manager.test_apply_probe_outcome_for_test(1, probe_ok());

    let _ = manager
        .strict_transport_candidates(TransportKind::Tcp, None, None, true)
        .await;
    assert_eq!(manager.global_active_uplink_index().await, Some(0));
}

/// The check also runs with `auto_failback = true` (it is orthogonal to the
/// weight-driven failback rules).
#[tokio::test]
async fn carrier_degraded_failover_works_with_auto_failback() {
    let lb = LoadBalancingConfig { auto_failback: true, ..lb_global() };
    let manager = UplinkManager::new_for_test(
        "grp",
        vec![healthy_uplink("up-a", 1.0), healthy_uplink("up-b", 1.0)],
        probe_enabled(),
        lb,
    )
    .unwrap();
    manager.test_set_tcp_health(0, true, 30).await;
    manager.test_set_udp_health(0, true, 30).await;
    manager.test_set_tcp_health(1, true, 30).await;
    manager.test_set_udp_health(1, true, 30).await;
    let _ = manager
        .strict_transport_candidates(TransportKind::Tcp, None, None, true)
        .await;
    assert_eq!(manager.global_active_uplink_index().await, Some(0));

    manager.test_seed_mode_downgrade_with_episode_for_test(
        0,
        TransportKind::Tcp,
        TransportMode::WsH2,
        DEGRADED_LONG,
    );
    manager.test_apply_probe_outcome_for_test(1, probe_ok());
    manager.test_apply_probe_outcome_for_test(1, probe_ok());

    let _ = manager
        .strict_transport_candidates(TransportKind::Tcp, None, None, true)
        .await;
    assert_eq!(manager.global_active_uplink_index().await, Some(1));
}

/// `link_confirmed_down` is the user-facing status signal, and unlike
/// `has_any_healthy` (which routing gates on, and which reads an unproven
/// uplink as "not a target") it only reports a *proven* outage. That is what
/// keeps a starting tunnel from flashing "no link" before any probe cycle or
/// traffic has established health.
#[tokio::test]
async fn link_confirmed_down_only_reports_a_proven_outage() {
    let manager = manager();

    // Nothing probed yet: health is `None` everywhere, so nothing is proven down.
    assert!(!manager.link_confirmed_down(TransportKind::Tcp).await);

    // One uplink down, the other still unproven — not an outage.
    manager.test_set_tcp_health(0, false, 0).await;
    assert!(!manager.link_confirmed_down(TransportKind::Tcp).await);

    // Every uplink confirmed down: now it is.
    manager.test_set_tcp_health(1, false, 0).await;
    assert!(manager.link_confirmed_down(TransportKind::Tcp).await);

    // Recovery clears it again.
    manager.test_set_tcp_health(1, true, 30).await;
    assert!(!manager.link_confirmed_down(TransportKind::Tcp).await);
}

/// The carrier family belongs to the *wire*, not to the parent uplink. A chain
/// routinely mixes them — the generated Android config pairs a VLESS primary
/// with `ss://` fallbacks — so reading it off the parent would misname every
/// leg the tunnel falls back to.
#[tokio::test]
async fn wire_transport_names_the_family_of_each_wire() {
    let mut uplink = dead_uplink("mixed", 1.0);
    let mut vless_leg = ss_fallback("vless-leg");
    vless_leg.transport = UplinkTransport::Vless;
    vless_leg.vless_ws_url = Some(Url::parse("wss://dead.example.com/vless-leg/ws").unwrap());
    vless_leg.vless_id = Some([0x22; 16]);
    uplink.fallbacks = vec![vless_leg];

    let manager =
        UplinkManager::new_for_test("main", vec![uplink], probe_enabled(), lb_global()).unwrap();

    // Wire 0 is the primary and carries the uplink's own family.
    assert_eq!(manager.wire_transport(0, 0).as_deref(), Some("ss"));
    // Wire 1 is the fallback, which declares a different one.
    assert_eq!(manager.wire_transport(0, 1).as_deref(), Some("vless"));
    // A wire past the chain falls back to the parent rather than vanishing.
    assert_eq!(manager.wire_transport(0, 9).as_deref(), Some("ss"));
    // An unknown uplink has no family at all.
    assert_eq!(manager.wire_transport(7, 0), None);
}

/// The latency a user is shown must describe the wire that is **actually
/// carrying traffic**, exactly like the carrier readout printed next to it.
///
/// `active_latency` used to read the primary wire's slot unconditionally, so an
/// uplink that had descended onto a fallback paired one wire's carrier label
/// with another wire's cost.
#[tokio::test]
async fn active_latency_follows_the_wire_that_carries_traffic() {
    let manager = manager();
    manager.set_active_uplink_by_name("up-a", None, false).await.unwrap();
    // Primary's path measures 10 ms; the wire traffic actually rides, 200 ms.
    manager.inner.with_status_mut(0, |s| {
        s.tcp.healthy = Some(true);
        s.tcp.path_rtt =
            crate::rtt::RttEwma::measured(Duration::from_millis(10), tokio::time::Instant::now());
        s.tcp.active_wire = 1;
        s.tcp.fallback_path_rtt = vec![crate::rtt::RttEwma::measured(
            Duration::from_millis(200),
            tokio::time::Instant::now(),
        )];
    });
    assert_eq!(
        manager.active_latency(TransportKind::Tcp).await,
        Some(Duration::from_millis(200)),
        "traffic rides the fallback wire, so its path RTT is what the status must report",
    );

    // Back on primary, the fallback's number must not leak into the status.
    manager.inner.with_status_mut(0, |s| s.tcp.active_wire = 0);
    assert_eq!(
        manager.active_latency(TransportKind::Tcp).await,
        Some(Duration::from_millis(10)),
        "on the primary wire the status must report primary's path RTT",
    );
}

/// A measurement nobody has refreshed stops being one.
///
/// The status read `RttEwma::value()`, which is deliberately age-blind — the
/// snapshot publishes what was observed, and decay applies to *ranking*. That
/// is the wrong contract for a user-facing verdict: past the expiry the status
/// must say "no evidence" rather than repeat a number from another era.
#[tokio::test(start_paused = true)]
async fn active_latency_drops_a_measurement_nothing_has_refreshed() {
    let manager = manager();
    manager.set_active_uplink_by_name("up-a", None, false).await.unwrap();
    manager.inner.with_status_mut(0, |s| {
        s.tcp.healthy = Some(true);
        s.tcp.path_rtt =
            crate::rtt::RttEwma::measured(Duration::from_millis(180), tokio::time::Instant::now());
    });
    assert_eq!(
        manager.active_latency(TransportKind::Tcp).await,
        Some(Duration::from_millis(180)),
        "a fresh sample is still evidence",
    );

    // `rtt_ewma_halflife` is 300 s here and a slot expires at four half-lives.
    tokio::time::advance(Duration::from_secs(300 * 4 + 1)).await;
    assert_eq!(
        manager.active_latency(TransportKind::Tcp).await,
        None,
        "past four half-lives the slot no longer constitutes a measurement",
    );
}

/// What a *dial* cost must never reach the status, however plausible a
/// latency it looks like.
///
/// A dial's elapsed time contains DNS, the handshakes, and — when a carrier
/// descends `h3 -> h2` — the whole budget the failed attempt burned: 7 s of H3
/// stream budget plus a fast H2 handshake is where the phone's "7.1 s" over an
/// `xhttp/h2` carrier came from. Ranking is entitled to that number (a wire
/// expensive to get onto *is* expensive); a person reading a status line is
/// not, and the Android client sizes its dial budget from this very field, so
/// a burnt timeout here widens the next timeout.
#[tokio::test]
async fn active_latency_ignores_what_a_dial_cost() {
    let manager = manager();
    manager.set_active_uplink_by_name("up-a", None, false).await.unwrap();
    // Exactly the shape of the field report: a 7.1 s dial EWMA and a 7.1 s
    // probe sample, on a path that measures 40 ms.
    manager.test_set_tcp_health(0, true, 7_100).await;
    manager.inner.with_status_mut(0, |s| {
        s.last_checked = Some(tokio::time::Instant::now());
        s.tcp.path_rtt =
            crate::rtt::RttEwma::measured(Duration::from_millis(40), tokio::time::Instant::now());
    });
    assert_eq!(
        manager.active_latency(TransportKind::Tcp).await,
        Some(Duration::from_millis(40)),
        "the path measures 40 ms; the 7.1 s belongs to the dial, not to the link",
    );

    // With no path reading at all the honest answer is silence — falling back
    // to the dial cost is what put the burnt timeout on screen in the first
    // place.
    manager
        .inner
        .with_status_mut(0, |s| s.tcp.path_rtt = crate::rtt::RttEwma::default());
    assert_eq!(
        manager.active_latency(TransportKind::Tcp).await,
        None,
        "an unmeasured path reports nothing rather than borrowing the dial's number",
    );
}

#[tokio::test]
async fn failover_order_prefers_same_host_isp_backup_before_cluster_neighbor_of_equal_weight() {
    let mut exit_a_msk = healthy_uplink("exit-a-msk", 1.0);
    exit_a_msk.tcp_ws_url = Some(Url::parse("wss://exit-a.fleet.example/tcp").unwrap());
    exit_a_msk.udp_ws_url = Some(Url::parse("wss://exit-a.fleet.example/udp").unwrap());

    let mut exit_b_msk = healthy_uplink("exit-b-msk", 1.0);
    exit_b_msk.tcp_ws_url = Some(Url::parse("wss://exit-b.fleet.example/tcp").unwrap());
    exit_b_msk.udp_ws_url = Some(Url::parse("wss://exit-b.fleet.example/udp").unwrap());

    let mut exit_a_bee = healthy_uplink("exit-a-bee", 1.0);
    exit_a_bee.tcp_ws_url = Some(Url::parse("wss://exit-a.fleet.example/tcp").unwrap());
    exit_a_bee.udp_ws_url = Some(Url::parse("wss://exit-a.fleet.example/udp").unwrap());

    let manager = UplinkManager::new_for_test(
        "main",
        vec![exit_a_msk, exit_b_msk, exit_a_bee],
        probe_enabled(),
        lb_global(),
    )
    .unwrap();

    manager
        .set_active_uplink_by_name("exit-a-msk", None, false)
        .await
        .unwrap();
    // Make exit-b-msk faster (10 ms) than exit-a-bee (80 ms); same-host must still win!
    manager.test_set_tcp_health(1, true, 10).await;
    manager.test_set_tcp_health(2, true, 80).await;
    manager.test_set_tcp_health(0, false, 20).await;

    let target = TargetAddr::Domain("target.example".to_string(), 443);
    let selected = manager.tcp_candidates(&target).await;
    assert_eq!(selected[0].uplink.name, "exit-a-bee");
}

#[tokio::test]
async fn home_affinity_activates_on_failover_and_clears_on_operator_and_reselect_switches() {
    let mut exit_a = healthy_uplink("exit-a", 1.0);
    exit_a.tcp_ws_url = Some(Url::parse("wss://exit-a.fleet.example/tcp").unwrap());
    exit_a.udp_ws_url = Some(Url::parse("wss://exit-a.fleet.example/udp").unwrap());

    let mut exit_b = healthy_uplink("exit-b", 1.0);
    exit_b.tcp_ws_url = Some(Url::parse("wss://exit-b.fleet.example/tcp").unwrap());
    exit_b.udp_ws_url = Some(Url::parse("wss://exit-b.fleet.example/udp").unwrap());

    let mut lb = lb_global();
    lb.shared_resume = true;

    let manager =
        UplinkManager::new_for_test("cluster", vec![exit_a, exit_b], probe_enabled(), lb).unwrap();

    manager
        .set_active_uplink_by_name("exit-a", None, false)
        .await
        .unwrap();
    let home_sid = outline_transport::SessionId::from_bytes([0x11; 16]);
    manager.record_issued_session_id(Some(home_sid));
    assert_eq!(manager.current_home_affinity(), None);

    // Automatic failover from exit-a to exit-b activates home affinity.
    manager.test_set_tcp_health(0, false, 20).await;
    manager.test_set_tcp_health(1, true, 30).await;
    let target = TargetAddr::Domain("target.example".to_string(), 443);
    let selected = manager.tcp_candidates(&target).await;
    assert_eq!(selected[0].uplink.name, "exit-b");
    assert_eq!(manager.current_home_affinity(), Some(home_sid));

    // Manual operator switch clears home affinity even if switching to the same uplink.
    manager.set_active_uplink_by_name("exit-b", None, true).await.unwrap();
    assert_eq!(manager.current_home_affinity(), None);

    // Re-arm and verify scheduled/operator reselect also clears home affinity.
    let sid2 = outline_transport::SessionId::from_bytes([0x22; 16]);
    manager.record_issued_session_id(Some(sid2));
    manager.test_set_tcp_health(0, true, 10).await;
    manager.test_set_tcp_health(1, false, 20).await;
    let selected = manager.tcp_candidates(&target).await;
    assert_eq!(selected[0].uplink.name, "exit-a");
    assert_eq!(manager.current_home_affinity(), Some(sid2));

    manager.test_set_tcp_health(1, true, 15).await;
    let _ = manager.reselect_active_uplink("scheduled", true).await;
    assert_eq!(manager.current_home_affinity(), None);
}

#[tokio::test]
async fn single_exit_ordered_candidates_distributes_across_hosts_despite_rtt_and_holds_sticky_without_hysteresis()
 {
    let mut exit_a = healthy_uplink("exit-a", 1.0);
    exit_a.tcp_ws_url = Some(Url::parse("wss://exit-a.fleet.example/tcp").unwrap());
    exit_a.udp_ws_url = Some(Url::parse("wss://exit-a.fleet.example/udp").unwrap());

    let mut exit_b = healthy_uplink("exit-b", 1.0);
    exit_b.tcp_ws_url = Some(Url::parse("wss://exit-b.fleet.example/tcp").unwrap());
    exit_b.udp_ws_url = Some(Url::parse("wss://exit-b.fleet.example/udp").unwrap());

    let mut lb = lb_global();
    lb.mode = LoadBalancingMode::ActiveActive;
    lb.routing_scope = RoutingScope::PerFlow;
    lb.shared_resume = true;
    lb.single_exit = true;
    lb.sticky_ttl = Duration::from_secs(300);
    lb.hysteresis = Duration::from_millis(5);

    let manager =
        UplinkManager::new_for_test("cluster", vec![exit_a, exit_b], probe_enabled(), lb).unwrap();
    // Large RTT disparity (10 ms vs 200 ms) must not starve equal-weight ingress uplinks.
    manager.test_set_tcp_health(0, true, 10).await;
    manager.test_set_tcp_health(1, true, 200).await;

    let mut seen_a = 0usize;
    let mut seen_b = 0usize;
    for i in 0..32 {
        let target = TargetAddr::Domain(format!("host-{i}.example"), 443);
        let selected = manager.tcp_candidates(&target).await;
        match selected[0].uplink.name.as_str() {
            "exit-a" => seen_a += 1,
            "exit-b" => seen_b += 1,
            other => panic!("unexpected uplink {other}"),
        }
    }
    assert!(
        seen_a > 0 && seen_b > 0,
        "expected both uplinks to be picked: a={seen_a}, b={seen_b}"
    );

    // Confirm sticky route on slower uplink (index 1, 200 ms vs 10 ms) and check
    // repeated queries stay pinned without hysteresis switching.
    let sticky_target = TargetAddr::Domain("sticky.example".to_string(), 443);
    manager
        .confirm_selected_uplink_for(TransportKind::Tcp, Some(&sticky_target), None, 1)
        .await;
    for _ in 0..8 {
        let selected = manager.tcp_candidates(&sticky_target).await;
        assert_eq!(selected[0].uplink.name, "exit-b");
    }
}

#[tokio::test]
async fn single_exit_cold_start_seeding_guard_and_stale_epoch_rejection() {
    let mut exit_a1 = healthy_uplink("exit-a-1", 2.0);
    exit_a1.tcp_ws_url = Some(Url::parse("wss://exit-a.fleet.example/1/tcp").unwrap());
    exit_a1.udp_ws_url = Some(Url::parse("wss://exit-a.fleet.example/1/udp").unwrap());

    let mut exit_a2 = healthy_uplink("exit-a-2", 1.0);
    exit_a2.tcp_ws_url = Some(Url::parse("wss://exit-a.fleet.example/2/tcp").unwrap());
    exit_a2.udp_ws_url = Some(Url::parse("wss://exit-a.fleet.example/2/udp").unwrap());

    let mut exit_b = healthy_uplink("exit-b", 1.0);
    exit_b.tcp_ws_url = Some(Url::parse("wss://exit-b.fleet.example/tcp").unwrap());
    exit_b.udp_ws_url = Some(Url::parse("wss://exit-b.fleet.example/udp").unwrap());

    let mut lb = lb_global();
    lb.mode = LoadBalancingMode::ActiveActive;
    lb.routing_scope = RoutingScope::PerFlow;
    lb.shared_resume = true;
    lb.single_exit = true;

    let manager =
        UplinkManager::new_for_test("cluster", vec![exit_a1, exit_a2, exit_b], probe_enabled(), lb)
            .unwrap();
    manager.test_set_tcp_health(0, true, 20).await;
    manager.test_set_tcp_health(1, true, 20).await;
    manager.test_set_tcp_health(2, true, 10).await;
    assert_eq!(manager.active_uplinks_snapshot().global, Some(0));

    let (affinity, epoch0) = manager.current_home_affinity_with_epoch();
    assert_eq!(affinity, None);

    // Foreign host exit-b (index 2) racing ahead at cold start must NOT seed pinned_home_id
    // while exit-a is still healthy.
    let sid_b = outline_transport::SessionId::from_bytes([0xBB; 16]);
    manager.record_issued_session_id_for_uplink(2, None, epoch0, Some(sid_b));
    assert_eq!(manager.current_home_affinity(), None);

    // A peer uplink sharing exit-a host (exit-a-2, index 1) IS allowed to seed.
    let sid_a = outline_transport::SessionId::from_bytes([0xAA; 16]);
    manager.record_issued_session_id_for_uplink(1, None, epoch0, Some(sid_a));
    assert_eq!(manager.current_home_affinity(), Some(sid_a));

    // Clearing home affinity increments epoch and drops subsequent updates carrying old epoch.
    manager.clear_home_affinity();
    assert_eq!(manager.current_home_affinity(), None);
    let (_, epoch1) = manager.current_home_affinity_with_epoch();
    assert!(epoch1 > epoch0);

    manager.record_issued_session_id_for_uplink(0, None, epoch0, Some(sid_b));
    assert_eq!(manager.current_home_affinity(), None);

    let sid_a2 = outline_transport::SessionId::from_bytes([0xCC; 16]);
    manager.record_issued_session_id_for_uplink(0, None, epoch1, Some(sid_a2));
    assert_eq!(manager.current_home_affinity(), Some(sid_a2));
}

#[tokio::test]
async fn single_exit_failover_has_no_auto_failback_when_old_exit_recovers() {
    let mut exit_a = healthy_uplink("exit-a", 2.0);
    exit_a.tcp_ws_url = Some(Url::parse("wss://exit-a.fleet.example/tcp").unwrap());
    exit_a.udp_ws_url = Some(Url::parse("wss://exit-a.fleet.example/udp").unwrap());

    let mut exit_b = healthy_uplink("exit-b", 1.0);
    exit_b.tcp_ws_url = Some(Url::parse("wss://exit-b.fleet.example/tcp").unwrap());
    exit_b.udp_ws_url = Some(Url::parse("wss://exit-b.fleet.example/udp").unwrap());

    let mut lb = lb_global();
    lb.mode = LoadBalancingMode::ActiveActive;
    lb.routing_scope = RoutingScope::PerFlow;
    lb.shared_resume = true;
    lb.single_exit = true;
    lb.auto_failback = true;

    let manager =
        UplinkManager::new_for_test("cluster", vec![exit_a, exit_b], probe_enabled(), lb).unwrap();
    manager.test_set_tcp_health(0, true, 15).await;
    manager.test_set_tcp_health(1, true, 15).await;
    assert_eq!(manager.active_uplinks_snapshot().global, Some(0));

    // Old exit fails -> exit role fails over to exit-b (index 1).
    manager.test_set_tcp_health(0, false, 15).await;
    manager.reselect_single_exit_after_probe().await;
    assert_eq!(manager.active_uplinks_snapshot().global, Some(1));

    // Old exit recovers -> single_exit must stay on exit-b (no auto_failback).
    manager.test_set_tcp_health(0, true, 5).await;
    manager.reselect_single_exit_after_probe().await;
    assert_eq!(manager.active_uplinks_snapshot().global, Some(1));
}

#[tokio::test]
async fn single_exit_manual_switch_changes_exit_host_and_clears_pinned_id() {
    let mut exit_a = healthy_uplink("exit-a", 2.0);
    exit_a.tcp_ws_url = Some(Url::parse("wss://exit-a.fleet.example/tcp").unwrap());
    exit_a.udp_ws_url = Some(Url::parse("wss://exit-a.fleet.example/udp").unwrap());

    let mut exit_b = healthy_uplink("exit-b", 1.0);
    exit_b.tcp_ws_url = Some(Url::parse("wss://exit-b.fleet.example/tcp").unwrap());
    exit_b.udp_ws_url = Some(Url::parse("wss://exit-b.fleet.example/udp").unwrap());

    let mut lb = lb_global();
    lb.mode = LoadBalancingMode::ActiveActive;
    lb.routing_scope = RoutingScope::PerFlow;
    lb.shared_resume = true;
    lb.single_exit = true;

    let manager =
        UplinkManager::new_for_test("cluster", vec![exit_a, exit_b], probe_enabled(), lb).unwrap();
    manager.test_set_tcp_health(0, true, 15).await;
    manager.test_set_tcp_health(1, true, 15).await;

    let (_, epoch0) = manager.current_home_affinity_with_epoch();
    let sid_a = outline_transport::SessionId::from_bytes([0x11; 16]);
    manager.record_issued_session_id_for_uplink(0, None, epoch0, Some(sid_a));
    assert_eq!(manager.current_home_affinity(), Some(sid_a));

    let (idx, changed) = manager.set_active_uplink_by_name("exit-b", None, true).await.unwrap();
    assert_eq!(idx, 1);
    assert!(changed);
    assert_eq!(manager.active_uplinks_snapshot().global, Some(1));
    assert_eq!(manager.current_home_affinity(), None);

    let (_, epoch1) = manager.current_home_affinity_with_epoch();
    assert!(epoch1 > epoch0);
    let sid_b = outline_transport::SessionId::from_bytes([0x22; 16]);
    manager.record_issued_session_id_for_uplink(1, None, epoch1, Some(sid_b));
    assert_eq!(manager.current_home_affinity(), Some(sid_b));
}

#[tokio::test]
async fn active_active_weighted_shuffle_penalizes_downgraded_uplink() {
    let mut lb = lb_global();
    lb.mode = LoadBalancingMode::ActiveActive;
    lb.routing_scope = RoutingScope::PerFlow;
    lb.shared_resume = true;
    lb.single_exit = true;
    lb.sticky_ttl = Duration::ZERO;

    let manager = UplinkManager::new_for_test(
        "cluster",
        vec![healthy_uplink("clean-bee", 1.0), healthy_uplink("degraded-msk", 1.0)],
        probe_enabled(),
        lb,
    )
    .unwrap();
    manager.test_set_udp_health(0, true, 30).await;
    manager.test_set_udp_health(1, true, 30).await;
    manager.test_seed_mode_downgrade_for_test(1, TransportKind::Udp, TransportMode::WsH2);

    let mut clean_picks = 0usize;
    for i in 0..200 {
        let target = TargetAddr::Domain(format!("yt-{i}.example"), 443);
        let selected = manager.udp_candidates(Some(&target)).await;
        if selected[0].uplink.name == "clean-bee" {
            clean_picks += 1;
        }
    }
    assert!(
        clean_picks >= 170,
        "downgraded uplink should lose bulk of active_active traffic, got clean_picks={clean_picks}/200"
    );
}

#[tokio::test]
async fn active_active_weighted_shuffle_penalizes_high_carrier_loss() {
    let mut lb = lb_global();
    lb.mode = LoadBalancingMode::ActiveActive;
    lb.routing_scope = RoutingScope::PerFlow;
    lb.shared_resume = true;
    lb.single_exit = true;
    lb.sticky_ttl = Duration::ZERO;

    let manager = UplinkManager::new_for_test(
        "cluster",
        vec![healthy_uplink("clean-bee", 1.0), healthy_uplink("lossy-msk", 1.0)],
        probe_enabled(),
        lb,
    )
    .unwrap();
    manager.test_set_udp_health(0, true, 30).await;
    manager.test_set_udp_health(1, true, 30).await;
    let now = tokio::time::Instant::now();
    manager.inner.with_status_mut(1, |s| {
        s.udp.record_wire_loss_window(0, 1000, 20, 50, 1.0);
        s.udp.loss_last_qualifying_at = Some((0, now));
    });

    let mut clean_picks = 0usize;
    for i in 0..200 {
        let target = TargetAddr::Domain(format!("yt-loss-{i}.example"), 443);
        let selected = manager.udp_candidates(Some(&target)).await;
        if selected[0].uplink.name == "clean-bee" {
            clean_picks += 1;
        }
    }
    assert!(
        clean_picks >= 165,
        "2% carrier loss uplink should be heavily down-weighted, got clean_picks={clean_picks}/200"
    );
}

#[tokio::test]
async fn active_active_weighted_shuffle_penalizes_severe_rtt_inflation() {
    let mut lb = lb_global();
    lb.mode = LoadBalancingMode::ActiveActive;
    lb.routing_scope = RoutingScope::PerFlow;
    lb.shared_resume = true;
    lb.single_exit = true;
    lb.sticky_ttl = Duration::ZERO;

    let manager = UplinkManager::new_for_test(
        "cluster",
        vec![healthy_uplink("fast-bee", 1.0), healthy_uplink("shaped-msk", 1.0)],
        probe_enabled(),
        lb,
    )
    .unwrap();
    manager.test_set_udp_health(0, true, 30).await;
    manager.test_set_udp_health(1, true, 800).await;

    let mut fast_picks = 0usize;
    for i in 0..200 {
        let target = TargetAddr::Domain(format!("yt-rtt-{i}.example"), 443);
        let selected = manager.udp_candidates(Some(&target)).await;
        if selected[0].uplink.name == "fast-bee" {
            fast_picks += 1;
        }
    }
    assert!(
        fast_picks >= 165,
        "800ms shaped uplink vs 30ms clean uplink should be heavily down-weighted, got fast_picks={fast_picks}/200"
    );
}

#[tokio::test]
async fn set_uplink_enabled_false_clears_warm_probe_slots() {
    let manager = UplinkManager::new_for_test(
        "default",
        vec![healthy_uplink("up-a", 1.0), healthy_uplink("up-b", 1.0)],
        probe_enabled(),
        lb_global(),
    )
    .unwrap();
    let (writer, reader, _server) = crate::probe::tests::spawn_vless_loopback(b"");
    crate::manager::probe::warm_tcp::put_back(
        manager.inner.warm_tcp_probe_slot(0),
        crate::manager::probe::warm_tcp::WarmTcpProbe::Owf {
            writer,
            reader,
            mode: TransportMode::XhttpH2,
            target: ("example.com".to_string(), 80),
        },
    );
    assert!(manager.inner.warm_tcp_probe_slot(0).lock().is_some());

    manager.set_uplink_enabled_by_name("up-a", false).await.unwrap();
    assert!(
        manager.inner.warm_tcp_probe_slot(0).lock().is_none(),
        "disabling uplink must clear warm_tcp probe slot"
    );
    assert!(
        manager.inner.warm_udp_probe_slot(0).lock().is_none(),
        "disabling uplink must clear warm_udp probe slot"
    );
}

#[tokio::test]
async fn tick_warm_probe_keepalive_matches_warm_target_host() {
    let mut probe = probe_enabled();
    probe.dns = None;
    probe.http = Some(
        crate::config::HttpProbeConfig::new(vec![
            Url::parse("http://host-a.example:80/a").unwrap(),
            Url::parse("http://host-b.example:80/b").unwrap(),
        ])
        .unwrap(),
    );

    let manager = UplinkManager::new_for_test(
        "default",
        vec![healthy_uplink("up-a", 1.0)],
        probe.clone(),
        lb_global(),
    )
    .unwrap();

    let (writer, reader, srv) = crate::probe::tests::spawn_vless_loopback(
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n\
          HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
    );

    crate::manager::probe::warm_tcp::put_back(
        manager.inner.warm_tcp_probe_slot(0),
        crate::manager::probe::warm_tcp::WarmTcpProbe::Owf {
            writer,
            reader,
            mode: TransportMode::XhttpH2,
            target: ("host-a.example".to_string(), 80),
        },
    );

    manager.tick_warm_probe_keepalive(&probe).await;
    manager.tick_warm_probe_keepalive(&probe).await;
    crate::manager::probe::warm_tcp::clear(manager.inner.warm_tcp_probe_slot(0));
    drop(manager);

    let capture = srv.await.unwrap().unwrap();
    let app = String::from_utf8(capture.app_stream).unwrap();
    let count_a = app.matches("Host: host-a.example").count();
    let count_b = app.matches("Host: host-b.example").count();
    assert_eq!(
        count_b, 0,
        "keepalive must never send Host: host-b.example to warm pipe for host-a.example: {app:?}"
    );
    assert_eq!(count_a, 2, "expected 2 Host: host-a.example keepalive requests, got {app:?}");
}

#[tokio::test]
async fn single_exit_cold_start_and_restored_state_prefer_allow_exit_uplink() {
    let mut lb = lb_global();
    lb.mode = LoadBalancingMode::ActiveActive;
    lb.routing_scope = RoutingScope::PerFlow;
    lb.shared_resume = true;
    lb.single_exit = true;

    let mut garage = healthy_uplink("garage", 10.0);
    garage.tcp_ws_url = Some(Url::parse("wss://garage.example.com/tcp").unwrap());
    garage.allow_exit = false;

    let mut nuxt = healthy_uplink("nuxt", 1.0);
    nuxt.tcp_ws_url = Some(Url::parse("wss://nuxt.example.com/tcp").unwrap());

    // Cold start must pick `nuxt` even though `garage` has higher weight.
    let manager = UplinkManager::new_for_test(
        "cluster",
        vec![garage.clone(), nuxt.clone()],
        probe_enabled(),
        lb.clone(),
    )
    .unwrap();
    assert_eq!(
        manager.global_active_uplink_index().await,
        Some(1),
        "cold start must prefer allow_exit = true uplink over higher-weight allow_exit = false"
    );

    // Restored state pointing to a now-disallowed exit must be overridden by an allowed exit.
    let restored = UplinkManager::new_with_state(
        "cluster",
        vec![garage, nuxt],
        probe_enabled(),
        lb,
        std::sync::Arc::new(outline_transport::DnsCache::new(Duration::from_secs(60))),
        None,
        Some("garage".to_string()),
        None,
        None,
        Vec::new(),
    )
    .unwrap();
    assert_eq!(
        restored.global_active_uplink_index().await,
        Some(1),
        "restored global pointing to allow_exit = false must yield to allow_exit = true"
    );
}

#[tokio::test]
async fn single_exit_soft_fallback_to_non_exit_and_automatic_failback_on_recovery() {
    let mut lb = lb_global();
    lb.mode = LoadBalancingMode::ActiveActive;
    lb.routing_scope = RoutingScope::PerFlow;
    lb.shared_resume = true;
    lb.single_exit = true;

    let mut nuxt = healthy_uplink("nuxt", 2.0);
    nuxt.tcp_ws_url = Some(Url::parse("wss://nuxt.example.com/tcp").unwrap());

    let mut nuxt2 = healthy_uplink("nuxt2", 1.0);
    nuxt2.tcp_ws_url = Some(Url::parse("wss://nuxt2.example.com/tcp").unwrap());

    let mut garage = healthy_uplink("garage", 5.0);
    garage.tcp_ws_url = Some(Url::parse("wss://garage.example.com/tcp").unwrap());
    garage.allow_exit = false;

    let manager =
        UplinkManager::new_for_test("cluster", vec![nuxt, nuxt2, garage], probe_enabled(), lb)
            .unwrap();
    manager.test_set_tcp_health(0, true, 30).await;
    manager.test_set_tcp_health(1, true, 40).await;
    manager.test_set_tcp_health(2, true, 10).await;
    assert_eq!(manager.global_active_uplink_index().await, Some(0));

    // When nuxt fails, failover must pick nuxt2 (allow_exit = true), NOT garage (faster/heavier).
    manager.test_set_tcp_health(0, false, 30).await;
    manager.reselect_single_exit_after_probe().await;
    assert_eq!(
        manager.global_active_uplink_index().await,
        Some(1),
        "must fail over to nuxt2 rather than allow_exit = false garage"
    );

    // When both nuxt and nuxt2 fail, soft fallback switches to garage.
    manager.test_set_tcp_health(1, false, 40).await;
    manager.reselect_single_exit_after_probe().await;
    assert_eq!(
        manager.global_active_uplink_index().await,
        Some(2),
        "soft fallback must use garage when all allow_exit = true uplinks are unhealthy"
    );

    // Seed pinned_home_id from garage while in emergency fallback.
    let epoch_before = manager.current_home_affinity_epoch();
    let garage_sid = outline_transport::SessionId::from_bytes([0xaa; 16]);
    manager.record_issued_session_id_for_uplink(2, None, epoch_before, Some(garage_sid));
    assert_eq!(manager.current_home_affinity(), Some(garage_sid));

    // When nuxt2 recovers, automatic failback must return from garage to nuxt2
    // and clear pinned_home_id so new sessions do not keep relaying back to garage.
    manager.test_set_tcp_health(1, true, 40).await;
    manager.reselect_single_exit_after_probe().await;
    assert_eq!(
        manager.global_active_uplink_index().await,
        Some(1),
        "must automatically fail back from non-exit garage to recovered allow_exit nuxt2"
    );
    assert_eq!(
        manager.current_home_affinity(),
        None,
        "failback from non-exit must clear pinned_home_id so traffic leaves garage"
    );
    assert!(
        manager.current_home_affinity_epoch() > epoch_before,
        "failback must advance home_affinity epoch"
    );

    // When nuxt also recovers, no auto_failback between two allow_exit = true uplinks.
    manager.test_set_tcp_health(0, true, 30).await;
    manager.reselect_single_exit_after_probe().await;
    assert_eq!(
        manager.global_active_uplink_index().await,
        Some(1),
        "must stay on healthy allow_exit nuxt2 when nuxt recovers (no auto_failback)"
    );
}

#[tokio::test]
async fn single_exit_non_exit_cannot_seed_affinity_while_preferred_exit_is_alive() {
    let mut lb = lb_global();
    lb.mode = LoadBalancingMode::ActiveActive;
    lb.routing_scope = RoutingScope::PerFlow;
    lb.shared_resume = true;
    lb.single_exit = true;

    let mut nuxt = healthy_uplink("nuxt", 2.0);
    nuxt.tcp_ws_url = Some(Url::parse("wss://nuxt.example.com/tcp").unwrap());

    let mut nuxt2 = healthy_uplink("nuxt2", 1.0);
    nuxt2.tcp_ws_url = Some(Url::parse("wss://nuxt2.example.com/tcp").unwrap());

    let mut garage = healthy_uplink("garage", 1.0);
    garage.tcp_ws_url = Some(Url::parse("wss://garage.example.com/tcp").unwrap());
    garage.allow_exit = false;

    let manager =
        UplinkManager::new_for_test("cluster", vec![nuxt, nuxt2, garage], probe_enabled(), lb)
            .unwrap();
    // Mark current exit (nuxt) unhealthy, but nuxt2 (allow_exit = true) is still alive.
    manager.test_set_tcp_health(0, false, 30).await;
    manager.test_set_tcp_health(1, true, 40).await;
    manager.test_set_tcp_health(2, true, 10).await;

    assert!(
        !manager.uplink_can_seed_exit_affinity(2),
        "allow_exit = false uplink must not seed pinned_home_id while another allow_exit = true uplink is alive"
    );
    assert!(
        manager.uplink_can_seed_exit_affinity(1),
        "healthy allow_exit = true uplink may seed pinned_home_id when active exit host is down"
    );

    // Only when every allow_exit = true uplink is down may garage seed pinned_home_id.
    manager.test_set_tcp_health(1, false, 40).await;
    assert!(
        manager.uplink_can_seed_exit_affinity(2),
        "allow_exit = false uplink may seed pinned_home_id as emergency fallback when all preferred exits are down"
    );
}

fn owf_uplink(name: &str, weight: f64, url: &str) -> UplinkConfig {
    let mut uplink = healthy_uplink(name, weight);
    uplink.transport = UplinkTransport::Owf;
    uplink.tcp_ws_url = None;
    uplink.udp_ws_url = None;
    uplink.owf_url = Some(Url::parse(url).unwrap());
    uplink.owf_mode = TransportMode::XhttpH3;
    uplink.owf_secret = Some(outline_wire::owf::OwfSecret::from_bytes([0x5a; 32]));
    uplink.owf_cookie_name = "sid".to_string();
    uplink
}

fn seed_tcp_mode(manager: &UplinkManager, index: usize, mode: TransportMode) {
    let now = tokio::time::Instant::now();
    manager.inner.with_status_mut(index, |status| {
        status.tcp.descent.seed_window(now + Duration::from_secs(60), mode);
    });
}

fn clear_tcp_mode(manager: &UplinkManager, index: usize) {
    manager
        .inner
        .with_status_mut(index, |status| status.tcp.descent.reset());
}

fn owf_fallback_h1() -> FallbackTransport {
    FallbackTransport {
        transport: UplinkTransport::Owf,
        tcp_ws_url: None,
        tcp_xhttp_url: None,
        tcp_mode: TransportMode::XhttpH1,
        udp_ws_url: None,
        udp_xhttp_url: None,
        udp_mode: TransportMode::XhttpH1,
        owf_secret: Some(outline_wire::owf::OwfSecret::from_bytes([0x33; 32])),
        owf_url: Some(Url::parse("https://fb.example.com/api/v1/sync").unwrap()),
        owf_mode: TransportMode::XhttpH1,
        ..ss_fallback("owf-h1")
    }
}

#[tokio::test]
async fn candidate_order_prefers_h3_over_h1_on_another_uplink() {
    let manager = UplinkManager::new_for_test(
        "main",
        vec![
            owf_uplink("up-h1", 5.0, "https://h1.example.com/api/v1/sync"),
            owf_uplink("up-h3", 1.0, "https://h3.example.com/api/v1/sync"),
        ],
        probe_enabled(),
        lb_per_flow(),
    )
    .unwrap();
    seed_tcp_mode(&manager, 0, TransportMode::XhttpH1);

    let target_a = TargetAddr::Domain("a.example".into(), 443);
    let order = manager.tcp_candidates_for(&target_a, None).await;
    assert_eq!(
        order[0].index, 1,
        "healthy H3 uplink must rank above an H1 sibling even with lower weight"
    );

    // Both H1 again: the class is equal, so weight ordering is preserved.
    seed_tcp_mode(&manager, 1, TransportMode::XhttpH1);
    let target_b = TargetAddr::Domain("b.example".into(), 443);
    let order = manager.tcp_candidates_for(&target_b, None).await;
    assert_eq!(order[0].index, 0, "when both are H1, the existing weight order stands");
}

#[tokio::test]
async fn candidate_order_deprioritizes_backoff_h1_until_ttl() {
    let manager = UplinkManager::new_for_test(
        "main",
        vec![
            owf_uplink("up-h1-a", 5.0, "https://a.example.com/api/v1/sync"),
            owf_uplink("up-h1-b", 1.0, "https://b.example.com/api/v1/sync"),
        ],
        probe_enabled(),
        lb_per_flow(),
    )
    .unwrap();
    seed_tcp_mode(&manager, 0, TransportMode::XhttpH1);
    seed_tcp_mode(&manager, 1, TransportMode::XhttpH1);
    let now = tokio::time::Instant::now();
    manager.inner.with_status_mut(0, |status| {
        status.tcp.h1_cap_until = Some(now + Duration::from_secs(5));
    });

    let order = manager
        .tcp_candidates_for(&TargetAddr::Domain("c.example".into(), 443), None)
        .await;
    assert_eq!(order[0].index, 1, "backoff H1 must rank below a clean H1 sibling");

    manager.inner.with_status_mut(0, |status| {
        status.tcp.h1_cap_until = Some(now - Duration::from_secs(1));
    });
    let order = manager
        .tcp_candidates_for(&TargetAddr::Domain("d.example".into(), 443), None)
        .await;
    assert_eq!(order[0].index, 0, "expired backoff must restore the weight order");
}

#[tokio::test]
async fn sticky_route_does_not_promote_worse_h1_class() {
    // No score-driven sticky migration: this test pins only the class guard.
    let mut lb = lb_per_flow();
    lb.hysteresis = Duration::from_secs(3600);
    let manager = UplinkManager::new_for_test(
        "main",
        vec![
            owf_uplink("up-h1", 1.0, "https://s1.example.com/api/v1/sync"),
            owf_uplink("up-h3", 5.0, "https://s2.example.com/api/v1/sync"),
        ],
        probe_enabled(),
        lb,
    )
    .unwrap();
    manager.test_set_tcp_health(0, true, 1).await;
    manager.test_set_tcp_health(1, true, 100).await;
    let target = TargetAddr::Domain("sticky.example".into(), 443);
    seed_tcp_mode(&manager, 0, TransportMode::XhttpH1);
    manager
        .confirm_selected_uplink_for(TransportKind::Tcp, Some(&target), None, 0)
        .await;

    let order = manager.tcp_candidates_for(&target, None).await;
    assert_eq!(order[0].index, 1, "sticky must not promote an H1 uplink over H3");

    // Sticky entry is preserved: once both are H3, sticky wins over weight.
    clear_tcp_mode(&manager, 0);
    let order = manager.tcp_candidates_for(&target, None).await;
    assert_eq!(order[0].index, 0, "sticky route must survive a skipped promotion");
}

#[tokio::test]
async fn single_exit_order_partitions_by_h1_class_before_weighted_shuffle() {
    let mut lb = lb_per_flow();
    lb.shared_resume = true;
    lb.single_exit = true;
    let mut up_h1 = owf_uplink("up-h1", 100.0, "https://single-a.example.com/api/v1/sync");
    up_h1.allow_exit = true;
    let mut up_h3 = owf_uplink("up-h3", 1.0, "https://single-b.example.com/api/v1/sync");
    up_h3.allow_exit = true;
    let manager =
        UplinkManager::new_for_test("cluster", vec![up_h1, up_h3], probe_enabled(), lb).unwrap();
    manager.test_set_tcp_health(0, true, 10).await;
    manager.test_set_tcp_health(1, true, 20).await;
    seed_tcp_mode(&manager, 0, TransportMode::XhttpH1);

    for i in 0..20 {
        let target = TargetAddr::Domain(format!("single-{i}.example"), 443);
        let order = manager.tcp_candidates_for(&target, None).await;
        let first = &order[0];
        if first.index == 0 {
            // Any single failure of the class partition shows up here.
            panic!("single_exit shuffle placed H1 above H3 on target {i}");
        }
    }
}

#[tokio::test]
async fn strict_active_passive_order_ignores_h1_class() {
    let manager = UplinkManager::new_for_test(
        "strict",
        vec![
            owf_uplink("up-h1", 5.0, "https://strict-a.example.com/api/v1/sync"),
            owf_uplink("up-h3", 1.0, "https://strict-b.example.com/api/v1/sync"),
        ],
        probe_enabled(),
        lb_global(),
    )
    .unwrap();
    seed_tcp_mode(&manager, 0, TransportMode::XhttpH1);
    let order = manager
        .tcp_candidates_for(&TargetAddr::Domain("strict.example".into(), 443), None)
        .await;
    assert_eq!(order[0].index, 0, "strict ordering must follow operator priority, not H1 class");
}

#[tokio::test]
async fn candidate_order_uses_active_wire_when_tun_wire_dial_enabled() {
    let mut lb = lb_per_flow();
    lb.tun_wire_dial = true;
    let mut up_fallback_h1 = owf_uplink("up-fb", 1.0, "https://fb.example.com/api/v1/sync");
    up_fallback_h1.fallbacks = vec![owf_fallback_h1()];
    let manager = UplinkManager::new_for_test(
        "main",
        vec![up_fallback_h1, owf_uplink("up-h3", 5.0, "https://clean.example.com/api/v1/sync")],
        probe_enabled(),
        lb,
    )
    .unwrap();
    // Wire 0 is H2; failing it moves active_wire to the H1 fallback.
    seed_tcp_mode(&manager, 0, TransportMode::XhttpH2);
    for _ in 0..2 {
        manager.record_wire_outcome(0, TransportKind::Tcp, 0, false, 2);
    }
    assert_eq!(manager.active_wire(0, TransportKind::Tcp), 1);
    manager.test_set_tcp_health(0, true, 10).await;
    manager.test_set_tcp_health(1, true, 20).await;
    let order = manager
        .tcp_candidates_for(&TargetAddr::Domain("wire.example".into(), 443), None)
        .await;
    assert_eq!(
        order[0].index, 1,
        "candidate must be ranked by the effective mode of its active wire (H1), not primary (H2)"
    );
}

fn candidate_with_class(
    index: usize,
    h1_mode: bool,
    h1_saturated: bool,
    h1_backing_off: bool,
) -> crate::manager::candidates::CandidateState {
    crate::manager::candidates::CandidateState {
        index,
        uplink: crate::types::Uplink::from(owf_uplink(
            "class",
            1.0,
            "https://class.example.com/api/v1/sync",
        )),
        healthy: true,
        score: None,
        status: crate::manager::status::SelectionView::default(),
        h1_mode,
        h1_saturated,
        h1_backing_off,
    }
}

#[test]
fn candidate_h1_class_ranks_saturation_and_backoff() {
    let h3 = candidate_with_class(0, false, false, false);
    let h1_clean = candidate_with_class(1, true, false, false);
    let h1_backoff = candidate_with_class(2, true, false, true);
    let h1_saturated = candidate_with_class(3, true, true, false);
    let mut states = [h1_saturated.clone(), h1_backoff.clone(), h1_clean.clone(), h3.clone()];
    states.sort_by_key(|left| left.h1_class());
    let order: Vec<usize> = states.iter().map(|state| state.index).collect();
    assert_eq!(order, vec![0, 1, 2, 3]);
}

#[tokio::test]
async fn owf_h1_cap_note_sets_ttl_without_health_penalty() {
    let manager = UplinkManager::new_for_test(
        "main",
        vec![owf_uplink("up", 1.0, "https://cap.example.com/api/v1/sync")],
        probe_enabled(),
        lb_per_flow(),
    )
    .unwrap();
    manager.test_set_tcp_health(0, true, 20).await;
    let before = manager.read_status_for_test(0);
    let now = tokio::time::Instant::now();
    manager.note_owf_h1_cap(0, TransportKind::Tcp, now);
    let after = manager.read_status_for_test(0);
    assert_eq!(after.tcp.h1_cap_until, Some(now + Duration::from_secs(5)));
    assert_eq!(after.tcp.healthy, before.tcp.healthy);
    assert_eq!(after.tcp.cooldown_until, before.tcp.cooldown_until);
    assert_eq!(after.tcp.penalty.value_secs, before.tcp.penalty.value_secs);
    assert_eq!(after.tcp.consecutive_runtime_failures, before.tcp.consecutive_runtime_failures);
    assert_eq!(after.tcp.descent.until(), before.tcp.descent.until());
}

#[tokio::test]
async fn pick_h1_offload_target_prefers_h3_then_h2_and_pins_wire() {
    let mut lb = lb_per_flow();
    lb.shared_resume = true;
    let manager = UplinkManager::new_for_test(
        "main",
        vec![
            owf_uplink("cur-h1", 1.0, "https://cur.example.com/api/v1/sync"),
            owf_uplink("up-h2", 1.0, "https://h2.example.com/api/v1/sync"),
            owf_uplink("up-h3", 1.0, "https://h3.example.com/api/v1/sync"),
        ],
        probe_enabled(),
        lb,
    )
    .unwrap();
    seed_tcp_mode(&manager, 0, TransportMode::XhttpH1);
    seed_tcp_mode(&manager, 1, TransportMode::XhttpH2);
    seed_tcp_mode(&manager, 2, TransportMode::XhttpH3);
    let target = TargetAddr::Domain("pick.example".into(), 443);
    let picked = manager
        .pick_h1_offload_target(TransportKind::Tcp, 0, Some(&target), None)
        .await;
    assert_eq!(picked, Some((2, 0)), "H3 target must win over H2");

    seed_tcp_mode(&manager, 2, TransportMode::XhttpH1);
    let picked = manager
        .pick_h1_offload_target(TransportKind::Tcp, 0, Some(&target), None)
        .await;
    assert_eq!(picked, Some((1, 0)), "H2 used when no H3 target exists");
}

#[tokio::test]
async fn pick_h1_offload_target_skips_strict_confirms_unhealthy_and_requires_shared_resume() {
    let target = TargetAddr::Domain("pick2.example".into(), 443);
    // Strict mode never picks an offload target.
    let strict = UplinkManager::new_for_test(
        "strict",
        vec![
            owf_uplink("cur-h1", 1.0, "https://sc.example.com/api/v1/sync"),
            owf_uplink("other-h3", 1.0, "https://open.example.com/api/v1/sync"),
        ],
        probe_enabled(),
        lb_global(),
    )
    .unwrap();
    seed_tcp_mode(&strict, 0, TransportMode::XhttpH1);
    assert_eq!(
        strict
            .pick_h1_offload_target(TransportKind::Tcp, 0, Some(&target), None)
            .await,
        None
    );

    // Non-strict, but shared_resume off: cross-uplink target is refused.
    let mut no_shared = lb_per_flow();
    no_shared.shared_resume = false;
    let manager = UplinkManager::new_for_test(
        "main",
        vec![
            owf_uplink("cur-h1", 1.0, "https://cur2.example.com/api/v1/sync"),
            owf_uplink("other-h3", 1.0, "https://open2.example.com/api/v1/sync"),
        ],
        probe_enabled(),
        no_shared.clone(),
    )
    .unwrap();
    seed_tcp_mode(&manager, 0, TransportMode::XhttpH1);
    assert_eq!(
        manager
            .pick_h1_offload_target(TransportKind::Tcp, 0, Some(&target), None)
            .await,
        None
    );

    // With shared_resume the healthy target is returned; unhealthy is skipped.
    no_shared.shared_resume = true;
    let shared = UplinkManager::new_for_test(
        "main",
        vec![
            owf_uplink("cur-h1", 1.0, "https://cur3.example.com/api/v1/sync"),
            owf_uplink("other-h3", 1.0, "https://open3.example.com/api/v1/sync"),
        ],
        probe_enabled(),
        no_shared,
    )
    .unwrap();
    seed_tcp_mode(&shared, 0, TransportMode::XhttpH1);
    assert_eq!(
        shared
            .pick_h1_offload_target(TransportKind::Tcp, 0, Some(&target), None)
            .await,
        Some((1, 0))
    );
    shared.test_set_tcp_health(1, false, 10).await;
    assert_eq!(
        shared
            .pick_h1_offload_target(TransportKind::Tcp, 0, Some(&target), None)
            .await,
        None
    );
}

fn owf_fallback_h2() -> FallbackTransport {
    let mut fb = owf_fallback_h1();
    fb.owf_mode = TransportMode::XhttpH2;
    fb.tcp_mode = TransportMode::XhttpH2;
    fb.udp_mode = TransportMode::XhttpH2;
    fb
}

#[tokio::test]
async fn pick_h1_offload_target_uses_active_udp_wire() {
    let mut lb = lb_per_flow();
    lb.shared_resume = true;
    lb.tun_wire_dial = true;
    let mut up = owf_uplink("up", 1.0, "https://primary.example.com/api/v1/sync");
    up.fallbacks = vec![owf_fallback_h2()];
    let manager = UplinkManager::new_for_test("main", vec![up], probe_enabled(), lb).unwrap();
    let now = tokio::time::Instant::now();
    manager.inner.with_status_mut(0, |status| {
        status
            .udp
            .descent
            .seed_window(now + Duration::from_secs(60), TransportMode::XhttpH1);
    });
    let target = TargetAddr::Domain("udp-pick.example".into(), 443);
    assert_eq!(
        manager
            .pick_h1_offload_target(TransportKind::Udp, 0, Some(&target), None)
            .await,
        None,
        "active UDP wire 0 is effectively H1"
    );
    for _ in 0..2 {
        manager.record_wire_outcome(0, TransportKind::Udp, 0, false, 2);
    }
    assert_eq!(manager.active_wire(0, TransportKind::Udp), 1);
    assert_eq!(
        manager
            .pick_h1_offload_target(TransportKind::Udp, 0, Some(&target), None)
            .await,
        Some((0, 1)),
        "fallback wire 1 has H2 and must be picked as the pinned offload wire"
    );
}

#[tokio::test]
async fn candidate_order_deprioritizes_saturated_h1_by_real_slots() {
    use outline_transport::DialNetworkOptions;

    let mark = DialNetworkOptions::default().socket_mark();
    let sat_a = outline_transport::owf::h1_permit_semaphore_for_server_for_test(
        "sat-a.example.com",
        443,
        mark,
    );
    let sat_b = outline_transport::owf::h1_permit_semaphore_for_server_for_test(
        "sat-b.example.com",
        443,
        mark,
    );
    let mut held = Vec::new();
    for _ in 0..6 {
        held.push(sat_a.clone().try_acquire_owned().expect("slot A"));
    }
    held.push(sat_b.clone().try_acquire_owned().expect("slot B"));
    assert_eq!(
        outline_transport::owf::available_slots_for(
            &Url::parse("https://sat-a.example.com/api/v1/sync").unwrap(),
            mark,
        ),
        0
    );
    assert_eq!(
        outline_transport::owf::available_slots_for(
            &Url::parse("https://sat-b.example.com/api/v1/sync").unwrap(),
            mark,
        ),
        5
    );

    let manager = UplinkManager::new_for_test(
        "main",
        vec![
            owf_uplink("up-sat", 5.0, "https://sat-a.example.com/api/v1/sync"),
            owf_uplink("up-free", 1.0, "https://sat-b.example.com/api/v1/sync"),
        ],
        probe_enabled(),
        lb_per_flow(),
    )
    .unwrap();
    seed_tcp_mode(&manager, 0, TransportMode::XhttpH1);
    seed_tcp_mode(&manager, 1, TransportMode::XhttpH1);

    let order = manager
        .tcp_candidates_for(&TargetAddr::Domain("sat.example".into(), 443), None)
        .await;
    assert_eq!(
        order[0].index, 1,
        "the H1 candidate with free slots must rank above the saturated one"
    );
    drop(held);
}

#[tokio::test]
async fn pick_h1_offload_target_does_not_write_sticky_route() {
    let mut lb = lb_per_flow();
    lb.shared_resume = true;
    let manager = UplinkManager::new_for_test(
        "main",
        vec![
            owf_uplink("cur-h1", 1.0, "https://sticky-a.example.com/api/v1/sync"),
            owf_uplink("target-h3", 1.0, "https://sticky-b.example.com/api/v1/sync"),
        ],
        probe_enabled(),
        lb,
    )
    .unwrap();
    seed_tcp_mode(&manager, 0, TransportMode::XhttpH1);
    let target = TargetAddr::Domain("sticky-pick.example".into(), 443);
    assert_eq!(
        manager
            .pick_h1_offload_target(TransportKind::Tcp, 0, Some(&target), None)
            .await,
        Some((1, 0))
    );
    assert!(
        manager.inner.sticky_routes.read().await.is_empty(),
        "target picking must not create sticky routes"
    );
}
