use std::time::Duration;

use socks5_proto::TargetAddr;
use url::Url;

use crate::config::{
    CipherKind, LoadBalancingConfig, LoadBalancingMode, ProbeConfig, RoutingScope, TransportMode,
    UplinkConfig, UplinkTransport, VlessUdpMuxLimits, WsProbeConfig,
};
use crate::routing_key::RoutingKey;
use crate::types::{TransportKind, UplinkManager};

use super::STICKY_ROUTES_SNAPSHOT_LIMIT;

fn uplink() -> UplinkConfig {
    UplinkConfig {
        name: "primary".to_string(),
        transport: UplinkTransport::Ss,
        tcp_ws_url: Some(Url::parse("wss://main.example.com/tcp").unwrap()),
        tcp_xhttp_url: None,
        tcp_mode: TransportMode::WsH1,
        udp_ws_url: Some(Url::parse("wss://main.example.com/udp").unwrap()),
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

fn ss_fallback() -> crate::config::FallbackTransport {
    crate::config::FallbackTransport {
        transport: UplinkTransport::Ss,
        tcp_ws_url: Some(Url::parse("wss://fb.example.com/tcp").unwrap()),
        tcp_xhttp_url: None,
        tcp_mode: TransportMode::WsH1,
        udp_ws_url: Some(Url::parse("wss://fb.example.com/udp").unwrap()),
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

fn probe_disabled() -> ProbeConfig {
    ProbeConfig {
        interval: Duration::from_secs(30),
        timeout: Duration::from_secs(5),
        max_concurrent: 1,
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
    }
}

fn lb(bypass_when_down: bool) -> LoadBalancingConfig {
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
        tcp_mid_session_retry_overflow_policy: crate::OverflowPolicy::Soft,
        tcp_mid_session_retry_consume_timeout: Duration::from_secs(5),
        tcp_symmetric_replay_enabled: true,
        tcp_symmetric_replay_max_bytes: 1_048_576,
        tun_suppress_icmp_reply_when_down: false,
        tun_icmp_liveness_window: None,
        bypass_when_down,
        reselect_at: Vec::new(),
        reselect_interval: None,
        reselect_sync: false,
    }
}

fn manager(bypass_when_down: bool) -> UplinkManager {
    UplinkManager::new_for_test("main", vec![uplink()], probe_disabled(), lb(bypass_when_down))
        .unwrap()
}

/// The snapshot's `bypass_active_*` bits must track the same per-transport
/// `has_any_healthy` signal the dispatch layer uses: a fresh manager has no
/// probe verdict (counts as down), and each transport clears its bit
/// independently as soon as one uplink of that transport recovers.
#[tokio::test]
async fn snapshot_reports_live_bypass_state() {
    let manager = manager(true);

    let snap = manager.snapshot().await;
    assert!(snap.bypass_when_down);
    assert!(snap.bypass_active_tcp);
    assert!(snap.bypass_active_udp);

    manager.test_set_tcp_health(0, true, 50).await;
    let snap = manager.snapshot().await;
    assert!(!snap.bypass_active_tcp);
    assert!(snap.bypass_active_udp);

    manager.test_set_udp_health(0, true, 50).await;
    let snap = manager.snapshot().await;
    assert!(!snap.bypass_active_tcp);
    assert!(!snap.bypass_active_udp);
}

#[tokio::test]
async fn snapshot_keeps_bypass_inactive_when_opted_out() {
    // Down group without the flag: the config bit and both active bits
    // stay false, so metrics / topology / dashboard render nothing.
    let manager = manager(false);
    let snap = manager.snapshot().await;
    assert!(!snap.bypass_when_down);
    assert!(!snap.bypass_active_tcp);
    assert!(!snap.bypass_active_udp);
}

/// `tcp_loss_elevated_ms` / `udp_loss_elevated_ms` mirror
/// `PerTransportStatus::loss_elevated_since` as an elapsed duration: absent
/// while no episode is running, `Some` (and roughly the elapsed wall-clock
/// gap) once one is — the field an operator reads to see how close an
/// uplink is to a loss-driven failover before it fires.
#[tokio::test]
async fn snapshot_reports_loss_elevated_episode_duration() {
    let manager = manager(false);

    let snap = manager.snapshot().await;
    assert_eq!(snap.uplinks[0].tcp_loss_elevated_ms, None, "no episode running yet");

    let now = tokio::time::Instant::now();
    manager.inner.with_status_mut(0, |status| {
        status.tcp.loss_elevated_since = Some(now - Duration::from_secs(30));
    });

    let snap = manager.snapshot().await;
    let elevated_ms = snap.uplinks[0]
        .tcp_loss_elevated_ms
        .expect("episode running must publish an elapsed duration");
    assert!(
        elevated_ms >= 30_000,
        "elapsed duration must be at least the staged 30s, got {elevated_ms}ms"
    );
    assert_eq!(snap.uplinks[0].udp_loss_elevated_ms, None, "UDP has no episode running");
}

/// With loss-driven failover armed, a quiet uplink must report a zero rather
/// than nothing: absence is reserved for "the feature is off, nothing is
/// watching". Without the distinction, a mechanism that has never fired looks
/// exactly like one that was never configured — both simply publish no series.
#[tokio::test]
async fn snapshot_publishes_a_zero_episode_while_armed_and_quiet() {
    let mut config = lb(false);
    config.loss_failover_ratio = 0.05;
    let manager =
        UplinkManager::new_for_test("main", vec![uplink()], probe_disabled(), config).unwrap();

    let snap = manager.snapshot().await;

    assert_eq!(
        snap.uplinks[0].tcp_loss_elevated_ms,
        Some(0),
        "armed threshold with no open episode must publish zero, not absence"
    );
    assert_eq!(snap.uplinks[0].udp_loss_elevated_ms, Some(0));
}

/// The counterpart: with the feature off the series must stay absent, so a
/// dashboard cannot show a reassuring zero for a node that is not watching at
/// all — which is exactly what the fleet's cloud nodes looked like.
#[tokio::test]
async fn snapshot_omits_the_episode_entirely_while_disarmed() {
    let manager = manager(false);

    let snap = manager.snapshot().await;

    assert_eq!(snap.uplinks[0].tcp_loss_elevated_ms, None);
    assert_eq!(snap.uplinks[0].udp_loss_elevated_ms, None);
}

#[tokio::test]
async fn snapshot_reports_latency_elevated_when_armed_and_omits_when_disarmed() {
    let disarmed = manager(false);
    let snap = disarmed.snapshot().await;
    assert_eq!(snap.uplinks[0].tcp_latency_elevated_ms, None);
    assert_eq!(snap.uplinks[0].udp_latency_elevated_ms, None);

    let mut config = lb(false);
    config.latency_failover_delta = Some(Duration::from_millis(120));
    config.latency_failover_duration = Some(Duration::from_secs(180));
    let armed =
        UplinkManager::new_for_test("main", vec![uplink()], probe_disabled(), config).unwrap();
    let snap = armed.snapshot().await;
    assert_eq!(snap.uplinks[0].tcp_latency_elevated_ms, Some(0));
    assert_eq!(snap.uplinks[0].udp_latency_elevated_ms, Some(0));

    let now = tokio::time::Instant::now();
    armed.inner.with_status_mut(0, |status| {
        status.tcp.latency_elevated_since = Some(now - Duration::from_secs(45));
    });
    let snap = armed.snapshot().await;
    assert!(snap.uplinks[0].tcp_latency_elevated_ms.is_some_and(|ms| ms >= 45_000));
}

#[tokio::test]
async fn snapshot_combined_ss_surfaces_ss_mode_not_split_default() {
    // A combined-SS uplink keeps its dial URL + carrier mode in
    // `ss_xhttp_url`/`ss_mode`; the split `tcp_mode`/`udp_mode` stay at their
    // default. The snapshot must surface the *effective* combined mode
    // (`ss_mode`) via `*_dial_mode()`, not the split default — reading the raw
    // mode fields showed the wrong carrier and, because configured then
    // differed from effective, lit a phantom downgrade flag on the dashboard.
    let mut u = uplink();
    u.tcp_ws_url = None;
    u.udp_ws_url = None;
    u.ss_xhttp_url = Some(Url::parse("https://cdn.example.com/ssc").unwrap());
    u.ss_mode = Some(TransportMode::XhttpH3);
    assert!(u.is_combined_ss());

    let manager =
        UplinkManager::new_for_test("main", vec![u], probe_disabled(), lb(false)).unwrap();
    let snap = manager.snapshot().await;
    let up = &snap.uplinks[0];
    let want = TransportMode::XhttpH3.to_string();
    assert_eq!(up.tcp_mode.as_deref(), Some(want.as_str()), "combined tcp mode must be ss_mode");
    assert_eq!(up.udp_mode.as_deref(), Some(want.as_str()), "combined udp mode must be ss_mode");
}

#[tokio::test]
async fn snapshot_reports_probed_dead_multiwire_uplink_as_down_not_ready() {
    // Regression: a fully-dead multi-wire uplink sat as a green "Ready" row on
    // the dashboard because `health_effective` reported `None` (the
    // shuffle_wires round-gate holds `status.healthy` at `None` while a dead
    // chain rotates) and the frontend treats `None` as live. A multi-wire
    // uplink that HAS been probed but has no live wire must read
    // `Some(false)` — down — while a never-probed uplink stays `None`
    // (genuinely unknown) so the two remain distinguishable.
    let mut u = uplink();
    u.fallbacks = vec![ss_fallback()];
    let manager =
        UplinkManager::new_for_test("main", vec![u], probe_disabled(), lb(false)).unwrap();

    // Never probed: health stays unknown (None), not down.
    let snap = manager.snapshot().await;
    assert_eq!(
        snap.uplinks[0].tcp_health_effective, None,
        "never-probed multi-wire uplink must stay unknown (None)",
    );

    // Probed, but no verdict flipped it (round-gate) and no wire ever
    // delivered: the uplink is dead and must read down for the dashboard.
    manager.inner.with_status_mut(0, |s| {
        s.last_checked = Some(tokio::time::Instant::now());
        s.tcp.healthy = None;
        s.tcp.last_any_wire_success = None;
    });
    let snap = manager.snapshot().await;
    assert_eq!(
        snap.uplinks[0].tcp_health_effective,
        Some(false),
        "probed multi-wire uplink with no live wire must read down, not Ready",
    );
}

/// The sticky map holds up to `MAX_STICKY_ROUTES` (100k) entries, and a
/// snapshot is rebuilt on every Prometheus scrape and dashboard poll —
/// serialising the whole cache meant a `String` allocation per entry per
/// scrape. The entry list must be a bounded sample of the longest-lived pins,
/// while the counts every metric reads (group total and the per-uplink
/// breakdown) stay exact over the whole map.
#[tokio::test(start_paused = true)]
async fn snapshot_caps_sticky_route_entries_but_keeps_counts_exact() {
    let manager = manager(false);
    let stale = STICKY_ROUTES_SNAPSHOT_LIMIT + 25;
    for i in 0..stale {
        let key = RoutingKey::Target {
            transport: TransportKind::Tcp,
            target: TargetAddr::Domain(format!("host-{i}.example.com"), 443),
        };
        manager.store_sticky_route(&key, 0).await;
    }

    // One entry pinned later than the rest: with a bounded sample ranked by
    // remaining TTL it must be the one that survives truncation.
    tokio::time::advance(Duration::from_secs(10)).await;
    let freshest = RoutingKey::Target {
        transport: TransportKind::Tcp,
        target: TargetAddr::Domain("freshest.example.com".to_string(), 443),
    };
    manager.store_sticky_route(&freshest, 0).await;

    let snap = manager.snapshot().await;
    assert_eq!(
        snap.sticky_routes.len(),
        STICKY_ROUTES_SNAPSHOT_LIMIT,
        "the serialised entry list must be capped",
    );
    assert_eq!(
        snap.sticky_routes_total,
        stale + 1,
        "the group total must count the whole map, not just the sample",
    );
    assert_eq!(
        snap.sticky_routes_by_uplink,
        vec![stale + 1],
        "the per-uplink breakdown must count the whole map, not just the sample",
    );
    assert_eq!(
        snap.sticky_routes.first().map(|route| route.key.as_str()),
        Some(freshest.to_string().as_str()),
        "the sample must keep the longest-lived pins, freshest first",
    );
}

/// The mode-downgrade cap the snapshot publishes must be the one in effect
/// right now, not the last one ever installed. `uplink_mode_downgrade_capped_to_info`
/// and the control topology view both read this field, and the raw
/// last-value read left them pinned at "carrier degraded" forever after a
/// single 60 s downgrade: on a live client the cap gauge was present in
/// 225 of 225 scrapes while the sibling `remaining_seconds` series — the one
/// that is time-gated — appeared in 8.
#[tokio::test(start_paused = true)]
async fn snapshot_clears_mode_cap_once_the_downgrade_window_expires() {
    let manager = manager(false);
    manager.test_seed_mode_downgrade_for_test(0, TransportKind::Tcp, TransportMode::WsH2);

    let snap = manager.snapshot().await;
    assert_eq!(
        snap.uplinks[0].tcp_mode_capped_to.as_deref(),
        Some("ws_h2"),
        "an active window must publish its cap",
    );
    assert!(
        snap.uplinks[0].h3_tcp_downgrade_until_ms.is_some(),
        "an active window must publish its remaining time",
    );

    // Past `mode_downgrade_duration` (60 s): the cap and the remaining-time
    // field have to clear together, so observers cannot read a degraded
    // carrier off an expired window.
    tokio::time::advance(Duration::from_secs(61)).await;
    let snap = manager.snapshot().await;
    assert_eq!(
        snap.uplinks[0].h3_tcp_downgrade_until_ms, None,
        "an expired window must stop publishing remaining time",
    );
    assert_eq!(
        snap.uplinks[0].tcp_mode_capped_to, None,
        "an expired window must stop publishing a cap",
    );
}

/// Carrier loss ratios and observed-packet counts published in the snapshot
/// (Prometheus gauges and `/control/topology`) must obey the same
/// `loss_max_staleness` freshness bound that `update_loss_elevated_since` and
/// failover candidate filtering already use. Without this gate, a standby
/// uplink whose warm carrier sends light keepalives below
/// `loss_sample_min_packets` keeps its pre-failover loss ratio frozen in the
/// UI indefinitely.
#[tokio::test(start_paused = true)]
async fn snapshot_clears_carrier_loss_once_staleness_expires() {
    let manager = manager(false);
    let now = tokio::time::Instant::now();
    manager.inner.with_status_mut(0, |status| {
        assert!(status.tcp.record_wire_loss_window(0, 500, 100, 50, 1.0));
        status.tcp.loss_last_qualifying_at = Some((0, now));
        assert!(status.udp.record_wire_loss_window(0, 300, 100, 50, 1.0));
        status.udp.loss_last_qualifying_at = Some((0, now));
    });

    let snap = manager.snapshot().await;
    assert_eq!(
        snap.uplinks[0].tcp_carrier_loss_ratio,
        Some(0.2),
        "a fresh qualifying window must publish TCP carrier loss ratio",
    );
    assert_eq!(
        snap.uplinks[0].tcp_carrier_loss_packets,
        Some(500),
        "a fresh qualifying window must publish TCP observed packets",
    );
    assert!(
        snap.uplinks[0]
            .udp_carrier_loss_ratio
            .is_some_and(|r| (r - 1.0 / 3.0).abs() < 1e-9),
        "a fresh qualifying window must publish UDP carrier loss ratio",
    );
    assert_eq!(
        snap.uplinks[0].udp_carrier_loss_packets,
        Some(300),
        "a fresh qualifying window must publish UDP observed packets",
    );

    // Past `loss_max_staleness()` (3 × 30 s = 90 s): both ratio and packets
    // must clear so stale standby readings disappear from metrics and UI.
    tokio::time::advance(Duration::from_secs(91)).await;
    let snap = manager.snapshot().await;
    assert_eq!(
        snap.uplinks[0].tcp_carrier_loss_ratio, None,
        "stale TCP carrier loss ratio must not be published",
    );
    assert_eq!(
        snap.uplinks[0].tcp_carrier_loss_packets, None,
        "stale TCP carrier loss packets must not be published",
    );
    assert_eq!(
        snap.uplinks[0].udp_carrier_loss_ratio, None,
        "stale UDP carrier loss ratio must not be published",
    );
    assert_eq!(
        snap.uplinks[0].udp_carrier_loss_packets, None,
        "stale UDP carrier loss packets must not be published",
    );
}

#[tokio::test]
async fn snapshot_reports_stream_one_for_xhttp_h2_h3_and_none_udp_for_owf() {
    let mut primary = uplink();
    primary.transport = UplinkTransport::Vless;
    primary.tcp_ws_url = None;
    primary.udp_ws_url = None;
    primary.vless_xhttp_url = Some(Url::parse("https://cdn.example.com/SECRET/xhttp").unwrap());
    primary.vless_mode = TransportMode::XhttpH3;
    primary.vless_id = Some([0x11; 16]);

    let mut owf_fb = ss_fallback();
    owf_fb.transport = UplinkTransport::Owf;
    owf_fb.tcp_ws_url = None;
    owf_fb.udp_ws_url = None;
    owf_fb.owf_url = Some(Url::parse("http://127.0.0.1:8080/owf").unwrap());
    owf_fb.owf_mode = TransportMode::XhttpH2;
    owf_fb.owf_secret = Some(outline_wire::owf::OwfSecret::from_bytes([0x5a; 32]));
    owf_fb.owf_cookie_name = "sid".to_string();
    primary.fallbacks = vec![owf_fb];

    let manager =
        UplinkManager::new_for_test("main", vec![primary], probe_disabled(), lb(false)).unwrap();
    let snap = manager.snapshot().await;
    let up = &snap.uplinks[0];

    assert_eq!(
        up.tcp_xhttp_submode.as_deref(),
        Some("stream-one"),
        "bare XhttpH3 URL without ?mode= must report stream-one"
    );
    assert_eq!(
        up.udp_xhttp_submode.as_deref(),
        Some("stream-one"),
        "bare XhttpH3 UDP URL without ?mode= must report stream-one"
    );
    assert_eq!(up.configured_wire_chain.len(), 2);
    let owf_wire = &up.configured_wire_chain[1];
    assert_eq!(owf_wire.transport, "owf");
    assert_eq!(owf_wire.tcp_mode.as_deref(), Some("xhttp_h2"));
    assert_eq!(
        owf_wire.tcp_xhttp_submode.as_deref(),
        Some("stream-one"),
        "OWF on XhttpH2 must report stream-one"
    );
    assert_eq!(owf_wire.udp_mode.as_deref(), Some("xhttp_h2"));
    assert_eq!(owf_wire.udp_mode_effective.as_deref(), Some("xhttp_h2"));
    assert_eq!(
        owf_wire.udp_xhttp_submode.as_deref(),
        Some("stream-one"),
        "OWF on XhttpH2 UDP must report stream-one"
    );
}
