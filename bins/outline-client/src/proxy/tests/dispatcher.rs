use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use url::Url;

use outline_routing::{RoutingTable, RoutingTableConfig, SharedRoutingTable};
use outline_transport::TransportMode;
use outline_uplink::{
    LoadBalancingConfig, LoadBalancingMode, ProbeConfig, RoutingScope, UplinkConfig,
    UplinkGroupConfig, UplinkManager, UplinkRegistry, UplinkTransport, VlessUdpMuxLimits,
    WsProbeConfig,
};

use super::*;
use crate::proxy::config::TcpTimeouts;

const FWMARK: u32 = 0x7;

fn uplink(name: &str) -> UplinkConfig {
    UplinkConfig {
        name: name.to_string(),
        transport: UplinkTransport::Ss,
        tcp_ws_url: Some(Url::parse(&format!("wss://{name}.example.com/tcp")).unwrap()),
        tcp_xhttp_url: None,
        tcp_mode: TransportMode::WsH1,
        udp_ws_url: Some(Url::parse(&format!("wss://{name}.example.com/udp")).unwrap()),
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
        cipher: shadowsocks_crypto::CipherKind::Chacha20IetfPoly1305,
        password: "s3cr3t_password".to_string(),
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

fn probe_disabled() -> ProbeConfig {
    ProbeConfig {
        interval: Duration::from_secs(120),
        timeout: Duration::from_secs(10),
        max_concurrent: 4,
        max_dials: 2,
        min_failures: 3,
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
        bypass_when_down,
        reselect_at: Vec::new(),
        reselect_interval: None,
        reselect_sync: false,
    }
}

/// Single-uplink manager. A freshly-built manager has no probe verdict yet
/// (`healthy = None`), which `has_any_healthy` reports as "no healthy
/// uplink" — the same state a fully-down group is in.
fn manager(group: &str, bypass_when_down: bool) -> UplinkManager {
    UplinkManager::new_for_test(group, vec![uplink(group)], probe_disabled(), lb(bypass_when_down))
        .unwrap()
}

fn group_config(name: &str, bypass_when_down: bool) -> UplinkGroupConfig {
    UplinkGroupConfig {
        name: name.to_string(),
        uplinks: vec![uplink(name)],
        probe: probe_disabled(),
        load_balancing: lb(bypass_when_down),
        owf_device_id: None,
    }
}

/// Router-less proxy config (`router: None`) with a direct fwmark and DSCP,
/// so the bypass fall-through in `resolve_dispatch` is observable.
const DIRECT_DSCP: u8 = 46;

fn no_router_config() -> ProxyConfig {
    ProxyConfig {
        socks5_auth: None,
        dns_cache: Arc::new(outline_transport::DnsCache::default()),
        router: None,
        direct_fwmark: Some(FWMARK),
        direct_dscp: Some(DIRECT_DSCP),
        tcp_timeouts: TcpTimeouts::DEFAULT,
    }
}

fn target() -> TargetAddr {
    TargetAddr::IpV4(Ipv4Addr::new(8, 8, 8, 8), 443)
}

fn route_kind(route: &Route) -> &'static str {
    match route {
        Route::Direct { .. } => "Direct",
        Route::Drop => "Drop",
        Route::Group { .. } => "Group",
    }
}

#[tokio::test]
async fn no_router_bypass_group_down_dispatches_direct() {
    let registry = UplinkRegistry::from_single_manager(manager("main", true));
    let config = no_router_config();

    match resolve_dispatch(&config, &registry, &target(), TransportKind::Tcp).await {
        Route::Direct { fwmark, dscp } => {
            assert_eq!(fwmark, Some(FWMARK));
            assert_eq!(dscp, Some(DIRECT_DSCP));
        },
        other => panic!("expected Direct, got {}", route_kind(&other)),
    }
}

#[tokio::test]
async fn explicit_direct_rule_preserves_direct_dscp_without_fwmark() {
    let registry = UplinkRegistry::from_single_manager(manager("main", false));
    let table = RoutingTable::compile(&RoutingTableConfig {
        rules: vec![],
        default_target: RouteTarget::Direct,
        default_fallback: None,
    })
    .await
    .unwrap();
    let config = ProxyConfig {
        socks5_auth: None,
        dns_cache: Arc::new(outline_transport::DnsCache::default()),
        router: Some(SharedRoutingTable::new(table)),
        direct_fwmark: None,
        direct_dscp: Some(59),
        tcp_timeouts: TcpTimeouts::DEFAULT,
    };

    match resolve_dispatch(&config, &registry, &target(), TransportKind::Tcp).await {
        Route::Direct { fwmark, dscp } => {
            assert_eq!(fwmark, None);
            assert_eq!(dscp, Some(59));
        },
        other => panic!("expected Direct, got {}", route_kind(&other)),
    }
}

#[tokio::test]
async fn no_router_bypass_group_healthy_stays_group() {
    let main = manager("main", true);
    main.test_set_tcp_health(0, true, 50).await;
    let registry = UplinkRegistry::from_single_manager(main);
    let config = no_router_config();

    match resolve_dispatch(&config, &registry, &target(), TransportKind::Tcp).await {
        Route::Group { name, .. } => assert_eq!(&*name, "main"),
        other => panic!("expected Group, got {}", route_kind(&other)),
    }
}

#[tokio::test]
async fn no_router_down_group_without_bypass_stays_group() {
    let registry = UplinkRegistry::from_single_manager(manager("main", false));
    let config = no_router_config();

    match resolve_dispatch(&config, &registry, &target(), TransportKind::Tcp).await {
        Route::Group { name, .. } => assert_eq!(&*name, "main"),
        other => panic!("expected Group, got {}", route_kind(&other)),
    }
}

#[tokio::test]
async fn fallback_strategy_bypasses_down_group_to_direct() {
    let registry = UplinkRegistry::from_single_manager(manager("main", true));

    let route = apply_fallback_strategy(
        &registry,
        RouteTarget::Group("main".into()),
        None,
        TransportKind::Tcp,
        |t| t,
    )
    .await;
    assert_eq!(route, RouteTarget::Direct);
}

#[tokio::test]
async fn fallback_strategy_explicit_fallback_wins_over_bypass() {
    let registry = UplinkRegistry::new_for_test(vec![
        group_config("main", true),
        group_config("backup", false),
    ])
    .unwrap();
    registry
        .group_by_name("backup")
        .unwrap()
        .test_set_tcp_health(0, true, 40)
        .await;

    let route = apply_fallback_strategy(
        &registry,
        RouteTarget::Group("main".into()),
        Some(RouteTarget::Group("backup".into())),
        TransportKind::Tcp,
        |t| t,
    )
    .await;
    assert_eq!(route, RouteTarget::Group("backup".into()));
}

/// A declared fallback that lands on a group which is itself fully down and
/// opted into the bypass resolves direct — one level deep, mirroring the
/// TUN-side recursion through `materialize_target`.
#[tokio::test]
async fn fallback_strategy_fallback_group_bypasses_to_direct() {
    let registry = UplinkRegistry::new_for_test(vec![
        group_config("main", false),
        group_config("backup", true),
    ])
    .unwrap();

    let route = apply_fallback_strategy(
        &registry,
        RouteTarget::Group("main".into()),
        Some(RouteTarget::Group("backup".into())),
        TransportKind::Tcp,
        |t| t,
    )
    .await;
    assert_eq!(route, RouteTarget::Direct);
}

/// The unknown-group default substitute is health-checked the same way a
/// declared fallback group is.
#[tokio::test]
async fn fallback_strategy_unknown_group_default_substitute_bypasses() {
    let registry = UplinkRegistry::from_single_manager(manager("main", true));

    let route = apply_fallback_strategy(
        &registry,
        RouteTarget::Group("nonexistent".into()),
        None,
        TransportKind::Tcp,
        |t| t,
    )
    .await;
    assert_eq!(route, RouteTarget::Direct);
}

/// Bypass is per-transport on the SOCKS5 path: a TCP-healthy group keeps
/// tunnelling TCP even while its UDP side is fully down, and vice versa.
#[tokio::test]
async fn fallback_strategy_bypass_is_per_transport() {
    let main = manager("main", true);
    main.test_set_tcp_health(0, true, 50).await;
    let registry = UplinkRegistry::from_single_manager(main);

    let tcp = apply_fallback_strategy(
        &registry,
        RouteTarget::Group("main".into()),
        None,
        TransportKind::Tcp,
        |t| t,
    )
    .await;
    assert_eq!(tcp, RouteTarget::Group("main".into()));

    let udp = apply_fallback_strategy(
        &registry,
        RouteTarget::Group("main".into()),
        None,
        TransportKind::Udp,
        |t| t,
    )
    .await;
    assert_eq!(udp, RouteTarget::Direct);
}
