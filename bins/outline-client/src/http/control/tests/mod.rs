use super::*;
use http::HeaderMap;
use outline_metrics::{StickyRouteSnapshot, UplinkManagerSnapshot, UplinkSnapshot};
use outline_uplink::{
    CipherKind, LoadBalancingConfig, LoadBalancingMode, ProbeConfig, RoutingScope, TransportMode,
    UplinkConfig, UplinkManager, UplinkRegistry, UplinkTransport, VlessUdpMuxLimits, WsProbeConfig,
};
use serde_json::Value;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::http::body::MAX_REQUEST_BODY_BYTES;
use crate::http::tests::streamed_request;
use handlers::{activate_from_json, reselect_from_json};
use server::{ControlState, handle_connection};
use topology::{
    ControlSummaryResponse, ControlTopologyResponse, build_instance_topology, build_summary,
};

/// Mirror of the predicate inside `is_authorized`. Kept in sync via the
/// shared `constant_time_eq` and the same parsing rule (`Bearer ` prefix,
/// then trim). Hyper's `Incoming` body type is opaque to test code, so we
/// exercise the header logic directly against a `HeaderMap`.
fn header_authorized(headers: &HeaderMap, expected: &str) -> bool {
    let Some(header) = headers.get(AUTHORIZATION) else {
        return false;
    };
    let Ok(value) = header.to_str() else {
        return false;
    };
    let Some(presented) = value.strip_prefix("Bearer ").map(str::trim) else {
        return false;
    };
    constant_time_eq(presented.as_bytes(), expected.as_bytes())
}

fn headers_with(authorization: Option<&str>) -> HeaderMap {
    let mut map = HeaderMap::new();
    if let Some(value) = authorization {
        map.insert(AUTHORIZATION, HeaderValue::from_str(value).unwrap());
    }
    map
}

#[test]
fn constant_time_eq_matches_byte_for_byte() {
    assert!(constant_time_eq(b"abc", b"abc"));
    assert!(!constant_time_eq(b"abc", b"abd"));
    assert!(!constant_time_eq(b"abc", b"abcd"));
    assert!(!constant_time_eq(b"", b"x"));
    assert!(constant_time_eq(b"", b""));
}

#[test]
fn rejects_missing_or_malformed_authorization() {
    assert!(!header_authorized(&headers_with(None), "secret"));
    assert!(!header_authorized(&headers_with(Some("Basic secret")), "secret"));
    assert!(!header_authorized(&headers_with(Some("bearer secret")), "secret"));
}

#[test]
fn accepts_matching_bearer_token() {
    assert!(header_authorized(&headers_with(Some("Bearer secret")), "secret"));
    assert!(header_authorized(&headers_with(Some("Bearer   secret  ")), "secret"));
}

#[test]
fn rejects_mismatched_bearer_token() {
    assert!(!header_authorized(&headers_with(Some("Bearer wrong")), "secret"));
    assert!(!header_authorized(&headers_with(Some("Bearer secre")), "secret"));
    assert!(!header_authorized(&headers_with(Some("Bearer secrett")), "secret"));
}

fn snapshot_fixture() -> Vec<UplinkManagerSnapshot> {
    vec![UplinkManagerSnapshot {
        group: "core".to_string(),
        generated_at_unix_ms: 42,
        load_balancing_mode: "active_passive".to_string(),
        routing_scope: "per_uplink".to_string(),
        auto_failback: false,
        shared_resume: false,
        bypass_when_down: false,
        bypass_active_tcp: false,
        bypass_active_udp: false,
        global_active_uplink: Some("uplink-01".to_string()),
        global_active_reason: None,
        tcp_active_uplink: Some("uplink-02".to_string()),
        tcp_active_reason: None,
        udp_active_uplink: Some("uplink-01".to_string()),
        udp_active_reason: None,
        uplinks: vec![
            UplinkSnapshot {
                index: 0,
                name: "uplink-01".to_string(),
                group: "core".to_string(),
                transport: "ws".to_string(),
                tcp_mode: Some("ws_h2".to_string()),
                udp_mode: Some("ws_h3".to_string()),
                weight: 1.0,
                tcp_healthy: Some(true),
                udp_healthy: Some(false),
                tcp_health_effective: None,
                udp_health_effective: None,
                tcp_latency_ms: None,
                udp_latency_ms: None,
                tcp_rtt_ewma_ms: None,
                udp_rtt_ewma_ms: None,
                tcp_active_wire_rtt_ewma_ms: None,
                udp_active_wire_rtt_ewma_ms: None,
                tcp_active_wire_rtt_age_ms: None,
                udp_active_wire_rtt_age_ms: None,
                tcp_carrier_loss_ratio: None,
                udp_carrier_loss_ratio: None,
                tcp_carrier_loss_packets: None,
                udp_carrier_loss_packets: None,
                tcp_loss_elevated_ms: None,
                udp_loss_elevated_ms: None,
                tcp_latency_elevated_ms: None,
                udp_latency_elevated_ms: None,
                tcp_inflated_latency_ms: None,
                udp_inflated_latency_ms: None,
                tcp_penalty_ms: None,
                udp_penalty_ms: None,
                tcp_effective_latency_ms: None,
                udp_effective_latency_ms: None,
                tcp_score_ms: None,
                udp_score_ms: None,
                cooldown_tcp_ms: None,
                cooldown_udp_ms: None,
                last_checked_ago_ms: None,
                last_error: None,
                cert_not_after_unix_ms: None,
                cert_endpoint: None,
                standby_tcp_ready: 0,
                standby_udp_ready: 0,
                tcp_consecutive_failures: 0,
                udp_consecutive_failures: 1,
                tcp_downstream_throttle_count: 0,
                udp_downstream_throttle_count: 0,
                tcp_throttle_ago_ms: None,
                udp_throttle_ago_ms: None,
                h3_tcp_downgrade_until_ms: None,
                h3_udp_downgrade_until_ms: None,
                tcp_mode_capped_to: None,
                udp_mode_capped_to: None,
                tcp_xhttp_submode: None,
                udp_xhttp_submode: None,
                tcp_xhttp_submode_block_remaining_ms: None,
                udp_xhttp_submode_block_remaining_ms: None,
                last_active_tcp_ago_ms: None,
                last_active_udp_ago_ms: None,
                configured_fallbacks: Vec::new(),
                configured_wire_chain: Vec::new(),
                tcp_active_wire: 0,
                udp_active_wire: 0,
                tcp_active_wire_pin_remaining_ms: None,
                udp_active_wire_pin_remaining_ms: None,
                shuffle_wires: false,
                carrier_downgrade: true,
                allow_exit: true,
                padding_override: None,
                shuffle_timer_secs: None,
                tcp_wires_failed_in_round: 0,
                udp_wires_failed_in_round: 0,
                fingerprint_profile_strategy: "none".to_string(),
                fingerprint_profile_name: None,
                admin_disabled: false,
            },
            UplinkSnapshot {
                index: 1,
                name: "uplink-02".to_string(),
                group: "core".to_string(),
                transport: "vless".to_string(),
                tcp_mode: Some("ws_h3".to_string()),
                udp_mode: Some("ws_h3".to_string()),
                weight: 1.0,
                tcp_healthy: Some(false),
                udp_healthy: Some(true),
                tcp_health_effective: None,
                udp_health_effective: None,
                tcp_latency_ms: None,
                udp_latency_ms: None,
                tcp_rtt_ewma_ms: None,
                udp_rtt_ewma_ms: None,
                tcp_active_wire_rtt_ewma_ms: None,
                udp_active_wire_rtt_ewma_ms: None,
                tcp_active_wire_rtt_age_ms: None,
                udp_active_wire_rtt_age_ms: None,
                tcp_carrier_loss_ratio: Some(0.44),
                udp_carrier_loss_ratio: Some(0.006),
                tcp_carrier_loss_packets: Some(12_345),
                udp_carrier_loss_packets: Some(678),
                tcp_loss_elevated_ms: None,
                udp_loss_elevated_ms: None,
                tcp_latency_elevated_ms: None,
                udp_latency_elevated_ms: None,
                tcp_inflated_latency_ms: Some(151),
                udp_inflated_latency_ms: Some(143),
                tcp_penalty_ms: None,
                udp_penalty_ms: None,
                tcp_effective_latency_ms: None,
                udp_effective_latency_ms: None,
                tcp_score_ms: None,
                udp_score_ms: None,
                cooldown_tcp_ms: None,
                cooldown_udp_ms: None,
                last_checked_ago_ms: None,
                last_error: Some("tcp failed".to_string()),
                cert_not_after_unix_ms: None,
                cert_endpoint: None,
                standby_tcp_ready: 0,
                standby_udp_ready: 0,
                tcp_consecutive_failures: 1,
                udp_consecutive_failures: 0,
                tcp_downstream_throttle_count: 0,
                udp_downstream_throttle_count: 0,
                tcp_throttle_ago_ms: None,
                udp_throttle_ago_ms: None,
                h3_tcp_downgrade_until_ms: None,
                h3_udp_downgrade_until_ms: None,
                tcp_mode_capped_to: None,
                udp_mode_capped_to: None,
                tcp_xhttp_submode: None,
                udp_xhttp_submode: None,
                tcp_xhttp_submode_block_remaining_ms: None,
                udp_xhttp_submode_block_remaining_ms: None,
                last_active_tcp_ago_ms: None,
                last_active_udp_ago_ms: None,
                configured_fallbacks: vec!["xhttp_h2".to_string(), "ws_h2".to_string()],
                configured_wire_chain: vec![
                    outline_metrics::WireSnapshot {
                        transport: "vless".to_string(),
                        tcp_mode: Some("ws_h3".to_string()),
                        tcp_mode_effective: Some("ws_h3".to_string()),
                        tcp_downgrade_active: false,
                        tcp_xhttp_submode: None,
                        tcp_xhttp_submode_block_remaining_ms: None,
                        udp_mode: Some("ws_h3".to_string()),
                        udp_mode_effective: Some("ws_h3".to_string()),
                        udp_downgrade_active: false,
                        udp_xhttp_submode: None,
                        udp_xhttp_submode_block_remaining_ms: None,
                    },
                    outline_metrics::WireSnapshot {
                        transport: "vless".to_string(),
                        tcp_mode: Some("xhttp_h2".to_string()),
                        tcp_mode_effective: Some("xhttp_h2".to_string()),
                        tcp_downgrade_active: false,
                        tcp_xhttp_submode: None,
                        tcp_xhttp_submode_block_remaining_ms: None,
                        udp_mode: Some("xhttp_h2".to_string()),
                        udp_mode_effective: Some("xhttp_h2".to_string()),
                        udp_downgrade_active: false,
                        udp_xhttp_submode: None,
                        udp_xhttp_submode_block_remaining_ms: None,
                    },
                    outline_metrics::WireSnapshot {
                        transport: "ws".to_string(),
                        tcp_mode: Some("ws_h2".to_string()),
                        tcp_mode_effective: Some("ws_h2".to_string()),
                        tcp_downgrade_active: false,
                        tcp_xhttp_submode: None,
                        tcp_xhttp_submode_block_remaining_ms: None,
                        udp_mode: Some("ws_h2".to_string()),
                        udp_mode_effective: Some("ws_h2".to_string()),
                        udp_downgrade_active: false,
                        udp_xhttp_submode: None,
                        udp_xhttp_submode_block_remaining_ms: None,
                    },
                ],
                tcp_active_wire: 1,
                udp_active_wire: 0,
                tcp_active_wire_pin_remaining_ms: Some(7_500),
                udp_active_wire_pin_remaining_ms: None,
                shuffle_wires: false,
                carrier_downgrade: true,
                allow_exit: true,
                padding_override: None,
                shuffle_timer_secs: None,
                tcp_wires_failed_in_round: 0,
                udp_wires_failed_in_round: 0,
                // Pin a non-default strategy on this uplink so the
                // topology test can check both the "field omitted on
                // none" and "field present on non-default" branches in
                // the same fixture. The matching profile name is what
                // the dashboard chip actually shows.
                fingerprint_profile_strategy: "per_host_stable".to_string(),
                fingerprint_profile_name: Some("chrome-159-macos".to_string()),
                admin_disabled: false,
            },
        ],
        sticky_routes: vec![StickyRouteSnapshot {
            key: "example".to_string(),
            uplink_index: 0,
            uplink_name: "uplink-01".to_string(),
            expires_in_ms: 500,
        }],
        sticky_routes_total: 1,
        sticky_routes_by_uplink: vec![1, 0],
    }]
}

fn test_uplink(name: &str, addr: SocketAddr) -> UplinkConfig {
    UplinkConfig {
        name: name.to_string(),
        transport: UplinkTransport::Ss,
        tcp_ws_url: Some(format!("wss://{addr}/tcp").parse().unwrap()),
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
        owf_mode: outline_uplink::TransportMode::XhttpH3,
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

fn lb() -> LoadBalancingConfig {
    LoadBalancingConfig {
        mode: LoadBalancingMode::ActivePassive,
        routing_scope: RoutingScope::Global,
        shared_resume: false,
        single_exit: false,
        sticky_ttl: Duration::from_secs(0),
        hysteresis: Duration::from_millis(0),
        failure_cooldown: Duration::from_secs(5),
        tcp_chunk0_failover_timeout: Duration::from_secs(10),
        auto_failback: false,
        health_weighted_selection: false,
        tun_wire_dial: false,
        health_weight_floor: 0.05,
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

fn probe_disabled() -> ProbeConfig {
    ProbeConfig {
        interval: Duration::from_secs(10),
        timeout: Duration::from_millis(200),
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

#[test]
fn topology_serialization_shape_has_active_flags() {
    let topology = ControlTopologyResponse {
        instance: build_instance_topology(&snapshot_fixture()),
    };
    let json: Value = serde_json::to_value(topology).unwrap();
    assert_eq!(json["instance"]["groups"][0]["name"], "core");
    assert_eq!(json["instance"]["groups"][0]["uplinks"][0]["active_global"], true);
    assert_eq!(json["instance"]["groups"][0]["uplinks"][0]["active_tcp"], false);
    assert_eq!(json["instance"]["groups"][0]["uplinks"][1]["active_tcp"], true);
    assert_eq!(json["instance"]["groups"][0]["uplinks"][1]["last_error"], "tcp failed");
    let u1 = &json["instance"]["groups"][0]["uplinks"][1];
    assert_eq!(u1["configured_fallbacks"], serde_json::json!(["xhttp_h2", "ws_h2"]));
    assert_eq!(u1["tcp_active_wire"], 1);
    assert_eq!(u1["udp_active_wire"], 0);
    assert_eq!(u1["tcp_active_wire_pin_remaining_ms"], 7_500);
    assert!(u1["udp_active_wire_pin_remaining_ms"].is_null());
    // Carrier loss must reach the dashboard: without it a fast-but-lossy uplink
    // renders green. The active TCP leg here is losing 44%.
    assert_eq!(u1["tcp_carrier_loss_ratio"], 0.44);
    assert_eq!(u1["udp_carrier_loss_ratio"], 0.006);
    assert_eq!(u1["tcp_carrier_loss_packets"], 12_345);
    assert_eq!(u1["udp_carrier_loss_packets"], 678);
    assert_eq!(u1["tcp_inflated_latency_ms"], 151);
    assert_eq!(u1["udp_inflated_latency_ms"], 143);
    let u0 = &json["instance"]["groups"][0]["uplinks"][0];
    assert_eq!(u0["configured_fallbacks"], serde_json::json!([]));
    assert_eq!(u0["tcp_active_wire"], 0);
    // A leg with no verdict yet stays absent rather than reading as 0% loss.
    assert!(u0["tcp_carrier_loss_ratio"].is_null());
    assert!(u0.get("tcp_carrier_loss_packets").is_none());
    assert!(u0.get("tcp_inflated_latency_ms").is_none());
}

#[test]
fn topology_omits_fingerprint_profile_strategy_when_default() {
    // The first fixture uplink reads `none` (default), so the JSON for
    // it must NOT carry the field at all — `skip_serializing_if` keeps
    // the wire shape backward-compatible for older snapshot consumers
    // that don't yet know about fingerprint diversification.
    let topology = ControlTopologyResponse {
        instance: build_instance_topology(&snapshot_fixture()),
    };
    let json: Value = serde_json::to_value(topology).unwrap();
    let u0 = &json["instance"]["groups"][0]["uplinks"][0];
    assert!(
        u0.get("fingerprint_profile_strategy").is_none(),
        "default `none` strategy must not be serialised; got {u0}",
    );
}

#[test]
fn topology_serialises_non_default_fingerprint_profile_strategy() {
    // The second fixture uplink pins `per_host_stable`, so the field
    // must show up verbatim — the dashboard's `fingerprintChip` keys
    // on this exact lowercase token, and the Prometheus label uses
    // the same string, so renaming a variant is detected here.
    let topology = ControlTopologyResponse {
        instance: build_instance_topology(&snapshot_fixture()),
    };
    let json: Value = serde_json::to_value(topology).unwrap();
    let u1 = &json["instance"]["groups"][0]["uplinks"][1];
    assert_eq!(u1["fingerprint_profile_strategy"], "per_host_stable");
}

#[test]
fn topology_resolves_effective_padding_from_per_uplink_override() {
    // `padding_enabled` is the per-uplink `padding` override resolved against
    // the global `[padding] enabled` default (override ?? global) — the same
    // fallback the dial path takes, and the boolean the dashboard's paddingChip
    // keys on. The global-default OnceLock is unset in tests (reads false), so
    // the override branches are asserted directly.
    let mut snaps = snapshot_fixture();
    snaps[0].uplinks[0].padding_override = Some(true);
    snaps[0].uplinks[1].padding_override = Some(false);
    let topology = ControlTopologyResponse {
        instance: build_instance_topology(&snaps),
    };
    let json: Value = serde_json::to_value(topology).unwrap();
    let uplinks = &json["instance"]["groups"][0]["uplinks"];
    assert_eq!(uplinks[0]["padding_enabled"], true, "Some(true) override -> padding on");
    assert_eq!(uplinks[1]["padding_enabled"], false, "Some(false) override -> padding off");
}

#[test]
fn topology_serialises_active_fingerprint_profile_name() {
    // The dashboard chip prefers profile-name over strategy: the chip
    // reads `Chrome 158 macOS` rather than `Stable`. The field rides
    // through topology JSON unchanged so the HTML side can pretty-
    // format it without reaching into rustc-side logic. The fixture
    // pins `chrome-159-macos` on uplink 1 and leaves uplink 0 on
    // `none` (no profile applies), so this test exercises both
    // branches in one go.
    let topology = ControlTopologyResponse {
        instance: build_instance_topology(&snapshot_fixture()),
    };
    let json: Value = serde_json::to_value(topology).unwrap();
    let u0 = &json["instance"]["groups"][0]["uplinks"][0];
    let u1 = &json["instance"]["groups"][0]["uplinks"][1];
    assert!(
        u0.get("fingerprint_profile_name").is_none(),
        "default `none` uplink must not carry a profile name; got {u0}",
    );
    assert_eq!(u1["fingerprint_profile_name"], "chrome-159-macos");
}

#[test]
fn topology_carries_admin_disabled_flag() {
    // Regression: the dashboard reads the operator on/off state from
    // `/control/topology` (the `ControlUplinkTopology` view), NOT from the raw
    // `UplinkManagerSnapshot`. Adding `admin_disabled` to the snapshot is not
    // enough — it must be threaded into the topology view too, or the On/Off
    // button silently never reflects the toggle (the field reads `undefined`
    // on the client and the row never flips). Always serialised (no
    // `skip_serializing_if`) so the client gets an explicit bool either way.
    let mut snapshots = snapshot_fixture();
    snapshots[0].uplinks[1].admin_disabled = true;
    let topology = ControlTopologyResponse {
        instance: build_instance_topology(&snapshots),
    };
    let json: Value = serde_json::to_value(topology).unwrap();
    let u0 = &json["instance"]["groups"][0]["uplinks"][0];
    let u1 = &json["instance"]["groups"][0]["uplinks"][1];
    assert_eq!(
        u1["admin_disabled"], true,
        "disabled uplink must surface admin_disabled=true in topology; got {u1}",
    );
    assert_eq!(
        u0["admin_disabled"], false,
        "enabled uplink must surface an explicit admin_disabled=false; got {u0}",
    );
}

#[test]
fn topology_omits_bypass_fields_when_off() {
    // The fixture group has `bypass_when_down = false`, so none of the
    // three bypass fields may appear — `skip_serializing_if` keeps the
    // wire shape backward-compatible for older topology consumers and
    // for the common opt-out deployment.
    let topology = ControlTopologyResponse {
        instance: build_instance_topology(&snapshot_fixture()),
    };
    let json: Value = serde_json::to_value(topology).unwrap();
    let group = &json["instance"]["groups"][0];
    assert!(
        group.get("bypass_when_down").is_none(),
        "opt-out group must not serialise bypass fields; got {group}",
    );
    assert!(group.get("bypass_active_tcp").is_none());
    assert!(group.get("bypass_active_udp").is_none());
}

#[test]
fn topology_serialises_bypass_fields_when_on() {
    // An opted-in group surfaces the flag plus the live per-transport
    // divert state — the dashboard's `groupBypassChip` keys on these
    // exact field names.
    let mut snapshots = snapshot_fixture();
    snapshots[0].bypass_when_down = true;
    snapshots[0].bypass_active_tcp = true;
    snapshots[0].bypass_active_udp = false;
    let topology = ControlTopologyResponse {
        instance: build_instance_topology(&snapshots),
    };
    let json: Value = serde_json::to_value(topology).unwrap();
    let group = &json["instance"]["groups"][0];
    assert_eq!(group["bypass_when_down"], true);
    assert_eq!(group["bypass_active_tcp"], true);
    // `false` while the flag is on is still omitted (skip_serializing_if
    // is per-field); the dashboard treats absent as false.
    assert!(group.get("bypass_active_udp").is_none());
}

#[test]
fn effective_mode_applies_downgrade_for_owf_and_ss_uplinks() {
    let mut snapshots = snapshot_fixture();
    for (idx, tr) in ["owf", "ss"].into_iter().enumerate() {
        let up = &mut snapshots[0].uplinks[idx];
        up.transport = tr.to_string();
        up.tcp_mode = Some("xhttp_h3".to_string());
        up.h3_tcp_downgrade_until_ms = Some(10_000);
        up.tcp_mode_capped_to = Some("xhttp_h2".to_string());
    }
    let topology = ControlTopologyResponse {
        instance: build_instance_topology(&snapshots),
    };
    let json: Value = serde_json::to_value(topology).unwrap();
    let uplinks = json["instance"]["groups"][0]["uplinks"].as_array().unwrap();
    assert_eq!(uplinks[0]["tcp_mode_effective"], "xhttp_h2", "owf must report capped mode");
    assert_eq!(uplinks[1]["tcp_mode_effective"], "xhttp_h2", "ss must report capped mode");
}

#[test]
fn summary_counts_match_fixture() {
    let summary = build_summary(&snapshot_fixture());
    assert_eq!(
        summary,
        ControlSummaryResponse {
            groups_total: 1,
            uplinks_total: 2,
            tcp_healthy: 1,
            tcp_unhealthy: 1,
            udp_healthy: 1,
            udp_unhealthy: 1,
            active_global: 1,
            active_tcp: 1,
            active_udp: 1,
        }
    );
}

#[test]
fn rejects_bad_method_for_activate() {
    let response = require_method(&Method::GET, Method::POST, "POST").unwrap();
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn activate_rejects_bad_input() {
    let response = activate_from_json(br#"{"group":"core"}"#, test_registry()).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn activate_succeeds_for_existing_uplink() {
    let response = activate_from_json(
        br#"{"group":"core","uplink":"uplink-02","transport":"tcp"}"#,
        test_registry(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
}

/// A soft switch requested on a non-cluster group (`shared_resume = false`) is
/// clamped to a hard switch; the response reports `soft: false` so the caller
/// knows live sessions were NOT migrated.
#[tokio::test]
async fn activate_soft_on_non_cluster_group_reports_hard() {
    let body = r#"{"group":"core","uplink":"uplink-02","transport":"tcp","soft":true}"#;
    let request = format!(
        "POST /control/activate HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer token\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len(),
    );
    let (status, resp_body) = send_raw_http(&request, test_registry(), "token").await;
    assert_eq!(status, 200);
    let json: Value = serde_json::from_str(&resp_body).unwrap();
    assert_eq!(json["soft"], false, "soft must clamp to hard on a non-cluster group");
}

/// The same soft switch on a cluster group (`shared_resume = true`) is honoured;
/// the response reports `soft: true`.
#[tokio::test]
async fn activate_soft_on_cluster_group_reports_soft() {
    let body = r#"{"group":"core","uplink":"uplink-02","transport":"tcp","soft":true}"#;
    let request = format!(
        "POST /control/activate HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer token\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len(),
    );
    let (status, resp_body) = send_raw_http(&request, cluster_registry(), "token").await;
    assert_eq!(status, 200);
    let json: Value = serde_json::from_str(&resp_body).unwrap();
    assert_eq!(json["soft"], true, "soft must be honoured on a cluster group");
}

#[tokio::test]
async fn reselect_rejects_unknown_group() {
    let response = reselect_from_json(br#"{"group":"nope"}"#, test_registry()).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn reselect_rejects_empty_group() {
    let response = reselect_from_json(br#"{"group":"  "}"#, test_registry()).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn reselect_rejects_invalid_json() {
    let response = reselect_from_json(b"not json", test_registry()).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

/// `test_registry`'s group is strict `active_passive`/`global` (see `lb()`),
/// so a reselect either switches or legitimately reports `no_candidate`
/// (probe is disabled and health is never seeded in this fixture) — never an
/// error. `soft` defaults to `true` when omitted from the body.
#[tokio::test]
async fn reselect_reports_outcome() {
    let body = r#"{"group":"core"}"#;
    let request = format!(
        "POST /control/reselect HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer token\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len(),
    );
    let (status, resp_body) = send_raw_http(&request, test_registry(), "token").await;
    assert_eq!(status, 200);
    let json: Value = serde_json::from_str(&resp_body).unwrap();
    assert_eq!(json["group"], "core");
    let outcome = json["outcome"].as_str().unwrap();
    assert!(outcome == "switched" || outcome == "no_candidate", "unexpected outcome: {json}",);
}

/// A soft reselect requested on a non-cluster group (`shared_resume = false`)
/// is clamped to a hard switch; the response reports `soft: false` so the
/// caller knows live sessions were NOT migrated. Mirrors
/// `activate_soft_on_non_cluster_group_reports_hard`.
#[tokio::test]
async fn reselect_soft_on_non_cluster_group_reports_hard() {
    let body = r#"{"group":"core","soft":true}"#;
    let request = format!(
        "POST /control/reselect HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer token\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len(),
    );
    let (status, resp_body) = send_raw_http(&request, test_registry(), "token").await;
    assert_eq!(status, 200);
    let json: Value = serde_json::from_str(&resp_body).unwrap();
    assert_eq!(json["soft"], false, "soft must clamp to hard on a non-cluster group");
}

/// The default (omitted `soft`) is `true`, but on a cluster group it is
/// honoured rather than clamped — mirroring `activate_soft_on_cluster_group_reports_soft`.
#[tokio::test]
async fn reselect_defaults_soft_true_and_honours_cluster_group() {
    let body = r#"{"group":"core"}"#;
    let request = format!(
        "POST /control/reselect HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer token\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len(),
    );
    let (status, resp_body) = send_raw_http(&request, cluster_registry(), "token").await;
    assert_eq!(status, 200);
    let json: Value = serde_json::from_str(&resp_body).unwrap();
    // The fixture's single active-passive candidate pool may report either
    // outcome; only `Switched` carries a `soft` field that reflects the
    // (defaulted) request. `NoCandidate`/`Skipped` report `soft: false`
    // unconditionally (see `reselect_from_json`), so only assert when switched.
    if json["outcome"] == "switched" {
        assert_eq!(
            json["soft"], true,
            "soft must default to true and be honoured on a cluster group"
        );
    }
}

#[tokio::test]
async fn reselect_rejects_bad_method() {
    let (status, body) = send_raw_http(
        "GET /control/reselect HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer token\r\nConnection: close\r\n\r\n",
        test_registry(),
        "token",
    )
    .await;
    assert_eq!(status, 405);
    assert!(body.contains("use POST"));
}

/// A control body larger than [`MAX_REQUEST_BODY_BYTES`] must be rejected with
/// 413 instead of being buffered whole. The control listener admits 16
/// concurrent connections, so an unbounded `collect()` lets an authorised peer
/// (or one racing the bearer check) pin 16 × body bytes of heap at will.
#[tokio::test]
async fn rejects_body_over_the_limit() {
    // Announce a body twice the ceiling, then stream just past the ceiling:
    // the answer must come from the limit, without the remaining announced
    // megabytes ever being sent — let alone buffered.
    let announced = MAX_REQUEST_BODY_BYTES * 2;
    let head = format!(
        "POST /control/activate HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer token\r\n\
         Content-Type: application/json\r\nContent-Length: {announced}\r\n\
         Connection: close\r\n\r\n",
    );
    let parts = vec![head.into_bytes(), vec![b'a'; MAX_REQUEST_BODY_BYTES], vec![b'a'; 1]];
    let state = control_state(test_registry(), "token");
    let (status, _body) = streamed_request(parts, move |stream| async move {
        let _ = handle_connection(stream, state).await;
    })
    .await;
    assert_eq!(status, 413, "oversized control body must be rejected, not buffered");
}

/// The same endpoint still accepts a normal-sized body — the limit must not
/// regress ordinary control traffic.
#[tokio::test]
async fn accepts_body_under_the_limit() {
    let body = r#"{"group":"core","uplink":"uplink-02","transport":"tcp"}"#;
    let request = format!(
        "POST /control/activate HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer token\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len(),
    );
    let (status, _body) = send_raw_http(&request, test_registry(), "token").await;
    assert_eq!(status, 200);
}

#[tokio::test]
async fn endpoint_requires_auth() {
    let (status, _body) = send_raw_http(
        "GET /control/topology HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        test_registry(),
        "token",
    )
    .await;
    assert_eq!(status, 401);
}

#[tokio::test]
async fn endpoint_rejects_bad_method() {
    let (status, body) = send_raw_http(
        "PUT /control/summary HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer token\r\nConnection: close\r\n\r\n",
        test_registry(),
        "token",
    )
    .await;
    assert_eq!(status, 405);
    assert!(body.contains("use GET"));
}

#[tokio::test]
async fn endpoint_serializes_topology() {
    let (status, body) = send_raw_http(
        "GET /control/topology HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer token\r\nConnection: close\r\n\r\n",
        test_registry(),
        "token",
    )
    .await;
    assert_eq!(status, 200);
    let json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["instance"]["groups"][0]["name"], "core");
    assert!(
        json["instance"]["groups"][0]["uplinks"][0]
            .get("active_global")
            .is_some()
    );
}

fn test_registry() -> UplinkRegistry {
    let addr: SocketAddr = (Ipv4Addr::LOCALHOST, 8388).into();
    let manager = UplinkManager::new_for_test(
        "core",
        vec![test_uplink("uplink-01", addr), test_uplink("uplink-02", addr)],
        probe_disabled(),
        lb(),
    )
    .unwrap();
    UplinkRegistry::from_single_manager(manager)
}

/// Like [`test_registry`] but a cluster group (`shared_resume = true`), so an
/// operator soft switch is honoured rather than clamped to a hard one.
fn cluster_registry() -> UplinkRegistry {
    let addr: SocketAddr = (Ipv4Addr::LOCALHOST, 8388).into();
    let mut cluster_lb = lb();
    cluster_lb.shared_resume = true;
    let manager = UplinkManager::new_for_test(
        "core",
        vec![test_uplink("uplink-01", addr), test_uplink("uplink-02", addr)],
        probe_disabled(),
        cluster_lb,
    )
    .unwrap();
    UplinkRegistry::from_single_manager(manager)
}

/// Build a `ControlState` for the raw-socket helpers below.
fn control_state(uplinks: UplinkRegistry, token: &str) -> Arc<ControlState> {
    Arc::new(ControlState {
        token: token.to_string(),
        uplinks,
        config_path: None,
        config_write_lock: tokio::sync::Mutex::new(()),
        apply: None,
    })
}

async fn send_raw_http(raw_request: &str, uplinks: UplinkRegistry, token: &str) -> (u16, String) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = control_state(uplinks, token);
    let server_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        handle_connection(stream, state).await.unwrap();
    });

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    client.write_all(raw_request.as_bytes()).await.unwrap();

    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    server_task.await.unwrap();

    let response = String::from_utf8(response).unwrap();
    let mut parts = response.splitn(2, "\r\n\r\n");
    let head = parts.next().unwrap_or_default();
    let body = parts.next().unwrap_or_default().to_string();
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, body)
}

#[tokio::test]
async fn test_control_config_get_and_patch() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("config.toml");
    let initial_toml = r#"
[probe]
interval_secs = 30
timeout_secs = 5
min_failures = 3

[socks5]
listen = "127.0.0.1:1080"

[dial]
timeout_secs = 10
"#;
    tokio::fs::write(&cfg_path, initial_toml).await.unwrap();

    let state = Arc::new(ControlState {
        token: "token".to_string(),
        uplinks: test_registry(),
        config_path: Some(cfg_path.clone()),
        config_write_lock: tokio::sync::Mutex::new(()),
        apply: None,
    });

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();

    // 1. GET /control/config
    let state_clone = Arc::clone(&state);
    let srv_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        handle_connection(stream, state_clone).await.unwrap();
    });

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    client
        .write_all(b"GET /control/config HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer token\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    srv_task.await.unwrap();

    let resp_str = String::from_utf8(resp).unwrap();
    assert!(resp_str.contains("200 OK"));
    assert!(resp_str.contains("\"interval_secs\":30"));
    assert!(resp_str.contains("\"listen\":\"127.0.0.1:1080\""));

    // 2. PATCH /control/config
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state_clone = Arc::clone(&state);
    let srv_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        handle_connection(stream, state_clone).await.unwrap();
    });

    let patch_body = r#"{"probe":{"interval_secs":60,"http_urls":["https://example.com/204"]},"dial":{"timeout_secs":15}}"#;
    let req = format!(
        "PATCH /control/config HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer token\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        patch_body.len(),
        patch_body
    );

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    client.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    srv_task.await.unwrap();

    let resp_str = String::from_utf8(resp).unwrap();
    assert!(resp_str.contains("200 OK"));

    let updated_file = tokio::fs::read_to_string(&cfg_path).await.unwrap();
    assert!(updated_file.contains("interval_secs = 60"));
    assert!(updated_file.contains("https://example.com/204"));
    assert!(updated_file.contains("timeout_secs = 15"));
}

#[tokio::test]
async fn test_control_config_extract_and_patch_outline_probe_tls() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("config.toml");
    let initial_toml = r#"
[outline.probe]
interval_secs = 30
timeout_secs = 5

[outline.probe.tls]
targets = [
  "www.instagram.com",
  "www.youtube.com",
  "api.telegram.org",
]
"#;
    tokio::fs::write(&cfg_path, initial_toml).await.unwrap();

    let state = Arc::new(ControlState {
        token: "token".to_string(),
        uplinks: test_registry(),
        config_path: Some(cfg_path.clone()),
        config_write_lock: tokio::sync::Mutex::new(()),
        apply: None,
    });

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();

    // 1. GET /control/config
    let state_clone = Arc::clone(&state);
    let srv_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        handle_connection(stream, state_clone).await.unwrap();
    });

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    client
        .write_all(b"GET /control/config HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer token\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    srv_task.await.unwrap();

    let resp_str = String::from_utf8(resp).unwrap();
    assert!(resp_str.contains("200 OK"));
    assert!(resp_str.contains("www.instagram.com"));
    assert!(resp_str.contains("www.youtube.com"));
    assert!(resp_str.contains("api.telegram.org"));

    // 2. PATCH /control/config
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state_clone = Arc::clone(&state);
    let srv_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        handle_connection(stream, state_clone).await.unwrap();
    });

    let patch_body =
        r#"{"probe":{"tls_targets":["www.instagram.com","api.telegram.org","new-target.org"]}}"#;
    let req = format!(
        "PATCH /control/config HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer token\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        patch_body.len(),
        patch_body
    );

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    client.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    srv_task.await.unwrap();

    let resp_str = String::from_utf8(resp).unwrap();
    assert!(resp_str.contains("200 OK"));

    let updated_file = tokio::fs::read_to_string(&cfg_path).await.unwrap();
    assert!(updated_file.contains("new-target.org"));
    // Ensure it remained under [outline.probe.tls] or outline table, not root
    assert!(!updated_file.starts_with("[probe.tls]"));
}

#[tokio::test]
async fn control_config_socks5_users_crud() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("config.toml");

    let initial_toml = r#"
[socks5]
listen = "127.0.0.1:1080"

[[socks5.users]]
username = "existing_user"
password = "secret_password"
"#;
    tokio::fs::write(&cfg_path, initial_toml).await.unwrap();

    let state = Arc::new(ControlState {
        token: "token".to_string(),
        uplinks: test_registry(),
        config_path: Some(cfg_path.clone()),
        config_write_lock: tokio::sync::Mutex::new(()),
        apply: None,
    });

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();

    // 1. GET /control/config
    let state_clone = Arc::clone(&state);
    let srv_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        handle_connection(stream, state_clone).await.unwrap();
    });

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    client
        .write_all(b"GET /control/config HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer token\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    srv_task.await.unwrap();

    let resp_str = String::from_utf8(resp).unwrap();
    assert!(resp_str.contains("200 OK"));
    assert!(resp_str.contains(r#""username":"existing_user""#));
    assert!(resp_str.contains(r#""has_password":true"#));
    assert!(!resp_str.contains("secret_password")); // passwords are never exposed

    // 2. PATCH /control/config: preserve existing user's password with "********" and add new user
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state_clone = Arc::clone(&state);
    let srv_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        handle_connection(stream, state_clone).await.unwrap();
    });

    let patch_body = r#"{
        "socks5": {
            "users": [
                { "username": "existing_user", "password": "********" },
                { "username": "new_user", "password": "new_secret_123" }
            ]
        }
    }"#;
    let req = format!(
        "PATCH /control/config HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer token\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        patch_body.len(),
        patch_body
    );

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    client.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    srv_task.await.unwrap();

    let resp_str = String::from_utf8(resp).unwrap();
    assert!(resp_str.contains("200 OK"));

    let updated_file = tokio::fs::read_to_string(&cfg_path).await.unwrap();
    assert!(updated_file.contains("username = \"existing_user\""));
    assert!(updated_file.contains("password = \"secret_password\""));
    assert!(updated_file.contains("username = \"new_user\""));
    assert!(updated_file.contains("password = \"new_secret_123\""));
}

#[tokio::test]
async fn patch_config_updates_network_policy_and_tun_tcp() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("config.toml");
    tokio::fs::write(
        &cfg_path,
        r#"[outline]
ipv4_only = false

[tun]
name = "tun0"
"#,
    )
    .await
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(ControlState {
        token: "token".to_string(),
        uplinks: test_registry(),
        config_path: Some(cfg_path.clone()),
        config_write_lock: tokio::sync::Mutex::new(()),
        apply: None,
    });

    let state_clone = Arc::clone(&state);
    let srv_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        handle_connection(stream, state_clone).await.unwrap();
    });

    let patch_body = r#"{
        "ipv4_only": true,
        "ipv6_first": false,
        "direct_ipv6_prefix_interface": "eth0",
        "udp_recv_buf_bytes": 4194304,
        "tun": {
            "pmtud_emit_below_quic_initial": true,
            "tcp": {
                "sniffing": true,
                "carrier_migration": true,
                "downlink_max_mbit": 95,
                "sniff_timeout_ms": 250
            }
        }
    }"#;
    let req = format!(
        "PATCH /control/config HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer token\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        patch_body.len(),
        patch_body
    );

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    client.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    srv_task.await.unwrap();

    let resp_str = String::from_utf8(resp).unwrap();
    assert!(resp_str.contains("200 OK"));

    let updated_file = tokio::fs::read_to_string(&cfg_path).await.unwrap();
    assert!(updated_file.contains("ipv4_only = true"));
    assert!(updated_file.contains("ipv6_first = false"));
    assert!(updated_file.contains("direct_ipv6_prefix_interface = \"eth0\""));
    assert!(updated_file.contains("udp_recv_buf_bytes = 4194304"));
    assert!(updated_file.contains("pmtud_emit_below_quic_initial = true"));
    assert!(updated_file.contains("[tun.tcp]"));
    assert!(updated_file.contains("sniffing = true"));
    assert!(updated_file.contains("carrier_migration = true"));
    assert!(updated_file.contains("downlink_max_mbit = 95"));
    assert!(updated_file.contains("sniff_timeout_ms = 250"));
}

#[tokio::test]
async fn get_and_patch_config_handles_direct_dscp_set_zero_clear_null_and_rejects_64() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("config.toml");
    tokio::fs::write(
        &cfg_path,
        r#"direct_dscp = 46

[socks5]
listen = "127.0.0.1:1080"
"#,
    )
    .await
    .unwrap();

    let state = Arc::new(ControlState {
        token: "token".to_string(),
        uplinks: test_registry(),
        config_path: Some(cfg_path.clone()),
        config_write_lock: tokio::sync::Mutex::new(()),
        apply: None,
    });

    async fn send_http(state: Arc<ControlState>, raw_req: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_connection(stream, state).await.unwrap();
        });
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client.write_all(&raw_req).await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        srv.await.unwrap();
        String::from_utf8(resp).unwrap()
    }

    fn patch_req(body: &str) -> Vec<u8> {
        format!(
            "PATCH /control/config HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer token\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        )
        .into_bytes()
    }

    let get_resp = send_http(
        Arc::clone(&state),
        b"GET /control/config HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer token\r\nConnection: close\r\n\r\n".to_vec(),
    )
    .await;
    assert!(get_resp.contains("200 OK"), "{get_resp}");
    assert!(get_resp.contains("\"direct_dscp\":46"), "{get_resp}");

    let r59 = send_http(Arc::clone(&state), patch_req(r#"{"direct_dscp":59}"#)).await;
    assert!(r59.contains("200 OK"), "{r59}");
    assert!(
        tokio::fs::read_to_string(&cfg_path)
            .await
            .unwrap()
            .contains("direct_dscp = 59")
    );

    // Omitting `direct_dscp` keeps the existing key untouched.
    let r_omit = send_http(Arc::clone(&state), patch_req(r#"{"ipv4_only":true}"#)).await;
    assert!(r_omit.contains("200 OK"), "{r_omit}");
    assert!(
        tokio::fs::read_to_string(&cfg_path)
            .await
            .unwrap()
            .contains("direct_dscp = 59")
    );

    // Boundary 0 stays serialized as `0`, not treated as unset.
    let r0 = send_http(Arc::clone(&state), patch_req(r#"{"direct_dscp":0}"#)).await;
    assert!(r0.contains("200 OK"), "{r0}");
    assert!(
        tokio::fs::read_to_string(&cfg_path)
            .await
            .unwrap()
            .contains("direct_dscp = 0")
    );

    // Out-of-range 64 fails with 400 Bad Request and leaves the file intact.
    let r64 = send_http(Arc::clone(&state), patch_req(r#"{"direct_dscp":64}"#)).await;
    assert!(r64.contains("400 Bad Request"), "{r64}");
    assert!(
        tokio::fs::read_to_string(&cfg_path)
            .await
            .unwrap()
            .contains("direct_dscp = 0")
    );

    // Explicit `null` removes `direct_dscp` from TOML.
    let r_null = send_http(Arc::clone(&state), patch_req(r#"{"direct_dscp":null}"#)).await;
    assert!(r_null.contains("200 OK"), "{r_null}");
    let after_null = tokio::fs::read_to_string(&cfg_path).await.unwrap();
    assert!(!after_null.contains("direct_dscp"), "{after_null}");
}

#[tokio::test]
async fn control_uplinks_http_accepts_valid_dscp_and_rejects_64_on_uplink_or_fallback() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("config.toml");
    tokio::fs::write(
        &cfg_path,
        r#"[[uplink_group]]
name = "core"

[[outline.uplinks]]
name = "uplink-01"
group = "core"
transport = "ws"
tcp_ws_url = "wss://1.2.3.4:8388/tcp"
method = "chacha20-ietf-poly1305"
password = "secret-password-1"
"#,
    )
    .await
    .unwrap();

    let state = Arc::new(ControlState {
        token: "token".to_string(),
        uplinks: test_registry(),
        config_path: Some(cfg_path.clone()),
        config_write_lock: tokio::sync::Mutex::new(()),
        apply: None,
    });

    async fn req(state: Arc<ControlState>, method: &str, body: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_connection(stream, state).await.unwrap();
        });
        let raw = format!(
            "{method} /control/uplinks HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer token\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client.write_all(raw.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        srv.await.unwrap();
        String::from_utf8(resp).unwrap()
    }

    // Invalid POST with dscp = 64 on uplink -> 400 Bad Request
    let bad_post = req(
        Arc::clone(&state),
        "POST",
        r#"{"group":"core","uplink":{"name":"u3","transport":"ws","tcp_ws_url":"wss://3.3.3.3/tcp","method":"chacha20-ietf-poly1305","password":"secret-password-3","dscp":64}}"#,
    )
    .await;
    assert!(bad_post.contains("400 Bad Request"), "{bad_post}");

    // Valid POST with dscp = 59 and fallback dscp = 0 -> 202 Accepted
    let ok_post = req(
        Arc::clone(&state),
        "POST",
        r#"{"group":"core","uplink":{"name":"u3","transport":"ws","tcp_ws_url":"wss://3.3.3.3/tcp","method":"chacha20-ietf-poly1305","password":"secret-password-3","dscp":59,"fallbacks":[{"transport":"ws","tcp_ws_url":"wss://4.4.4.4/tcp","dscp":0}]}}"#,
    )
    .await;
    assert!(ok_post.contains("202 Accepted"), "{ok_post}");

    // Invalid PATCH with dscp = 64 on fallback -> 400 Bad Request
    let bad_patch = req(
        Arc::clone(&state),
        "PATCH",
        r#"{"group":"core","name":"u3","patch":{"fallbacks":[{"transport":"ws","tcp_ws_url":"wss://4.4.4.4/tcp","dscp":64}]}}"#,
    )
    .await;
    assert!(bad_patch.contains("400 Bad Request"), "{bad_patch}");

    // Valid PATCH clearing uplink dscp with null -> 202 Accepted
    let ok_patch = req(
        Arc::clone(&state),
        "PATCH",
        r#"{"group":"core","name":"u3","patch":{"dscp":null}}"#,
    )
    .await;
    assert!(ok_patch.contains("202 Accepted"), "{ok_patch}");
    let rendered = tokio::fs::read_to_string(&cfg_path).await.unwrap();
    let parsed: toml_edit::DocumentMut = rendered.parse().unwrap();
    let arr = parsed["outline"]["uplinks"].as_array_of_tables().unwrap();
    let u3 = arr
        .iter()
        .find(|t| t.get("name").and_then(|v| v.as_str()) == Some("u3"))
        .unwrap();
    assert!(u3.get("dscp").is_none(), "null patch must remove dscp: {rendered}");
}

#[test]
fn topology_xhttp_h1_effective_mode_reports_packet_up_submode() {
    let mut snapshots = snapshot_fixture();
    let uplink = &mut snapshots[0].uplinks[0];
    uplink.transport = "owf".to_string();
    uplink.tcp_mode = Some("xhttp_h2".to_string());
    uplink.h3_tcp_downgrade_until_ms = Some(10_000);
    uplink.tcp_mode_capped_to = Some("xhttp_h1".to_string());
    uplink.tcp_xhttp_submode = Some("stream-one".to_string());
    uplink.tcp_xhttp_submode_block_remaining_ms = None;
    uplink.configured_wire_chain = vec![outline_metrics::WireSnapshot {
        transport: "owf".to_string(),
        tcp_mode: Some("xhttp_h1".to_string()),
        tcp_mode_effective: Some("xhttp_h1".to_string()),
        tcp_downgrade_active: false,
        tcp_xhttp_submode: Some("stream-one".to_string()),
        tcp_xhttp_submode_block_remaining_ms: None,
        udp_mode: Some("xhttp_h1".to_string()),
        udp_mode_effective: Some("xhttp_h1".to_string()),
        udp_downgrade_active: false,
        udp_xhttp_submode: Some("stream-one".to_string()),
        udp_xhttp_submode_block_remaining_ms: None,
    }];

    let topo = super::topology::build_instance_topology(&snapshots);
    let json = serde_json::to_value(&topo).unwrap();
    let u = &json["groups"][0]["uplinks"][0];
    assert_eq!(
        u["tcp_xhttp_submode_effective"].as_str(),
        Some("packet-up"),
        "primary uplink degraded to xhttp_h1 must report effective submode packet-up: {u}"
    );
    let wire = &u["configured_wire_chain"][0];
    assert_eq!(
        wire["tcp_xhttp_submode_effective"].as_str(),
        Some("packet-up"),
        "wire_chain entry with effective mode xhttp_h1 must report packet-up: {wire}"
    );
}

#[test]
fn topology_exposes_carrier_downgrade() {
    let mut snapshots = snapshot_fixture();
    snapshots[0].uplinks[0].carrier_downgrade = true;
    snapshots[0].uplinks[1].carrier_downgrade = false;
    let topo = super::topology::build_instance_topology(&snapshots);
    let json = serde_json::to_value(&topo).unwrap();
    assert_eq!(
        json["groups"][0]["uplinks"][0].get("carrier_downgrade"),
        Some(&serde_json::json!(true))
    );
    assert_eq!(
        json["groups"][0]["uplinks"][1].get("carrier_downgrade"),
        Some(&serde_json::json!(false))
    );
}

#[test]
fn topology_exposes_allow_exit() {
    let mut snapshots = snapshot_fixture();
    snapshots[0].uplinks[0].allow_exit = true;
    snapshots[0].uplinks[1].allow_exit = false;
    let topo = super::topology::build_instance_topology(&snapshots);
    let json = serde_json::to_value(&topo).unwrap();
    assert_eq!(
        json["groups"][0]["uplinks"][0].get("allow_exit"),
        Some(&serde_json::json!(true))
    );
    assert_eq!(
        json["groups"][0]["uplinks"][1].get("allow_exit"),
        Some(&serde_json::json!(false))
    );
}
