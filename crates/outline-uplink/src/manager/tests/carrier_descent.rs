use outline_transport::TransportMode;

use crate::config::UplinkTransport;

use super::*;

const ALL_MODES: [TransportMode; 6] = [
    TransportMode::WsH1,
    TransportMode::WsH2,
    TransportMode::WsH3,
    TransportMode::XhttpH1,
    TransportMode::XhttpH2,
    TransportMode::XhttpH3,
];

#[test]
fn descent_table_matches_the_documented_chains() {
    assert_eq!(one_step_down(TransportMode::WsH3), Some(TransportMode::WsH1));
    assert_eq!(one_step_down(TransportMode::WsH2), Some(TransportMode::WsH1));
    assert_eq!(one_step_down(TransportMode::XhttpH3), Some(TransportMode::XhttpH2));
    assert_eq!(one_step_down(TransportMode::XhttpH2), Some(TransportMode::XhttpH1));
    assert_eq!(one_step_down(TransportMode::WsH1), None);
    assert_eq!(one_step_down(TransportMode::XhttpH1), None);
}

#[test]
fn walk_up_table_matches_the_documented_chains() {
    assert_eq!(one_step_up(TransportMode::WsH1), Some(TransportMode::WsH3));
    assert_eq!(one_step_up(TransportMode::WsH2), Some(TransportMode::WsH3));
    assert_eq!(one_step_up(TransportMode::XhttpH1), Some(TransportMode::XhttpH2));
    assert_eq!(one_step_up(TransportMode::XhttpH2), Some(TransportMode::XhttpH3));
    // Family tops have nothing higher.
    assert_eq!(one_step_up(TransportMode::WsH3), None);
    assert_eq!(one_step_up(TransportMode::XhttpH3), None);
}

#[test]
fn owf_descent_walks_full_h3_h2_h1_ladder() {
    assert_eq!(
        one_step_down_for_transport(UplinkTransport::Owf, TransportMode::XhttpH3),
        Some(TransportMode::XhttpH2)
    );
    assert_eq!(
        one_step_down_for_transport(UplinkTransport::Owf, TransportMode::XhttpH2),
        Some(TransportMode::XhttpH1)
    );
    assert_eq!(one_step_down_for_transport(UplinkTransport::Owf, TransportMode::XhttpH1), None);
    assert!(is_carrier_floor_mode_for_transport(
        UplinkTransport::Owf,
        TransportMode::XhttpH1
    ));
    assert!(!is_carrier_floor_mode_for_transport(
        UplinkTransport::Owf,
        TransportMode::XhttpH2
    ));
    assert!(!is_carrier_floor_mode_for_transport(
        UplinkTransport::Owf,
        TransportMode::XhttpH3
    ));
}

#[tokio::test]
async fn owf_h1_flow_cap_reached_does_not_penalize_uplink_health() {
    use std::time::Duration;

    use outline_transport::OwfH1FlowCapReached;

    use crate::config::{LoadBalancingMode, RoutingScope};
    use crate::types::{TransportKind, UplinkManager};

    let mut lb = crate::tests::fallback::make_lb(Duration::from_secs(60));
    lb.mode = LoadBalancingMode::ActivePassive;
    lb.routing_scope = RoutingScope::Global;
    let manager = UplinkManager::new_for_test(
        "strict",
        vec![crate::tests::make_uplink("up-owf", "wss://example.com/tcp")],
        crate::tests::fallback::make_probe(2),
        lb,
    )
    .unwrap();

    for _ in 0..4 {
        let err = anyhow::anyhow!("cap reached").context(OwfH1FlowCapReached);
        manager
            .report_runtime_failure_for_wire(0, TransportKind::Tcp, 0, &err)
            .await;
    }

    let status = manager.read_status_for_test(0);
    assert_eq!(
        status.tcp.consecutive_runtime_failures, 0,
        "OwfH1FlowCapReached must not increment consecutive_runtime_failures"
    );
    assert_ne!(
        status.tcp.healthy,
        Some(false),
        "OwfH1FlowCapReached must not flip status.tcp.healthy to Some(false)"
    );
}

#[tokio::test]
async fn owf_primary_wire_effective_udp_mode_honours_carrier_descent() {
    use std::time::Duration;

    use crate::config::{OwfSecret, UplinkTransport};
    use crate::types::{TransportKind, UplinkManager};

    let mut uplink = crate::tests::make_uplink("up-owf-udp", "wss://example.com/tcp");
    uplink.transport = UplinkTransport::Owf;
    uplink.owf_url = Some("https://example.com:443/api/v1/sync".parse().unwrap());
    uplink.owf_mode = TransportMode::XhttpH3;
    uplink.owf_secret = Some(OwfSecret::from_bytes([0x55; 32]));
    uplink.carrier_downgrade = true;

    let lb = crate::tests::fallback::make_lb(Duration::from_secs(60));
    let manager = UplinkManager::new_for_test(
        "owf-udp-descent",
        vec![uplink],
        crate::tests::fallback::make_probe(2),
        lb,
    )
    .unwrap();

    assert_eq!(manager.effective_udp_mode_for_wire(0, 0).await, TransportMode::XhttpH3);

    // Trigger runtime UDP failures on wire 0 to descend XhttpH3 -> XhttpH2.
    for _ in 0..3 {
        let err = anyhow::anyhow!("QUIC H3 UDP carrier broken");
        manager
            .report_runtime_failure_for_wire(0, TransportKind::Udp, 0, &err)
            .await;
    }

    assert_eq!(
        manager.effective_udp_mode_for_wire(0, 0).await,
        TransportMode::XhttpH2,
        "OWF primary wire effective_udp_mode must honour UDP carrier descent"
    );
}

#[test]
fn descent_stays_in_family_and_strictly_lowers_rank() {
    for mode in ALL_MODES {
        if let Some(next) = one_step_down(mode) {
            assert!(family(next) == family(mode), "descent must not change family");
            assert!(rank(next) < rank(mode), "descent must strictly lower rank");
        }
    }
}

#[test]
fn walk_up_stays_in_family_and_strictly_raises_rank() {
    for mode in ALL_MODES {
        if let Some(next) = one_step_up(mode) {
            assert!(family(next) == family(mode), "walk-up must not change family");
            assert!(rank(next) > rank(mode), "walk-up must strictly raise rank");
        }
    }
}

#[test]
fn floor_predicate_matches_descent_exhaustion() {
    for mode in ALL_MODES {
        assert_eq!(is_carrier_floor_mode(mode), one_step_down(mode).is_none());
    }
    assert!(is_carrier_floor_mode(TransportMode::WsH1));
    assert!(is_carrier_floor_mode(TransportMode::XhttpH1));
    assert!(!is_carrier_floor_mode(TransportMode::WsH3));
}

#[test]
fn every_descent_is_reversible_within_the_ws_and_xhttp_chains() {
    // Walking down then up returns to the starting carrier for every
    // active step in the WsH3<->WsH1 and XhttpH3<->XhttpH2<->XhttpH1 chains.
    for mode in [
        TransportMode::WsH1,
        TransportMode::WsH3,
        TransportMode::XhttpH1,
        TransportMode::XhttpH2,
        TransportMode::XhttpH3,
    ] {
        if let Some(down) = one_step_down(mode) {
            assert_eq!(one_step_up(down), Some(mode));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn owf_tcp_h2_holds_for_full_window_despite_successful_h3_probes() {
    use std::time::Duration;

    use crate::config::OwfSecret;
    use crate::types::{TransportKind, UplinkManager};

    let mut uplink = crate::tests::make_uplink("owf", "wss://example.com/tcp");
    uplink.transport = UplinkTransport::Owf;
    uplink.owf_url = Some("https://example.com/owf".parse().unwrap());
    uplink.owf_mode = TransportMode::XhttpH3;
    uplink.owf_secret = Some(OwfSecret::from_bytes([0x55; 32]));
    uplink.carrier_downgrade = true;
    uplink.shuffle_wires = false;

    let mut lb = crate::tests::fallback::make_lb(Duration::from_secs(180));
    lb.mode_downgrade_duration = Duration::from_secs(180);
    let manager = UplinkManager::new_for_test(
        "owf-h2-hold",
        vec![uplink],
        crate::tests::fallback::make_probe(2),
        lb,
    )
    .unwrap();
    let tcp = TransportKind::Tcp;
    manager
        .report_runtime_failure(0, tcp, &anyhow::anyhow!("H3 carrier broke"))
        .await;
    assert_eq!(manager.effective_tcp_mode_for_wire(0, 0).await, TransportMode::XhttpH2);

    for _ in 0..2 {
        tokio::time::advance(Duration::from_secs(10)).await;
        manager.note_recovery_probe_success(0, tcp);
    }
    assert_eq!(manager.effective_tcp_mode_for_wire(0, 0).await, TransportMode::XhttpH2);
    tokio::time::advance(Duration::from_secs(159)).await;
    assert_eq!(manager.effective_tcp_mode_for_wire(0, 0).await, TransportMode::XhttpH2);
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(manager.effective_tcp_mode_for_wire(0, 0).await, TransportMode::XhttpH3);
}
