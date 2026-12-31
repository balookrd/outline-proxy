use std::time::Duration;

use anyhow::anyhow;
use outline_transport::TransportMode;

use crate::config::{LoadBalancingConfig, LoadBalancingMode, RoutingScope, UplinkConfig};
use crate::manager::mode_downgrade::ModeDowngradeTrigger;
use crate::manager::probe::outcome::ProbeOutcome;
use crate::tests::fallback::{make_probe, vless_xhttp_primary};
use crate::types::{TransportKind, UplinkManager};

fn strict_manager(uplink: UplinkConfig) -> UplinkManager {
    let mut lb = LoadBalancingConfig {
        mode: LoadBalancingMode::ActivePassive,
        routing_scope: RoutingScope::Global,
        mode_downgrade_duration: Duration::from_secs(60),
        ..crate::tests::fallback::make_lb(Duration::from_secs(60))
    };
    lb.mode = LoadBalancingMode::ActivePassive;
    UplinkManager::new_for_test("test", vec![uplink], make_probe(2), lb).unwrap()
}

fn ok_outcome(
    tcp_downgraded_from: Option<TransportMode>,
    udp_downgraded_from: Option<TransportMode>,
) -> ProbeOutcome {
    ProbeOutcome {
        tcp_ok: true,
        tcp_carrier_ok: true,
        udp_ok: true,
        udp_carrier_ok: true,
        udp_applicable: true,
        dns_probe_ok: None,
        tcp_latency: Some(Duration::from_millis(20)),
        udp_latency: Some(Duration::from_millis(20)),
        tcp_downgraded_from,
        udp_downgraded_from,
    }
}

#[tokio::test]
async fn recovery_probe_does_not_credit_downgraded_xhttp_h3_success() {
    let manager = strict_manager(vless_xhttp_primary());
    let uplink = manager.uplinks()[0].clone();
    let trigger_err = anyhow!("h3 transport failed");

    manager.extend_mode_downgrade(
        0,
        TransportKind::Tcp,
        ModeDowngradeTrigger::RuntimeFailure(&trigger_err),
    );
    manager.extend_mode_downgrade(
        0,
        TransportKind::Udp,
        ModeDowngradeTrigger::RuntimeFailure(&trigger_err),
    );
    assert_eq!(manager.effective_tcp_mode(0).await, TransportMode::XhttpH2);
    assert_eq!(manager.effective_udp_mode(0).await, TransportMode::XhttpH2);

    // Even 2 consecutive "tcp_ok / udp_ok" outcomes that silently fell back to H2
    // must NOT clear the XhttpH3 downgrade cap.
    for _ in 0..2 {
        manager.apply_h3_recovery_probe_outcome(
            0,
            &uplink,
            TransportKind::Tcp,
            Ok(ok_outcome(Some(TransportMode::XhttpH3), None)),
        );
        manager.apply_h3_recovery_probe_outcome(
            0,
            &uplink,
            TransportKind::Udp,
            Ok(ok_outcome(None, Some(TransportMode::XhttpH3))),
        );
    }

    assert_eq!(
        manager.effective_tcp_mode(0).await,
        TransportMode::XhttpH2,
        "downgraded TCP recovery probe must keep XhttpH2 cap"
    );
    assert_eq!(
        manager.effective_udp_mode(0).await,
        TransportMode::XhttpH2,
        "downgraded UDP recovery probe must keep XhttpH2 cap"
    );

    // Un-downgraded recovery probes (2 consecutive) DO clear the cap.
    for _ in 0..2 {
        manager.apply_h3_recovery_probe_outcome(
            0,
            &uplink,
            TransportKind::Tcp,
            Ok(ok_outcome(None, None)),
        );
        manager.apply_h3_recovery_probe_outcome(
            0,
            &uplink,
            TransportKind::Udp,
            Ok(ok_outcome(None, None)),
        );
    }

    assert_eq!(
        manager.effective_tcp_mode(0).await,
        TransportMode::XhttpH3,
        "un-downgraded TCP recovery probe must restore XhttpH3"
    );
    assert_eq!(
        manager.effective_udp_mode(0).await,
        TransportMode::XhttpH3,
        "un-downgraded UDP recovery probe must restore XhttpH3"
    );
}

#[tokio::test]
async fn recovery_probe_credits_carrier_ok_even_when_app_probe_failed() {
    let manager = strict_manager(vless_xhttp_primary());
    let uplink = manager.uplinks()[0].clone();
    let trigger_err = anyhow!("h3 transport failed");

    manager.extend_mode_downgrade(
        0,
        TransportKind::Tcp,
        ModeDowngradeTrigger::RuntimeFailure(&trigger_err),
    );
    manager.extend_mode_downgrade(
        0,
        TransportKind::Udp,
        ModeDowngradeTrigger::RuntimeFailure(&trigger_err),
    );

    let carrier_only_ok = || ProbeOutcome {
        tcp_ok: false,
        tcp_carrier_ok: true,
        udp_ok: false,
        udp_carrier_ok: true,
        udp_applicable: true,
        dns_probe_ok: None,
        tcp_latency: None,
        udp_latency: None,
        tcp_downgraded_from: None,
        udp_downgraded_from: None,
    };

    for _ in 0..2 {
        manager.apply_h3_recovery_probe_outcome(
            0,
            &uplink,
            TransportKind::Tcp,
            Ok(carrier_only_ok()),
        );
        manager.apply_h3_recovery_probe_outcome(
            0,
            &uplink,
            TransportKind::Udp,
            Ok(carrier_only_ok()),
        );
    }

    assert_eq!(
        manager.effective_tcp_mode(0).await,
        TransportMode::XhttpH3,
        "TCP carrier recovery probe must restore XhttpH3 when tcp_carrier_ok=true even if target probe failed"
    );
    assert_eq!(
        manager.effective_udp_mode(0).await,
        TransportMode::XhttpH3,
        "UDP carrier recovery probe must restore XhttpH3 when udp_carrier_ok=true even if target probe failed"
    );
}
