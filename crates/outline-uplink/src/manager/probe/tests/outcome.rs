use std::time::Duration;

use crate::config::{DnsProbeConfig, TransportMode, UplinkTransport};
use crate::manager::probe::outcome::ProbeOutcome;
use crate::tests::fallback::{make_lb, make_probe};
use crate::types::UplinkManager;

fn owf_manager(min_failures: usize, ws_enabled: bool, dns_configured: bool) -> UplinkManager {
    let mut uplink = crate::tests::make_uplink("edge.example.com", "https://edge.example.com/owf");
    uplink.transport = UplinkTransport::Owf;
    uplink.owf_url = Some("https://edge.example.com:443/owf".parse().unwrap());
    uplink.owf_secret = Some(outline_wire::owf::OwfSecret::from_bytes([0x42; 32]));
    uplink.owf_cookie_name = "sid".to_string();
    let mut probe = make_probe(min_failures);
    probe.ws.enabled = ws_enabled;
    if dns_configured {
        probe.dns = Some(DnsProbeConfig {
            server: "1.1.1.1".to_string(),
            port: 53,
            name: "example.com".to_string(),
        });
    }
    UplinkManager::new_for_test("main", vec![uplink], probe, make_lb(Duration::from_secs(60)))
        .unwrap()
}

fn outcome(
    tcp_ok: bool,
    tcp_carrier_ok: bool,
    udp_carrier_ok: bool,
    dns_probe_ok: Option<bool>,
) -> ProbeOutcome {
    outcome_with_udp(tcp_ok, tcp_carrier_ok, false, udp_carrier_ok, dns_probe_ok)
}

fn outcome_with_udp(
    tcp_ok: bool,
    tcp_carrier_ok: bool,
    udp_ok: bool,
    udp_carrier_ok: bool,
    dns_probe_ok: Option<bool>,
) -> ProbeOutcome {
    ProbeOutcome {
        tcp_ok,
        tcp_carrier_ok,
        udp_ok,
        udp_carrier_ok,
        udp_applicable: true,
        dns_probe_ok,
        tcp_latency: None,
        udp_latency: None,
        tcp_downgraded_from: None,
        udp_downgraded_from: None,
    }
}

fn apply(manager: &UplinkManager, outcome: ProbeOutcome) {
    let uplink = manager.uplinks()[0].clone();
    let mut tcp_recovery = Vec::new();
    let mut udp_recovery = Vec::new();
    let _ = manager.process_probe_ok(
        0,
        &uplink,
        outcome,
        TransportMode::XhttpH3,
        TransportMode::XhttpH3,
        &mut tcp_recovery,
        &mut udp_recovery,
    );
}

fn gate_keys(manager: &UplinkManager) -> Vec<String> {
    manager.inner.owf_reset_gates.lock().keys().cloned().collect()
}

#[test]
fn single_owf_probe_failure_does_not_reset_pooled_carriers() {
    let manager = owf_manager(2, true, false);
    apply(&manager, outcome(false, false, false, None));
    assert!(
        gate_keys(&manager).is_empty(),
        "one failed probe below min_failures must not evict pooled OWF carriers"
    );

    apply(&manager, outcome(false, false, false, None));
    assert!(
        gate_keys(&manager).iter().any(|key| key == "edge.example.com:443"),
        "repeated carrier failures at min_failures should allow the reset gate"
    );
}

#[test]
fn application_failure_does_not_count_toward_carrier_reset_min_failures() {
    let manager = owf_manager(2, true, false);
    apply(&manager, outcome_with_udp(false, true, true, true, None));
    assert!(gate_keys(&manager).is_empty());

    apply(&manager, outcome_with_udp(false, false, true, true, None));
    assert!(
        gate_keys(&manager).is_empty(),
        "one carrier failure after an application failure is still below min_failures=2"
    );

    apply(&manager, outcome_with_udp(false, false, true, true, None));
    assert!(
        gate_keys(&manager).iter().any(|key| key == "edge.example.com:443"),
        "two consecutive carrier failures should open the reset gate"
    );
}

#[tokio::test]
async fn network_reset_clears_owf_carrier_failure_streak() {
    let manager = owf_manager(2, true, false);
    apply(&manager, outcome(false, false, false, None));
    assert!(gate_keys(&manager).is_empty());

    manager.reset_for_network_change().await;

    apply(&manager, outcome(false, false, false, None));
    assert!(
        gate_keys(&manager).is_empty(),
        "a single carrier failure after network change must not continue the old streak"
    );
}

#[test]
fn dns_probe_timeout_does_not_reset_owf_carriers() {
    let manager = owf_manager(1, false, true);
    apply(&manager, outcome(true, true, false, Some(false)));
    assert!(
        gate_keys(&manager).is_empty(),
        "a DNS failure must not be misread as a stalled OWF carrier"
    );
}

#[test]
fn disabled_carrier_probe_does_not_reset_owf_carriers_on_app_timeout() {
    let manager = owf_manager(1, false, false);
    apply(&manager, outcome(false, false, false, None));
    assert!(
        gate_keys(&manager).is_empty(),
        "without a dedicated carrier probe an app failure is not proof of a stalled carrier"
    );
}
