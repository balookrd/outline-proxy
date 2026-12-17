//! Endpoint-extraction tests for the cert-check loop.

use outline_transport::FingerprintProfileStrategy as Strategy;
use url::Url;

use super::{format_cert_endpoint, uplink_tls_endpoints};
use crate::config::{CipherKind, FallbackTransport, TransportMode, UplinkConfig, UplinkTransport};
use crate::probe::endpoint::Endpoint;

fn ws_uplink(name: &str, tcp_url: &str, udp_url: &str) -> UplinkConfig {
    UplinkConfig {
        name: name.to_string(),
        transport: UplinkTransport::Ss,
        tcp_ws_url: Some(Url::parse(tcp_url).unwrap()),
        tcp_xhttp_url: None,
        tcp_mode: TransportMode::WsH1,
        udp_ws_url: Some(Url::parse(udp_url).unwrap()),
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

fn vless_xhttp_uplink(name: &str, xhttp_url: &str) -> UplinkConfig {
    let mut u = ws_uplink(name, "wss://unused/tcp", "wss://unused/udp");
    u.transport = UplinkTransport::Vless;
    u.tcp_ws_url = None;
    u.udp_ws_url = None;
    u.vless_xhttp_url = Some(Url::parse(xhttp_url).unwrap());
    u.vless_mode = TransportMode::XhttpH3;
    u.vless_id = Some([0u8; 16]);
    u
}

/// VLESS-over-WS fallback wire pointing at `host` (port 443 unless the URL
/// carries one). Mirrors the real `[[outline.uplinks.fallbacks]]` shape.
fn vless_ws_fallback(host: &str) -> FallbackTransport {
    FallbackTransport {
        transport: UplinkTransport::Vless,
        tcp_ws_url: None,
        tcp_xhttp_url: None,
        tcp_mode: TransportMode::WsH3,
        udp_ws_url: None,
        udp_xhttp_url: None,
        udp_mode: TransportMode::WsH3,
        vless_ws_url: Some(Url::parse(&format!("wss://{host}/vless")).unwrap()),
        vless_xhttp_url: None,
        vless_mode: TransportMode::WsH3,
        ss_ws_url: None,
        ss_xhttp_url: None,
        ss_mode: None,
        owf_secret: None,
        owf_url: None,
        owf_mode: TransportMode::XhttpH3,
        owf_cookie_name: String::new(),
        vless_id: Some([0u8; 16]),
        cipher: CipherKind::Chacha20IetfPoly1305,
        password: String::new(),
        fwmark: None,
        dscp: None,
        disable_udp_gso: false,
        ipv6_first: false,
        ipv4_only: false,
        fingerprint_profile: None,
    }
}

fn endpoint(host: &str, port: u16) -> Endpoint {
    Endpoint {
        host: host.to_string(),
        port,
        fwmark: None,
        dscp: None,
        ipv6_first: false,
        ipv4_only: false,
        fingerprint_profile: None,
    }
}

#[test]
fn ws_tcp_and_udp_on_same_host_dedupe_to_one_endpoint() {
    let u = ws_uplink("a", "wss://edge.example/tcp", "wss://edge.example/udp");
    assert_eq!(uplink_tls_endpoints(&u), vec![endpoint("edge.example", 443)]);
}

#[test]
fn explicit_port_is_preserved() {
    let u = ws_uplink("a", "wss://edge.example:8443/tcp", "wss://edge.example:8443/udp");
    assert_eq!(uplink_tls_endpoints(&u), vec![endpoint("edge.example", 8443)]);
}

#[test]
fn plain_ws_carries_no_tls_endpoint() {
    let u = ws_uplink("a", "ws://edge.example/tcp", "ws://edge.example/udp");
    assert!(uplink_tls_endpoints(&u).is_empty());
}

#[test]
fn vless_xhttp_collapses_tcp_and_udp_to_one_https_endpoint() {
    let u = vless_xhttp_uplink("a", "https://edge.example/xhttp?mode=stream-one");
    assert_eq!(uplink_tls_endpoints(&u), vec![endpoint("edge.example", 443)]);
}

#[test]
fn fallback_on_a_different_host_adds_a_second_endpoint() {
    let mut u = vless_xhttp_uplink("a", "https://primary.example/xhttp");
    u.fallbacks = vec![vless_ws_fallback("fallback.example")];
    assert_eq!(
        uplink_tls_endpoints(&u),
        vec![endpoint("primary.example", 443), endpoint("fallback.example", 443)],
    );
}

#[test]
fn fallback_sharing_primary_host_is_deduped() {
    let mut u = vless_xhttp_uplink("a", "https://same.example/xhttp");
    u.fallbacks = vec![vless_ws_fallback("same.example")];
    assert_eq!(uplink_tls_endpoints(&u), vec![endpoint("same.example", 443)]);
}

#[test]
fn endpoints_carry_the_fingerprint_profile_of_the_wire_that_dials_them() {
    let mut u = vless_xhttp_uplink("a", "https://primary.example/xhttp");
    u.fingerprint_profile = Some(Strategy::ProcessStable);
    let mut fb = vless_ws_fallback("fallback.example");
    fb.fingerprint_profile = Some(Strategy::Random);
    u.fallbacks = vec![fb];
    let eps = uplink_tls_endpoints(&u);
    assert_eq!(eps.len(), 2);
    assert_eq!(eps[0].fingerprint_profile, Some(Strategy::ProcessStable));
    assert_eq!(eps[1].fingerprint_profile, Some(Strategy::Random));
}

#[test]
fn same_host_with_different_wire_profiles_is_checked_per_profile() {
    let mut u = vless_xhttp_uplink("a", "https://same.example/xhttp");
    let mut fb = vless_ws_fallback("same.example");
    fb.fingerprint_profile = Some(Strategy::Random);
    u.fallbacks = vec![fb];
    assert_eq!(uplink_tls_endpoints(&u).len(), 2);
}

/// The scope the check runs each endpoint under (`dial_in_wire_scope` with the
/// endpoint's own strategy) makes the transport-layer `select` see that
/// strategy, whatever the process-wide one is (unset in tests => no profile).
#[tokio::test]
async fn check_scope_makes_select_follow_the_endpoint_strategy() {
    let mut u = vless_xhttp_uplink("a", "https://primary.example/xhttp");
    u.fingerprint_profile = Some(Strategy::ProcessStable);
    let eps = uplink_tls_endpoints(&u);
    let url = outline_transport::https_url(&eps[0].host, eps[0].port).unwrap();
    let scoped = crate::dial::dial_in_wire_scope(&u, eps[0].fingerprint_profile, async {
        outline_transport::fingerprint_profile::select(&url).is_some()
    })
    .await;
    assert!(scoped, "the endpoint's strategy must be in effect during the check");
    let inherited = crate::dial::dial_in_wire_scope(&u, None, async {
        outline_transport::fingerprint_profile::select(&url).is_some()
    })
    .await;
    assert!(!inherited, "no pinned strategy inherits the (unset) process default");
}

#[test]
fn format_cert_endpoint_handles_hostname_ipv4_and_ipv6() {
    assert_eq!(format_cert_endpoint("ss2.example.com", 5443), "ss2.example.com:5443");
    assert_eq!(format_cert_endpoint("192.0.2.10", 443), "192.0.2.10:443");
    assert_eq!(format_cert_endpoint("2001:db8::1", 443), "[2001:db8::1]:443");
    assert_eq!(format_cert_endpoint("[2001:db8::1]", 443), "[2001:db8::1]:443");
}
