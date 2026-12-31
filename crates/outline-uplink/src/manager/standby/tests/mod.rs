//! Which carrier a fresh / migration dial asks for.
//!
//! Regression cover for the field failure where every TUN TCP flow rescued
//! from a collapsed H3 carrier landed on `ws_h2` and stayed there: the carrier
//! death that triggers the migration also caps the uplink's mode one rank down
//! (`ws_h3` → `ws_h2`) for `mode_downgrade_duration`, so a migration dial that
//! honours the cap is guaranteed the TCP-over-TCP carrier — and nothing ever
//! migrates a live flow back up. Prod bore this out: migrated flows took h2 in
//! 45–63% of dials against 0.04–0.36% for ordinary ones.

use std::time::Duration;

use url::Url;

use crate::config::{
    CipherKind, FallbackTransport, LoadBalancingConfig, LoadBalancingMode, ProbeConfig,
    RoutingScope, TransportMode, UplinkConfig, UplinkTransport, VlessUdpMuxLimits, WsProbeConfig,
};
use crate::manager::mode_downgrade::ModeDowngradeTrigger;
use crate::types::{TransportKind, UplinkCandidate, UplinkManager};

/// Single-wire SS uplink dialing `ws_h3` — the shape of the field uplink whose
/// shared H3 carrier collapses.
fn h3_uplink() -> UplinkConfig {
    UplinkConfig {
        name: "exit-a".to_string(),
        transport: UplinkTransport::Ss,
        tcp_xhttp_url: Some(Url::parse("wss://live.example.com/primary/tcp").unwrap()),
        tcp_mode: TransportMode::XhttpH3,
        udp_xhttp_url: Some(Url::parse("wss://live.example.com/primary/udp").unwrap()),
        udp_mode: TransportMode::XhttpH3,
        vless_xhttp_url: None,
        vless_mode: TransportMode::XhttpH1,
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

pub(super) fn lb() -> LoadBalancingConfig {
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
        bypass_when_down: false,
        reselect_at: Vec::new(),
        reselect_interval: None,
        reselect_sync: false,
    }
}

pub(super) fn probe_cfg() -> ProbeConfig {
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

fn manager() -> UplinkManager {
    UplinkManager::new_for_test("main", vec![h3_uplink()], probe_cfg(), lb()).unwrap()
}

fn candidate() -> UplinkCandidate {
    UplinkCandidate { index: 0, uplink: h3_uplink().into() }
}

#[tokio::test]
async fn resume_cancel_attempts_fallback_when_primary_hangs() {
    use std::net::Ipv4Addr;

    use outline_transport::SessionId;
    use outline_wire::owf::OwfSecret;
    use tokio::net::TcpListener;

    let primary = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let fallback = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let fallback_url = format!("http://{}/owf", fallback.local_addr().unwrap())
        .parse()
        .unwrap();
    let mut fallback_wire = fallback_wire_at(&fallback_url);
    fallback_wire.transport = UplinkTransport::Owf;
    fallback_wire.owf_url = Some(fallback_url);
    fallback_wire.owf_mode = TransportMode::XhttpH1;
    fallback_wire.owf_secret = Some(OwfSecret::from_bytes([7; 32]));
    fallback_wire.owf_cookie_name = "sid".to_owned();

    let mut uplink = h3_uplink();
    uplink.transport = UplinkTransport::Owf;
    uplink.owf_url = Some(
        format!("http://{}/owf", primary.local_addr().unwrap())
            .parse()
            .unwrap(),
    );
    uplink.owf_mode = TransportMode::XhttpH1;
    uplink.owf_secret = Some(OwfSecret::from_bytes([7; 32]));
    uplink.owf_cookie_name = "sid".to_owned();
    uplink.fallbacks = vec![fallback_wire];
    let manager =
        UplinkManager::new_for_test("main", vec![uplink.clone()], probe_cfg(), lb()).unwrap();
    let candidate = UplinkCandidate { index: 0, uplink: uplink.into() };

    let cancel = manager.cancel_owf_tcp_resume(&candidate, SessionId::from_bytes([3; 16]));
    tokio::pin!(cancel);
    tokio::select! {
        accepted = fallback.accept() => { accepted.unwrap(); },
        result = &mut cancel => panic!("fallback was not attempted: {result:?}"),
        () = tokio::time::sleep(Duration::from_secs(6)) => panic!("primary consumed the fallback budget"),
    }
}

/// The exact runtime error the field logs show collapsing the shared carrier.
fn h3_connection_collapse() -> anyhow::Error {
    anyhow::anyhow!(
        "websocket read failed: IO error: Connection error: Remote error: \
         ApplicationClose: H3_INTERNAL_ERROR"
    )
}

#[tokio::test]
async fn without_a_cap_both_dial_kinds_ask_for_the_configured_carrier() {
    let manager = manager();
    let candidate = candidate();
    let spec = crate::WireSpec::of(&candidate.uplink, 0).unwrap();

    assert_eq!(
        manager.tcp_dial_mode_for(&candidate, &spec, false).await,
        TransportMode::XhttpH3,
        "an ordinary dial asks for the configured carrier when nothing is capped",
    );
    assert_eq!(
        manager.tcp_dial_mode_for(&candidate, &spec, true).await,
        TransportMode::XhttpH3,
        "so does a migration dial — the bypass is a no-op without a cap",
    );
}

#[tokio::test]
async fn migration_dial_ignores_the_cap_the_carrier_death_just_installed() {
    let manager = manager();
    let candidate = candidate();
    let spec = crate::WireSpec::of(&candidate.uplink, 0).unwrap();

    // The carrier death that triggers a migration is reported as a runtime
    // failure first, which caps this uplink h3 -> h2 for the next 60s.
    let error = h3_connection_collapse();
    manager.extend_mode_downgrade(
        0,
        TransportKind::Tcp,
        ModeDowngradeTrigger::RuntimeFailure(&error),
    );

    assert_eq!(
        manager.tcp_dial_mode_for(&candidate, &spec, false).await,
        TransportMode::XhttpH2,
        "an ordinary dial must still honour the cap — that is what it is for",
    );
    assert_eq!(
        manager.tcp_dial_mode_for(&candidate, &spec, true).await,
        TransportMode::XhttpH3,
        "the migration dial must ask for h3 anyway: honouring the cap here pins \
         the rescued flow to TCP-over-TCP for the rest of its life",
    );
}

/// An SS fallback wire whose carrier is `url` — same shape regardless of
/// whether `url` is a real listener or a closed port, since the caller
/// decides what happens when it is actually dialed.
pub(super) fn fallback_wire_at(url: &Url) -> FallbackTransport {
    FallbackTransport {
        transport: UplinkTransport::Ss,
        tcp_xhttp_url: Some(url.clone()),
        tcp_mode: TransportMode::XhttpH1,
        udp_xhttp_url: Some(url.clone()),
        udp_mode: TransportMode::XhttpH1,
        vless_xhttp_url: None,
        vless_mode: TransportMode::XhttpH1,
        ss_xhttp_url: None,
        ss_mode: None,
        owf_secret: None,
        owf_url: None,
        owf_mode: TransportMode::XhttpH3,
        owf_cookie_name: String::new(),
        vless_id: None,
        cipher: CipherKind::Chacha20IetfPoly1305,
        password: "shared".to_string(),
        fwmark: None,
        dscp: None,
        disable_udp_gso: false,
        ipv6_first: false,
        ipv4_only: false,
        fingerprint_profile: None,
    }
}

/// An SS uplink whose primary is `closed_url` and whose two fallback wires
/// are `wire1_url` (wire 1) and `wire2_url` (wire 2).
fn uplink_with_two_fallbacks(closed_url: &Url, wire1_url: &Url, wire2_url: &Url) -> UplinkConfig {
    UplinkConfig {
        name: "fallback-wire-test".to_string(),
        transport: UplinkTransport::Ss,
        tcp_xhttp_url: Some(closed_url.clone()),
        tcp_mode: TransportMode::XhttpH1,
        udp_xhttp_url: Some(closed_url.clone()),
        udp_mode: TransportMode::XhttpH1,
        vless_xhttp_url: None,
        vless_mode: TransportMode::XhttpH1,
        ss_xhttp_url: None,
        ss_mode: None,
        owf_secret: None,
        owf_url: None,
        owf_mode: TransportMode::XhttpH3,
        owf_cookie_name: String::new(),
        cipher: CipherKind::Chacha20IetfPoly1305,
        password: "shared".to_string(),
        weight: 1.0,
        fwmark: None,
        dscp: None,
        disable_udp_gso: false,
        ipv6_first: false,
        ipv4_only: false,
        vless_id: None,
        fingerprint_profile: None,
        fallbacks: vec![fallback_wire_at(wire1_url), fallback_wire_at(wire2_url)],
        shuffle_wires: false,
        carrier_downgrade: true,
        padding: None,
        shuffle_timer: None,
        allow_exit: true,
    }
}

/// A TCP port that was bound then immediately dropped, so a dial against it
/// fails fast (connection refused) instead of hanging on real network I/O.
pub(super) async fn closed_port_url() -> Url {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let url = Url::parse(&format!("ws://{}/tcp", listener.local_addr().unwrap())).unwrap();
    drop(listener);
    url
}

/// An SS uplink with two fallback wires (wire 1, wire 2): the primary and
/// wire 1 point at closed ports (so a dial can never wander onto them), wire
/// 2 points at `wire2_url` — used by the fallback-wire attribution test,
/// which needs the wire-2 dial to actually succeed against a live mock
/// server so the post-dial bookkeeping (RTT EWMA, loss probe) really runs
/// rather than bailing out at `connect_transport`'s `?`.
pub(super) async fn sample_manager_with_live_wire_two(
    wire2_url: Url,
    mode: TransportMode,
) -> UplinkManager {
    let closed_url = closed_port_url().await;
    let mut uplink = uplink_with_two_fallbacks(&closed_url, &closed_url, &wire2_url);
    uplink.fallbacks[1].tcp_mode = mode;
    uplink.fallbacks[1].udp_mode = mode;
    UplinkManager::new_for_test("test", vec![uplink], probe_cfg(), lb()).unwrap()
}

/// A VLESS fallback wire whose carrier is `url` — never actually dialed by
/// [`sample_manager_with_vless_fallback`]'s tests, since building a VLESS-UDP
/// mux does not dial eagerly (it dials lazily per destination on first
/// packet). What matters here is the *shape*: transport, url and uuid must
/// come from this fallback, not from the parent uplink.
fn vless_fallback_wire_at(url: &Url, uuid: [u8; 16]) -> FallbackTransport {
    FallbackTransport {
        transport: UplinkTransport::Vless,
        tcp_xhttp_url: None,
        tcp_mode: TransportMode::XhttpH1,
        udp_xhttp_url: None,
        udp_mode: TransportMode::XhttpH1,
        vless_xhttp_url: Some(url.clone()),
        vless_mode: TransportMode::XhttpH1,
        ss_xhttp_url: None,
        ss_mode: None,
        owf_secret: None,
        owf_url: None,
        owf_mode: TransportMode::XhttpH3,
        owf_cookie_name: String::new(),
        vless_id: Some(uuid),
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

/// An SS uplink whose primary points at a closed port and whose one fallback
/// (wire 1) is VLESS pointing at `vless_url` — the shape of a fleet uplink
/// whose primary and first fallback are different transport families. The
/// primary being SS (not VLESS) is deliberate: it is what makes a regression
/// to reading `candidate.uplink.transport` instead of `spec.transport`
/// observable — the wrong read would route wire 1 through the SS dial path
/// against the closed primary port instead of building a VLESS mux.
fn uplink_with_vless_fallback(closed_url: &Url, vless_url: &Url, uuid: [u8; 16]) -> UplinkConfig {
    UplinkConfig {
        name: "vless-fallback-udp-test".to_string(),
        transport: UplinkTransport::Ss,
        tcp_xhttp_url: Some(closed_url.clone()),
        tcp_mode: TransportMode::XhttpH1,
        udp_xhttp_url: Some(closed_url.clone()),
        udp_mode: TransportMode::XhttpH1,
        vless_xhttp_url: None,
        vless_mode: TransportMode::XhttpH1,
        ss_xhttp_url: None,
        ss_mode: None,
        owf_secret: None,
        owf_url: None,
        owf_mode: TransportMode::XhttpH3,
        owf_cookie_name: String::new(),
        cipher: CipherKind::Chacha20IetfPoly1305,
        password: "shared".to_string(),
        weight: 1.0,
        fwmark: None,
        dscp: None,
        disable_udp_gso: false,
        ipv6_first: false,
        ipv4_only: false,
        vless_id: None,
        fingerprint_profile: None,
        fallbacks: vec![vless_fallback_wire_at(vless_url, uuid)],
        shuffle_wires: false,
        carrier_downgrade: true,
        padding: None,
        shuffle_timer: None,
        allow_exit: true,
    }
}

/// A manager with one uplink whose primary is SS (closed port) and whose
/// wire 1 is VLESS. `vless_url` need not be routable: the VLESS-UDP branch
/// builds a mux without dialing.
pub(super) async fn sample_manager_with_vless_fallback() -> UplinkManager {
    let closed_url = closed_port_url().await;
    let vless_url = Url::parse("wss://unroutable.invalid/vless").unwrap();
    let uuid = [7u8; 16];
    let uplink = uplink_with_vless_fallback(&closed_url, &vless_url, uuid);
    UplinkManager::new_for_test("test", vec![uplink], probe_cfg(), lb()).unwrap()
}

/// An [`UplinkCandidate`] for uplink `index` on `manager`. UDP dial-path
/// tests use this name for readability at call sites; the construction is
/// transport-agnostic and identical to
/// [`UplinkManager::tcp_candidates_for_test`], which it delegates to rather
/// than duplicating the pattern.
pub(super) async fn udp_candidate_for_test(
    manager: &UplinkManager,
    index: usize,
) -> UplinkCandidate {
    manager.tcp_candidates_for_test(index).await
}

/// `lb()` with `tun_wire_dial` on — the pool-follows-active-wire tests need
/// the gate enabled so `standby_ctx` actually reads `active_wire` instead of
/// pinning to `0`.
fn lb_with_wire_dial() -> LoadBalancingConfig {
    LoadBalancingConfig { tun_wire_dial: true, ..lb() }
}

/// An SS uplink whose primary and three fallback wires (wires 1–3) all point
/// at closed ports — the pool-wire tests never actually dial anything, they
/// only manipulate the pool and the active-wire state directly, so a live
/// listener is unnecessary. `warm_standby_tcp` / `_udp` are left at `lb()`'s
/// `0`: these tests fill the pool through the `fill_pool_for_test` backdoor,
/// not through the real refill loop.
pub(super) async fn sample_manager_with_three_fallbacks() -> UplinkManager {
    sample_manager_with_three_fallbacks_and_lb(lb_with_wire_dial()).await
}

/// Same shape as [`sample_manager_with_three_fallbacks`], but with
/// `tun_wire_dial` left off — the gate-inertness counterpart: a deployed
/// binary with the gate off must keep resolving the pool to wire `0` no
/// matter where `active_wire` has wandered.
pub(super) async fn sample_manager_with_three_fallbacks_gate_off() -> UplinkManager {
    sample_manager_with_three_fallbacks_and_lb(lb()).await
}

/// Same shape as [`sample_manager_with_three_fallbacks`], but with a
/// non-zero warm-standby capacity (`desired`). The push-path tests
/// (`StandbyCtx::try_pool_dialed_stream`) need `desired > 0`: with the
/// default `lb()`'s `warm_standby_tcp = warm_standby_udp = 0`, the
/// capacity check inside `try_pool_dialed_stream` (`guard.len() >=
/// self.desired`, i.e. `0 >= 0`) returns `None` on its own, which would mask
/// a reverted wire-marker check behind an unrelated "pool already full"
/// short-circuit.
pub(super) async fn sample_manager_with_three_fallbacks_and_standby_capacity(
    capacity: usize,
) -> UplinkManager {
    let lb = LoadBalancingConfig {
        tun_wire_dial: true,
        warm_standby_tcp: capacity,
        warm_standby_udp: capacity,
        ..lb()
    };
    sample_manager_with_three_fallbacks_and_lb(lb).await
}

async fn sample_manager_with_three_fallbacks_and_lb(lb: LoadBalancingConfig) -> UplinkManager {
    let closed_url = closed_port_url().await;
    let uplink = UplinkConfig {
        name: "three-fallback-test".to_string(),
        transport: UplinkTransport::Ss,
        tcp_xhttp_url: Some(closed_url.clone()),
        tcp_mode: TransportMode::XhttpH1,
        udp_xhttp_url: Some(closed_url.clone()),
        udp_mode: TransportMode::XhttpH1,
        vless_xhttp_url: None,
        vless_mode: TransportMode::XhttpH1,
        ss_xhttp_url: None,
        ss_mode: None,
        owf_secret: None,
        owf_url: None,
        owf_mode: TransportMode::XhttpH3,
        owf_cookie_name: String::new(),
        cipher: CipherKind::Chacha20IetfPoly1305,
        password: "shared".to_string(),
        weight: 1.0,
        fwmark: None,
        dscp: None,
        disable_udp_gso: false,
        ipv6_first: false,
        ipv4_only: false,
        vless_id: None,
        fingerprint_profile: None,
        fallbacks: vec![
            fallback_wire_at(&closed_url),
            fallback_wire_at(&closed_url),
            fallback_wire_at(&closed_url),
        ],
        shuffle_wires: false,
        carrier_downgrade: true,
        padding: None,
        shuffle_timer: None,
        allow_exit: true,
    };
    UplinkManager::new_for_test("test", vec![uplink], probe_cfg(), lb).unwrap()
}

/// A combined-SS fallback wire: one URL (`ss_xhttp_url`) carries both legs,
/// discriminated server-side by the hidden tcp/udp bit. `is_combined_ss()`
/// reads `ss_xhttp_url`, not the split `tcp_*` / `udp_*`
/// fields, so leaving those `None` here is enough to mark the wire combined.
fn combined_ss_fallback_wire_at(url: &Url) -> FallbackTransport {
    FallbackTransport {
        transport: UplinkTransport::Ss,
        tcp_xhttp_url: None,
        tcp_mode: TransportMode::XhttpH1,
        udp_xhttp_url: None,
        udp_mode: TransportMode::XhttpH1,
        vless_xhttp_url: None,
        vless_mode: TransportMode::XhttpH1,
        ss_xhttp_url: Some(url.clone()),
        ss_mode: Some(TransportMode::XhttpH1),
        owf_secret: None,
        owf_url: None,
        owf_mode: TransportMode::XhttpH3,
        owf_cookie_name: String::new(),
        vless_id: None,
        cipher: CipherKind::Chacha20IetfPoly1305,
        password: "shared".to_string(),
        fwmark: None,
        dscp: None,
        disable_udp_gso: false,
        ipv6_first: false,
        ipv4_only: false,
        fingerprint_profile: None,
    }
}

/// An SS uplink whose primary (wire 0) is split-path — the default shape,
/// carrying no combined-SS discriminator — and whose one fallback (wire 1) is
/// combined-SS. The mismatch between the two wires' shapes is exactly what
/// makes a regression to reading the discriminator off the parent uplink
/// (rather than the wire actually being prewarmed) observable: the parent is
/// split-path, so that bug would silently read `None` for wire 1's pool too.
pub(super) async fn sample_manager_with_combined_ss_fallback() -> UplinkManager {
    let closed_url = closed_port_url().await;
    let uplink = UplinkConfig {
        name: "combined-ss-fallback-test".to_string(),
        transport: UplinkTransport::Ss,
        tcp_xhttp_url: Some(closed_url.clone()),
        tcp_mode: TransportMode::XhttpH1,
        udp_xhttp_url: Some(closed_url.clone()),
        udp_mode: TransportMode::XhttpH1,
        vless_xhttp_url: None,
        vless_mode: TransportMode::XhttpH1,
        ss_xhttp_url: None,
        ss_mode: None,
        owf_secret: None,
        owf_url: None,
        owf_mode: TransportMode::XhttpH3,
        owf_cookie_name: String::new(),
        cipher: CipherKind::Chacha20IetfPoly1305,
        password: "shared".to_string(),
        weight: 1.0,
        fwmark: None,
        dscp: None,
        disable_udp_gso: false,
        ipv6_first: false,
        ipv4_only: false,
        vless_id: None,
        fingerprint_profile: None,
        fallbacks: vec![combined_ss_fallback_wire_at(&closed_url)],
        shuffle_wires: false,
        carrier_downgrade: true,
        padding: None,
        shuffle_timer: None,
        allow_exit: true,
    };
    UplinkManager::new_for_test("test", vec![uplink], probe_cfg(), lb_with_wire_dial()).unwrap()
}

/// An SS fallback wire carried over XHTTP/H3 on both planes — the shape the
/// fleet actually ships behind a VLESS primary. `xhttp_h3` (rather than
/// `ws_h1`) is what makes a descent observable at all: the cap ladder needs a
/// configured rank with something below it in the same family.
fn ss_xhttp_h3_fallback_wire_at(url: &Url) -> FallbackTransport {
    FallbackTransport {
        transport: UplinkTransport::Ss,
        tcp_xhttp_url: Some(url.clone()),
        tcp_mode: TransportMode::XhttpH3,
        udp_xhttp_url: Some(url.clone()),
        udp_mode: TransportMode::XhttpH3,
        vless_xhttp_url: None,
        vless_mode: TransportMode::XhttpH1,
        ss_xhttp_url: None,
        ss_mode: None,
        owf_secret: None,
        owf_url: None,
        owf_mode: TransportMode::XhttpH3,
        owf_cookie_name: String::new(),
        vless_id: None,
        cipher: CipherKind::Chacha20IetfPoly1305,
        password: "shared".to_string(),
        // Deliberately different from the parent's (`None` / `false`): the
        // refill's network options are per-wire, and identical values on both
        // sides would make a regression to the parent's unobservable.
        fwmark: Some(0x12),
        dscp: Some(59),
        disable_udp_gso: false,
        ipv6_first: true,
        ipv4_only: false,
        // Same reasoning as `fwmark` / `ipv6_first` above, for the TLS
        // fingerprint strategy: the parent pins nothing, this wire pins a
        // strategy, so a dial that scopes the parent's is observable (it
        // selects no profile at all).
        fingerprint_profile: Some(outline_transport::FingerprintProfileStrategy::PerHostStable),
    }
}

/// The fleet's own uplink shape: a **VLESS** primary on `xhttp_h3` with an
/// **SS** fallback on `xhttp_h3`, warm-standby enabled on both planes and
/// `tun_wire_dial` on so the pool follows `active_wire`.
///
/// The family mismatch between wire 0 and wire 1 is the whole point. It is
/// what makes "the refill read the parent instead of the wire" observable:
/// the two wires agree on carrier rank (so a downgrade note is admitted
/// against either slot, and picking the wrong one is a silent mis-park rather
/// than a rejected trigger) but disagree on transport family (so a datagram
/// dial keyed off the parent negotiates the wrong framing).
pub(super) async fn sample_manager_with_vless_primary_and_ss_fallback() -> UplinkManager {
    let closed_url = closed_port_url().await;
    let uplink = UplinkConfig {
        name: "vless-primary-ss-fallback".to_string(),
        transport: UplinkTransport::Vless,
        tcp_xhttp_url: None,
        tcp_mode: TransportMode::XhttpH3,
        udp_xhttp_url: None,
        udp_mode: TransportMode::XhttpH3,
        vless_xhttp_url: Some(closed_url.clone()),
        vless_mode: TransportMode::XhttpH3,
        ss_xhttp_url: None,
        ss_mode: None,
        owf_secret: None,
        owf_url: None,
        owf_mode: TransportMode::XhttpH3,
        owf_cookie_name: String::new(),
        cipher: CipherKind::Chacha20IetfPoly1305,
        password: String::new(),
        weight: 1.0,
        fwmark: None,
        dscp: None,
        disable_udp_gso: false,
        ipv6_first: false,
        ipv4_only: false,
        vless_id: Some([9u8; 16]),
        fingerprint_profile: None,
        fallbacks: vec![ss_xhttp_h3_fallback_wire_at(&closed_url)],
        shuffle_wires: false,
        carrier_downgrade: true,
        padding: None,
        shuffle_timer: None,
        allow_exit: true,
    };
    let lb = LoadBalancingConfig {
        tun_wire_dial: true,
        warm_standby_tcp: 2,
        warm_standby_udp: 1,
        ..lb()
    };
    UplinkManager::new_for_test("test", vec![uplink], probe_cfg(), lb).unwrap()
}
