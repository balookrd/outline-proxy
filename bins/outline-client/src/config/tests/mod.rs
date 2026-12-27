use std::net::SocketAddr;
#[cfg(feature = "tun")]
use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;
use tempfile::TempDir;

use outline_routing::RouteTarget;
use outline_uplink::{LoadBalancingConfig, LoadBalancingMode, RoutingScope, UplinkTransport};
use socks5_proto::{Socks5AuthConfig, Socks5AuthUserConfig};

use super::{ConfigFile, load_balancing_config, load_config, normalize_outline_section};

/// Parse a config fragment into `ConfigFile` without going through the full
/// loader — the loader also validates ingress / uplinks / routing, which
/// most `[outline.load_balancing]`-only fragments in these tests do not
/// provide. Mirrors the bare `toml::from_str::<ConfigFile>` calls used
/// elsewhere in this module (e.g. `config_deserialises_fingerprint_profile_aliases`).
fn parse_config(body: &str) -> anyhow::Result<ConfigFile> {
    Ok(toml::from_str(body)?)
}

/// Materialise the `[outline.load_balancing]` section of a parsed config
/// fragment into the fully-loaded `LoadBalancingConfig` (defaults applied,
/// validated) — the same conversion `load_config` runs internally, minus
/// the surrounding ingress / uplinks / routing validation. Returns the
/// validation error instead of unwrapping, for tests that pin rejected
/// values.
fn load_balancing_result(cfg: &ConfigFile) -> anyhow::Result<LoadBalancingConfig> {
    let outline = normalize_outline_section(cfg);
    let lb = outline.as_ref().and_then(|o| o.load_balancing.as_ref());
    load_balancing_config(lb)
}

/// Unwrapping convenience wrapper around [`load_balancing_result`] for
/// tests that only care about the successfully-parsed knobs.
fn load_balancing(cfg: &ConfigFile) -> LoadBalancingConfig {
    load_balancing_result(cfg).unwrap()
}

#[test]
fn config_deserializes() {
    let cfg = r#"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        tcp_mode = "xhttp_h2"
        udp_xhttp_url = "https://example.com/secret/udp"
        udp_mode = "xhttp_h2"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [socks5]
        listen = "127.0.0.1:1080"
        username = "alice"
        password = "secret"
    "#;
    let parsed: ConfigFile = toml::from_str(cfg).unwrap();
    let socks5 = parsed.socks5.unwrap();
    assert_eq!(socks5.listen.unwrap(), SocketAddr::from(([127, 0, 0, 1], 1080)));
    assert_eq!(socks5.username.as_deref(), Some("alice"));
    assert_eq!(socks5.password.as_deref(), Some("secret"));
}

#[tokio::test]
async fn load_config_enables_single_optional_socks5_auth() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [socks5]
        listen = "127.0.0.1:1080"
        username = "alice"
        password = "secret"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let config = load_config(&path, &args).await.unwrap();
    assert_eq!(
        config.socks5_auth,
        Some(Socks5AuthConfig {
            users: vec![Socks5AuthUserConfig {
                username: "alice".to_string(),
                password: "secret".to_string(),
            }],
        })
    );
}

#[tokio::test]
async fn load_config_enables_multiple_socks5_users() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [socks5]
        listen = "127.0.0.1:1080"

        [[socks5.users]]
        username = "alice"
        password = "secret1"

        [[socks5.users]]
        username = "bob"
        password = "secret2"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let config = load_config(&path, &args).await.unwrap();
    assert_eq!(
        config.socks5_auth,
        Some(Socks5AuthConfig {
            users: vec![
                Socks5AuthUserConfig {
                    username: "alice".to_string(),
                    password: "secret1".to_string(),
                },
                Socks5AuthUserConfig {
                    username: "bob".to_string(),
                    password: "secret2".to_string(),
                },
            ],
        })
    );
}

#[tokio::test]
async fn load_config_rejects_partial_socks5_auth() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [socks5]
        listen = "127.0.0.1:1080"
        username = "alice"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let err = load_config(&path, &args).await.unwrap_err();
    assert!(format!("{err:#}").contains("missing socks5 password"));
}

#[tokio::test]
async fn load_config_rejects_mixed_single_and_multi_socks5_auth() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [socks5]
        listen = "127.0.0.1:1080"
        username = "alice"
        password = "secret"

        [[socks5.users]]
        username = "bob"
        password = "secret2"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let err = load_config(&path, &args).await.unwrap_err();
    assert!(format!("{err:#}").contains("not both"));
}

#[test]
fn config_deserializes_multiple_uplinks() {
    let cfg = r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [probe]
        interval_secs = 15
        timeout_secs = 5
        max_concurrent = 3
        max_dials = 1

        [probe.ws]
        enabled = true

        [probe.http]
        url = "http://example.com/"

        [probe.dns]
        server = "1.1.1.1"
        port = 53
        name = "example.com"

        [load_balancing]
        mode = "active_passive"
        routing_scope = "per_uplink"
        warm_standby_tcp = 1
        warm_standby_udp = 1
        rtt_ewma_alpha = 0.4
        failure_penalty_ms = 750
        failure_penalty_max_ms = 20000
        failure_penalty_halflife_secs = 45

        [[uplinks]]
        name = "primary"
        tcp_xhttp_url = "https://primary.example.com/secret/tcp"
        tcp_mode = "xhttp_h3"
        weight = 1.5
        fwmark = 100
        udp_xhttp_url = "https://primary.example.com/secret/udp"
        udp_mode = "xhttp_h3"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [[uplinks]]
        name = "backup"
        tcp_xhttp_url = "https://backup.example.com/secret/tcp"
        tcp_mode = "xhttp_h2"
        udp_xhttp_url = "https://backup.example.com/secret/udp"
        udp_mode = "xhttp_h2"
        method = "aes-128-gcm"
        password = "Secret1"
    "#;
    let parsed: ConfigFile = toml::from_str(cfg).unwrap();
    let outline = normalize_outline_section(&parsed).unwrap();
    let uplinks = outline.uplinks.unwrap();
    assert_eq!(uplinks.len(), 2);
    assert_eq!(uplinks[0].fwmark, Some(100));
    assert_eq!(uplinks[0].weight, Some(1.5));
    let probe = outline.probe.unwrap();
    assert_eq!(probe.max_concurrent, Some(3));
    assert_eq!(probe.max_dials, Some(1));
    let lb = outline.load_balancing.unwrap();
    assert_eq!(lb.mode, Some(LoadBalancingMode::ActivePassive));
    assert_eq!(lb.routing_scope, Some(RoutingScope::PerUplink));
    assert_eq!(lb.warm_standby_tcp, Some(1));
    assert_eq!(lb.warm_standby_udp, Some(1));
    assert_eq!(lb.rtt_ewma_alpha, Some(0.4));
    assert_eq!(lb.failure_penalty_ms, Some(750));
    assert_eq!(lb.failure_penalty_max_ms, Some(20000));
    assert_eq!(lb.failure_penalty_halflife_secs, Some(45));
}

#[test]
fn load_balancing_parses_loss_signal_knobs() {
    let cfg = parse_config(
        r#"
        [outline.load_balancing]
        loss_latency_penalty_k = 12.0
        loss_latency_inflation_max = 6.0
        loss_sample_interval_secs = 15
        loss_sample_min_packets = 500
        loss_ewma_alpha = 0.4
        "#,
    )
    .unwrap();
    let lb = load_balancing(&cfg);
    assert_eq!(lb.loss_latency_penalty_k, 12.0);
    assert_eq!(lb.loss_latency_inflation_max, 6.0);
    assert_eq!(lb.loss_sample_interval, std::time::Duration::from_secs(15));
    assert_eq!(lb.loss_sample_min_packets, 500);
    assert_eq!(lb.loss_ewma_alpha, 0.4);
}

/// The shipped default observes without acting.
#[test]
fn loss_signal_defaults_to_observation_only() {
    let lb = load_balancing(&parse_config("[outline]").unwrap());
    assert_eq!(lb.loss_latency_penalty_k, 0.0);
    assert_eq!(lb.loss_sample_interval, std::time::Duration::from_secs(30));
    assert_eq!(lb.loss_sample_min_packets, 50);
}

/// `loss_sample_interval_secs = 0` is a documented off switch, not a typo to
/// reject: `UplinkManager::spawn_loss_sampler_loop` checks `is_zero()` and
/// never spawns the sampling timer, so probes still register and the
/// registry still tracks them, but nothing differences the counters or
/// publishes a verdict. See `UPLINK-CONFIGURATIONS.md`.
#[test]
fn loss_sample_interval_zero_is_accepted_as_the_off_switch() {
    let lb = load_balancing(
        &parse_config("[outline.load_balancing]\nloss_sample_interval_secs = 0").unwrap(),
    );
    assert_eq!(lb.loss_sample_interval, Duration::ZERO);
}

#[test]
fn load_balancing_parses_the_rtt_decay_halflife() {
    let lb = load_balancing(
        &parse_config("[outline.load_balancing]\nrtt_ewma_halflife_secs = 120").unwrap(),
    );
    assert_eq!(lb.rtt_ewma_halflife, Duration::from_secs(120));
}

/// Decay ships on, unlike the carrier-loss knobs next to it: with fresh
/// measurements it is arithmetically identical to the old ranking (weight
/// 1.0), and it only engages where the old ranking was already deciding on a
/// number of unknown age.
#[test]
fn rtt_decay_defaults_to_five_minutes() {
    let lb = load_balancing(&parse_config("[outline]").unwrap());
    assert_eq!(lb.rtt_ewma_halflife, Duration::from_secs(300));
}

/// `0` is the documented off switch (see `LoadBalancingConfig::rtt_ewma_halflife`),
/// restoring pre-decay ranking — accepted, not rejected as a typo, exactly
/// like `loss_sample_interval_secs = 0` above.
#[test]
fn rtt_halflife_zero_is_accepted_as_the_off_switch() {
    let lb = load_balancing(
        &parse_config("[outline.load_balancing]\nrtt_ewma_halflife_secs = 0").unwrap(),
    );
    assert_eq!(lb.rtt_ewma_halflife, Duration::ZERO);
}

/// A negative coefficient would reward loss; reject it at load time rather
/// than discovering it as an inverted ranking in production.
#[test]
fn negative_loss_penalty_is_rejected() {
    let err = load_balancing_result(
        &parse_config("[outline.load_balancing]\nloss_latency_penalty_k = -1.0").unwrap(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("loss_latency_penalty_k"));
}

#[test]
fn config_deserializes_global_routing_scope() {
    let cfg = r#"
        [load_balancing]
        mode = "active_passive"
        routing_scope = "global"

        [[uplinks]]
        name = "primary"
        tcp_xhttp_url = "https://primary.example.com/secret/tcp"
        tcp_mode = "xhttp_h2"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"
    "#;
    let parsed: ConfigFile = toml::from_str(cfg).unwrap();
    let outline = normalize_outline_section(&parsed).unwrap();
    let lb = outline.load_balancing.unwrap();
    assert_eq!(lb.mode, Some(LoadBalancingMode::ActivePassive));
    assert_eq!(lb.routing_scope, Some(RoutingScope::Global));
}

#[cfg(feature = "tun")]
#[test]
fn config_deserializes_tun() {
    let cfg = r#"
        [tun]
        path = "/dev/net/tun"
        name = "tun0"
        mtu = 1500
        max_flows = 2048
        idle_timeout_secs = 120

        [tun.tcp]
        connect_timeout_secs = 8
        handshake_timeout_secs = 12
        half_close_timeout_secs = 45
        max_pending_server_bytes = 524288
        pending_server_budget_bytes = 33554432
        initial_receive_window_bytes = 32768
        backlog_abort_grace_secs = 4
        backlog_hard_limit_multiplier = 3
        backlog_no_progress_abort_secs = 9
        max_buffered_client_segments = 1024
        max_buffered_client_bytes = 131072
        max_retransmits = 9
    "#;
    let parsed: ConfigFile = toml::from_str(cfg).unwrap();
    let tun = parsed.tun.unwrap();
    assert_eq!(tun.path.unwrap(), PathBuf::from("/dev/net/tun"));
    assert_eq!(tun.name.unwrap(), "tun0");
    assert_eq!(tun.mtu, Some(1500));
    assert_eq!(tun.max_flows, Some(2048));
    assert_eq!(tun.idle_timeout_secs, Some(120));
    let tcp = tun.tcp.unwrap();
    assert_eq!(tcp.connect_timeout_secs, Some(8));
    assert_eq!(tcp.handshake_timeout_secs, Some(12));
    assert_eq!(tcp.half_close_timeout_secs, Some(45));
    assert_eq!(tcp.max_pending_server_bytes, Some(524288));
    assert_eq!(tcp.pending_server_budget_bytes, Some(33554432));
    assert_eq!(tcp.initial_receive_window_bytes, Some(32768));
    assert_eq!(tcp.backlog_abort_grace_secs, Some(4));
    assert_eq!(tcp.backlog_hard_limit_multiplier, Some(3));
    assert_eq!(tcp.backlog_no_progress_abort_secs, Some(9));
    assert_eq!(tcp.max_buffered_client_segments, Some(1024));
    assert_eq!(tcp.max_buffered_client_bytes, Some(131072));
    assert_eq!(tcp.max_retransmits, Some(9));
}

#[tokio::test]
async fn load_config_disables_probes_when_not_configured() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        tcp_mode = "xhttp_h2"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [socks5]
        listen = "127.0.0.1:1080"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let config = super::load_config(&path, &args).await.unwrap();
    assert!(!config.groups[0].probe.enabled());
}

#[cfg(feature = "tun")]
#[tokio::test]
async fn load_config_enables_tun_when_configured() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [tun]
        name = "tun0"
        path = "/dev/tun0"
        mtu = 1500
        max_flows = 512
        max_carrier_flows = 128
        idle_timeout_secs = 60
        max_concurrent_upstream_dials = 24

        [tun.tcp]
        connect_timeout_secs = 7
        handshake_timeout_secs = 9
        half_close_timeout_secs = 30
        max_pending_server_bytes = 262144
        pending_server_budget_bytes = 16777216
        initial_receive_window_bytes = 131072
        backlog_abort_grace_secs = 5
        backlog_hard_limit_multiplier = 4
        backlog_no_progress_abort_secs = 11
        max_buffered_client_segments = 2048
        max_buffered_client_bytes = 65536
        max_retransmits = 6
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let config = load_config(&path, &args).await.unwrap();
    assert_eq!(config.tun.as_ref().unwrap().path, PathBuf::from("/dev/tun0"));
    assert_eq!(config.tun.as_ref().unwrap().mtu, 1500);
    assert_eq!(config.tun.as_ref().unwrap().max_flows, 512);
    assert_eq!(config.tun.as_ref().unwrap().max_carrier_flows, 128);
    assert_eq!(config.tun.as_ref().unwrap().idle_timeout, Duration::from_secs(60));
    assert_eq!(config.tun.as_ref().unwrap().tcp.connect_timeout, Duration::from_secs(7));
    assert_eq!(config.tun.as_ref().unwrap().tcp.handshake_timeout, Duration::from_secs(9));
    assert_eq!(config.tun.as_ref().unwrap().tcp.half_close_timeout, Duration::from_secs(30));
    assert_eq!(config.tun.as_ref().unwrap().max_concurrent_upstream_dials, 24);
    assert_eq!(config.tun.as_ref().unwrap().tcp.max_pending_server_bytes, 262_144);
    assert_eq!(config.tun.as_ref().unwrap().tcp.pending_server_budget_bytes, 16_777_216);
    assert_eq!(config.tun.as_ref().unwrap().tcp.initial_receive_window_bytes, 131_072);
    assert_eq!(config.tun.as_ref().unwrap().tcp.backlog_abort_grace, Duration::from_secs(5));
    assert_eq!(config.tun.as_ref().unwrap().tcp.backlog_hard_limit_multiplier, 4);
    assert_eq!(
        config.tun.as_ref().unwrap().tcp.backlog_no_progress_abort,
        Duration::from_secs(11)
    );
    assert_eq!(config.tun.as_ref().unwrap().tcp.max_buffered_client_segments, 2048);
    assert_eq!(config.tun.as_ref().unwrap().tcp.max_buffered_client_bytes, 65_536);
    assert_eq!(config.tun.as_ref().unwrap().tcp.max_retransmits, 6);
    // Carrier migration is on unless the operator says otherwise: it only ever
    // engages on a confirmed server-side resume hit, so it is inert against a
    // server that does not have resumption enabled.
    assert!(config.tun.as_ref().unwrap().tcp.carrier_migration);
}

#[cfg(feature = "tun")]
#[tokio::test]
async fn tun_carrier_migration_can_be_turned_off() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    tokio::fs::write(
        &path,
        r#"
        [outline]
        [[outline.uplinks]]
        name = "u1"
        tcp_xhttp_url = "http://127.0.0.1:9/tcp"
        password = "pw"

        [tun]
        path = "/dev/tun0"
        name = "tun0"

        [tun.tcp]
        carrier_migration = false
        "#,
    )
    .await
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let config = load_config(&path, &args).await.unwrap();
    assert!(!config.tun.as_ref().unwrap().tcp.carrier_migration);
}

#[cfg(feature = "tun")]
#[tokio::test]
async fn load_config_enables_tun_from_cli_without_tun_section() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from([
        "test",
        "--tun-path",
        "/dev/net/tun",
        "--tun-name",
        "tun0",
        "--tun-mtu",
        "1500",
    ]);
    let config = load_config(&path, &args).await.unwrap();
    assert_eq!(config.tun.as_ref().unwrap().path, PathBuf::from("/dev/net/tun"));
    assert_eq!(config.tun.as_ref().unwrap().name.as_deref(), Some("tun0"));
    assert_eq!(config.tun.as_ref().unwrap().mtu, 1500);
}

#[cfg(feature = "metrics")]
#[tokio::test]
async fn load_config_enables_metrics_from_cli_without_metrics_section() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from([
        "test",
        "--metrics-listen",
        "[::1]:9090",
        "--listen",
        "127.0.0.1:1080",
    ]);
    let config = load_config(&path, &args).await.unwrap();
    assert_eq!(config.metrics.as_ref().unwrap().listen, "[::1]:9090".parse().unwrap());
}

#[tokio::test]
async fn load_config_disables_probes_when_probe_section_has_no_checks() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        tcp_mode = "xhttp_h2"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [socks5]
        listen = "127.0.0.1:1080"

        [probe]
        interval_secs = 15
        timeout_secs = 5
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let config = super::load_config(&path, &args).await.unwrap();
    assert!(!config.groups[0].probe.enabled());
}

#[tokio::test]
async fn load_config_rejects_missing_all_ingress() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let err = super::load_config(&path, &args).await.unwrap_err();
    assert!(format!("{err:#}").contains("no ingress configured"));
}

#[tokio::test]
async fn load_config_new_shape_groups_and_routes() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [probe]
        interval_secs = 120

        [probe.http]
        url = "http://example.com/"

        [[uplink_group]]
        name = "main"
        mode = "active_active"
        routing_scope = "per_flow"

        [[uplink_group]]
        name = "backup"
        mode = "active_passive"
        routing_scope = "global"

        [uplink_group.probe]
        interval_secs = 60

        [[uplinks]]
        name = "primary"
        group = "main"
        tcp_xhttp_url = "https://main.example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [[uplinks]]
        name = "edge"
        group = "backup"
        tcp_xhttp_url = "https://backup.example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [[route]]
        prefixes = ["10.0.0.0/8", "192.168.0.0/16", "fc00::/7"]
        via = "direct"

        [[route]]
        prefixes = ["1.1.1.1/32"]
        via = "main"
        fallback_via = "backup"

        [[route]]
        default = true
        via = "main"
        fallback_direct = true
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let config = super::load_config(&path, &args).await.unwrap();

    // Groups parsed with per-group LB + merged probe.
    assert_eq!(config.groups.len(), 2);
    assert_eq!(config.groups[0].name, "main");
    assert_eq!(config.groups[0].uplinks.len(), 1);
    assert_eq!(config.groups[0].load_balancing.mode, LoadBalancingMode::ActiveActive);
    assert_eq!(config.groups[0].load_balancing.routing_scope, RoutingScope::PerFlow);
    // Group "main" has no probe override → inherits template interval (120 s).
    assert_eq!(config.groups[0].probe.interval, Duration::from_secs(120));

    assert_eq!(config.groups[1].name, "backup");
    assert_eq!(config.groups[1].load_balancing.mode, LoadBalancingMode::ActivePassive);
    assert_eq!(config.groups[1].load_balancing.routing_scope, RoutingScope::Global);
    // Group "backup" overrides interval (60 s) but inherits http probe from template.
    assert_eq!(config.groups[1].probe.interval, Duration::from_secs(60));
    assert!(config.groups[1].probe.http.is_some());

    // Routing table: 2 rules + 1 default, `direct` + group + fallback parsed.
    let routing = config.routing.as_ref().expect("routing table must be built");
    assert_eq!(routing.rules.len(), 2);
    assert_eq!(routing.rules[0].target, RouteTarget::Direct);
    assert_eq!(routing.rules[0].fallback, None);
    assert_eq!(routing.rules[1].target, RouteTarget::Group("main".into()));
    assert_eq!(routing.rules[1].fallback, Some(RouteTarget::Group("backup".into())));
    assert_eq!(routing.default_target, RouteTarget::Group("main".into()));
    assert_eq!(routing.default_fallback, Some(RouteTarget::Direct));
}

#[tokio::test]
async fn load_config_parses_tun_icmp_suppression_flag_on_groups() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [[uplink_group]]
        name = "main"
        tun_suppress_icmp_reply_when_down = true

        [[uplink_group]]
        name = "backup"

        [[uplinks]]
        name = "primary"
        group = "main"
        tcp_xhttp_url = "https://main.example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [[uplinks]]
        name = "edge"
        group = "backup"
        tcp_xhttp_url = "https://backup.example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let config = super::load_config(&path, &args).await.unwrap();
    assert!(config.groups[0].load_balancing.tun_suppress_icmp_reply_when_down);
    // Unset groups keep the legacy always-reply behaviour.
    assert!(!config.groups[1].load_balancing.tun_suppress_icmp_reply_when_down);
}

/// Per-group `rtt_ewma_halflife_secs` has to survive the shim that reprojects
/// a `[[uplink_group]]` onto the legacy `[outline.load_balancing]` shape
/// (`load_balancing_config_from_group`). A field missed there loads silently
/// at its default, so the knob would appear to work everywhere except in the
/// group layout the fleet actually runs.
#[tokio::test]
async fn load_config_parses_rtt_halflife_on_groups() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [[uplink_group]]
        name = "main"
        rtt_ewma_halflife_secs = 90

        [[uplink_group]]
        name = "backup"

        [[uplinks]]
        name = "primary"
        group = "main"
        tcp_xhttp_url = "https://main.example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [[uplinks]]
        name = "edge"
        group = "backup"
        tcp_xhttp_url = "https://backup.example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let config = super::load_config(&path, &args).await.unwrap();
    assert_eq!(config.groups[0].load_balancing.rtt_ewma_halflife, Duration::from_secs(90));
    assert_eq!(
        config.groups[1].load_balancing.rtt_ewma_halflife,
        Duration::from_secs(300),
        "a group that says nothing keeps the default"
    );
}

#[tokio::test]
async fn load_config_parses_tun_icmp_suppression_flag_in_legacy_load_balancing() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [outline]
        tcp_xhttp_url = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [outline.load_balancing]
        tun_suppress_icmp_reply_when_down = true
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let config = super::load_config(&path, &args).await.unwrap();
    assert!(config.groups[0].load_balancing.tun_suppress_icmp_reply_when_down);
}

#[tokio::test]
async fn load_config_parses_bypass_when_down_flag_on_groups() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [[uplink_group]]
        name = "main"
        bypass_when_down = true

        [[uplink_group]]
        name = "backup"

        [[uplinks]]
        name = "primary"
        group = "main"
        tcp_xhttp_url = "https://main.example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [[uplinks]]
        name = "edge"
        group = "backup"
        tcp_xhttp_url = "https://backup.example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let config = super::load_config(&path, &args).await.unwrap();
    assert!(config.groups[0].load_balancing.bypass_when_down);
    // Unset groups keep the legacy park-on-down-group behaviour.
    assert!(!config.groups[1].load_balancing.bypass_when_down);
}

#[tokio::test]
async fn load_config_parses_bypass_when_down_flag_in_legacy_load_balancing() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [outline]
        tcp_xhttp_url = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [outline.load_balancing]
        bypass_when_down = true
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let config = super::load_config(&path, &args).await.unwrap();
    assert!(config.groups[0].load_balancing.bypass_when_down);
}

#[tokio::test]
async fn load_config_rejects_unknown_group_in_route() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [[uplink_group]]
        name = "main"

        [[uplinks]]
        name = "primary"
        group = "main"
        tcp_xhttp_url = "https://main.example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [[route]]
        default = true
        via = "nonexistent"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let err = super::load_config(&path, &args).await.unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("nonexistent"), "got: {msg}");
}

#[tokio::test]
async fn load_config_rejects_too_many_uplink_groups() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    let mut body = String::from("[socks5]\nlisten = \"127.0.0.1:1080\"\n\n");
    // 65 groups — one above the 64-group cap.
    for i in 0..65 {
        body.push_str(&format!("[[uplink_group]]\nname = \"g{i}\"\n\n"));
        body.push_str(&format!(
            "[[uplinks]]\nname = \"u{i}\"\ngroup = \"g{i}\"\n\
             tcp_xhttp_url = \"https://e.example.com/secret/tcp\"\n\
             method = \"chacha20-ietf-poly1305\"\npassword = \"Secret0\"\n\n"
        ));
    }
    std::fs::write(&path, body).unwrap();

    let args = super::Args::parse_from(["test"]);
    let err = super::load_config(&path, &args).await.unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("too many") && msg.contains("64"), "got: {msg}");
}

#[cfg(feature = "tun")]
#[tokio::test]
async fn load_config_allows_tun_without_socks5_listener() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [tun]
        name = "tun0"
        path = "/dev/tun0"
        mtu = 1500
        max_flows = 512
        idle_timeout_secs = 60
        max_concurrent_upstream_dials = 24

        [tun.tcp]
        connect_timeout_secs = 7
        handshake_timeout_secs = 9
        half_close_timeout_secs = 30
        max_pending_server_bytes = 262144
        max_buffered_client_segments = 2048
        max_buffered_client_bytes = 65536
        max_retransmits = 6
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let config = super::load_config(&path, &args).await.unwrap();
    assert!(config.listen.is_none());
    assert!(config.tun.is_some());
    // Off unless asked for: turning the carrier cap on evicts live tunnelled
    // flows once it binds, which is an explicit operator trade, not a default.
    assert_eq!(config.tun.as_ref().unwrap().max_carrier_flows, 0);
}

/// A cap above `max_flows` can never bind — the flow table fills first — so it
/// is a silent no-op the operator would read as protection. Reject it instead.
#[cfg(feature = "tun")]
#[tokio::test]
async fn load_config_rejects_carrier_cap_above_max_flows() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [tun]
        name = "tun0"
        path = "/dev/tun0"
        max_flows = 512
        max_carrier_flows = 1024
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let err = super::load_config(&path, &args).await.unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("max_carrier_flows") && msg.contains("512"),
        "the error must name the offending key and the limit it exceeds; got: {msg}"
    );
}

// ── Edge-case validation tests ───────────────────────────────────────────────

#[tokio::test]
async fn load_config_rejects_invalid_toml() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        // Invalid TOML: unterminated array.
        "[socks5]\nlisten = [unterminated\n",
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let err = load_config(&path, &args).await.unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("failed to parse"), "got: {msg}");
}

#[tokio::test]
async fn load_config_rejects_uplink_group_without_uplinks() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [[uplink_group]]
        name = "main"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let err = load_config(&path, &args).await.unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("no [[uplinks]]") || msg.contains("no uplinks"), "got: {msg}");
}

#[tokio::test]
async fn load_config_rejects_route_without_prefixes_or_file() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [[uplink_group]]
        name = "main"

        [[uplinks]]
        name = "primary"
        group = "main"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [[route]]
        default = true
        via = "main"

        [[route]]
        via = "main"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let err = load_config(&path, &args).await.unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("prefixes") && msg.contains("file"), "got: {msg}");
}

#[tokio::test]
async fn load_config_parses_domain_route_fields() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    let domain_list = tmp.path().join("ru-domains.lst");
    std::fs::write(&domain_list, "# comment\nexample.ru\n").unwrap();
    std::fs::write(
        &path,
        r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [[uplink_group]]
        name = "main"

        [[uplinks]]
        name = "primary"
        group = "main"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [[route]]
        domains = ["bypass.example"]
        domain_file = "ru-domains.lst"
        via = "direct"

        [[route]]
        domains = ["*"]
        via = "main"

        [[route]]
        default = true
        via = "direct"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let config = super::load_config(&path, &args).await.unwrap();
    let routing = config.routing.expect("routing table parsed");
    assert_eq!(routing.rules.len(), 2);
    assert_eq!(routing.rules[0].inline_domains, vec!["bypass.example".to_string()]);
    // domain_file resolves relative to the config directory.
    assert_eq!(routing.rules[0].domain_files, vec![domain_list]);
    assert_eq!(routing.rules[1].inline_domains, vec!["*".to_string()]);
    assert!(routing.rules[1].domain_files.is_empty());
}

#[tokio::test]
async fn load_config_rejects_invert_with_domains() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [[uplink_group]]
        name = "main"

        [[uplinks]]
        name = "primary"
        group = "main"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [[route]]
        prefixes = ["10.0.0.0/8"]
        domains = ["example.com"]
        invert = true
        via = "main"

        [[route]]
        default = true
        via = "direct"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let err = load_config(&path, &args).await.unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("invert") && msg.contains("domains"), "got: {msg}");
}

#[tokio::test]
async fn load_config_rejects_empty_route_section() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
route = []

[socks5]
listen = "127.0.0.1:1080"

[[uplink_group]]
name = "main"

[[uplinks]]
name = "primary"
group = "main"
tcp_xhttp_url = "https://example.com/secret/tcp"
method = "chacha20-ietf-poly1305"
password = "Secret0"
"#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let err = load_config(&path, &args).await.unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("empty") && msg.contains("route"), "got: {msg}");
}

#[tokio::test]
async fn load_config_rejects_cli_override_with_uplink_group() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [[uplink_group]]
        name = "main"

        [[uplinks]]
        name = "primary"
        group = "main"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"
        "#,
    )
    .unwrap();

    // CLI override conflicts with new-shape config.
    let args = super::Args::parse_from([
        "test",
        "--tcp-xhttp-url",
        "https://override.example.com/cli/tcp",
    ]);
    let err = load_config(&path, &args).await.unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("CLI uplink overrides") && msg.contains("[[uplink_group]]"),
        "got: {msg}"
    );
}

#[tokio::test]
async fn load_config_loads_multiple_route_files() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    let v4_path = dir.join("cn-v4.list");
    let v6_path = dir.join("cn-v6.list");
    std::fs::write(&v4_path, "1.0.0.0/8\n2.0.0.0/8\n").unwrap();
    std::fs::write(&v6_path, "2001:db8::/32\n").unwrap();
    let cfg_path = dir.join("config.toml");
    std::fs::write(
        &cfg_path,
        r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [[uplink_group]]
        name = "main"

        [[uplinks]]
        name = "primary"
        group = "main"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [[route]]
        default = true
        via = "main"

        [[route]]
        files = ["cn-v4.list", "cn-v6.list"]
        via = "main"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let config = load_config(&cfg_path, &args).await.unwrap();
    let routing = config.routing.expect("routing must be built");
    assert_eq!(routing.rules.len(), 1);
    let rule = &routing.rules[0];
    assert_eq!(rule.files.len(), 2);
    assert_eq!(rule.files[0], v4_path);
    assert_eq!(rule.files[1], v6_path);
}

#[tokio::test]
async fn load_config_rejects_inverted_route_without_prefixes() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [[uplink_group]]
        name = "main"

        [[uplinks]]
        name = "primary"
        group = "main"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [[route]]
        default = true
        via = "main"

        [[route]]
        invert = true
        prefixes = []
        via = "main"
        "#,
    )
    .unwrap();

    // This is caught at load_routing_config validation (no prefixes/file) —
    // the inverted-empty-set safety net in RoutingTable::compile is a
    // defense-in-depth layer behind that. Either message is acceptable.
    let args = super::Args::parse_from(["test"]);
    let err = load_config(&path, &args).await.unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("prefixes") || msg.contains("invert"), "got: {msg}");
}

#[cfg(feature = "control")]
#[tokio::test]
async fn load_config_accepts_control_section_with_token() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [socks5]
        listen = "127.0.0.1:1080"

        [control]
        listen = "127.0.0.1:9091"
        token = "topsecret"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let config = load_config(&path, &args).await.unwrap();
    let control = config.control.expect("control config present");
    assert_eq!(control.listen, "127.0.0.1:9091".parse::<SocketAddr>().unwrap());
    assert_eq!(control.token, "topsecret");
}

#[tokio::test]
async fn load_config_rejects_control_listener_without_token() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [socks5]
        listen = "127.0.0.1:1080"

        [control]
        listen = "127.0.0.1:9091"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let err = load_config(&path, &args).await.unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("token"), "got: {msg}");
}

#[tokio::test]
async fn load_config_rejects_control_token_without_listener() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [socks5]
        listen = "127.0.0.1:1080"

        [control]
        token = "topsecret"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let err = load_config(&path, &args).await.unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("listener"), "got: {msg}");
}

#[cfg(feature = "control")]
#[tokio::test]
async fn load_config_reads_control_token_from_file() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    let token_path = dir.join("token");
    std::fs::write(&token_path, "  filetoken\n").unwrap();
    let path = dir.join("config.toml");
    std::fs::write(
        &path,
        r#"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [socks5]
        listen = "127.0.0.1:1080"

        [control]
        listen = "127.0.0.1:9091"
        token_file = "token"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let config = load_config(&path, &args).await.unwrap();
    assert_eq!(config.control.unwrap().token, "filetoken");
}

#[tokio::test]
async fn load_config_expands_vless_share_link_field() {
    // A bare `link = "vless://..."` entry should produce a fully-formed
    // VLESS uplink without the user spelling out `vless_id` / `vless_*_url`/
    // `vless_mode` separately.
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [[outline.uplinks]]
        name = "edge"
        group = "main"
        link = "vless://11111111-2222-3333-4444-555555555555@vless.example.com:443?type=xhttp&security=tls&path=%2Fsecret%2Fvless&alpn=h3#edge"

        [[uplink_group]]
        name = "main"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let config = load_config(&path, &args).await.unwrap();
    let uplink = &config.groups[0].uplinks[0];
    assert_eq!(uplink.transport, UplinkTransport::Vless);
    assert!(uplink.vless_id.is_some(), "vless_id should be expanded from link");
    let url = uplink.vless_xhttp_url.as_ref().expect("vless_xhttp_url present");
    assert_eq!(url.scheme(), "https");
    assert_eq!(url.host_str(), Some("vless.example.com"));
    assert_eq!(url.path(), "/secret/vless");
}

/// The fleet's shape: a share-link uplink pinned to a second ISP with
/// `fwmark` plus `disable_udp_gso`. Fallbacks inherit the opt-out like they
/// inherit the mark, one can override it, and an uplink without the key
/// keeps UDP GSO.
#[tokio::test]
async fn load_config_parses_and_inherits_disable_udp_gso() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [[outline.uplinks]]
        name = "edge-bee"
        group = "main"
        fwmark = 18
        disable_udp_gso = true
        link = "vless://11111111-2222-3333-4444-555555555555@vless.example.com:443?type=xhttp&security=tls&alpn=h3&mode=stream-one&path=%2Fsecret%2Fx#edge"

        [[outline.uplinks.fallbacks]]
        link = "vless://11111111-2222-3333-4444-555555555555@vless.example.com:443?type=xhttp&security=tls&alpn=h3&path=%2Fsecret%2Fvless"

        [[outline.uplinks.fallbacks]]
        disable_udp_gso = false
        link = "vless://11111111-2222-3333-4444-555555555555@vless.example.com:443?type=xhttp&security=tls&alpn=h3&path=%2Fsecret%2Fvless2"

        [[outline.uplinks]]
        name = "edge-msk"
        group = "main"
        link = "vless://11111111-2222-3333-4444-555555555555@vless.example.com:443?type=xhttp&security=tls&alpn=h3&path=%2Fsecret%2Fvless"

        [[uplink_group]]
        name = "main"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let config = load_config(&path, &args).await.unwrap();
    let uplinks = &config.groups[0].uplinks;
    let bee = &uplinks[0];
    assert!(bee.disable_udp_gso);
    assert_eq!(bee.fwmark, Some(18));
    assert!(bee.dial_network().disable_udp_gso, "the opt-out reaches the dial options");
    assert!(bee.fallbacks[0].disable_udp_gso, "inherited from the parent like fwmark");
    assert_eq!(bee.fallbacks[0].fwmark, Some(18));
    assert!(!bee.fallbacks[1].disable_udp_gso, "an explicit fallback value wins");
    let msk = &uplinks[1];
    assert!(!msk.disable_udp_gso, "absent key keeps UDP GSO");
    assert!(!msk.dial_network().disable_udp_gso);
}

#[tokio::test]
async fn load_config_rejects_link_alongside_explicit_vless_url() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [[outline.uplinks]]
        name = "edge"
        group = "main"
        link = "vless://11111111-2222-3333-4444-555555555555@host:443?type=xhttp&security=tls"
        vless_xhttp_url = "https://host/explicit"

        [[uplink_group]]
        name = "main"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let err = load_config(&path, &args).await.unwrap_err();
    let message = format!("{err:#}");
    assert!(
        message.contains("mutually exclusive"),
        "expected conflict error, got: {message}"
    );
}

#[tokio::test]
async fn load_config_expands_share_link_inside_fallbacks() {
    // A fallback wire described by nothing but `link` must resolve into the
    // same shape a hand-written `[[outline.uplinks.fallbacks]]` block does.
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [[outline.uplinks]]
        name = "edge"
        group = "main"
        link = "vless://11111111-2222-3333-4444-555555555555@vless.example.com:443?type=xhttp&security=tls&path=%2Fsecret%2Fxhttp&alpn=h3&mode=stream-one"

        [[outline.uplinks.fallbacks]]
        link = "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpzZWNyZXQ@ss.example.com:443?type=xhttp&security=tls&path=%2Fsecret%2Fss&alpn=h3"

        [[uplink_group]]
        name = "main"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let config = load_config(&path, &args).await.unwrap();
    let uplink = &config.groups[0].uplinks[0];
    assert_eq!(uplink.fallbacks.len(), 1);
    let wire = &uplink.fallbacks[0];
    assert_eq!(wire.transport, UplinkTransport::Ss);
    let url = wire
        .ss_xhttp_url
        .as_ref()
        .expect("ss_xhttp_url expanded from the link");
    assert_eq!(url.scheme(), "https");
    assert_eq!(url.host_str(), Some("ss.example.com"));
    assert_eq!(url.path(), "/secret/ss");
}

#[test]
fn config_deserialises_fingerprint_profile_aliases() {
    // Each accepted alias must round-trip into the matching enum
    // variant. Done with `toml::from_str` directly (no disk IO) so the
    // assertion stays focused on the deserialiser, not the loader.
    use outline_transport::FingerprintProfileStrategy as Fp;

    let cases = [
        ("\"off\"", Fp::None),
        ("\"none\"", Fp::None),
        ("\"disabled\"", Fp::None),
        // `stable` shorthand now points at the safer ProcessStable —
        // operators carrying older configs get the better behaviour
        // automatically. The `per_host_*` aliases keep the legacy
        // semantics for callers who specifically want the per-peer
        // split (rare; should be discouraged in docs).
        ("\"stable\"", Fp::ProcessStable),
        ("\"process\"", Fp::ProcessStable),
        ("\"process_stable\"", Fp::ProcessStable),
        ("\"process-stable\"", Fp::ProcessStable),
        ("\"per_host_stable\"", Fp::PerHostStable),
        ("\"per-host-stable\"", Fp::PerHostStable),
        ("\"per-host\"", Fp::PerHostStable),
        ("\"random\"", Fp::Random),
    ];
    for (literal, expected) in cases {
        let toml_input = format!("fingerprint_profile = {literal}");
        let parsed: ConfigFile = toml::from_str(&toml_input).expect("toml parses");
        assert_eq!(
            parsed.fingerprint_profile,
            Some(expected),
            "alias {literal} must map to {expected:?}"
        );
    }
}

#[test]
fn config_fingerprint_profile_field_is_optional() {
    // Missing key → `None` in the schema, which `load_config` then
    // promotes to `Strategy::None` via `unwrap_or_default()`. Tested
    // here at the schema layer where the conversion is deterministic.
    let toml_input = r#"
        [socks5]
        listen = "127.0.0.1:1080"
    "#;
    let parsed: ConfigFile = toml::from_str(toml_input).expect("toml parses");
    assert!(parsed.fingerprint_profile.is_none());
}

#[tokio::test]
async fn load_config_threads_fingerprint_profile_into_app_config() {
    use outline_transport::FingerprintProfileStrategy as Fp;

    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"
        fingerprint_profile = "stable"

        [socks5]
        listen = "127.0.0.1:1080"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let config = load_config(&path, &args).await.unwrap();
    // `stable` is now the alias for `process_stable` — the safer
    // single-identity-per-process default.
    assert_eq!(config.fingerprint_profile, Fp::ProcessStable);
}

#[tokio::test]
async fn load_config_defaults_fingerprint_profile_to_process_stable_when_missing() {
    use outline_transport::FingerprintProfileStrategy as Fp;

    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [socks5]
        listen = "127.0.0.1:1080"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let config = load_config(&path, &args).await.unwrap();
    assert_eq!(config.fingerprint_profile, Fp::ProcessStable);
}

/// `"off"` is how a config opts out of the default.
#[tokio::test]
async fn load_config_fingerprint_profile_off_overrides_the_default() {
    use outline_transport::FingerprintProfileStrategy as Fp;

    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        fingerprint_profile = "off"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [socks5]
        listen = "127.0.0.1:1080"
        "#,
    )
    .unwrap();

    let config = load_config(&path, &super::Args::parse_from(["test"])).await.unwrap();
    assert_eq!(config.fingerprint_profile, Fp::None);
}

async fn load_with_top_level(extra: &str) -> anyhow::Result<super::AppConfig> {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        format!(
            r#"
            tcp_xhttp_url = "https://example.com/secret/tcp"
            method = "chacha20-ietf-poly1305"
            password = "Secret0"
            fingerprint_profile = "stable"
            {extra}

            [socks5]
            listen = "127.0.0.1:1080"
            "#
        ),
    )
    .unwrap();
    let args = super::Args::parse_from(["test"]);
    load_config(&path, &args).await
}

#[tokio::test]
async fn load_config_resolves_fingerprint_profile_pin_for_the_host_os() {
    // Chrome is in every OS pool, so this holds on macOS and Linux runners.
    let config = load_with_top_level("fingerprint_profile_pin = \"chrome\"")
        .await
        .unwrap();
    let pin = config.fingerprint_profile_pin.expect("pin resolved");
    assert_eq!(pin.tls, outline_transport::fingerprint_profile::TlsFingerprint::Chromium);
    assert_eq!(pin.os, outline_transport::fingerprint_profile::host_os());
}

#[tokio::test]
async fn load_config_rejects_a_versioned_fingerprint_profile_pin() {
    // Versioned names would break at the next profile refresh; only the browser is accepted.
    let err = load_with_top_level("fingerprint_profile_pin = \"chrome-159-linux\"")
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("chrome, firefox or safari"), "{err:#}");
}

#[tokio::test]
async fn load_config_leaves_fingerprint_profile_pin_unset_by_default() {
    let config = load_with_top_level("").await.unwrap();
    assert!(config.fingerprint_profile_pin.is_none());
}

#[tokio::test]
async fn load_config_rejects_unknown_fingerprint_profile_pin() {
    let err = load_with_top_level("fingerprint_profile_pin = \"edge\"")
        .await
        .unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("fingerprint_profile_pin"), "{msg}");
    assert!(msg.contains("chrome, firefox or safari"), "{msg}");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn load_config_rejects_a_browser_missing_from_the_linux_pool() {
    let err = load_with_top_level("fingerprint_profile_pin = \"safari\"")
        .await
        .unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("fingerprint_profile_pin"), "{msg}");
    assert!(msg.contains("this OS offers"), "{msg}");
}

#[tokio::test]
async fn load_config_threads_per_uplink_fingerprint_profile_override() {
    use outline_transport::FingerprintProfileStrategy as Fp;

    // Two uplinks share the same `host:port` but want different
    // identities — one stable, one explicitly disabled. The
    // top-level value applies to anyone who omits the per-uplink
    // override; here we leave it unset so each uplink's choice is
    // exercised in isolation.
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [[outline.uplinks]]
        name = "primary"
        group = "main"
        tcp_xhttp_url = "https://primary.example.com/secret/tcp"
        tcp_mode = "xhttp_h2"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"
        fingerprint_profile = "per_host_stable"

        [[outline.uplinks]]
        name = "xray-shaped"
        group = "main"
        tcp_xhttp_url = "https://xray.example.com/secret/tcp"
        tcp_mode = "xhttp_h2"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"
        fingerprint_profile = "off"

        [[outline.uplinks]]
        name = "inheriting"
        group = "main"
        tcp_xhttp_url = "https://inherit.example.com/secret/tcp"
        tcp_mode = "xhttp_h2"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [[uplink_group]]
        name = "main"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let config = load_config(&path, &args).await.unwrap();
    let uplinks = &config.groups[0].uplinks;
    assert_eq!(uplinks.len(), 3);
    // `per_host_stable` spelled out in full keeps the legacy
    // peer-split behaviour; the bare `stable` shorthand would
    // resolve to the new ProcessStable default instead.
    assert_eq!(uplinks[0].fingerprint_profile, Some(Fp::PerHostStable));
    assert_eq!(uplinks[1].fingerprint_profile, Some(Fp::None));
    assert_eq!(
        uplinks[2].fingerprint_profile, None,
        "uplink without explicit override must inherit (not synthesise) the field"
    );
}

#[tokio::test]
async fn cli_fingerprint_profile_overrides_top_level_config_key() {
    use outline_transport::FingerprintProfileStrategy as Fp;

    // The TOML pins `stable`, but the operator passed
    // `--fingerprint-profile random` on the command line. CLI must
    // win — same precedence rule as `--listen` / `--metrics-listen`.
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"
        fingerprint_profile = "stable"

        [socks5]
        listen = "127.0.0.1:1080"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test", "--fingerprint-profile", "random"]);
    let config = load_config(&path, &args).await.unwrap();
    assert_eq!(config.fingerprint_profile, Fp::Random);
}

#[tokio::test]
async fn cli_fingerprint_profile_applies_when_top_level_key_is_missing() {
    use outline_transport::FingerprintProfileStrategy as Fp;

    // Default TOML has no `fingerprint_profile` key — without the CLI
    // flag it would resolve to `Strategy::None`. The flag opts the
    // process in to `per_host_stable` without editing the file.
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [socks5]
        listen = "127.0.0.1:1080"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test", "--fingerprint-profile", "stable"]);
    let config = load_config(&path, &args).await.unwrap();
    // `stable` on the CLI follows the same alias rules as the TOML
    // key — and `stable` is now ProcessStable, not PerHostStable.
    assert_eq!(config.fingerprint_profile, Fp::ProcessStable);
}

#[tokio::test]
async fn load_config_rejects_unknown_top_level_key() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    // `tcp_ws_uri` is a typo of `tcp_ws_url` — deny_unknown_fields must
    // surface it at load time instead of silently dialing nothing.
    std::fs::write(
        &path,
        r#"
        tcp_ws_uri = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let err = load_config(&path, &args).await.unwrap_err();
    assert!(format!("{err:#}").contains("unknown field `tcp_ws_uri`"), "{err:#}");
}

#[test]
fn cli_help_describes_supported_carriers() {
    let help = super::Args::try_parse_from(["test", "--help"])
        .unwrap_err()
        .to_string();

    assert!(help.contains("XHTTP") && help.contains("OWF"), "{help}");
    assert!(!help.contains("WebSocket"), "{help}");
}

#[test]
fn cli_rejects_removed_websocket_url_option() {
    let error = super::Args::try_parse_from(["test", "--tcp-ws-url", "https://example.com/tcp"])
        .unwrap_err();

    assert!(error.to_string().contains("unexpected argument"), "{error}");
}

#[test]
fn toml_rejects_removed_websocket_mode() {
    let error = parse_config(
        r#"
        [[uplinks]]
        transport = "vless"
        vless_mode = "ws_h1"
        "#,
    )
    .unwrap_err();

    assert!(error.to_string().contains("ws_h1"), "{error}");
}

#[tokio::test]
async fn load_config_rejects_unknown_key_in_nested_section() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    // `stickiness_ttl_secs` is a typo of `sticky_ttl_secs` inside
    // `[load_balancing]` — nested sections deny unknown keys too.
    std::fs::write(
        &path,
        r#"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [load_balancing]
        stickiness_ttl_secs = 60
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let err = load_config(&path, &args).await.unwrap_err();
    assert!(format!("{err:#}").contains("unknown field `stickiness_ttl_secs`"), "{err:#}");
}

#[tokio::test]
async fn load_config_tun_wire_dial_defaults_to_off() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [[uplink_group]]
        name = "main"

        [[uplinks]]
        name = "primary"
        group = "main"
        tcp_xhttp_url = "https://main.example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let config = load_config(&path, &args).await.unwrap();
    assert!(
        !config.groups[0].load_balancing.tun_wire_dial,
        "the TUN wire chain ships inert: a deployed binary must be \
         indistinguishable from the previous one until the flag is set"
    );
}

#[tokio::test]
async fn load_config_tun_wire_dial_can_be_enabled_per_group() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [[uplink_group]]
        name = "main"
        tun_wire_dial = true

        [[uplinks]]
        name = "primary"
        group = "main"
        tcp_xhttp_url = "https://main.example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let config = load_config(&path, &args).await.unwrap();
    assert!(config.groups[0].load_balancing.tun_wire_dial);
}

/// The generated Android config must load through the real loader, not merely
/// parse as TOML. The schema is `deny_unknown_fields`: one key that drifted
/// from the generator's idea of it aborts the binary at startup — exactly how
/// a stale `[dashboard]` block took nodes down. Failing here keeps that in CI
/// instead of on someone's phone.
#[cfg(feature = "tun")]
#[tokio::test]
async fn generated_android_config_fixture_loads() {
    let path = std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/android_both.toml"
    ));

    // The fixture is an Android config: TUN attaches to the VpnService fd, so it
    // carries no [tun].name. On Linux (CI's host) the loader demands one for the
    // TUNSETIFF attach path, a platform check that has nothing to do with the
    // schema drift this test guards. Supply a name so the Linux-only validation
    // passes; the assertions below still exercise the real deny_unknown_fields
    // loader over every generated key.
    let args = super::Args::parse_from(["test", "--tun-name", "tun0"]);
    let config = load_config(path, &args).await.unwrap();

    let tun = config.tun.as_ref().expect("fixture enables TUN");
    assert_eq!(tun.mtu, 1280);
    assert!(tun.tcp.sniffing);
    assert!(tun.tcp.carrier_migration);

    let group = config
        .groups
        .iter()
        .find(|g| g.name == "main")
        .expect("fixture declares the main group");
    assert_eq!(group.uplinks.len(), 2);
    // Five carriers per node: primary plus four fallbacks.
    assert_eq!(group.uplinks[0].fallbacks.len(), 4);
    assert_eq!(group.load_balancing.mode, LoadBalancingMode::ActivePassive);
    assert_eq!(group.load_balancing.routing_scope, RoutingScope::Global);
    assert!(!group.load_balancing.shared_resume);
    assert!(group.load_balancing.tun_wire_dial);
    // The mobile power profile (warm standby, H2/QUIC keepalives) is not in the
    // generated config: the app applies it itself (`MobilePowerConfig.kt`).
    assert_eq!(config.h2.keepalive_interval_secs, None);
    assert_eq!(config.h2.keepalive_timeout_secs, None);
    assert_eq!(config.quic.keepalive_secs, None);
    assert_eq!(config.quic.idle_timeout_secs, None);
    // The generated config sets no QUIC windows, so the dial's browser
    // profile supplies them.
    assert_eq!(config.quic.stream_receive_window, None);
    assert_eq!(config.quic.receive_window, None);
}

/// The dial budget is what a 2 G deployment reaches for: the default 10 s
/// expires mid-handshake there, and every expired dial is scored a failure.
#[tokio::test]
async fn load_config_reads_the_dial_timeout() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [socks5]
        listen = "127.0.0.1:1080"

        [dial]
        timeout_secs = 45
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let config = load_config(&path, &args).await.unwrap();
    assert_eq!(config.dial_timeout, Some(std::time::Duration::from_secs(45)));
}

/// Unset leaves the transport crate's own default in place rather than
/// materialising a number here — one owner for the value.
#[tokio::test]
async fn load_config_without_a_dial_section_leaves_the_default() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [socks5]
        listen = "127.0.0.1:1080"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let config = load_config(&path, &args).await.unwrap();
    assert_eq!(config.dial_timeout, None);
}

/// Zero fails every dial instantly. Rejecting it beats clamping: a typo that
/// silently becomes "2 s" would read as a tunnel that just behaves oddly.
#[tokio::test]
async fn load_config_rejects_a_zero_dial_timeout() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [socks5]
        listen = "127.0.0.1:1080"

        [dial]
        timeout_secs = 0
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let err = load_config(&path, &args).await.unwrap_err();
    assert!(
        format!("{err:#}").contains("timeout_secs"),
        "error should name the offending key, got: {err:#}"
    );
}

#[tokio::test]
async fn load_config_parses_and_propagates_ipv4_only() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [outline]
        ipv4_only = true

        [[outline.uplinks]]
        name = "up-v4"
        transport = "vless"
        vless_xhttp_url = "https://example.com/vless"
        vless_id = "00000000-0000-0000-0000-000000000000"

        [[outline.uplinks.fallbacks]]
        transport = "ss"
        tcp_xhttp_url = "https://example.com/fb"
        method = "chacha20-ietf-poly1305"
        password = "secret"

        [[outline.uplinks]]
        name = "up-dual"
        transport = "ss"
        tcp_xhttp_url = "https://example.com/ss"
        method = "chacha20-ietf-poly1305"
        password = "secret"
        ipv4_only = false
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let config = load_config(&path, &args).await.unwrap();
    assert_eq!(config.groups.len(), 1);
    let uplinks = &config.groups[0].uplinks;
    assert_eq!(uplinks.len(), 2);

    // up-v4 inherited ipv4_only = true from [outline]
    assert!(uplinks[0].ipv4_only);
    assert_eq!(uplinks[0].fallbacks.len(), 1);
    // fallback inherited ipv4_only = true from parent up-v4
    assert!(uplinks[0].fallbacks[0].ipv4_only);

    // up-dual explicitly overrode ipv4_only to false
    assert!(!uplinks[1].ipv4_only);
}

#[tokio::test]
async fn load_config_parses_dscp_inheritance_boundaries_direct_dscp_and_cli() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");
    std::fs::write(
        &path,
        r#"
        direct_dscp = 46
        direct_fwmark = 18

        [socks5]
        listen = "127.0.0.1:1080"

        [outline]
        dscp = 0

        [[outline.uplinks]]
        name = "up-explicit"
        transport = "vless"
        vless_xhttp_url = "https://example.com/vless"
        vless_id = "00000000-0000-0000-0000-000000000000"
        fwmark = 11
        dscp = 59

        [[outline.uplinks.fallbacks]]
        transport = "ss"
        tcp_xhttp_url = "https://example.com/fb1"
        method = "chacha20-ietf-poly1305"
        password = "secret"
        fwmark = 22
        dscp = 63

        [[outline.uplinks.fallbacks]]
        transport = "ss"
        tcp_xhttp_url = "https://example.com/fb2"
        method = "chacha20-ietf-poly1305"
        password = "secret"

        [[outline.uplinks]]
        name = "up-inherited-zero"
        transport = "ss"
        tcp_xhttp_url = "https://example.com/ss"
        method = "chacha20-ietf-poly1305"
        password = "secret"
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let config = load_config(&path, &args).await.unwrap();
    assert_eq!(config.direct_dscp, Some(46));
    assert_eq!(config.direct_fwmark, Some(18));

    let uplinks = &config.groups[0].uplinks;
    assert_eq!(uplinks.len(), 2);

    assert_eq!(uplinks[0].fwmark, Some(11));
    assert_eq!(uplinks[0].dscp, Some(59));
    assert_eq!(uplinks[0].dial_network().dscp, Some(59));
    assert_eq!(uplinks[0].fallbacks[0].fwmark, Some(22));
    assert_eq!(uplinks[0].fallbacks[0].dscp, Some(63));
    assert_eq!(uplinks[0].fallbacks[1].fwmark, Some(11));
    assert_eq!(uplinks[0].fallbacks[1].dscp, Some(59));

    // `[outline].dscp = 0` is explicit (`Some(0)`), inherited cleanly by up-inherited-zero.
    assert_eq!(uplinks[1].dscp, Some(0));

    // CLI `--dscp` overrides `[outline].dscp` in single-uplink CLI override mode
    // (mirroring `--fwmark`).
    let cli_path = tmp.path().join("cli_override.toml");
    std::fs::write(
        &cli_path,
        r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [outline]
        transport = "ss"
        tcp_xhttp_url = "https://example.com/ss"
        method = "chacha20-ietf-poly1305"
        password = "secret"
        dscp = 0
        "#,
    )
    .unwrap();
    let cli_args = super::Args::parse_from(["test", "--dscp", "10"]);
    let cli_cfg = load_config(&cli_path, &cli_args).await.unwrap();
    assert_eq!(cli_cfg.groups[0].uplinks[0].dscp, Some(10));
}

#[tokio::test]
async fn load_config_dscp_cli_fallback_legacy_and_shuffle_wires() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("config.toml");

    // 1. `[outline].dscp` fills in when uplink `dscp` is omitted;
    //    `shuffle_wires` keeps `(fwmark, dscp)` coupled on every wire.
    std::fs::write(
        &path,
        r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [outline]
        dscp = 26

        [[outline.uplinks]]
        name = "shuffled"
        transport = "vless"
        vless_xhttp_url = "https://example.com/v0"
        vless_id = "00000000-0000-0000-0000-000000000000"
        fwmark = 1
        shuffle_wires = true

        [[outline.uplinks.fallbacks]]
        transport = "ss"
        tcp_xhttp_url = "https://example.com/fb1"
        method = "chacha20-ietf-poly1305"
        password = "secret"
        fwmark = 2
        dscp = 46

        [[outline.uplinks.fallbacks]]
        transport = "ss"
        tcp_xhttp_url = "https://example.com/fb2"
        method = "chacha20-ietf-poly1305"
        password = "secret"
        fwmark = 3
        dscp = 63
        "#,
    )
    .unwrap();

    let args = super::Args::parse_from(["test"]);
    let config = load_config(&path, &args).await.unwrap();
    let up = &config.groups[0].uplinks[0];
    let mut pairs: Vec<(Option<u32>, Option<u8>)> = vec![(up.fwmark, up.dscp)];
    pairs.extend(up.fallbacks.iter().map(|fb| (fb.fwmark, fb.dscp)));
    pairs.sort();
    assert_eq!(pairs, vec![(Some(1), Some(26)), (Some(2), Some(46)), (Some(3), Some(63))]);

    // 2. CLI `--dscp` without `[outline].dscp` supplies DSCP for single-uplink CLI mode.
    let cli_only_path = tmp.path().join("cli_only.toml");
    std::fs::write(
        &cli_only_path,
        r#"
        [socks5]
        listen = "127.0.0.1:1080"
        "#,
    )
    .unwrap();
    let cli_args = super::Args::parse_from([
        "test",
        "--tcp-xhttp-url",
        "https://example.com/ss",
        "--method",
        "chacha20-ietf-poly1305",
        "--password",
        "secret",
        "--dscp",
        "59",
    ]);
    let cli_only_cfg = load_config(&cli_only_path, &cli_args).await.unwrap();
    assert_eq!(cli_only_cfg.groups[0].uplinks[0].dscp, Some(59));

    // 3. Legacy top-level `dscp` and `direct_dscp`.
    let legacy_path = tmp.path().join("legacy.toml");
    std::fs::write(
        &legacy_path,
        r#"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"
        fwmark = 9
        dscp = 34
        direct_dscp = 12

        [socks5]
        listen = "127.0.0.1:1080"
        "#,
    )
    .unwrap();
    let legacy_cfg = load_config(&legacy_path, &super::Args::parse_from(["test"]))
        .await
        .unwrap();
    assert_eq!(legacy_cfg.direct_dscp, Some(12));
    assert_eq!(legacy_cfg.groups[0].uplinks[0].fwmark, Some(9));
    assert_eq!(legacy_cfg.groups[0].uplinks[0].dscp, Some(34));
}

#[tokio::test]
async fn load_config_rejects_out_of_range_dscp_values() {
    let tmp = TempDir::new().unwrap();

    // CLI `--dscp 64`
    let valid_path = tmp.path().join("valid.toml");
    std::fs::write(
        &valid_path,
        r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [[outline.uplinks]]
        name = "up"
        transport = "ss"
        tcp_xhttp_url = "https://example.com/ss"
        method = "chacha20-ietf-poly1305"
        password = "secret"
        "#,
    )
    .unwrap();
    let err = load_config(&valid_path, &super::Args::parse_from(["test", "--dscp", "64"]))
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("0..=63"), "unexpected CLI err: {err:#}");

    let cases = [
        (
            "direct_dscp",
            r#"
            direct_dscp = 64
            [socks5]
            listen = "127.0.0.1:1080"
            [[outline.uplinks]]
            name = "up"
            transport = "ss"
            tcp_xhttp_url = "https://example.com/ss"
            method = "chacha20-ietf-poly1305"
            password = "secret"
            "#,
        ),
        (
            "outline.dscp",
            r#"
            [socks5]
            listen = "127.0.0.1:1080"
            [outline]
            dscp = 64
            [[outline.uplinks]]
            name = "up"
            transport = "ss"
            tcp_xhttp_url = "https://example.com/ss"
            method = "chacha20-ietf-poly1305"
            password = "secret"
            "#,
        ),
        (
            "uplink.dscp",
            r#"
            [socks5]
            listen = "127.0.0.1:1080"
            [[outline.uplinks]]
            name = "up"
            transport = "ss"
            tcp_xhttp_url = "https://example.com/ss"
            method = "chacha20-ietf-poly1305"
            password = "secret"
            dscp = 255
            "#,
        ),
        (
            "fallback.dscp",
            r#"
            [socks5]
            listen = "127.0.0.1:1080"
            [[outline.uplinks]]
            name = "up"
            transport = "ss"
            tcp_xhttp_url = "https://example.com/ss"
            method = "chacha20-ietf-poly1305"
            password = "secret"
            [[outline.uplinks.fallbacks]]
            transport = "ss"
            tcp_xhttp_url = "https://example.com/fb"
            method = "chacha20-ietf-poly1305"
            password = "secret"
            dscp = 64
            "#,
        ),
        (
            "legacy top-level dscp",
            r#"
            tcp_xhttp_url = "https://example.com/ss"
            method = "chacha20-ietf-poly1305"
            password = "secret"
            dscp = 64
            [socks5]
            listen = "127.0.0.1:1080"
            "#,
        ),
    ];

    let default_args = super::Args::parse_from(["test"]);
    for (label, body) in cases {
        let p = tmp.path().join(format!("{}.toml", label.replace([' ', '.'], "_")));
        std::fs::write(&p, body).unwrap();
        let err = load_config(&p, &default_args).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("0..=63"),
            "{label}: expected range error 0..=63, got: {err:#}"
        );
    }
}

#[tokio::test]
async fn load_config_applies_padding_cover_bounds_defaults_and_overrides() {
    let tmp = TempDir::new().unwrap();
    let default_args = super::Args::parse_from(["test"]);

    let default_path = tmp.path().join("default.toml");
    std::fs::write(
        &default_path,
        r#"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [socks5]
        listen = "127.0.0.1:1080"
        "#,
    )
    .unwrap();
    let cfg = load_config(&default_path, &default_args).await.unwrap();
    assert_eq!(cfg.padding.cover_window_secs, 10);
    assert_eq!(cfg.padding.cover_max_frames, 4);
    assert_eq!(cfg.padding.cover_backoff_percent, 150);

    let custom_path = tmp.path().join("custom.toml");
    std::fs::write(
        &custom_path,
        r#"
        tcp_xhttp_url = "https://example.com/secret/tcp"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [socks5]
        listen = "127.0.0.1:1080"

        [padding]
        enabled = true
        cover = true
        cover_window_secs = 25
        cover_max_frames = 8
        cover_backoff_percent = 50
        "#,
    )
    .unwrap();
    let cfg = load_config(&custom_path, &default_args).await.unwrap();
    assert_eq!(cfg.padding.cover_window_secs, 25);
    assert_eq!(cfg.padding.cover_max_frames, 8);
    assert_eq!(cfg.padding.cover_backoff_percent, 100);
}

#[tokio::test]
async fn load_config_accepts_owf_share_link_and_legacy_top_level_owf_fields() {
    let tmp = TempDir::new().unwrap();
    let default_args = super::Args::parse_from(["test"]);

    // 1. Inline [outline] link = "owf://..."
    let inline_path = tmp.path().join("inline_owf.toml");
    std::fs::write(
        &inline_path,
        r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [outline]
        link = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@example.com:443/api/v1/sync?sni=example.com&fp=chrome&alpn=h2"
        "#,
    )
    .unwrap();
    let cfg = load_config(&inline_path, &default_args).await.unwrap();
    assert_eq!(cfg.groups[0].uplinks[0].transport, outline_uplink::UplinkTransport::Owf);
    assert_eq!(
        cfg.groups[0].uplinks[0].owf_url.as_ref().map(|u| u.as_str()),
        Some("https://example.com/api/v1/sync?fp=chrome")
    );

    // 2. Legacy top-level owf_* fields
    let legacy_path = tmp.path().join("legacy_owf.toml");
    std::fs::write(
        &legacy_path,
        r#"
        transport = "owf"
        owf_url = "https://example.com:443/api/v1/sync"
        owf_mode = "xhttp_h2"
        owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        owf_cookie_name = "__Host-sid"

        [socks5]
        listen = "127.0.0.1:1080"
        "#,
    )
    .unwrap();
    let cfg = load_config(&legacy_path, &default_args).await.unwrap();
    assert_eq!(cfg.groups[0].uplinks[0].transport, outline_uplink::UplinkTransport::Owf);
    assert_eq!(cfg.groups[0].uplinks[0].owf_cookie_name, "__Host-sid");

    // 3. Explicit [[outline.uplinks]] with fallback link = "owf://..."
    let uplink_path = tmp.path().join("uplink_owf.toml");
    std::fs::write(
        &uplink_path,
        r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [[outline.uplinks]]
        name = "edge"
        link = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@example.com:443/api/v1/sync?alpn=h2"

        [[outline.uplinks.fallbacks]]
        link = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@fb.example.com:443/api/v1/sync?alpn=h1&fp=firefox"
        "#,
    )
    .unwrap();
    let cfg = load_config(&uplink_path, &default_args).await.unwrap();
    let u = &cfg.groups[0].uplinks[0];
    assert_eq!(u.transport, outline_uplink::UplinkTransport::Owf);
    assert_eq!(u.fallbacks.len(), 1);
    assert_eq!(u.fallbacks[0].transport, outline_uplink::UplinkTransport::Owf);
    assert_eq!(u.fallbacks[0].owf_mode, outline_transport::TransportMode::XhttpH1);
}

#[cfg(feature = "tun")]
#[tokio::test]
async fn generated_owf_and_legacy_toml_loads_in_client() {
    let tmp = TempDir::new().unwrap();
    let args = super::Args::parse_from(["test", "--tun-name", "tun0"]);

    let combined_path = tmp.path().join("combined.toml");
    std::fs::write(
        &combined_path,
        r#"# outline-client client config for the Android app.
# Generated for user alice — do not edit by hand.

[tun]
path = "vpn"
mtu = 1500

[tun.tcp]
sniffing = true
carrier_migration = true

[padding]
enabled = false

[[uplink_group]]
name = "main"
mode = "active_passive"
routing_scope = "global"
shared_resume = true
reselect_interval = "6h"
tun_wire_dial = true
health_weighted_selection = true

[outline.probe]
interval_secs = 300
timeout_secs = 10
min_failures = 2
attempts = 1
endpoint_check = true
endpoint_check_timeout_ms = 2000

[outline.probe.dns]
server = "1.1.1.1"
port = 53
name = "google.com"

[outline.probe.tls]
targets = [
  "www.instagram.com",
  "www.youtube.com",
]

[[outline.uplinks]]
name = "cloud1"
group = "main"
weight = 1.0
shuffle_wires = true
shuffle_timer = "42m"
link = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@cloud1.example.com:443/api/v1/sync?sni=cloud1.example.com&fp=chrome&cookie=__Host-s#cloud1:alice-owf"

  [[outline.uplinks.fallbacks]]
  link = "vless://22222222-2222-4222-8222-222222222222@cloud1.example.com:443?type=xhttp&mode=stream-one&security=tls&alpn=h3%2Ch2&path=%2FGLOBAL%2Fxhttp&encryption=none#cloud1:alice-vless-xhttp-stream-one"

  [[outline.uplinks.fallbacks]]
  link = "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpwdy1hbGljZQ@cloud1.example.com:443?type=xhttp&security=tls&alpn=h3%2Ch2%2Chttp%2F1.1&path=%2FGLOBAL%2Fss#cloud1:alice-ss-ws"
"#,
    )
    .unwrap();

    let cfg = load_config(&combined_path, &args).await.unwrap();
    assert!(!cfg.padding.enabled);
    let group = cfg.groups.iter().find(|g| g.name == "main").unwrap();
    assert!(group.load_balancing.shared_resume);
    let uplink = &group.uplinks[0];
    assert!(uplink.shuffle_wires);
    assert_eq!(uplink.fallbacks.len(), 2);

    // `shuffle_wires = true` may promote any fallback to primary; verify the
    // full wire set (1 Owf + 1 Vless + 1 Ss) and the OWF wire's cookie_name.
    let mut transports = vec![uplink.transport];
    transports.extend(uplink.fallbacks.iter().map(|fb| fb.transport));
    assert!(transports.contains(&UplinkTransport::Owf));
    assert!(transports.contains(&UplinkTransport::Vless));
    assert!(transports.contains(&UplinkTransport::Ss));
    let owf_cookie = if uplink.transport == UplinkTransport::Owf {
        &uplink.owf_cookie_name
    } else {
        &uplink
            .fallbacks
            .iter()
            .find(|fb| fb.transport == UplinkTransport::Owf)
            .unwrap()
            .owf_cookie_name
    };
    assert_eq!(owf_cookie, "__Host-s");

    // Single-leg OWF-only config produced by ws_toml.py also loads cleanly.
    let owf_only_path = tmp.path().join("owf_only.toml");
    std::fs::write(
        &owf_only_path,
        r#"[tun]
path = "vpn"
mtu = 1500

[tun.tcp]
sniffing = true
carrier_migration = true

[padding]
enabled = false

[[uplink_group]]
name = "main"
mode = "active_passive"
routing_scope = "global"
shared_resume = false
reselect_interval = "6h"
tun_wire_dial = true
health_weighted_selection = true

[outline.probe]
interval_secs = 300
timeout_secs = 10
min_failures = 2
attempts = 1
endpoint_check = true
endpoint_check_timeout_ms = 2000

[outline.probe.dns]
server = "1.1.1.1"
port = 53
name = "google.com"

[outline.probe.tls]
targets = [
  "www.instagram.com",
]

[[outline.uplinks]]
name = "cloud1"
group = "main"
weight = 1.0
shuffle_wires = true
shuffle_timer = "42m"
link = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@cloud1.example.com:443/api/v1/sync?sni=cloud1.example.com&fp=chrome&alpn=h2#cloud1:alice-owf"
"#,
    )
    .unwrap();

    let owf_only_cfg = load_config(&owf_only_path, &args).await.unwrap();
    let only_uplink = &owf_only_cfg.groups[0].uplinks[0];
    assert_eq!(only_uplink.transport, UplinkTransport::Owf);
    assert_eq!(only_uplink.owf_mode, outline_transport::TransportMode::XhttpH2);
    assert!(only_uplink.fallbacks.is_empty());

    // Unnamed [[outline.uplinks]] with uppercase OWF:// link derives its name from #NAME,
    // and plain http:// owf_url without owf_mode defaults to xhttp_h2.
    let extra_path = tmp.path().join("owf_extra.toml");
    std::fs::write(
        &extra_path,
        r#"[tun]
path = "vpn"

[[outline.uplinks]]
link = "OWF://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge.example.com:443/api/v1/sync#my-owf-edge"

[[outline.uplinks]]
name = "plain-owf"
transport = "owf"
owf_url = "http://127.0.0.1:8080/api/v1/sync"
owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
"#,
    )
    .unwrap();
    let extra_cfg = load_config(&extra_path, &args).await.unwrap();
    assert_eq!(extra_cfg.groups[0].uplinks[0].name, "my-owf-edge");
    assert_eq!(
        extra_cfg.groups[0].uplinks[1].owf_mode,
        outline_transport::TransportMode::XhttpH2
    );

    // Reserved or invalid owf_cookie_name and cleartext owf_mode = "xhttp_h3" must be rejected.
    for bad_toml in [
        r#"[tun]
path = "vpn"
[[outline.uplinks]]
name = "bad-cookie"
transport = "owf"
owf_url = "https://edge.example.com:443/api/v1/sync"
owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
owf_cookie_name = "auth_attempts"
"#,
        r#"[tun]
path = "vpn"
[[outline.uplinks]]
name = "bad-cookie-space"
transport = "owf"
owf_url = "https://edge.example.com:443/api/v1/sync"
owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
owf_cookie_name = "cf clearance"
"#,
        r#"[tun]
path = "vpn"
[[outline.uplinks]]
name = "bad-plain-h3"
transport = "owf"
owf_url = "http://127.0.0.1:8080/api/v1/sync"
owf_mode = "xhttp_h3"
owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
"#,
    ] {
        let bad_path = tmp.path().join("bad_owf.toml");
        std::fs::write(&bad_path, bad_toml).unwrap();
        assert!(
            load_config(&bad_path, &args).await.is_err(),
            "expected config load error for:\n{bad_toml}"
        );
    }
}

#[tokio::test]
async fn load_config_validates_explicit_owf_url_scheme_path_and_fp() {
    let tmp = TempDir::new().unwrap();
    let bad_cases = [
        ("ftp scheme", "ftp://example.com/api/v1/sync"),
        ("root path", "https://example.com/"),
        ("empty path", "https://example.com"),
        ("invalid fp", "https://example.com/api/v1/sync?fp=edge"),
        ("pad param", "https://example.com/api/v1/sync?pad=0"),
        ("padding param", "https://example.com/api/v1/sync?padding=false"),
    ];
    for (label, owf_url) in bad_cases {
        let p = tmp.path().join(format!("bad_{}.toml", label.replace(' ', "_")));
        std::fs::write(
            &p,
            format!(
                r#"
                [socks5]
                listen = "127.0.0.1:1080"

                [[outline.uplinks]]
                name = "owf-up"
                transport = "owf"
                owf_url = "{owf_url}"
                owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                "#
            ),
        )
        .unwrap();
        let res = load_config(&p, &super::Args::parse_from(["test"])).await;
        assert!(res.is_err(), "explicit owf_url ({label}) must be rejected: {owf_url}");
    }

    // Fallback explicit owf_url with root path must also be rejected.
    let fb_path = tmp.path().join("bad_fb.toml");
    std::fs::write(
        &fb_path,
        r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [[outline.uplinks]]
        name = "owf-up"
        transport = "owf"
        owf_url = "https://example.com/api/v1/sync?fp=chrome"
        owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

        [[outline.uplinks.fallbacks]]
        transport = "owf"
        owf_url = "https://fb.example.com/"
        owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        "#,
    )
    .unwrap();
    assert!(
        load_config(&fb_path, &super::Args::parse_from(["test"]))
            .await
            .is_err(),
        "fallback explicit owf_url with root path must be rejected"
    );
}

#[tokio::test]
async fn load_config_rejects_non_loopback_owf_security_none_but_keeps_loopback() {
    let tmp = TempDir::new().unwrap();
    let args = super::Args::parse_from(["test"]);

    let non_loopback_link = tmp.path().join("owf_plaintext_link.toml");
    std::fs::write(
        &non_loopback_link,
        r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [outline]
        link = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@example.com:8080/api/v1/sync?security=none"
        "#,
    )
    .unwrap();
    assert!(
        load_config(&non_loopback_link, &args).await.is_err(),
        "owf:// security=none outside loopback must be rejected"
    );

    let non_loopback_fallback = tmp.path().join("owf_plaintext_fallback.toml");
    std::fs::write(
        &non_loopback_fallback,
        r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [[outline.uplinks]]
        name = "owf-up"
        transport = "owf"
        owf_url = "https://example.com:443/api/v1/sync"
        owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

        [[outline.uplinks.fallbacks]]
        transport = "owf"
        owf_url = "http://example.com:8080/api/v1/sync"
        owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        "#,
    )
    .unwrap();
    assert!(
        load_config(&non_loopback_fallback, &args).await.is_err(),
        "plaintext http:// OWF fallback outside loopback must be rejected"
    );

    let loopback_link = tmp.path().join("owf_loopback_link.toml");
    std::fs::write(
        &loopback_link,
        r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [outline]
        link = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@127.0.0.1:8080/api/v1/sync?security=none"
        "#,
    )
    .unwrap();
    load_config(&loopback_link, &args)
        .await
        .expect("loopback plaintext OWF link must stay accepted");
}

#[tokio::test]
async fn device_id_top_level_and_outline_section_without_deprecation_warning() {
    let tmp = TempDir::new().unwrap();

    // 1. Top-level device_id alongside [outline] must NOT trigger top-level uplink deprecation.
    let top_level_cfg = r#"
        device_id = "0123456789ABCDEF"

        [socks5]
        listen = "127.0.0.1:1080"

        [[outline.uplinks]]
        name = "owf-up"
        transport = "owf"
        owf_url = "https://example.com/api/v1/sync"
        owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "#;
    let parsed: ConfigFile = toml::from_str(top_level_cfg).unwrap();
    assert!(
        !crate::config::compat::top_level_uplink_fields_present(&parsed),
        "top-level device_id alone must not mark top-level uplink fields as present"
    );

    let path = tmp.path().join("top_device_id.toml");
    std::fs::write(&path, top_level_cfg).unwrap();
    let app = load_config(&path, &super::Args::parse_from(["test"])).await.unwrap();
    assert_eq!(
        app.groups[0].owf_device_id,
        Some(outline_uplink::OwfDeviceId([0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]))
    );

    // 2. [outline].device_id overrides top-level device_id.
    let override_path = tmp.path().join("override_device_id.toml");
    std::fs::write(
        &override_path,
        r#"
        device_id = "0123456789abcdef"

        [socks5]
        listen = "127.0.0.1:1080"

        [outline]
        device_id = "fedcba9876543210"

        [[outline.uplinks]]
        name = "owf-up"
        transport = "owf"
        owf_url = "https://example.com/api/v1/sync"
        owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        "#,
    )
    .unwrap();
    let app_override = load_config(&override_path, &super::Args::parse_from(["test"]))
        .await
        .unwrap();
    assert_eq!(
        app_override.groups[0].owf_device_id,
        Some(outline_uplink::OwfDeviceId([0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10]))
    );

    // 3. Invalid device_id must be rejected at config load.
    let bad_path = tmp.path().join("bad_device_id.toml");
    std::fs::write(
        &bad_path,
        r#"
        device_id = "not-16-hex"

        [socks5]
        listen = "127.0.0.1:1080"

        [[outline.uplinks]]
        name = "owf-up"
        transport = "owf"
        owf_url = "https://example.com/api/v1/sync"
        owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        "#,
    )
    .unwrap();
    assert!(
        load_config(&bad_path, &super::Args::parse_from(["test"]))
            .await
            .is_err(),
        "non-hex device_id must fail config validation"
    );
}

#[tokio::test]
async fn owf_config_rejects_userinfo_fragment_unknown_query_spaces_and_padding_false() {
    let dir = tempfile::tempdir().unwrap();
    for (idx, bad_snippet) in [
        r#"owf_url = "https://secret@example.com/api/v1/sync""#,
        r#"owf_url = "https://example.com/api/v1/sync#frag""#,
        r#"owf_url = "https://example.com/api/v1/sync?unknown=1""#,
        r#"owf_url = "https://example.com/api/v1/sync%20bad""#,
        "owf_url = \"https://example.com/api/v1/sync\"\npadding = false",
    ]
    .iter()
    .enumerate()
    {
        let path = dir.path().join(format!("bad_{idx}.toml"));
        std::fs::write(
            &path,
            format!(
                r#"
[socks5]
listen = "127.0.0.1:1080"

[[outline.uplinks]]
name = "owf-up"
transport = "owf"
owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
{bad_snippet}
"#
            ),
        )
        .unwrap();
        assert!(
            load_config(&path, &super::Args::parse_from(["test"])).await.is_err(),
            "expected config rejection for: {bad_snippet}"
        );
    }
}
