//! Tests for the new-shape `[[uplink_group]]` loader (`load_groups`).
//!
//! These pin behaviours that are *not* exercised by the legacy-path
//! `load_uplinks` tests in `uplinks.rs`: anything that fires only when
//! the config declares one or more `[[uplink_group]]` sections and
//! every `[[uplinks]]` carries an explicit `group` label.

use clap::Parser;

use crate::config::Args;
use crate::config::ConfigFile;
use crate::config::normalize_outline_section;
use crate::config::schema::UplinkGroupSection;

use super::super::groups::{load_balancing_config_from_group, load_groups};

/// Walk `load_groups` on a TOML string. Mirrors what `load_config` does
/// internally, minus the disk + async-IO machinery, so tests can drive
/// the loader with a freshly-rolled RNG on every invocation.
fn run_load_groups(toml_str: &str) -> Vec<outline_uplink::UplinkGroupConfig> {
    let file: ConfigFile = toml::from_str(toml_str).expect("toml parses");
    let outline = normalize_outline_section(&file);
    let args = Args::parse_from(["test"]);
    load_groups(outline.as_ref(), Some(&file), &args).expect("load_groups succeeds")
}

/// Project the post-load wire chain of an uplink into a tuple of
/// transport+url pairs so test assertions can compare orderings
/// without having to spell out the full `UplinkConfig` shape.
fn wire_chain_fingerprint(uplink: &outline_uplink::UplinkConfig) -> Vec<(String, Option<String>)> {
    let mut out: Vec<(String, Option<String>)> = Vec::with_capacity(1 + uplink.fallbacks.len());
    out.push((
        uplink.transport.to_string(),
        uplink.tcp_xhttp_url.as_ref().map(|u| u.as_str().to_string()),
    ));
    for fb in &uplink.fallbacks {
        out.push((
            fb.transport.to_string(),
            fb.tcp_xhttp_url.as_ref().map(|u| u.as_str().to_string()),
        ));
    }
    out
}

#[test]
fn shuffle_wires_in_uplink_group_produces_distinct_orderings_within_group() {
    // Regression for the new-shape `[[uplink_group]]` path: before the
    // fix, `load_groups` built `UplinkConfig`s via direct `try_into`
    // and never invoked `shuffle_wire_chains_per_group`. Operators
    // setting `shuffle_wires = true` on every uplink of one group
    // saw the operator-ordered chain unchanged on every restart, so
    // two same-shape uplinks in the same group rendered identical
    // wire chips in the dashboard at startup.
    //
    // With the fix, the per-group dedup pass picks distinct
    // permutations for the two uplinks every time (2 ≤ 3! = 6, so
    // distinctness is always achievable here).
    let toml_str = r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [[uplink_group]]
        name = "main"

        [[uplinks]]
        name = "alpha"
        group = "main"
        transport = "ss"
        tcp_xhttp_url = "https://primary.example.com/secret/tcp"
        tcp_mode = "xhttp_h1"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"
        shuffle_wires = true

        [[uplinks.fallbacks]]
        transport = "ss"
        tcp_xhttp_url = "https://fb-a.example.com/secret/tcp"
        tcp_mode = "xhttp_h1"

        [[uplinks.fallbacks]]
        transport = "ss"
        tcp_xhttp_url = "https://fb-b.example.com/secret/tcp"
        tcp_mode = "xhttp_h1"

        [[uplinks]]
        name = "beta"
        group = "main"
        transport = "ss"
        tcp_xhttp_url = "https://primary.example.com/secret/tcp"
        tcp_mode = "xhttp_h1"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"
        shuffle_wires = true

        [[uplinks.fallbacks]]
        transport = "ss"
        tcp_xhttp_url = "https://fb-a.example.com/secret/tcp"
        tcp_mode = "xhttp_h1"

        [[uplinks.fallbacks]]
        transport = "ss"
        tcp_xhttp_url = "https://fb-b.example.com/secret/tcp"
        tcp_mode = "xhttp_h1"
    "#;

    // 64 seeds to make the assertion hard — naive independent shuffles
    // would land on the same permutation ~17 % of the time per pair,
    // so a single seed could pass on luck even with a broken loader.
    for _ in 0..64 {
        let groups = run_load_groups(toml_str);
        assert_eq!(groups.len(), 1);
        let main = &groups[0];
        assert_eq!(main.uplinks.len(), 2);
        let alpha = wire_chain_fingerprint(&main.uplinks[0]);
        let beta = wire_chain_fingerprint(&main.uplinks[1]);
        assert_ne!(
            alpha, beta,
            "two uplinks in one [[uplink_group]] with shuffle_wires must end up on distinct \
             wire chains (got alpha={alpha:?}, beta={beta:?})",
        );
    }
}

#[test]
fn shuffle_wires_off_in_uplink_group_preserves_operator_ordering() {
    // Pin the negative: when shuffle_wires is absent (default false),
    // the loader must not silently reshuffle the chain. The wire chain
    // produced by `load_groups` should match the on-disk order
    // exactly, so dashboards and metrics keep showing the operator's
    // primary as wire 0.
    let toml_str = r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [[uplink_group]]
        name = "main"

        [[uplinks]]
        name = "alpha"
        group = "main"
        transport = "ss"
        tcp_xhttp_url = "https://primary.example.com/secret/tcp"
        tcp_mode = "xhttp_h1"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"

        [[uplinks.fallbacks]]
        transport = "ss"
        tcp_xhttp_url = "https://fb-a.example.com/secret/tcp"
        tcp_mode = "xhttp_h1"

        [[uplinks.fallbacks]]
        transport = "ss"
        tcp_xhttp_url = "https://fb-b.example.com/secret/tcp"
        tcp_mode = "xhttp_h1"
    "#;

    for _ in 0..32 {
        let groups = run_load_groups(toml_str);
        let alpha = &groups[0].uplinks[0];
        assert_eq!(
            alpha.tcp_xhttp_url.as_ref().map(|u| u.as_str()),
            Some("https://primary.example.com/secret/tcp"),
            "without shuffle_wires the primary must stay at wire 0",
        );
        assert_eq!(alpha.fallbacks.len(), 2);
        assert_eq!(
            alpha.fallbacks[0].tcp_xhttp_url.as_ref().map(|u| u.as_str()),
            Some("https://fb-a.example.com/secret/tcp"),
        );
        assert_eq!(
            alpha.fallbacks[1].tcp_xhttp_url.as_ref().map(|u| u.as_str()),
            Some("https://fb-b.example.com/secret/tcp"),
        );
    }
}

#[test]
fn uplink_group_lb_fields_wire_loss_failover_knobs() {
    // Regression for the two `load_balancing` schema surfaces silently
    // drifting apart: `load_balancing_config_from_group` builds a
    // `LoadBalancingSection` shim field-by-field from `UplinkGroupSection`,
    // so a knob added to one struct but forgotten in the shim mapping
    // reads as its default in every `[[uplink_group]]`-shaped config,
    // with no error to say so. Pin that `loss_failover_ratio` /
    // `loss_failover_secs` make it through this path, not just the
    // legacy `[outline.load_balancing]` one `load/tests/balancing.rs`
    // already covers.
    let toml_str = r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [[uplink_group]]
        name = "main"
        loss_failover_ratio = 0.05
        loss_failover_secs = 90

        [[uplinks]]
        name = "alpha"
        group = "main"
        transport = "ss"
        tcp_xhttp_url = "https://primary.example.com/secret/tcp"
        tcp_mode = "xhttp_h1"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"
    "#;

    let groups = run_load_groups(toml_str);
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].load_balancing.loss_failover_ratio, 0.05);
    assert_eq!(
        groups[0].load_balancing.loss_failover_duration,
        Some(std::time::Duration::from_secs(90)),
    );
}

#[test]
fn uplink_group_lb_fields_wire_latency_failover_knobs() {
    let toml_str = r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [[uplink_group]]
        name = "main"
        latency_failover_delta_ms = 120
        latency_failover_ratio = 1.5
        latency_failover_secs = 180

        [[uplinks]]
        name = "alpha"
        group = "main"
        transport = "ss"
        tcp_xhttp_url = "https://primary.example.com/secret/tcp"
        tcp_mode = "xhttp_h1"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"
    "#;

    let groups = run_load_groups(toml_str);
    assert_eq!(groups.len(), 1);
    assert_eq!(
        groups[0].load_balancing.latency_failover_delta,
        Some(std::time::Duration::from_millis(120)),
    );
    assert_eq!(groups[0].load_balancing.latency_failover_ratio, 1.5);
    assert_eq!(
        groups[0].load_balancing.latency_failover_duration,
        Some(std::time::Duration::from_secs(180)),
    );
}

#[test]
fn uplink_group_lb_fields_wire_loss_downgrade_knobs() {
    let toml_str = r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [[uplink_group]]
        name = "main"
        mode_downgrade_secs = 60
        mode_downgrade_max_secs = 600
        loss_downgrade_ratio = 0.05
        loss_downgrade_secs = 60

        [[uplinks]]
        name = "alpha"
        group = "main"
        transport = "ss"
        tcp_xhttp_url = "https://example.com/tcp"
        method = "chacha20-ietf-poly1305"
        password = "secret"
    "#;

    let groups = run_load_groups(toml_str);
    assert_eq!(groups.len(), 1);
    assert_eq!(
        groups[0].load_balancing.mode_downgrade_max_duration,
        std::time::Duration::from_secs(600),
    );
    assert_eq!(groups[0].load_balancing.loss_downgrade_ratio, 0.05);
    assert_eq!(
        groups[0].load_balancing.loss_downgrade_duration,
        Some(std::time::Duration::from_secs(60)),
    );
}

#[test]
fn shuffle_wires_in_uplink_group_isolates_groups() {
    // Two uplinks in different groups must NOT be deduped against
    // each other — `shuffle_wire_chains_per_group` is keyed on the
    // group name, and `load_groups` feeds each bucket's name as the
    // label. Coincidental matches are allowed across groups.
    //
    // We assert the weaker property: with `shuffle_wires = true` on
    // both, the wire chain of each uplink is **a permutation** of the
    // configured chain (the shuffle ran), without requiring the two
    // groups' orderings to differ from each other.
    let toml_str = r#"
        [socks5]
        listen = "127.0.0.1:1080"

        [[uplink_group]]
        name = "main"

        [[uplink_group]]
        name = "backup"

        [[uplinks]]
        name = "alpha"
        group = "main"
        transport = "ss"
        tcp_xhttp_url = "https://primary.example.com/secret/tcp"
        tcp_mode = "xhttp_h1"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"
        shuffle_wires = true

        [[uplinks.fallbacks]]
        transport = "ss"
        tcp_xhttp_url = "https://fb-a.example.com/secret/tcp"
        tcp_mode = "xhttp_h1"

        [[uplinks.fallbacks]]
        transport = "ss"
        tcp_xhttp_url = "https://fb-b.example.com/secret/tcp"
        tcp_mode = "xhttp_h1"

        [[uplinks]]
        name = "beta"
        group = "backup"
        transport = "ss"
        tcp_xhttp_url = "https://primary.example.com/secret/tcp"
        tcp_mode = "xhttp_h1"
        method = "chacha20-ietf-poly1305"
        password = "Secret0"
        shuffle_wires = true

        [[uplinks.fallbacks]]
        transport = "ss"
        tcp_xhttp_url = "https://fb-a.example.com/secret/tcp"
        tcp_mode = "xhttp_h1"

        [[uplinks.fallbacks]]
        transport = "ss"
        tcp_xhttp_url = "https://fb-b.example.com/secret/tcp"
        tcp_mode = "xhttp_h1"
    "#;

    let expected: std::collections::HashSet<&str> = [
        "https://primary.example.com/secret/tcp",
        "https://fb-a.example.com/secret/tcp",
        "https://fb-b.example.com/secret/tcp",
    ]
    .into_iter()
    .collect();

    for _ in 0..32 {
        let groups = run_load_groups(toml_str);
        assert_eq!(groups.len(), 2);
        for group in &groups {
            assert_eq!(group.uplinks.len(), 1);
            let u = &group.uplinks[0];
            let mut got: std::collections::HashSet<&str> = std::collections::HashSet::new();
            got.insert(u.tcp_xhttp_url.as_ref().unwrap().as_str());
            for fb in &u.fallbacks {
                got.insert(fb.tcp_xhttp_url.as_ref().unwrap().as_str());
            }
            assert_eq!(
                got, expected,
                "shuffle must preserve the full wire set, not drop or duplicate any wire",
            );
        }
    }
}

fn parse_group(toml_str: &str) -> UplinkGroupSection {
    #[derive(serde::Deserialize)]
    struct Wrapper {
        uplink_group: Vec<UplinkGroupSection>,
    }
    let mut w: Wrapper = toml::from_str(toml_str).expect("valid group TOML");
    w.uplink_group.pop().expect("one group")
}

// These exercise `load_balancing_config_from_group` directly on a parsed
// `[[uplink_group]]` section, the same shape the control-plane `groups_crud`
// endpoint will feed it after assembling a section from a `toml_edit`
// document — no `ConfigFile` involved.
#[test]
fn validator_reuse_rejects_reselect_at_and_interval_together() {
    let g = parse_group(
        "[[uplink_group]]\nname = \"main\"\nmode = \"active_passive\"\n\
         routing_scope = \"global\"\nreselect_at = [\"03:00\"]\nreselect_interval = \"10h\"\n",
    );
    let err = load_balancing_config_from_group(&g).expect_err("at ⊕ interval");
    assert!(format!("{err:#}").contains("reselect"), "got: {err:#}");
}

#[test]
fn validator_reuse_accepts_valid_group() {
    let g = parse_group(
        "[[uplink_group]]\nname = \"main\"\nmode = \"active_active\"\nrouting_scope = \"per_flow\"\n",
    );
    load_balancing_config_from_group(&g).expect("valid group");
}

#[test]
fn single_exit_group_parses_allow_exit_and_rejects_all_false() {
    let raw_ok = r#"
[[uplink_group]]
name = "cluster"
mode = "active_active"
routing_scope = "per_flow"
shared_resume = true

[[outline.uplinks]]
name = "nuxt"
group = "cluster"
transport = "owf"
owf_url = "https://nuxt.example.com:443/api/v1/sync"
owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

[[outline.uplinks]]
name = "garage"
group = "cluster"
transport = "owf"
owf_url = "https://garage.example.com:443/api/v1/sync"
owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
allow_exit = false
"#;
    let file_ok: ConfigFile = toml::from_str(raw_ok).expect("valid TOML");
    let args = Args::parse_from(["test"]);
    let groups = load_groups(file_ok.outline.as_ref(), Some(&file_ok), &args).expect("valid");
    assert_eq!(groups.len(), 1);
    assert!(groups[0].uplinks[0].allow_exit);
    assert!(!groups[0].uplinks[1].allow_exit);

    let raw_bad = r#"
[[uplink_group]]
name = "cluster"
mode = "active_active"
routing_scope = "per_flow"
shared_resume = true

[[outline.uplinks]]
name = "garage"
group = "cluster"
transport = "owf"
owf_url = "https://garage.example.com:443/api/v1/sync"
owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
allow_exit = false
"#;
    let file_bad: ConfigFile = toml::from_str(raw_bad).expect("valid TOML");
    let err = load_groups(file_bad.outline.as_ref(), Some(&file_bad), &args)
        .expect_err("all allow_exit = false in single_exit group must be rejected");
    assert!(
        format!("{err:#}").contains("allow_exit"),
        "expected error mentioning allow_exit, got: {err:#}"
    );
}
