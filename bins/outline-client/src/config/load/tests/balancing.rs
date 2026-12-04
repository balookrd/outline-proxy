use super::*;

fn section(toml_str: &str) -> LoadBalancingSection {
    toml::from_str(toml_str).expect("valid section TOML")
}

#[test]
fn reselect_at_parses_sorts_and_dedups() {
    let lb = section(
        r#"
        mode = "active_passive"
        routing_scope = "global"
        reselect_at = ["10:10", "03:00", "10:10"]
    "#,
    );
    let config = load_balancing_config(Some(&lb)).unwrap();
    assert_eq!(config.reselect_at, vec![(3, 0), (10, 10)]);
    assert_eq!(config.reselect_interval, None);
}

#[test]
fn reselect_interval_parses_human_duration() {
    let lb = section(
        r#"
        mode = "active_passive"
        routing_scope = "global"
        reselect_interval = "10h"
    "#,
    );
    let config = load_balancing_config(Some(&lb)).unwrap();
    assert_eq!(config.reselect_interval, Some(Duration::from_secs(36_000)));
    assert!(config.reselect_at.is_empty());
}

#[test]
fn reselect_keys_are_mutually_exclusive() {
    let lb = section(
        r#"
        mode = "active_passive"
        reselect_at = ["03:00"]
        reselect_interval = "10h"
    "#,
    );
    let err = load_balancing_config(Some(&lb)).unwrap_err().to_string();
    assert!(err.contains("mutually exclusive"), "{err}");
}

#[test]
fn reselect_requires_active_passive() {
    let lb = section(r#"reselect_at = ["03:00"]"#); // mode defaults to active_active
    let err = load_balancing_config(Some(&lb)).unwrap_err().to_string();
    assert!(err.contains("active_passive"), "{err}");
}

#[test]
fn reselect_requires_strict_routing_scope() {
    // mode is active_passive, but routing_scope defaults to per_flow, which
    // has no single strict active slot to rotate — this must be rejected the
    // same way an active_active mode is.
    let lb = section(
        r#"
        mode = "active_passive"
        reselect_at = ["03:00"]
    "#,
    );
    let err = load_balancing_config(Some(&lb)).unwrap_err().to_string();
    assert!(err.contains("routing_scope"), "{err}");
}

#[test]
fn reselect_accepts_global_or_per_uplink_scope() {
    for scope in ["global", "per_uplink"] {
        let lb = section(&format!(
            "mode = \"active_passive\"\nrouting_scope = \"{scope}\"\nreselect_at = [\"03:00\"]"
        ));
        assert!(
            load_balancing_config(Some(&lb)).is_ok(),
            "routing_scope = \"{scope}\" must be accepted alongside reselect_at"
        );
    }
}

#[test]
fn reselect_interval_rejects_below_one_minute() {
    // "10" is bare-seconds (one character off the documented "10h") and, off
    // a cluster, would RST every in-flight SOCKS5 TCP session every 10s.
    let lb = section(
        r#"
        mode = "active_passive"
        routing_scope = "global"
        reselect_interval = "10"
    "#,
    );
    let err = load_balancing_config(Some(&lb)).unwrap_err().to_string();
    assert!(err.contains("reselect_interval"), "{err}");
    assert!(err.contains("60"), "{err}");
}

#[test]
fn reselect_interval_accepts_the_one_minute_bound_and_above() {
    for value in ["60s", "1m", "10h"] {
        let lb = section(&format!(
            "mode = \"active_passive\"\nrouting_scope = \"global\"\nreselect_interval = \"{value}\""
        ));
        assert!(
            load_balancing_config(Some(&lb)).is_ok(),
            "reselect_interval = \"{value}\" must be accepted"
        );
    }
}

#[test]
fn reselect_interval_accepts_a_bare_integer_as_seconds() {
    // `reselect_interval` shares `parse_human_duration` with `shuffle_timer`,
    // which still reads a bare integer as seconds. The docs only recommend
    // the unit-suffixed form (a bare integer is one typo away from the 60s
    // floor), but the loader must not reject syntax the shared parser
    // otherwise accepts — pin that a bare integer at/above the bound still
    // parses as seconds.
    let lb = section(
        r#"
        mode = "active_passive"
        routing_scope = "global"
        reselect_interval = "300"
    "#,
    );
    let config = load_balancing_config(Some(&lb)).unwrap();
    assert_eq!(config.reselect_interval, Some(Duration::from_secs(300)));
}

#[test]
fn reselect_at_rejects_malformed_entries() {
    // Each case pins which of the three `parse_wall_clock` rejection paths
    // fires, distinguished by a substring unique to that `bail!` branch —
    // `is_err()` alone would not catch the three branches collapsing into
    // one wrong reason.
    let cases: &[(&str, &str)] = &[
        ("3", "must be \"HH:MM\""), // missing colon
        ("", "must be \"HH:MM\""),  // missing colon (empty entry)
        ("aa:bb", "invalid hours"), // non-digit component
        ("24:00", "out of range"),  // hour out of range
        ("03:60", "out of range"),  // minute out of range
    ];
    for (bad, expected_substr) in cases {
        let lb = section(&format!(
            "mode = \"active_passive\"\nrouting_scope = \"global\"\nreselect_at = [\"{bad}\"]"
        ));
        let err = load_balancing_config(Some(&lb)).unwrap_err().to_string();
        assert!(err.contains(expected_substr), "input {bad:?}: got {err}");
    }
}

#[test]
fn reselect_at_accepts_boundary_values() {
    let lb = section(
        r#"
        mode = "active_passive"
        routing_scope = "global"
        reselect_at = ["23:59", "00:00"]
    "#,
    );
    let config = load_balancing_config(Some(&lb)).unwrap();
    assert_eq!(config.reselect_at, vec![(0, 0), (23, 59)]);
}

#[test]
fn reselect_at_empty_list_is_disabled_not_an_error() {
    // `reselect_at = []` must be a no-op — mode defaults to active_active
    // here, so this also pins that an empty list does not trip the
    // active_passive requirement (unlike a non-empty one would).
    let lb = section(r#"reselect_at = []"#);
    let config = load_balancing_config(Some(&lb)).unwrap();
    assert!(config.reselect_at.is_empty());
    assert_eq!(config.reselect_interval, None);
}

#[test]
fn loss_latency_inflation_max_rejects_values_above_the_sanity_ceiling() {
    // A typo like `1e300` would otherwise saturate the inflated latency to
    // `Duration::MAX`, which panics `weighted_latency_score` in the
    // selection hot path — reject it here instead, at load time.
    let lb = section("loss_latency_inflation_max = 1e300");
    let err = load_balancing_config(Some(&lb)).unwrap_err().to_string();
    assert!(err.contains("loss_latency_inflation_max"), "{err}");
}

#[test]
fn loss_latency_inflation_max_accepts_the_ceiling_boundary() {
    let lb = section("loss_latency_inflation_max = 100.0");
    let config = load_balancing_config(Some(&lb)).unwrap();
    assert_eq!(config.loss_latency_inflation_max, 100.0);
}

#[test]
fn loss_latency_inflation_max_rejects_just_above_the_ceiling() {
    let lb = section("loss_latency_inflation_max = 100.0001");
    let err = load_balancing_config(Some(&lb)).unwrap_err().to_string();
    assert!(err.contains("loss_latency_inflation_max"), "{err}");
}

#[test]
fn loss_failover_ratio_and_secs_default_off() {
    // Both knobs must be inert unless the operator explicitly sets them —
    // the one part of the carrier-loss feature that moves traffic on its
    // own.
    let config = load_balancing_config(None).unwrap();
    assert_eq!(config.loss_failover_ratio, 0.0);
    assert_eq!(config.loss_failover_duration, None);
}

#[test]
fn loss_failover_secs_maps_to_a_duration() {
    let lb = section(
        r#"
        loss_failover_ratio = 0.05
        loss_failover_secs = 90
    "#,
    );
    let config = load_balancing_config(Some(&lb)).unwrap();
    assert_eq!(config.loss_failover_ratio, 0.05);
    assert_eq!(config.loss_failover_duration, Some(Duration::from_secs(90)));
}

#[test]
fn loss_failover_secs_zero_disables_like_unset() {
    // Mirrors `carrier_degraded_failover_secs`'s `Some(0) => None`: an
    // explicit `0` reads as "off", not "switch after a zero-length episode".
    let lb = section(
        r#"
        loss_failover_ratio = 0.05
        loss_failover_secs = 0
    "#,
    );
    let config = load_balancing_config(Some(&lb)).unwrap();
    assert_eq!(config.loss_failover_duration, None);
}

#[test]
fn loss_failover_ratio_rejects_values_outside_zero_one() {
    for bad in ["-0.1", "1.1"] {
        let lb = section(&format!("loss_failover_ratio = {bad}"));
        let err = load_balancing_config(Some(&lb)).unwrap_err().to_string();
        assert!(err.contains("loss_failover_ratio"), "input {bad:?}: got {err}");
    }
}

#[test]
fn loss_failover_ratio_accepts_the_boundary_values() {
    for value in ["0.0", "1.0"] {
        let lb = section(&format!("loss_failover_ratio = {value}"));
        assert!(
            load_balancing_config(Some(&lb)).is_ok(),
            "loss_failover_ratio = {value} must be accepted"
        );
    }
}

#[test]
fn latency_failover_defaults_off_and_zero_disables() {
    let lb_empty = section("");
    let cfg = load_balancing_config(Some(&lb_empty)).unwrap();
    assert_eq!(cfg.latency_failover_delta, None);
    assert_eq!(cfg.latency_failover_ratio, 1.0);
    assert_eq!(cfg.latency_failover_duration, None);

    let lb_zero = section(
        r#"
        latency_failover_delta_ms = 0
        latency_failover_ratio = 1.5
        latency_failover_secs = 0
    "#,
    );
    let cfg_zero = load_balancing_config(Some(&lb_zero)).unwrap();
    assert_eq!(cfg_zero.latency_failover_delta, None);
    assert_eq!(cfg_zero.latency_failover_ratio, 1.5);
    assert_eq!(cfg_zero.latency_failover_duration, None);
}

#[test]
fn latency_failover_ratio_rejects_values_below_one() {
    for bad in ["0.9", "-1.0"] {
        let lb = section(&format!("latency_failover_ratio = {bad}"));
        let err = load_balancing_config(Some(&lb)).unwrap_err().to_string();
        assert!(err.contains("latency_failover_ratio"), "input {bad:?}: got {err}");
    }
}

#[test]
fn loss_downgrade_defaults_and_validation() {
    let lb_empty = section("");
    let cfg = load_balancing_config(Some(&lb_empty)).unwrap();
    assert_eq!(cfg.loss_downgrade_ratio, 0.0);
    assert_eq!(cfg.loss_downgrade_duration, None);
    assert_eq!(cfg.mode_downgrade_max_duration, Duration::from_secs(60 * 15));

    let lb_valid = section(
        r#"
        mode_downgrade_secs = 45
        mode_downgrade_max_secs = 300
        loss_downgrade_ratio = 0.05
        loss_downgrade_secs = 60
    "#,
    );
    let cfg_valid = load_balancing_config(Some(&lb_valid)).unwrap();
    assert_eq!(cfg_valid.mode_downgrade_duration, Duration::from_secs(45));
    assert_eq!(cfg_valid.mode_downgrade_max_duration, Duration::from_secs(300));
    assert_eq!(cfg_valid.loss_downgrade_ratio, 0.05);
    assert_eq!(cfg_valid.loss_downgrade_duration, Some(Duration::from_secs(60)));

    for bad in ["-0.01", "1.01"] {
        let lb = section(&format!("loss_downgrade_ratio = {bad}"));
        let err = load_balancing_config(Some(&lb)).unwrap_err().to_string();
        assert!(err.contains("loss_downgrade_ratio"), "input {bad:?}: got {err}");
    }

    let lb_bad_max = section(
        r#"
        mode_downgrade_secs = 60
        mode_downgrade_max_secs = 30
    "#,
    );
    let err = load_balancing_config(Some(&lb_bad_max)).unwrap_err().to_string();
    assert!(err.contains("mode_downgrade_max_secs"), "got {err}");
}

#[test]
fn reselect_sync_requires_reselect_at() {
    let lb = section(
        r#"
        mode = "active_passive"
        routing_scope = "global"
        reselect_sync = true
    "#,
    );
    let err = load_balancing_config(Some(&lb)).unwrap_err().to_string();
    assert!(err.contains("reselect_sync requires load_balancing.reselect_at"), "{err}");
}

#[test]
fn reselect_sync_rejects_interval_mode() {
    // reselect_interval counts from each process's own start, so two nodes
    // fire at different instants and no shared seed can reconcile them.
    let lb = section(
        r#"
        mode = "active_passive"
        routing_scope = "global"
        reselect_interval = "10h"
        reselect_sync = true
    "#,
    );
    let err = load_balancing_config(Some(&lb)).unwrap_err().to_string();
    assert!(err.contains("reselect_sync requires load_balancing.reselect_at"), "{err}");
}

#[test]
fn reselect_sync_accepts_wall_clock_slots() {
    let lb = section(
        r#"
        mode = "active_passive"
        routing_scope = "global"
        reselect_at = ["03:20"]
        reselect_sync = true
    "#,
    );
    let config = load_balancing_config(Some(&lb)).unwrap();
    assert!(config.reselect_sync);
    assert_eq!(config.reselect_at, vec![(3, 20)]);
}

#[test]
fn reselect_sync_defaults_off() {
    let config = load_balancing_config(None).unwrap();
    assert!(!config.reselect_sync, "the flag must be opt-in");
}

#[test]
fn single_exit_defaults_on_for_active_active_with_shared_resume_and_allows_opt_out() {
    let cfg_default = load_balancing_config(None).unwrap();
    assert!(!cfg_default.single_exit);
    assert!(!cfg_default.single_exit_enabled());

    let lb_auto = section(
        r#"
        mode = "active_active"
        routing_scope = "per_flow"
        shared_resume = true
    "#,
    );
    let cfg_auto = load_balancing_config(Some(&lb_auto)).unwrap();
    assert!(cfg_auto.single_exit);
    assert!(cfg_auto.single_exit_enabled());

    let lb_opt_out = section(
        r#"
        mode = "active_active"
        routing_scope = "per_flow"
        shared_resume = true
        single_exit = false
    "#,
    );
    let cfg_opt_out = load_balancing_config(Some(&lb_opt_out)).unwrap();
    assert!(!cfg_opt_out.single_exit);
    assert!(!cfg_opt_out.single_exit_enabled());
}

#[test]
fn single_exit_rejects_configurations_without_active_active_and_shared_resume() {
    let lb_without_shared_resume = section(
        r#"
        mode = "active_active"
        shared_resume = false
        single_exit = true
    "#,
    );
    let err = load_balancing_config(Some(&lb_without_shared_resume))
        .unwrap_err()
        .to_string();
    assert!(err.contains("single_exit"), "{err}");

    let lb_active_passive = section(
        r#"
        mode = "active_passive"
        routing_scope = "global"
        shared_resume = true
        single_exit = true
    "#,
    );
    let err = load_balancing_config(Some(&lb_active_passive))
        .unwrap_err()
        .to_string();
    assert!(err.contains("single_exit"), "{err}");
}

#[test]
fn reselect_options_are_accepted_in_single_exit_and_rejected_when_opted_out() {
    for reselect_toml in [
        r#"reselect_at = ["03:20"]"#,
        r#"reselect_interval = "10h""#,
        r#"reselect_at = ["03:20"]
           reselect_sync = true"#,
    ] {
        let lb_ok = section(&format!(
            "mode = \"active_active\"\nrouting_scope = \"per_flow\"\nshared_resume = true\n{reselect_toml}"
        ));
        let cfg = load_balancing_config(Some(&lb_ok)).expect("single_exit must allow reselect");
        assert!(cfg.single_exit_enabled());

        let lb_err = section(&format!(
            "mode = \"active_active\"\nrouting_scope = \"per_flow\"\nshared_resume = true\nsingle_exit = false\n{reselect_toml}"
        ));
        let err = load_balancing_config(Some(&lb_err)).unwrap_err().to_string();
        assert!(err.contains("single_exit"), "input {reselect_toml}: got {err}");
    }
}
