use std::time::Duration;

use tokio::time::Instant;

use crate::manager::status::{PerTransportStatus, UplinkStatus};

use super::should_skip_probe_cycle_for_recent_activity;

const CHUNK0_WINDOW: Duration = Duration::from_secs(300);
const LIVENESS_INTERVAL: Duration = Duration::from_secs(300);

#[test]
fn recent_healthy_traffic_skips_probe_without_cooldown() {
    let now = Instant::now();
    let status = UplinkStatus {
        tcp: PerTransportStatus {
            healthy: Some(true),
            last_active: Some(now - Duration::from_secs(1)),
            ..Default::default()
        },
        // Pretend a full probe just ran so the liveness override does not
        // engage — this test focuses on the activity gate.
        last_full_probe_at: Some(now - Duration::from_secs(1)),
        ..UplinkStatus::default()
    };

    assert!(should_skip_probe_cycle_for_recent_activity(
        &status,
        now,
        Duration::from_secs(30),
        CHUNK0_WINDOW,
        LIVENESS_INTERVAL,
    ));
}

#[test]
fn active_cooldown_prevents_probe_skip_even_with_recent_traffic() {
    let now = Instant::now();
    let status = UplinkStatus {
        tcp: PerTransportStatus {
            healthy: Some(true),
            last_active: Some(now - Duration::from_secs(1)),
            cooldown_until: Some(now + Duration::from_secs(10)),
            ..Default::default()
        },
        last_full_probe_at: Some(now - Duration::from_secs(1)),
        ..UplinkStatus::default()
    };

    assert!(!should_skip_probe_cycle_for_recent_activity(
        &status,
        now,
        Duration::from_secs(30),
        CHUNK0_WINDOW,
        LIVENESS_INTERVAL,
    ));
}

#[test]
fn recent_chunk0_failure_keeps_probe_running_even_with_active_traffic() {
    // Even if real traffic is flowing through the uplink (rescued by
    // failover_step on a fallback wire), a chunk-0 failure observed
    // recently means the probe signal should run so health and
    // mode-downgrade state can catch up. The activity-based skip is
    // overridden in this case.
    let now = Instant::now();
    let status = UplinkStatus {
        tcp: PerTransportStatus {
            healthy: Some(true),
            last_active: Some(now - Duration::from_secs(1)),
            last_chunk0_failure_at: Some(now - Duration::from_secs(30)),
            ..Default::default()
        },
        last_full_probe_at: Some(now - Duration::from_secs(1)),
        ..UplinkStatus::default()
    };

    assert!(!should_skip_probe_cycle_for_recent_activity(
        &status,
        now,
        Duration::from_secs(30),
        CHUNK0_WINDOW,
        LIVENESS_INTERVAL,
    ));
}

#[test]
fn chunk0_streak_above_zero_keeps_probe_running() {
    // Same override but driven by an in-flight chunk-0 streak rather
    // than a timestamp inside the window. Useful when the operator
    // sets `chunk0_failure_window_secs = 0` (disables the timestamp
    // path) but still wants the streak counter to gate the skip.
    let now = Instant::now();
    let status = UplinkStatus {
        tcp: PerTransportStatus {
            healthy: Some(true),
            last_active: Some(now - Duration::from_secs(1)),
            chunk0_consecutive_failures: 1,
            ..Default::default()
        },
        last_full_probe_at: Some(now - Duration::from_secs(1)),
        ..UplinkStatus::default()
    };

    assert!(!should_skip_probe_cycle_for_recent_activity(
        &status,
        now,
        Duration::from_secs(30),
        CHUNK0_WINDOW,
        LIVENESS_INTERVAL,
    ));
}

#[test]
fn stale_chunk0_failure_does_not_block_probe_skip() {
    // Chunk-0 failure that is older than `chunk0_failure_window` should
    // NOT keep the probe running — the signal is no longer fresh.
    let now = Instant::now();
    let status = UplinkStatus {
        tcp: PerTransportStatus {
            healthy: Some(true),
            last_active: Some(now - Duration::from_secs(1)),
            // Older than CHUNK0_WINDOW (5 min)
            last_chunk0_failure_at: Some(now - Duration::from_secs(600)),
            ..Default::default()
        },
        last_full_probe_at: Some(now - Duration::from_secs(1)),
        ..UplinkStatus::default()
    };

    assert!(should_skip_probe_cycle_for_recent_activity(
        &status,
        now,
        Duration::from_secs(30),
        CHUNK0_WINDOW,
        LIVENESS_INTERVAL,
    ));
}

#[test]
fn liveness_override_forces_probe_when_full_cycle_stale() {
    // Healthy traffic flowing, no chunk-0 issues, no cooldown — would
    // normally skip. But the last full probe ran longer ago than
    // `liveness_interval`, so the override forces a cycle to pulse
    // probe metrics on the dashboard.
    let now = Instant::now();
    let status = UplinkStatus {
        tcp: PerTransportStatus {
            healthy: Some(true),
            last_active: Some(now - Duration::from_secs(1)),
            ..Default::default()
        },
        // Longer ago than LIVENESS_INTERVAL (5 min).
        last_full_probe_at: Some(now - Duration::from_secs(600)),
        ..UplinkStatus::default()
    };

    assert!(!should_skip_probe_cycle_for_recent_activity(
        &status,
        now,
        Duration::from_secs(30),
        CHUNK0_WINDOW,
        LIVENESS_INTERVAL,
    ));
}

#[test]
fn liveness_override_engages_on_first_cycle_after_start() {
    // First cycle ever: `last_full_probe_at` is None. Liveness override
    // must engage so the very first cycle is never skipped — without
    // this, a uplink that goes hot immediately at process start would
    // silence its first probe and operators would see a delay before
    // any probe metric appears.
    let now = Instant::now();
    let status = UplinkStatus {
        tcp: PerTransportStatus {
            healthy: Some(true),
            last_active: Some(now - Duration::from_secs(1)),
            ..Default::default()
        },
        last_full_probe_at: None,
        ..UplinkStatus::default()
    };

    assert!(!should_skip_probe_cycle_for_recent_activity(
        &status,
        now,
        Duration::from_secs(30),
        CHUNK0_WINDOW,
        LIVENESS_INTERVAL,
    ));
}

#[test]
fn liveness_zero_disables_override() {
    // Liveness interval of zero means "no liveness pulse" — legacy
    // behaviour where skip can hold indefinitely as long as traffic
    // flows and uplink is healthy.
    let now = Instant::now();
    let status = UplinkStatus {
        tcp: PerTransportStatus {
            healthy: Some(true),
            last_active: Some(now - Duration::from_secs(1)),
            ..Default::default()
        },
        // None — would normally engage the liveness override, but
        // disabling it via Duration::ZERO must keep the regular skip
        // path active.
        last_full_probe_at: None,
        ..UplinkStatus::default()
    };

    assert!(should_skip_probe_cycle_for_recent_activity(
        &status,
        now,
        Duration::from_secs(30),
        CHUNK0_WINDOW,
        Duration::ZERO,
    ));
}

// ── endpoint-check agreement ────────────────────────────────────────────────
//
// The pre-check is an accelerator, not a judge. It may only speed up a verdict
// the regular probe independently reached; on its own it cannot condemn.
// cloud4 proved why on 2026-07-22: 463 bare-connect failures against `exit-c`
// while the TLS probe through the very same uplink logged 4879 successes and
// zero errors — new TCP to that `host:port` was being refused while traffic
// kept flowing over an already-established QUIC carrier.

use anyhow::anyhow;

use crate::config::{ProbeConfig, WsProbeConfig};

use super::super::outcome::ProbeOutcome;
use super::{endpoint_check_worthwhile, probe_confirms_failure};

fn outcome(tcp_ok: bool, udp_applicable: bool, udp_ok: bool) -> ProbeOutcome {
    ProbeOutcome {
        tcp_ok,
        tcp_carrier_ok: tcp_ok,
        udp_ok,
        udp_carrier_ok: udp_ok,
        udp_applicable,
        dns_probe_ok: None,
        tcp_latency: None,
        udp_latency: None,
        tcp_downgraded_from: None,
        udp_downgraded_from: None,
    }
}

#[test]
fn a_probe_that_got_through_on_tcp_refuses_to_confirm_a_failure() {
    // The exit-c shape: bare connect refused, tunnel demonstrably working.
    assert!(!probe_confirms_failure(&Ok(outcome(true, true, false))));
}

#[test]
fn a_probe_that_got_through_on_udp_alone_also_refuses() {
    assert!(!probe_confirms_failure(&Ok(outcome(false, true, true))));
}

#[test]
fn both_planes_failing_confirms_the_failure() {
    assert!(probe_confirms_failure(&Ok(outcome(false, true, false))));
}

#[test]
fn a_tcp_only_uplink_is_judged_on_tcp_alone() {
    // `udp_applicable = false` means "no UDP configured", not "UDP failed",
    // so it must not hold back a verdict TCP already reached.
    assert!(probe_confirms_failure(&Ok(outcome(false, false, false))));
    assert!(!probe_confirms_failure(&Ok(outcome(true, false, false))));
}

#[test]
fn a_probe_that_could_not_run_at_all_confirms_the_failure() {
    assert!(probe_confirms_failure(&Err(anyhow!("probe timed out"))));
}

// ── endpoint_check_worthwhile ────────────────────────────────────────────────
//
// The bare-TCP check is a connect-and-drop against the uplink host, and the
// far end logs every one of them as a connection that never sent a
// ClientHello. It is only worth paying for on a cycle whose verdict can
// actually use the answer.

fn probe_config(endpoint_check: bool) -> ProbeConfig {
    ProbeConfig {
        interval: Duration::from_secs(10),
        timeout: Duration::from_secs(10),
        max_concurrent: 1,
        max_dials: 1,
        min_failures: 2,
        attempts: 1,
        endpoint_check,
        endpoint_check_timeout: Duration::from_millis(2000),
        skip_when_active: true,
        liveness_interval: LIVENESS_INTERVAL,
        standby_interval: Duration::ZERO,
        ws: WsProbeConfig { enabled: false },
        http: None,
        dns: None,
        tcp: None,
        tls: None,
    }
}

#[test]
fn a_healthy_cycle_does_not_pay_for_the_endpoint_check() {
    // The steady state: nothing downstream would ever read the verdict, so
    // the connect must not be made.
    assert!(!endpoint_check_worthwhile(&probe_config(true), &Ok(outcome(true, true, true))));
}

#[test]
fn a_cycle_the_probe_survived_on_one_plane_does_not_pay_either() {
    // Matches `probe_confirms_failure`: either plane getting through overrules
    // whatever a bare connect would have said.
    assert!(!endpoint_check_worthwhile(&probe_config(true), &Ok(outcome(true, true, false))));
    assert!(!endpoint_check_worthwhile(&probe_config(true), &Ok(outcome(false, true, true))));
}

#[test]
fn a_fully_failing_cycle_still_pays_for_the_endpoint_check() {
    // The whole point of the shortcut — a host that is gone must still be
    // condemned in `min_failures` cycles rather than by walking the carrier
    // descent and the wire chain.
    assert!(endpoint_check_worthwhile(&probe_config(true), &Ok(outcome(false, true, false))));
    assert!(endpoint_check_worthwhile(&probe_config(true), &Err(anyhow!("probe timed out"))));
}

#[test]
fn the_check_stays_off_when_the_operator_disabled_it() {
    assert!(!endpoint_check_worthwhile(
        &probe_config(false),
        &Err(anyhow!("probe timed out"))
    ));
    assert!(!endpoint_check_worthwhile(
        &probe_config(false),
        &Ok(outcome(false, true, false))
    ));
}

/// The staleness trigger for the fallback-wire refresh pass.
///
/// This is the other half of RTT decay: decay alone stops a stale slot from
/// starving an uplink forever, but only a probe puts a real number back in the
/// slot. The trigger has to fire on a *healthy* uplink, because that is
/// precisely the state the field incident was stuck in — primary probing green
/// while the wire actually carrying traffic went unmeasured.
mod active_wire_rtt_refresh {
    use std::time::Duration;

    use tokio::time::Instant;

    use crate::manager::status::{PerTransportStatus, UplinkStatus};
    use crate::rtt::RttEwma;

    use super::super::active_wire_rtt_needs_refresh;

    const HALFLIFE: Duration = Duration::from_secs(300);

    fn status_on_wire(wire: u8, slot: RttEwma) -> UplinkStatus {
        UplinkStatus {
            tcp: PerTransportStatus {
                active_wire: wire,
                fallback_rtt_ewma: if wire == 0 { vec![] } else { vec![slot] },
                rtt_ewma: if wire == 0 { slot } else { RttEwma::default() },
                ..Default::default()
            },
            ..UplinkStatus::default()
        }
    }

    #[test]
    fn a_freshly_measured_fallback_wire_needs_nothing() {
        let now = Instant::now();
        let status = status_on_wire(1, RttEwma::measured(Duration::from_millis(200), now));

        assert!(!active_wire_rtt_needs_refresh(&status, HALFLIFE, now));
    }

    #[test]
    fn a_fallback_wire_stale_by_a_halflife_asks_for_a_probe() {
        let now = Instant::now();
        let status =
            status_on_wire(1, RttEwma::measured(Duration::from_millis(200), now - HALFLIFE));

        assert!(active_wire_rtt_needs_refresh(&status, HALFLIFE, now));
    }

    #[test]
    fn a_never_measured_fallback_wire_asks_for_a_probe() {
        let now = Instant::now();
        let status = status_on_wire(1, RttEwma::default());

        assert!(
            active_wire_rtt_needs_refresh(&status, HALFLIFE, now),
            "a wire the balancer is already landing sessions on, with no measurement at all, is \
             the strongest case for probing it",
        );
    }

    #[test]
    fn primary_never_triggers_the_refresh() {
        let now = Instant::now();
        let status =
            status_on_wire(0, RttEwma::measured(Duration::from_millis(200), now - HALFLIFE * 10));

        assert!(
            !active_wire_rtt_needs_refresh(&status, HALFLIFE, now),
            "wire 0 is refreshed by the regular probe every cycle; spending a second probe on it \
             would double the handshake cost for nothing",
        );
    }

    #[test]
    fn the_udp_plane_can_trigger_it_on_its_own() {
        let now = Instant::now();
        let mut status = status_on_wire(0, RttEwma::measured(Duration::from_millis(200), now));
        status.udp = PerTransportStatus {
            active_wire: 1,
            fallback_rtt_ewma: vec![RttEwma::measured(
                Duration::from_millis(200),
                now - HALFLIFE * 2,
            )],
            ..Default::default()
        };

        assert!(active_wire_rtt_needs_refresh(&status, HALFLIFE, now));
    }

    #[test]
    fn zero_halflife_switches_the_refresh_off_with_the_decay() {
        let now = Instant::now();
        let status = status_on_wire(
            1,
            RttEwma::measured(Duration::from_millis(200), now - Duration::from_secs(86_400)),
        );

        assert!(
            !active_wire_rtt_needs_refresh(&status, Duration::ZERO, now),
            "with decay off nothing goes stale, so there is nothing to refresh",
        );
    }
}

#[test]
fn owf_uplink_receives_warm_probe_slots_in_scheduler() {
    use crate::config::UplinkTransport;

    assert!(super::uplink_uses_warm_probe_slots(UplinkTransport::Vless));
    assert!(super::uplink_uses_warm_probe_slots(UplinkTransport::Ss));
    assert!(super::uplink_uses_warm_probe_slots(UplinkTransport::Owf));
}

#[test]
fn standby_backoff_skips_healthy_idle_uplink_until_deadline() {
    let now = Instant::now();
    let standby = Duration::from_secs(120);
    let status = UplinkStatus {
        tcp: PerTransportStatus {
            healthy: Some(true),
            ..Default::default()
        },
        udp: PerTransportStatus {
            healthy: Some(true),
            ..Default::default()
        },
        next_standby_probe_at: Some(now + Duration::from_secs(60)),
        ..UplinkStatus::default()
    };

    assert!(super::should_skip_probe_cycle_for_standby(
        &status,
        now,
        standby,
        CHUNK0_WINDOW,
        false,
    ));

    // Once the deadline arrives, the probe runs.
    let expired = UplinkStatus {
        next_standby_probe_at: Some(now - Duration::from_secs(1)),
        ..status.clone()
    };
    assert!(!super::should_skip_probe_cycle_for_standby(
        &expired,
        now,
        standby,
        CHUNK0_WINDOW,
        false,
    ));

    // Zero standby_interval disables the backoff completely.
    assert!(!super::should_skip_probe_cycle_for_standby(
        &status,
        now,
        Duration::ZERO,
        CHUNK0_WINDOW,
        false,
    ));
}

#[test]
fn standby_backoff_bypasses_when_group_degraded_or_uplink_unhealthy() {
    let now = Instant::now();
    let standby = Duration::from_secs(120);
    let base = UplinkStatus {
        tcp: PerTransportStatus {
            healthy: Some(true),
            ..Default::default()
        },
        udp: PerTransportStatus {
            healthy: Some(true),
            ..Default::default()
        },
        next_standby_probe_at: Some(now + Duration::from_secs(60)),
        ..UplinkStatus::default()
    };

    // Group degraded (active uplink unhealthy/in cooldown or probe_wakeup): must probe immediately.
    assert!(!super::should_skip_probe_cycle_for_standby(
        &base,
        now,
        standby,
        CHUNK0_WINDOW,
        true
    ));

    // TCP unhealthy or unknown: must probe.
    let mut tcp_down = base.clone();
    tcp_down.tcp.healthy = Some(false);
    assert!(!super::should_skip_probe_cycle_for_standby(
        &tcp_down,
        now,
        standby,
        CHUNK0_WINDOW,
        false,
    ));

    // UDP unhealthy: must probe.
    let mut udp_down = base.clone();
    udp_down.udp.healthy = Some(false);
    assert!(!super::should_skip_probe_cycle_for_standby(
        &udp_down,
        now,
        standby,
        CHUNK0_WINDOW,
        false,
    ));

    // Active cooldown on TCP or UDP: must probe.
    let mut cooldown = base.clone();
    cooldown.tcp.cooldown_until = Some(now + Duration::from_secs(15));
    assert!(!super::should_skip_probe_cycle_for_standby(
        &cooldown,
        now,
        standby,
        CHUNK0_WINDOW,
        false,
    ));

    // Fresh chunk-0 failure: must probe.
    let mut chunk0 = base.clone();
    chunk0.tcp.chunk0_consecutive_failures = 1;
    assert!(!super::should_skip_probe_cycle_for_standby(
        &chunk0,
        now,
        standby,
        CHUNK0_WINDOW,
        false,
    ));

    // In-progress failure streak before `min_failures` flips `healthy` to
    // `Some(false)`: must keep probing on the regular cadence so the streak
    // can confirm failure or recover promptly.
    let mut udp_streak = base.clone();
    udp_streak.udp.healthy = None;
    udp_streak.udp.consecutive_failures = 1;
    assert!(!super::should_skip_probe_cycle_for_standby(
        &udp_streak,
        now,
        standby,
        CHUNK0_WINDOW,
        false,
    ));

    let mut tcp_streak = base.clone();
    tcp_streak.tcp.consecutive_failures = 1;
    assert!(!super::should_skip_probe_cycle_for_standby(
        &tcp_streak,
        now,
        standby,
        CHUNK0_WINDOW,
        false,
    ));

    // Recently active uplink carrying traffic: governed by
    // `should_skip_probe_cycle_for_recent_activity` + `liveness_interval`,
    // never silenced by standby backoff.
    let mut recently_active = base.clone();
    recently_active.tcp.last_active = Some(now - Duration::from_secs(5));
    assert!(!super::should_skip_probe_cycle_for_standby(
        &recently_active,
        now,
        standby,
        CHUNK0_WINDOW,
        false,
    ));
}

#[test]
fn standby_jittered_stays_within_plus_minus_30_percent_and_varies() {
    let base = Duration::from_secs(120);
    let lo = Duration::from_secs(84);
    let hi = Duration::from_secs(156);
    let mut saw_distinct = std::collections::HashSet::new();
    for _ in 0..32 {
        let d = super::standby_jittered(base);
        assert!(d >= lo && d <= hi, "jittered standby {d:?} outside [{lo:?}, {hi:?}]");
        saw_distinct.insert(d.as_millis());
    }
    assert!(
        saw_distinct.len() > 1,
        "standby_jittered must randomize deadlines across uplinks"
    );
}
