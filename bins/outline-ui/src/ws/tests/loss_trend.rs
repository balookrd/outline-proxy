use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::ws::loss_trend::{LOSS_TREND_HOLD, LossTrendTracker, primary_loss_ratio};

fn make_topology(uplinks: Value) -> Value {
    json!({
        "instance": {
            "groups": [{
                "name": "main",
                "uplinks": uplinks,
            }]
        }
    })
}

fn uplink(name: &str, tcp: Option<f64>, udp: Option<f64>) -> Value {
    json!({
        "name": name,
        "tcp_carrier_loss_ratio": tcp,
        "udp_carrier_loss_ratio": udp,
    })
}

#[test]
fn primary_loss_ratio_picks_worse_leg() {
    assert_eq!(primary_loss_ratio(&uplink("a", Some(0.01), Some(0.05))), Some(0.05));
    assert_eq!(primary_loss_ratio(&uplink("a", Some(0.03), None)), Some(0.03));
    assert_eq!(primary_loss_ratio(&uplink("a", None, Some(0.02))), Some(0.02));
    assert_eq!(primary_loss_ratio(&uplink("a", None, None)), None);
}

#[test]
fn first_sample_and_flat_zero_emit_no_trend() {
    let tracker = LossTrendTracker::new();
    let t0 = Instant::now();

    let mut topo = make_topology(json!([uplink("u1", Some(0.0), Some(0.0))]));
    tracker.observe_and_annotate("inst1", &mut topo, t0);
    assert!(
        topo["instance"]["groups"][0]["uplinks"][0]
            .get("loss_trend")
            .is_none()
    );

    let mut topo2 = make_topology(json!([uplink("u1", Some(0.0), Some(0.0))]));
    tracker.observe_and_annotate("inst1", &mut topo2, t0 + Duration::from_secs(5));
    assert!(
        topo2["instance"]["groups"][0]["uplinks"][0]
            .get("loss_trend")
            .is_none()
    );
}

#[test]
fn detects_up_and_down_trends_above_threshold() {
    let tracker = LossTrendTracker::new();
    let t0 = Instant::now();

    let mut topo0 = make_topology(json!([uplink("u1", Some(0.010), None)]));
    tracker.observe_and_annotate("inst1", &mut topo0, t0);

    // +0.5 pp -> up
    let mut topo1 = make_topology(json!([uplink("u1", Some(0.015), None)]));
    tracker.observe_and_annotate("inst1", &mut topo1, t0 + Duration::from_secs(5));
    let u1 = &topo1["instance"]["groups"][0]["uplinks"][0];
    assert_eq!(u1["loss_trend"], "up");
    assert!((u1["loss_trend_delta"].as_f64().unwrap() - 0.005).abs() < 1e-9);

    // -0.3 pp -> down
    let mut topo2 = make_topology(json!([uplink("u1", Some(0.012), None)]));
    tracker.observe_and_annotate("inst1", &mut topo2, t0 + Duration::from_secs(10));
    let u2 = &topo2["instance"]["groups"][0]["uplinks"][0];
    assert_eq!(u2["loss_trend"], "down");
    assert!((u2["loss_trend_delta"].as_f64().unwrap() + 0.003).abs() < 1e-9);
}

#[test]
fn holds_trend_for_hold_window_then_clears() {
    let tracker = LossTrendTracker::new();
    let t0 = Instant::now();

    tracker.observe_topology("inst1", &make_topology(json!([uplink("u1", Some(0.010), None)])), t0);
    tracker.observe_topology(
        "inst1",
        &make_topology(json!([uplink("u1", Some(0.020), None)])),
        t0 + Duration::from_secs(5),
    );

    // Still inside 30s hold window with unchanged ratio -> arrow remains visible.
    let mut topo_hold = make_topology(json!([uplink("u1", Some(0.020), None)]));
    tracker.observe_and_annotate("inst1", &mut topo_hold, t0 + Duration::from_secs(25));
    assert_eq!(topo_hold["instance"]["groups"][0]["uplinks"][0]["loss_trend"], "up");

    // Past 30s hold window -> arrow clears.
    let mut topo_expired = make_topology(json!([uplink("u1", Some(0.020), None)]));
    tracker.observe_and_annotate(
        "inst1",
        &mut topo_expired,
        t0 + Duration::from_secs(5) + LOSS_TREND_HOLD,
    );
    assert!(
        topo_expired["instance"]["groups"][0]["uplinks"][0]
            .get("loss_trend")
            .is_none()
    );
}

#[test]
fn accumulates_slow_drift_until_crossing_threshold() {
    let tracker = LossTrendTracker::new();
    let t0 = Instant::now();

    tracker.observe_topology(
        "inst1",
        &make_topology(json!([uplink("u1", Some(0.0100), None)])),
        t0,
    );

    // +0.04 pp -> below 0.1 pp threshold, anchor stays at 0.0100.
    let mut t1 = make_topology(json!([uplink("u1", Some(0.0104), None)]));
    tracker.observe_and_annotate("inst1", &mut t1, t0 + Duration::from_secs(5));
    assert!(t1["instance"]["groups"][0]["uplinks"][0].get("loss_trend").is_none());

    // +0.08 pp -> still below threshold.
    let mut t2 = make_topology(json!([uplink("u1", Some(0.0108), None)]));
    tracker.observe_and_annotate("inst1", &mut t2, t0 + Duration::from_secs(10));
    assert!(t2["instance"]["groups"][0]["uplinks"][0].get("loss_trend").is_none());

    // +0.12 pp from anchor -> crosses threshold and fires `up`.
    let mut t3 = make_topology(json!([uplink("u1", Some(0.0112), None)]));
    tracker.observe_and_annotate("inst1", &mut t3, t0 + Duration::from_secs(15));
    assert_eq!(t3["instance"]["groups"][0]["uplinks"][0]["loss_trend"], "up");
}

#[test]
fn resets_when_unmeasured_or_removed() {
    let tracker = LossTrendTracker::new();
    let t0 = Instant::now();

    tracker.observe_topology("inst1", &make_topology(json!([uplink("u1", Some(0.01), None)])), t0);
    tracker.observe_topology(
        "inst1",
        &make_topology(json!([uplink("u1", Some(0.03), None)])),
        t0 + Duration::from_secs(5),
    );

    // Unmeasured (null) clears trend state.
    let mut topo_null = make_topology(json!([uplink("u1", None, None)]));
    tracker.observe_and_annotate("inst1", &mut topo_null, t0 + Duration::from_secs(10));
    assert!(
        topo_null["instance"]["groups"][0]["uplinks"][0]
            .get("loss_trend")
            .is_none()
    );

    // Subsequent reading starts fresh with no trend.
    let mut topo_new = make_topology(json!([uplink("u1", Some(0.05), None)]));
    tracker.observe_and_annotate("inst1", &mut topo_new, t0 + Duration::from_secs(15));
    assert!(
        topo_new["instance"]["groups"][0]["uplinks"][0]
            .get("loss_trend")
            .is_none()
    );
}
