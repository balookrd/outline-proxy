use std::sync::Arc;

use outline_wire::owf::OwfDeviceId;

use super::*;
use crate::metrics::tests::test_config;
use crate::metrics::{Metrics, Protocol};

fn dev(byte: u8) -> OwfDeviceId {
    OwfDeviceId([byte; 8])
}

#[test]
fn lru_evicts_oldest_device_and_resets_counters_on_reentry() {
    let tracker = DeviceTracker::with_limits(3, 300, 16);
    let user: Arc<str> = Arc::from("alice");

    let d1 = tracker.record_or_get_at(&user, dev(1), Protocol::Http3, 100);
    let _d2 = tracker.record_or_get_at(&user, dev(2), Protocol::Http2, 110);
    let d3 = tracker.record_or_get_at(&user, dev(3), Protocol::Http1, 120);
    d1.record_up(500);

    // Refresh d1 so d2 becomes the oldest by last_seen_unix.
    let d1_again = tracker.record_or_get_at(&user, dev(1), Protocol::Http3, 130);
    assert!(Arc::ptr_eq(&d1, &d1_again));

    // Inserting d4 must evict d2 (last_seen_unix = 110).
    let d4 = tracker.record_or_get_at(&user, dev(4), Protocol::Http3, 140);
    d4.record_down(700);
    let _ = d3;

    let snap = tracker.snapshot(150);
    assert_eq!(snap.len(), 1);
    let ids: Vec<&str> = snap[0].devices.iter().map(|d| d.device_id.as_str()).collect();
    assert_eq!(ids.len(), 3);
    assert!(!ids.contains(&dev(2).to_hex().as_str()));
    assert!(ids.contains(&dev(1).to_hex().as_str()));
    assert!(ids.contains(&dev(3).to_hex().as_str()));
    assert!(ids.contains(&dev(4).to_hex().as_str()));

    // Re-entering d2 starts fresh from 0 bytes.
    let d2_re = tracker.record_or_get_at(&user, dev(2), Protocol::Http1, 160);
    assert_eq!(d2_re.bytes_up.load(Ordering::Relaxed), 0);
    assert_eq!(d2_re.bytes_down.load(Ordering::Relaxed), 0);
}

#[test]
fn global_user_cap_evicts_oldest_user() {
    let tracker = DeviceTracker::with_limits(4, 300, 2);
    let u1: Arc<str> = Arc::from("u1");
    let u2: Arc<str> = Arc::from("u2");
    let u3: Arc<str> = Arc::from("u3");

    tracker.record_or_get_at(&u1, dev(1), Protocol::Http3, 100);
    tracker.record_or_get_at(&u2, dev(2), Protocol::Http3, 200);
    tracker.record_or_get_at(&u3, dev(3), Protocol::Http3, 300);

    let snap = tracker.snapshot(310);
    let users: Vec<&str> = snap.iter().map(|u| u.user.as_str()).collect();
    assert_eq!(users, vec!["u2", "u3"]);
}

#[test]
fn atomic_counters_and_snapshot_active_window() {
    let tracker = DeviceTracker::with_limits(16, 300, 16);
    let user: Arc<str> = Arc::from("bob");

    let d1 = tracker.record_or_get_at(&user, dev(1), Protocol::Http2, 1000);
    d1.record_up(128);
    d1.record_down(256);
    d1.last_seen_unix.store(1000, Ordering::Relaxed);
    let d2 = tracker.record_or_get_at(&user, dev(2), Protocol::Http3, 1250);
    d2.record_up(64);
    d2.last_seen_unix.store(1250, Ordering::Relaxed);

    // At t=1300 both are within 300s window.
    let snap_both = tracker.snapshot(1300);
    assert_eq!(snap_both[0].active_devices, 2);

    // At t=1400 d1 (1000) is outside 300s window, d2 (1250) is inside.
    let snap_one = tracker.snapshot(1400);
    assert_eq!(snap_one[0].active_devices, 1);
    assert_eq!(snap_one[0].devices[0].device_id, dev(2).to_hex());
    assert!(snap_one[0].devices[0].active);
    assert_eq!(snap_one[0].devices[1].device_id, dev(1).to_hex());
    assert!(!snap_one[0].devices[1].active);
    assert_eq!(snap_one[0].devices[1].bytes_up, 128);
    assert_eq!(snap_one[0].devices[1].bytes_down, 256);
}

#[test]
fn prometheus_render_escapes_user_and_does_not_leak_into_recorder() {
    let metrics = Metrics::new(&test_config());
    let tricky_user: Arc<str> = Arc::from("alice\"\\test\nline");
    let d1 = metrics.record_device(&tricky_user, dev(0xab), Protocol::Http3);
    d1.record_up(111);
    d1.record_down(222);

    // Verify PrometheusRecorder itself does NOT contain per-device metrics.
    let recorder_only = metrics.handle.render();
    assert!(
        !recorder_only.contains("outline_ss_device_payload_bytes_total"),
        "device metrics must not be registered in PrometheusRecorder:\n{recorder_only}"
    );
    assert!(
        !recorder_only.contains("outline_ss_user_active_devices"),
        "active devices gauge must not be registered in PrometheusRecorder:\n{recorder_only}"
    );

    // Full render_prometheus includes the manually rendered block with proper escaping.
    let full = metrics.render_prometheus();
    assert!(full.contains("# HELP outline_ss_device_payload_bytes_total"));
    assert!(full.contains("# TYPE outline_ss_device_payload_bytes_total counter"));
    assert!(full.contains(
        "outline_ss_device_payload_bytes_total{user=\"alice\\\"\\\\test\\nline\",device=\"abababababababab\",direction=\"up\"} 111"
    ));
    assert!(full.contains(
        "outline_ss_device_payload_bytes_total{user=\"alice\\\"\\\\test\\nline\",device=\"abababababababab\",direction=\"down\"} 222"
    ));
    assert!(full.contains("# HELP outline_ss_user_active_devices"));
    assert!(full.contains("# TYPE outline_ss_user_active_devices gauge"));
    assert!(full.contains("outline_ss_user_active_devices{user=\"alice\\\"\\\\test\\nline\"} 1"));
}

#[test]
fn record_up_and_down_refresh_last_seen_unix() {
    let tracker = DeviceTracker::new();
    let user: Arc<str> = Arc::from("bob");
    let entry = tracker.record_or_get_at(&user, dev(7), Protocol::Http3, 100);
    assert_eq!(entry.last_seen_unix.load(Ordering::Relaxed), 100);

    entry.record_up(64);
    let after_up = entry.last_seen_unix.load(Ordering::Relaxed);
    assert!(after_up > 100, "record_up must refresh last_seen_unix");

    entry.last_seen_unix.store(100, Ordering::Relaxed);
    entry.record_down(128);
    let after_down = entry.last_seen_unix.load(Ordering::Relaxed);
    assert!(after_down > 100, "record_down must refresh last_seen_unix");
}

#[test]
fn device_tracker_removes_deleted_user() {
    let tracker = DeviceTracker::new();
    let alice: Arc<str> = Arc::from("alice");
    let entry = tracker.record_or_get_at(&alice, dev(1), Protocol::XhttpH3, 100);
    entry.record_up(512);
    assert_eq!(tracker.snapshot(110).len(), 1);

    tracker.remove_user("alice");
    assert!(tracker.snapshot(110).is_empty(), "snapshot must not contain deleted user");

    let mut out = String::new();
    tracker.append_to_prometheus_output(&mut out, 110);
    assert!(
        !out.contains("alice"),
        "prometheus output must not contain deleted user:\n{out}"
    );
}

#[test]
fn concurrent_insert_never_exceeds_max_users() {
    let tracker = Arc::new(DeviceTracker::with_limits(4, 300, 4));
    let mut handles = Vec::new();
    for t in 0..16u8 {
        let tracker = Arc::clone(&tracker);
        handles.push(std::thread::spawn(move || {
            for i in 0..8u8 {
                let name: Arc<str> = Arc::from(format!("user-{t}-{i}"));
                let _ =
                    tracker.record_or_get_at(&name, dev(i), Protocol::XhttpH3, 100 + u64::from(t));
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let snap = tracker.snapshot(200);
    assert!(
        snap.len() <= 4,
        "concurrent inserts must never exceed max_users=4, got {}",
        snap.len()
    );
}

#[test]
fn deleted_user_not_resurrected_when_active_check_is_false() {
    let tracker = DeviceTracker::new();
    let alice: Arc<str> = Arc::from("alice");
    assert!(
        tracker
            .record_or_get_if_active(&alice, dev(1), Protocol::XhttpH3, || true)
            .is_some()
    );
    assert_eq!(tracker.snapshot(u64::MAX).len(), 1);

    tracker.remove_user("alice");
    assert!(tracker.snapshot(u64::MAX).is_empty());

    // In-flight session finishing connect after DELETE /control/users/alice sees active=false.
    assert!(
        tracker
            .record_or_get_if_active(&alice, dev(2), Protocol::XhttpH3, || false)
            .is_none()
    );
    assert!(
        tracker.snapshot(u64::MAX).is_empty(),
        "deleted user must not be resurrected by late record_or_get_if_active"
    );
}
