use crate::metrics::{AppProtocol, Protocol, Transport};

use outline_wire::owf::OwfDeviceId;

use super::{MixedUdpSessions, Registry, SessionKey};
use std::sync::Arc;

#[test]
fn groups_live_sessions_and_removes_closed_sessions() {
    let registry = Arc::new(Registry::new(8));
    let key = SessionKey::new("alice".into(), AppProtocol::Owf, Protocol::XhttpH3, Transport::Tcp);
    let first = registry.open(key.clone(), None);
    let _second = registry.open(key, None);
    let _other = registry.open(
        SessionKey::new("alice".into(), AppProtocol::Vless, Protocol::Http2, Transport::Udp),
        None,
    );

    let snapshot = serde_json::to_value(registry.snapshot()).unwrap();
    assert_eq!(
        snapshot,
        serde_json::json!({
            "sessions": [
                {"user": "alice", "protocol": "vless", "carrier": "http2", "transport": "udp",
                 "device_id": null, "sessions": 1, "rtt_ms": null, "quality": null},
                {"user": "alice", "protocol": "owf", "carrier": "http3", "transport": "tcp",
                 "device_id": null, "sessions": 2, "rtt_ms": null, "quality": null}
            ],
            "truncated": false,
        })
    );

    drop(first);
    let snapshot = serde_json::to_value(registry.snapshot()).unwrap();
    assert_eq!(snapshot["sessions"][1]["sessions"], 1);
}

#[test]
fn groups_owf_sessions_by_device_id() {
    let registry = Arc::new(Registry::new(8));
    let device_a = OwfDeviceId::from_hex("0123456789abcdef").unwrap();
    let device_b = OwfDeviceId::from_hex("fedcba9876543210").unwrap();
    let key_a = SessionKey::new("alice".into(), AppProtocol::Owf, Protocol::Http3, Transport::Tcp)
        .with_device_id(Some(device_a));
    let key_b = SessionKey::new("alice".into(), AppProtocol::Owf, Protocol::Http3, Transport::Tcp)
        .with_device_id(Some(device_b));
    let _a = registry.open(key_a.clone(), None);
    let _a2 = registry.open(key_a, None);
    let _b = registry.open(key_b, None);

    let snapshot = serde_json::to_value(registry.snapshot()).unwrap();
    assert_eq!(snapshot["sessions"][0]["device_id"], "0123456789abcdef");
    assert_eq!(snapshot["sessions"][0]["sessions"], 2);
    assert_eq!(snapshot["sessions"][1]["device_id"], "fedcba9876543210");
    assert_eq!(snapshot["sessions"][1]["sessions"], 1);
}

#[test]
fn caps_additional_udp_users_on_one_shared_carrier() {
    let registry = Arc::new(Registry::new(100));
    let mut additional = MixedUdpSessions::default();
    for index in 0..24 {
        let key = SessionKey::new(
            format!("client-{index}").into(),
            AppProtocol::Shadowsocks,
            Protocol::Http3,
            Transport::Udp,
        );
        additional.track(&registry, key.clone());
        additional.track(&registry, key);
    }

    let snapshot = serde_json::to_value(registry.snapshot()).unwrap();
    let users = snapshot["sessions"].as_array().unwrap();
    assert_eq!(users.len(), 16);
    assert!(users.iter().all(|row| row["sessions"] == 1));
    assert_eq!(snapshot["truncated"], true);

    drop(additional);
    let snapshot = serde_json::to_value(registry.snapshot()).unwrap();
    assert_eq!(snapshot, serde_json::json!({"truncated": false, "sessions": []}));
}

#[test]
fn marks_a_snapshot_partial_only_while_untracked_sessions_are_live() {
    let registry = Arc::new(Registry::new(1));
    let key = SessionKey::new("alice".into(), AppProtocol::Owf, Protocol::Http3, Transport::Udp);
    let _tracked = registry.open(key.clone(), None);
    let overflow = registry.open(key, None);
    let snapshot = serde_json::to_value(registry.snapshot()).unwrap();
    assert_eq!(snapshot["truncated"], true);
    assert_eq!(snapshot["sessions"][0]["sessions"], 1);

    drop(overflow);
    let snapshot = serde_json::to_value(registry.snapshot()).unwrap();
    assert_eq!(snapshot["truncated"], false);
}
