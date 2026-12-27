use super::super::file::ClusterPeerSection;
use super::*;

fn valid_section() -> ClusterSection {
    ClusterSection {
        enabled: Some(true),
        shard_id: Some(7),
        cluster_psk: Some(STANDARD.encode(b"cluster-secret")),
        mesh_listen: Some("127.0.0.1:9443".to_string()),
        mesh_relay_budget_ms: None,
        peers: Some(vec![
            ClusterPeerSection {
                shard: 1,
                addr: "10.0.0.1:9443".to_string(),
            },
            // This server's own shard: ignored (served locally, not relayed).
            ClusterPeerSection { shard: 7, addr: "whatever:1".to_string() },
        ]),
    }
}

#[test]
fn absent_or_disabled_is_none() {
    assert!(resolve_cluster(None).unwrap().is_none());
    let disabled = ClusterSection { enabled: Some(false), ..valid_section() };
    assert!(resolve_cluster(Some(disabled)).unwrap().is_none());
}

#[test]
fn resolves_a_valid_section() {
    let c = resolve_cluster(Some(valid_section())).unwrap().unwrap();
    assert_eq!(c.shard.get(), 7);
    assert_eq!(c.psk.as_bytes(), b"cluster-secret");
    assert_eq!(c.mesh_listen.to_string(), "127.0.0.1:9443");
    assert_eq!(c.mesh_relay_budget, Duration::from_millis(4000));
    // The self-shard peer is dropped; only the foreign peer remains.
    assert_eq!(c.peers.len(), 1);
    assert_eq!(c.peers[&ShardId::new(1).unwrap()].to_string(), "10.0.0.1:9443");
}

#[test]
fn custom_budget_is_honoured() {
    let s = ClusterSection {
        mesh_relay_budget_ms: Some(2500),
        ..valid_section()
    };
    let c = resolve_cluster(Some(s)).unwrap().unwrap();
    assert_eq!(c.mesh_relay_budget, Duration::from_millis(2500));
}

#[test]
fn missing_required_fields_error() {
    for mutate in [
        |s: &mut ClusterSection| s.shard_id = None,
        |s: &mut ClusterSection| s.cluster_psk = None,
        |s: &mut ClusterSection| s.mesh_listen = None,
    ] {
        let mut s = valid_section();
        mutate(&mut s);
        assert!(resolve_cluster(Some(s)).is_err());
    }
}

#[test]
fn rejects_out_of_range_shard() {
    let s = ClusterSection { shard_id: Some(16), ..valid_section() };
    assert!(resolve_cluster(Some(s)).is_err());
}

#[test]
fn rejects_bad_psk_and_addr() {
    let bad_psk = ClusterSection {
        cluster_psk: Some("!!! not base64".to_string()),
        ..valid_section()
    };
    assert!(resolve_cluster(Some(bad_psk)).is_err());

    let empty_psk = ClusterSection {
        cluster_psk: Some(String::new()),
        ..valid_section()
    };
    assert!(resolve_cluster(Some(empty_psk)).is_err());

    let bad_listen = ClusterSection {
        mesh_listen: Some("nonsense".to_string()),
        ..valid_section()
    };
    assert!(resolve_cluster(Some(bad_listen)).is_err());

    let bad_peer = ClusterSection {
        peers: Some(vec![ClusterPeerSection { shard: 2, addr: "nonsense".to_string() }]),
        ..valid_section()
    };
    assert!(resolve_cluster(Some(bad_peer)).is_err());
}

#[test]
fn rejects_duplicate_peer_shard() {
    let s = ClusterSection {
        peers: Some(vec![
            ClusterPeerSection {
                shard: 2,
                addr: "10.0.0.2:9443".to_string(),
            },
            ClusterPeerSection {
                shard: 2,
                addr: "10.0.0.3:9443".to_string(),
            },
        ]),
        ..valid_section()
    };
    assert!(resolve_cluster(Some(s)).is_err());
}

#[test]
fn h3_mtu_first_probe_is_validated_like_initial_mtu() {
    assert_eq!(resolve_h3_mtu_first_probe(None).unwrap(), None);
    assert_eq!(resolve_h3_mtu_first_probe(Some(1452)).unwrap(), Some(1452));
    for value in [1199, 1453] {
        let error = resolve_h3_mtu_first_probe(Some(value)).unwrap_err().to_string();
        assert!(
            error.contains("server.h3.mtu_first_probe must be between"),
            "unexpected error for {value}: {error}"
        );
    }
}

#[test]
fn h3_initial_mtu_defaults_to_unpinned() {
    // Unset means "standard 1500 path": the transport builder then uses its own
    // 1400 default and lets MTU discovery probe upward. Pinning is opt-in, so a
    // config that says nothing must not start constraining anything.
    assert_eq!(resolve_h3_initial_mtu(None).unwrap(), None);
}

#[test]
fn h3_initial_mtu_accepts_the_supported_range() {
    // 1372 is the value a 1400-MTU host needs (1400 minus the 28-byte IPv4/UDP
    // header); the bounds themselves must also be accepted, since an operator
    // computing them from the path has no reason to expect an off-by-one.
    for value in [H3_MIN_INITIAL_MTU, 1372, H3_MAX_INITIAL_MTU] {
        assert_eq!(resolve_h3_initial_mtu(Some(value)).unwrap(), Some(value));
    }
}

#[test]
fn h3_initial_mtu_rejects_out_of_range() {
    // Below the QUIC floor quinn would silently clamp, and above the discovery
    // ceiling the value could not be reached anyway — both are typos worth
    // failing at startup rather than turning into a slowdown found much later
    // in a packet capture.
    for value in [0, 1199, 1453, u16::MAX] {
        let error = resolve_h3_initial_mtu(Some(value)).unwrap_err().to_string();
        assert!(error.contains("server.h3.initial_mtu"), "unexpected error for {value}: {error}");
    }
}

#[test]
fn endpoint_rejects_cookie_name_on_non_owf_endpoint() {
    let raw = r#"[server]
listen = "127.0.0.1:443"
cert_path = "cert.pem"
key_path = "key.pem"

[server.h3]
listen = "127.0.0.1:443"

[[endpoint]]
path = "/ws"
kind = "xhttp_ss"
cookie_name = "sid"

[[users]]
id = "alice"
method = "chacha20-ietf-poly1305"
password = "pw"
"#;
    let err = crate::config::parse_and_validate(raw).unwrap_err().to_string();
    assert!(
        err.contains("cookie_name"),
        "expected cookie_name validation error on non-owf endpoint, got: {err}"
    );
}

#[test]
fn config_validate_rejects_oversized_downlink_buffer_and_matchit_wildcards() {
    let oversized = r#"[server]
listen = "127.0.0.1:443"
cert_path = "cert.pem"
key_path = "key.pem"

[server.h3]
listen = "127.0.0.1:443"

[session_resumption]
enabled = true
downlink_buffer_bytes = 3145728

[[endpoint]]
path = "/ws"
kind = "xhttp_ss"

[[users]]
id = "alice"
method = "chacha20-ietf-poly1305"
password = "pw"
"#;
    let err = crate::config::parse_and_validate(oversized).unwrap_err().to_string();
    assert!(
        err.contains("downlink_buffer_bytes"),
        "expected downlink_buffer_bytes validation error, got: {err}"
    );

    for bad_path in ["/owf/{bad}", "/owf/*wild", "/owf?q=1", "/owf#frag", "/owf space"] {
        let raw = format!(
            r#"[server]
listen = "127.0.0.1:443"
cert_path = "cert.pem"
key_path = "key.pem"

[server.h3]
listen = "127.0.0.1:443"

[[endpoint]]
path = "{bad_path}"
kind = "xhttp_ss"

[[users]]
id = "alice"
method = "chacha20-ietf-poly1305"
password = "pw"
"#
        );
        let err = crate::config::parse_and_validate(&raw)
            .expect_err(&format!("expected path {bad_path:?} to be rejected"));
        let msg = err.to_string();
        assert!(msg.contains("path"), "unexpected error for {bad_path:?}: {msg}");
    }

    for bad_owf_path in
        ["/api/../sync", "/api/./sync", "/api/%2e%2e/sync", "/api/%2f/sync", "/api/%5c/sync"]
    {
        let raw = format!(
            r#"[server]
listen = "127.0.0.1:443"
cert_path = "cert.pem"
key_path = "key.pem"

[server.h3]
listen = "127.0.0.1:443"

[[endpoint]]
path = "{bad_owf_path}"
kind = "owf"

[[users]]
id = "alice"
owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
"#
        );
        let err = crate::config::parse_and_validate(&raw)
            .expect_err(&format!("expected OWF path {bad_owf_path:?} to be rejected"));
        let msg = err.to_string();
        assert!(msg.contains("path"), "unexpected error for {bad_owf_path:?}: {msg}");
    }
}
