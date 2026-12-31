use crate::profile_store::{ProfileStore, ServerProfile, normalize_subscription_payload};

const OWF_SECRET_A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

#[test]
fn test_parse_vless_share_link() {
    let link = "vless://11111111-2222-3333-4444-555555555555@edge.example.com:443?security=tls&alpn=h3,h2&type=xhttp&path=%2Fsecret#Tokyo%20Edge";
    let profile = ServerProfile::from_link(link).expect("should parse vless link");

    assert_eq!(profile.name, "Tokyo Edge");
    assert_eq!(profile.transport, "vless");
    assert_eq!(profile.link, link);
    assert_eq!(profile.server_host(), Some("edge.example.com".to_string()));
    assert!(!profile.is_subscription());
}

#[test]
fn test_parse_ss_sip002_share_link() {
    let link = "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpQYXNzd29yZDEyMw==@ss.example.com:8443?type=xhttp#Frankfurt%20SS";
    let profile = ServerProfile::from_link(link).expect("should parse ss link");

    assert_eq!(profile.name, "Frankfurt SS");
    assert_eq!(profile.transport, "ss");
    assert_eq!(profile.link, link);
    assert_eq!(profile.server_host(), Some("ss.example.com".to_string()));
    assert!(!profile.is_subscription());
}

#[test]
fn test_parse_outline_wrapped_ss_link() {
    let link = "outline://ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpQYXNzd29yZDEyMw==@outline.example.com:9443?type=xhttp#Outline%20Node";
    let profile = ServerProfile::from_link(link).expect("should parse outline wrapped link");

    assert_eq!(profile.name, "Outline Node");
    assert_eq!(profile.transport, "ss");
    assert!(profile.link.starts_with("ss://"));
    assert_eq!(profile.server_host(), Some("outline.example.com".to_string()));
}

#[test]
fn test_parse_rejects_removed_ss_and_vless_share_link_types() {
    for link in [
        "vless://11111111-2222-3333-4444-555555555555@vless.example.com:443?type=ws",
        "vless://11111111-2222-3333-4444-555555555555@vless.example.com:443",
        "ss://YWVzLTI1Ni1nY206cGFzcw@ss.example.com:443?type=ws",
        "ss://YWVzLTI1Ni1nY206cGFzcw@ss.example.com:443",
    ] {
        assert!(
            ServerProfile::from_link(link).is_err(),
            "removed or implicit carrier must be rejected: {link}"
        );
    }
}

#[test]
fn test_parse_subscription_url() {
    let url = "https://sub.example.com/api/v1/client/subscribe?token=abc123xyz";
    let profile = ServerProfile::from_link(url).expect("should parse subscription url");

    assert_eq!(profile.name, "Subscription");
    assert_eq!(profile.transport, "subscription");
    assert_eq!(profile.config_url, url);
    assert!(profile.link.is_empty());
    assert!(profile.is_subscription());
}

#[test]
fn test_profile_store_crud_and_persistence() {
    let temp_dir = tempfile::tempdir().expect("create tempdir");
    let file_path = temp_dir.path().join("profiles.json");

    let store = ProfileStore::open(file_path.clone()).expect("open store");
    assert!(store.profiles().is_empty());
    assert!(store.active_profile().is_none());

    // Add profile 1
    let p1 = ServerProfile {
        id: "p1".into(),
        name: "Profile 1".into(),
        transport: "vless".into(),
        link: "vless://uuid@host1:443#P1".into(),
        padding_enabled: true,
        tcp_only: false,
        raw_toml_override: "".into(),
        config_url: "".into(),
        cached_toml: "".into(),
        updated_at: 100.0,
        update_interval_hours: None,
    };
    store.add_profile(p1).expect("add p1");

    assert_eq!(store.profiles().len(), 1);
    assert_eq!(store.active_profile_id(), Some("p1".to_string()));

    // Add profile 2
    let p2 = ServerProfile {
        id: "p2".into(),
        name: "Profile 2".into(),
        transport: "ss".into(),
        link: "ss://uuid@host2:443#P2".into(),
        padding_enabled: false,
        tcp_only: true,
        raw_toml_override: "".into(),
        config_url: "".into(),
        cached_toml: "".into(),
        updated_at: 200.0,
        update_interval_hours: None,
    };
    store.add_profile(p2).expect("add p2");
    assert_eq!(store.profiles().len(), 2);

    // Select profile 2
    store.select_profile("p2").expect("select p2");
    assert_eq!(store.active_profile().unwrap().id, "p2");

    // Update profile 1
    let mut p1_updated = store.profiles().into_iter().find(|p| p.id == "p1").unwrap();
    p1_updated.name = "Profile 1 Renamed".into();
    store.update_profile(p1_updated).expect("update p1");
    assert_eq!(
        store.profiles().iter().find(|p| p.id == "p1").unwrap().name,
        "Profile 1 Renamed"
    );

    // Reopen store from disk and check persistence
    let reloaded = ProfileStore::open(file_path.clone()).expect("reload store");
    assert_eq!(reloaded.profiles().len(), 2);
    assert_eq!(reloaded.active_profile_id(), Some("p2".to_string()));
    assert_eq!(
        reloaded.profiles().iter().find(|p| p.id == "p1").unwrap().name,
        "Profile 1 Renamed"
    );

    // Test rename_profile method directly
    reloaded
        .rename_profile("p1", "Renamed via helper")
        .expect("rename p1");
    assert_eq!(
        reloaded.profiles().iter().find(|p| p.id == "p1").unwrap().name,
        "Renamed via helper"
    );
    assert!(reloaded.rename_profile("p1", "   ").is_err(), "empty name should fail");
    assert!(reloaded.rename_profile("nonexistent", "foo").is_err(), "missing id should fail");

    // Remove active profile 2
    reloaded.remove_profile("p2").expect("remove p2");
    assert_eq!(reloaded.profiles().len(), 1);
    assert_eq!(reloaded.active_profile_id(), Some("p1".to_string()));
}

#[test]
fn test_profile_store_bom_handling() {
    let temp_dir = tempfile::tempdir().unwrap();
    let file_path = temp_dir.path().join("profiles_bom.json");

    // Write UTF-8 BOM followed by JSON
    let mut bytes = vec![0xEF, 0xBB, 0xBF];
    bytes.extend_from_slice(br#"{"profiles":[],"settings":{"proxyMode":"socks5","tcpOnly":false,"socksPort":1080,"autostart":false,"startMinimized":false}}"#);
    std::fs::write(&file_path, bytes).unwrap();

    let store = ProfileStore::open(file_path).expect("open store with BOM");
    assert_eq!(store.profiles().len(), 0);
    assert_eq!(store.settings().socks_port, 1080);
    assert_eq!(store.last_update_check(), None);
}

#[test]
fn test_profile_store_persists_last_update_check_independently_of_settings() {
    let temp_dir = tempfile::tempdir().expect("create tempdir");
    let file_path = temp_dir.path().join("profiles_updates.json");

    let store = ProfileStore::open(file_path.clone()).expect("open store");
    assert_eq!(store.last_update_check(), None);

    store
        .set_last_update_check(1_700_000_123)
        .expect("set last_update_check");
    assert_eq!(store.last_update_check(), Some(1_700_000_123));

    // Updating AppSettings (e.g. from SettingsModal) must not wipe last_update_check.
    let mut settings = store.settings();
    settings.socks_port = 1088;
    store.update_settings(settings).expect("update settings");

    let reloaded = ProfileStore::open(file_path).expect("reload store");
    assert_eq!(reloaded.settings().socks_port, 1088);
    assert_eq!(reloaded.last_update_check(), Some(1_700_000_123));
}

#[test]
fn test_parse_owf_share_link() {
    let link = format!(
        "owf://{OWF_SECRET_A}@edge.example.com:443/api/v1/sync?sni=edge.example.com&fp=chrome#Tokyo%20OWF"
    );
    let profile = ServerProfile::from_link(&link).expect("should parse owf link");

    assert_eq!(profile.name, "Tokyo OWF");
    assert_eq!(profile.transport, "owf");
    assert_eq!(profile.link, link);
    assert!(profile.padding_enabled, "OWF profile must enable padding");
    assert_eq!(profile.server_host(), Some("edge.example.com".to_string()));
    assert!(!profile.is_subscription());
}

#[test]
fn test_parse_outline_wrapped_owf_link_plain_and_base64() {
    use base64::Engine;

    let raw_owf =
        format!("owf://{OWF_SECRET_A}@edge.example.com:443/api/v1/sync?fp=chrome#Wrapped%20OWF");
    let plain_wrapped = format!("outline://{raw_owf}");
    let p_plain = ServerProfile::from_link(&plain_wrapped).expect("plain outline://owf://");
    assert_eq!(p_plain.transport, "owf");
    assert_eq!(p_plain.name, "Wrapped OWF");
    assert_eq!(p_plain.link, raw_owf);
    assert!(p_plain.padding_enabled);
    assert_eq!(p_plain.server_host(), Some("edge.example.com".to_string()));

    let b64_payload = base64::engine::general_purpose::STANDARD.encode(raw_owf.as_bytes());
    let b64_wrapped = format!("outline://{b64_payload}");
    let p_b64 = ServerProfile::from_link(&b64_wrapped).expect("base64 outline://owf://");
    assert_eq!(p_b64.transport, "owf");
    assert_eq!(p_b64.name, "Wrapped OWF");
    assert_eq!(p_b64.link, raw_owf);
    assert!(p_b64.padding_enabled);
    assert_eq!(p_b64.server_host(), Some("edge.example.com".to_string()));
}

#[test]
fn test_from_link_rejects_invalid_owf_links() {
    let invalid = [
        "owf://".to_string(),
        "owf://garbage".to_string(),
        "owf://secret@".to_string(),
        "owf://short@edge.example.com:443/api/v1/sync".to_string(),
        format!("owf://{OWF_SECRET_A}:pass@edge.example.com:443/api/v1/sync"),
        format!("owf://{OWF_SECRET_A}@edge.example.com/api/v1/sync"),
        format!("owf://{OWF_SECRET_A}@edge.example.com:443"),
        format!("owf://{OWF_SECRET_A}@edge.example.com:443/"),
        format!("owf://{OWF_SECRET_A}@edge.example.com:443/api/v1/sync?pad=1"),
        format!("owf://{OWF_SECRET_A}@edge.example.com:443/api/v1/sync?padding=false"),
        "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB@edge.example.com:443/api/v1/sync"
            .to_string(),
        format!("owf://{OWF_SECRET_A}@edge.example.com:443/api/v1/sync?cookie=auth_attempts"),
        format!("owf://{OWF_SECRET_A}@edge.example.com:443/api/v1/sync?cookie=bad;name"),
        format!("owf://{OWF_SECRET_A}@edge.example.com:443/api/v1/sync?cookie="),
        format!("owf://{OWF_SECRET_A}@edge.example.com:443/.."),
        format!("owf://{OWF_SECRET_A}@edge.example.com:443/."),
        format!("owf://{OWF_SECRET_A}@edge.example.com:443/%2e%2e/sync"),
        format!("owf://{OWF_SECRET_A}@edge.example.com:443/?path=/"),
        format!("owf://{OWF_SECRET_A}@edge.example.com:443/a?path=/b"),
        format!("owf://{OWF_SECRET_A}@edge.example.com:443/sync?sni=other.example.com"),
        format!("owf://{OWF_SECRET_A}@edge.example.com:443/sync?host=other.example.com:8443"),
        format!("owf://{OWF_SECRET_A}@edge.example.com:443/sync?host=edge.example.com:8443"),
    ];

    for link in &invalid {
        assert!(
            ServerProfile::from_link(link).is_err(),
            "malformed owf link must be rejected: {link}"
        );
    }

    let query_path =
        format!("owf://{OWF_SECRET_A}@edge.example.com:443/?path=%2Fapi%2Fv1%2Fsync#QueryPath");
    let parsed_qp = ServerProfile::from_link(&query_path).expect("owf with ?path= should parse");
    assert_eq!(parsed_qp.transport, "owf");
    assert_eq!(parsed_qp.name, "QueryPath");

    let ipv6 =
        format!("owf://{OWF_SECRET_A}@[2001:db8::1]:8443/sync?fp=firefox#IPv6+OWF%0D%0ALine2");
    let parsed_v6 = ServerProfile::from_link(&ipv6).expect("IPv6 owf should parse");
    assert_eq!(parsed_v6.transport, "owf");
    assert_eq!(parsed_v6.name, "IPv6+OWF  Line2");
    assert!(parsed_v6.server_host().is_some());
}

#[test]
fn test_server_host_extracts_from_cached_toml_owf_url() {
    let profile = ServerProfile {
        id: "owf-sub".into(),
        name: "OWF Sub".into(),
        transport: "subscription".into(),
        link: "".into(),
        padding_enabled: true,
        tcp_only: false,
        raw_toml_override: "".into(),
        config_url: "".into(),
        cached_toml: r#"
[[outline.uplinks]]
name = "edge"
transport = "owf"
owf_url = "https://owf.example.com:443/api/v1/sync"
owf_mode = "xhttp_h3"
"#
        .into(),
        updated_at: 0.0,
        update_interval_hours: None,
    };

    assert_eq!(profile.server_host(), Some("owf.example.com".to_string()));
}

#[test]
fn test_normalize_subscription_payload_txt_base64_toml_and_html() {
    use base64::Engine;

    let owf_link = format!(
        "owf://{OWF_SECRET_A}@edge.example.com:443/api/v1/sync?sni=edge.example.com&fp=chrome#Tokyo%20OWF"
    );
    let vless_link =
        "vless://11111111-2222-3333-4444-555555555555@vless.example.com:443?type=xhttp#Seoul";
    let ss_link =
        "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpwYXNz@ss.example.com:8443?type=xhttp#Frankfurt";

    let plain_txt = format!("# comment\n\n{owf_link}\n{vless_link}\n{ss_link}\n");
    let toml_from_plain = normalize_subscription_payload(&plain_txt)
        .expect("plain txt subscription should normalize");

    assert!(toml_from_plain.contains("[[outline.uplinks]]"));
    assert!(toml_from_plain.contains("transport = \"owf\""));
    assert!(toml_from_plain.contains("transport = \"vless\""));
    assert!(toml_from_plain.contains("transport = \"ss\""));
    assert!(toml_from_plain.contains(&format!("link = \"{owf_link}\"")));
    assert!(
        !toml_from_plain.contains("[padding]"),
        "normalized .txt subscription must not force global [padding] on plain VLESS/SS fallbacks:\n{toml_from_plain}"
    );
    assert!(
        !toml_from_plain.contains("[socks5]"),
        "normalized subscription must not hardcode [socks5] port"
    );

    let b64_txt = base64::engine::general_purpose::STANDARD.encode(plain_txt.as_bytes());
    let toml_from_b64 =
        normalize_subscription_payload(&b64_txt).expect("base64 txt subscription should normalize");
    assert!(toml_from_b64.contains("[[outline.uplinks]]"));
    assert!(toml_from_b64.contains("transport = \"owf\""));

    let ready_toml = "  # ready\n[tun]\npath = \"wintun\"\n\n[[outline.uplinks]]\nname = \"main\"\ntransport = \"owf\"\n";
    let passthrough = normalize_subscription_payload(ready_toml).expect("TOML should pass through");
    assert_eq!(passthrough, ready_toml);

    for bad in [
        "",
        "   \n  ",
        "<!doctype html><html><body>Cloudflare</body></html>",
        "<html><body>502 Bad Gateway</body></html>",
        "owf://garbage",
        &format!("owf://{OWF_SECRET_A}@edge.example.com:443/api/v1/sync?pad=1"),
        "ssconf://sub.example.com/legacy",
        "ss://YWVzLTI1Ni1nY206cGFzcw@ss.example.com:443?type=ws",
        "ss://YWVzLTI1Ni1nY206cGFzcw@ss.example.com:443",
        "vless://11111111-2222-3333-4444-555555555555@vless.example.com:443?type=ws",
        "vless://11111111-2222-3333-4444-555555555555@vless.example.com:443",
    ] {
        assert!(
            normalize_subscription_payload(bad).is_err(),
            "invalid subscription body must be rejected: {bad}"
        );
    }
    let mixed_legacy = format!(
        "ssconf://sub.example.com/legacy\nowf://{OWF_SECRET_A}@edge.example.com:443/api/v1/sync"
    );
    assert!(
        normalize_subscription_payload(&mixed_legacy).is_err(),
        "legacy ssconf line must invalidate the complete subscription"
    );
}

#[test]
fn test_subscription_rejects_http_and_oversized_payload() {
    assert!(
        ServerProfile::from_link("http://sub.example.com/sub.toml").is_err(),
        "plaintext http:// subscription URL must be rejected"
    );

    let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
    let fetch_err = rt
        .block_on(crate::profile_store::SubscriptionFetcher::fetch_subscription_content(
            "http://127.0.0.1:1/sub.toml",
        ))
        .expect_err("fetch_subscription_content must reject http:// before connecting");
    assert!(
        fetch_err.to_string().contains("https://"),
        "expected https:// error, got: {fetch_err}"
    );

    let mut oversized = String::from("[tun]\npath = \"wintun\"\n# ");
    oversized.push_str(&"x".repeat(512 * 1024 + 64));
    assert!(
        normalize_subscription_payload(&oversized).is_err(),
        "subscription payload exceeding 512 KiB must be rejected"
    );
}

#[test]
fn test_settings_reconnect_after_update_serialization() {
    let settings = crate::profile_store::AppSettings::default();
    assert!(!settings.reconnect_after_update);

    let json_without_flag = r#"{"proxyMode":"socks5","tcpOnly":false,"socksPort":1080,"autostart":false,"startMinimized":false}"#;
    let parsed: crate::profile_store::AppSettings =
        serde_json::from_str(json_without_flag).expect("deserialize without flag");
    assert!(!parsed.reconnect_after_update);

    let custom = crate::profile_store::AppSettings {
        reconnect_after_update: true,
        ..Default::default()
    };
    let serialized = serde_json::to_string(&custom).expect("serialize settings");
    assert!(serialized.contains("reconnectAfterUpdate"));

    let deserialized: crate::profile_store::AppSettings =
        serde_json::from_str(&serialized).expect("deserialize with flag");
    assert!(deserialized.reconnect_after_update);
}

#[test]
fn test_normalize_subscription_base64_toml_strips_utf8_bom() {
    use base64::Engine as _;
    let raw = "\u{feff}[outline]\n[[outline.uplinks]]\nname = \"b\"\n";
    let b64 = base64::engine::general_purpose::STANDARD.encode(raw.as_bytes());
    let norm = crate::profile_store::normalize_subscription_payload(&b64).expect("base64 TOML");
    assert!(
        !norm.contains('\u{feff}'),
        "base64-decoded TOML must have UTF-8 BOM stripped:\n{norm}"
    );
}

#[test]
fn test_normalize_subscription_strips_removed_ws_fallbacks() {
    let toml = r#"
[tun]
path = "vpn"

[[outline.uplinks]]
name = "cloud1"
link = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@cloud1.example.com:443/api/v1/sync?sni=cloud1.example.com&fp=chrome#cloud1"

  [[outline.uplinks.fallbacks]]
  link = "vless://11111111-1111-1111-1111-111111111111@cloud1.example.com:443?type=xhttp&mode=stream-one&security=tls#xhttp1"

  [[outline.uplinks.fallbacks]]
  link = "vless://11111111-1111-1111-1111-111111111111@cloud1.example.com:443?type=ws&security=tls#ws-vless"

  [[outline.uplinks.fallbacks]]
  link = "ss://YWVzLTI1Ni1nY206cGFzcw@cloud1.example.com:443?type=ws&security=tls#ws-ss"

[[outline.uplinks]]
name = "cloud2"
link = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@cloud2.example.com:443/api/v1/sync?sni=cloud2.example.com&fp=chrome#cloud2"
"#;
    let normalized = normalize_subscription_payload(toml).expect("TOML should normalize");
    assert!(
        !normalized.contains("type=ws"),
        "type=ws fallbacks must be stripped:\n{normalized}"
    );
    assert!(normalized.contains("type=xhttp"), "xhttp fallback must remain:\n{normalized}");
    assert!(
        normalized.contains("name = \"cloud2\""),
        "next uplink must remain:\n{normalized}"
    );
}

#[test]
fn test_parse_update_interval_hours_and_needs_auto_refresh() {
    use crate::profile_store::parse_update_interval_hours;

    assert_eq!(parse_update_interval_hours(Some("12")), Some(12));
    assert_eq!(parse_update_interval_hours(Some(" 6 ")), Some(6));
    assert_eq!(parse_update_interval_hours(Some("0")), None);
    assert_eq!(parse_update_interval_hours(Some("-3")), None);
    assert_eq!(parse_update_interval_hours(Some("abc")), None);
    assert_eq!(parse_update_interval_hours(None), None);

    let now = 1_800_000_000.0;
    let one_hour_fresh = ServerProfile {
        id: "1".into(),
        name: "1h".into(),
        transport: "subscription".into(),
        config_url: "https://example.com/sub.toml".into(),
        cached_toml: "[tun]\n[[outline.uplinks]]\nlink = \"owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@cloud1.example.com:443/sync\"\n".into(),
        updated_at: now - 1800.0,
        update_interval_hours: Some(1),
        ..Default::default()
    };
    assert!(!one_hour_fresh.needs_auto_refresh(now));

    let one_hour_stale = ServerProfile {
        updated_at: now - 3700.0,
        ..one_hour_fresh.clone()
    };
    assert!(one_hour_stale.needs_auto_refresh(now));

    let day_fresh = ServerProfile {
        updated_at: now - 14.0 * 3600.0,
        update_interval_hours: Some(24),
        ..one_hour_fresh.clone()
    };
    assert!(!day_fresh.needs_auto_refresh(now));

    let ws_cached = ServerProfile {
        cached_toml: "[[outline.uplinks]]\n  [[outline.uplinks.fallbacks]]\n  link = \"vless://id@host:443?type=ws\"".into(),
        updated_at: now,
        ..one_hour_fresh
    };
    assert!(ws_cached.needs_auto_refresh(now));
}
#[tokio::test]
async fn subscription_request_error_omits_private_link() {
    let url = "https://example.test:invalid/private-token?secret=query-token";
    let error = crate::profile_store::SubscriptionFetcher::fetch_subscription_with_meta(url)
        .await
        .unwrap_err();
    let message = format!("{error:#}");
    assert!(!message.contains("private-token"));
    assert!(!message.contains("query-token"));
}
