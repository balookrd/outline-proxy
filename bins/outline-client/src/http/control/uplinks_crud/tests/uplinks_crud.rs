use toml_edit::{DocumentMut, Item, Value};

use crate::config::validate_uplink_section;

use super::mutate::{
    apply_reorder, count_uplinks_in_group, find_group_mut, find_outline_uplink_index,
    get_or_init_outline_uplinks,
};
use super::payload::{FallbackPayload, MutationResponse, UplinkPayload};
use super::payload::{
    merge_patch_into_table, payload_to_section, payload_to_table, redact_uplink_config_json,
    table_to_json,
};

fn sample_config() -> &'static str {
    r#"# Test config
[[uplink_group]]
name = "core"

[[outline.uplinks]]
name = "u1"
group = "core"
transport = "ss"
tcp_xhttp_url = "https://1.2.3.4:8388/tcp"
method = "chacha20-ietf-poly1305"
password = "secret-password-1"

[[outline.uplinks]]
name = "u2"
group = "core"
transport = "ss"
tcp_xhttp_url = "https://5.6.7.8:8388/tcp"
method = "chacha20-ietf-poly1305"
password = "secret-password-2"
"#
}

#[test]
fn finds_group_by_name() {
    let mut doc = sample_config().parse::<DocumentMut>().unwrap();
    assert!(find_group_mut(&mut doc, "core").is_some());
    assert!(find_group_mut(&mut doc, "missing").is_none());
}

#[test]
fn finds_uplink_index_by_group_and_name() {
    let mut doc = sample_config().parse::<DocumentMut>().unwrap();
    let arr = get_or_init_outline_uplinks(&mut doc).unwrap();
    assert_eq!(find_outline_uplink_index(arr, "core", "u1"), Some(0));
    assert_eq!(find_outline_uplink_index(arr, "core", "u2"), Some(1));
    assert_eq!(find_outline_uplink_index(arr, "core", "u3"), None);
    // Wrong group must not match even when the name exists.
    assert_eq!(find_outline_uplink_index(arr, "other", "u1"), None);
}

#[test]
fn insert_appends_uplink_table() {
    let mut doc = sample_config().parse::<DocumentMut>().unwrap();
    let arr = get_or_init_outline_uplinks(&mut doc).unwrap();
    let payload = UplinkPayload {
        name: Some("u3".into()),
        transport: Some("ss".into()),
        tcp_xhttp_url: Some("https://9.9.9.9:8388/tcp".into()),
        method: Some("chacha20-ietf-poly1305".into()),
        password: Some("secret-password-3".into()),
        ..Default::default()
    };
    let mut tbl = payload_to_table(&payload);
    tbl.insert("group", Item::Value(Value::from("core")));
    arr.push(tbl);
    let rendered = doc.to_string();
    assert!(rendered.contains("\"u3\""), "missing inserted uplink:\n{rendered}");
    assert!(rendered.contains("9.9.9.9:8388"));
    assert!(rendered.contains("group = \"core\""));
}

#[test]
fn merge_patch_updates_existing_fields_only() {
    let mut doc = sample_config().parse::<DocumentMut>().unwrap();
    let arr = get_or_init_outline_uplinks(&mut doc).unwrap();
    let idx = find_outline_uplink_index(arr, "core", "u1").unwrap();
    let patch = UplinkPayload {
        password: Some("new-password".into()),
        weight: Some(2.5),
        ..Default::default()
    };
    merge_patch_into_table(arr.get_mut(idx).unwrap(), &patch);
    let rendered = doc.to_string();
    assert!(rendered.contains("new-password"));
    assert!(rendered.contains("2.5"));
    // Unmodified field survives.
    assert!(rendered.contains("1.2.3.4:8388"));
}

#[test]
fn remove_drops_entry() {
    let mut doc = sample_config().parse::<DocumentMut>().unwrap();
    let arr = get_or_init_outline_uplinks(&mut doc).unwrap();
    let idx = find_outline_uplink_index(arr, "core", "u1").unwrap();
    arr.remove(idx);
    let rendered = doc.to_string();
    assert!(!rendered.contains("\"u1\""));
    assert!(rendered.contains("\"u2\""));
}

#[test]
fn count_uplinks_in_group_counts_only_matching_group() {
    let mut doc = sample_config().parse::<DocumentMut>().unwrap();
    let arr = get_or_init_outline_uplinks(&mut doc).unwrap();
    assert_eq!(count_uplinks_in_group(arr, "core"), 2);
    assert_eq!(count_uplinks_in_group(arr, "missing"), 0);
}

#[test]
fn enrich_round_trip_returns_uplink_fields() {
    let mut doc = sample_config().parse::<DocumentMut>().unwrap();
    let arr = get_or_init_outline_uplinks(&mut doc).unwrap();
    let idx = find_outline_uplink_index(arr, "core", "u1").unwrap();
    let json = table_to_json(arr.get(idx).unwrap()).expect("table_to_json");
    assert_eq!(json["name"], "u1");
    assert_eq!(json["group"], "core");
    assert_eq!(json["tcp_xhttp_url"], "https://1.2.3.4:8388/tcp");
}

#[test]
fn payload_round_trip_validates_as_section() {
    let payload = UplinkPayload {
        name: Some("u9".into()),
        transport: Some("ss".into()),
        tcp_xhttp_url: Some("https://1.1.1.1:8388/tcp".into()),
        method: Some("chacha20-ietf-poly1305".into()),
        password: Some("some-long-password".into()),
        ..Default::default()
    };
    let section = payload_to_section(&payload, Some("core")).unwrap();
    assert_eq!(section.name.as_deref(), Some("u9"));
    validate_uplink_section(&section, 0).unwrap();
}

#[test]
fn mutation_response_reports_apply_or_restart_activation_path() {
    let with_apply =
        serde_json::to_value(MutationResponse::staged("core".into(), "u1".into(), "updated", true))
            .unwrap();
    assert_eq!(with_apply["apply_required"], true);
    assert_eq!(with_apply["restart_required"], false);

    let without_apply = serde_json::to_value(MutationResponse::staged(
        "core".into(),
        "u1".into(),
        "updated",
        false,
    ))
    .unwrap();
    assert_eq!(without_apply["apply_required"], false);
    assert_eq!(without_apply["restart_required"], true);
}

#[test]
fn vless_xhttp_payload_round_trips_through_table() {
    // Regression: the CRUD payload originally lacked `vless_xhttp_url`,
    // so editing or creating an XHTTP-mode uplink through the dashboard
    // 400'd with `unknown field` (UplinkPayload uses
    // `deny_unknown_fields`). The full triple — vless_xhttp_url +
    // vless_mode + vless_id — must survive payload → toml table → toml
    // section without loss.
    let payload = UplinkPayload {
        name: Some("vx".into()),
        transport: Some("vless".into()),
        vless_xhttp_url: Some("https://example.com/SECRET/xhttp".into()),
        vless_mode: Some("xhttp_h3".into()),
        ss_xhttp_url: None,
        ss_mode: None,
        vless_id: Some("11111111-2222-3333-4444-555555555555".into()),
        ..Default::default()
    };
    let tbl = payload_to_table(&payload);
    let rendered = tbl.to_string();
    assert!(rendered.contains("vless_xhttp_url"), "field missing:\n{rendered}");
    assert!(rendered.contains("xhttp_h3"));
    let section = payload_to_section(&payload, Some("core")).unwrap();
    assert!(section.vless_xhttp_url.is_some());
    validate_uplink_section(&section, 0).unwrap();
}

#[test]
fn patch_payload_rejects_removed_websocket_url_field() {
    let error = serde_json::from_value::<UplinkPayload>(serde_json::json!({
        "tcp_ws_url": "https://example.com/tcp"
    }))
    .unwrap_err();

    assert!(error.to_string().contains("unknown field `tcp_ws_url`"), "{error}");
}

#[test]
fn merge_patch_updates_vless_xhttp_url() {
    let mut doc = r#"
[[uplink_group]]
name = "core"

[[outline.uplinks]]
name = "vx"
group = "core"
transport = "vless"
vless_xhttp_url = "https://old.example.com/A/xhttp"
vless_mode = "xhttp_h2"
vless_id = "11111111-2222-3333-4444-555555555555"
"#
    .parse::<DocumentMut>()
    .unwrap();
    let arr = get_or_init_outline_uplinks(&mut doc).unwrap();
    let idx = find_outline_uplink_index(arr, "core", "vx").unwrap();
    let patch = UplinkPayload {
        vless_xhttp_url: Some("https://new.example.com/B/xhttp".into()),
        vless_mode: Some("xhttp_h3".into()),
        ss_xhttp_url: None,
        ss_mode: None,
        ..Default::default()
    };
    merge_patch_into_table(arr.get_mut(idx).unwrap(), &patch);
    let rendered = doc.to_string();
    assert!(rendered.contains("https://new.example.com/B/xhttp"));
    assert!(rendered.contains("xhttp_h3"));
    assert!(!rendered.contains("https://old.example.com/A/xhttp"));
}

#[test]
fn vless_share_link_payload_round_trips_through_validation() {
    // Operators can paste a `vless://` URI into the dashboard form instead
    // of filling in `vless_id` / `vless_*_url` / `vless_mode` by hand. The
    // payload must survive the table round-trip and validate via the same
    // pipeline the loader uses at startup.
    let payload = UplinkPayload {
        name: Some("share".into()),
        transport: Some("vless".into()),
        link: Some(
            "vless://11111111-2222-3333-4444-555555555555@vless.example.com:443\
             ?type=xhttp&security=tls&path=%2Fsecret%2Fvless&alpn=h3#share"
                .into(),
        ),
        ..Default::default()
    };
    let tbl = payload_to_table(&payload);
    let rendered = tbl.to_string();
    assert!(rendered.contains("link ="), "share-link missing in TOML:\n{rendered}");
    let section = payload_to_section(&payload, Some("core")).unwrap();
    validate_uplink_section(&section, 0).unwrap();
}

#[test]
fn validation_rejects_link_alongside_explicit_vless_fields() {
    let payload = UplinkPayload {
        name: Some("conflict".into()),
        transport: Some("vless".into()),
        link: Some(
            "vless://11111111-2222-3333-4444-555555555555@host:443?type=xhttp&security=tls".into(),
        ),
        vless_id: Some("11111111-2222-3333-4444-555555555555".into()),
        ..Default::default()
    };
    let section = payload_to_section(&payload, Some("core")).unwrap();
    let err = validate_uplink_section(&section, 0).unwrap_err();
    let message = format!("{err:#}");
    assert!(
        message.contains("mutually exclusive"),
        "expected conflict error, got: {message}"
    );
}

#[test]
fn validation_rejects_missing_password_for_ws() {
    let payload = UplinkPayload {
        name: Some("u9".into()),
        transport: Some("ss".into()),
        tcp_xhttp_url: Some("https://1.1.1.1:8388/tcp".into()),
        method: Some("chacha20-ietf-poly1305".into()),
        // password intentionally missing
        ..Default::default()
    };
    let section = payload_to_section(&payload, Some("core")).unwrap();
    assert!(validate_uplink_section(&section, 0).is_err());
}

// ── Fallbacks via CRUD ──────────────────────────────────────────────────────

#[test]
fn payload_with_fallbacks_round_trips_through_section() {
    let payload = UplinkPayload {
        name: Some("edge".into()),
        transport: Some("vless".into()),
        vless_xhttp_url: Some("https://cdn.example.com/SECRET/xhttp".into()),
        vless_mode: Some("xhttp_h3".into()),
        ss_xhttp_url: None,
        ss_mode: None,
        vless_id: Some("00000000-0000-0000-0000-000000000000".into()),
        method: Some("chacha20-ietf-poly1305".into()),
        password: Some("some-long-password".into()),
        fallbacks: Some(vec![
            FallbackPayload {
                transport: Some("ss".into()),
                tcp_xhttp_url: Some("https://ws.example.com/tcp".into()),
                tcp_mode: Some("xhttp_h2".into()),
                udp_xhttp_url: Some("https://ws.example.com/udp".into()),
                udp_mode: Some("xhttp_h1".into()),
                ..Default::default()
            },
            FallbackPayload {
                transport: Some("ss".into()),
                tcp_xhttp_url: Some("https://ws2.example.com/tcp".into()),
                udp_xhttp_url: Some("https://ws2.example.com/udp".into()),
                ..Default::default()
            },
        ]),
        ..Default::default()
    };
    let section = payload_to_section(&payload, Some("core")).unwrap();
    let fbs = section.fallbacks.as_ref().expect("fallbacks must round-trip");
    assert_eq!(fbs.len(), 2);
    assert_eq!(format!("{:?}", fbs[0].transport), "Some(Ss)");
    assert_eq!(fbs[0].tcp_xhttp_url.as_ref().unwrap().as_str(), "https://ws.example.com/tcp");
    assert_eq!(format!("{:?}", fbs[1].transport), "Some(Ss)");
    // Validation walks the same pipeline as the TOML loader.
    validate_uplink_section(&section, 0).unwrap();
}

#[test]
fn rendered_toml_inserted_into_document_includes_fallbacks_array() {
    // `Table::to_string()` doesn't render nested ArrayOfTables without a
    // surrounding document context (the array needs the parent's path to
    // generate `[[parent.fallbacks]]` headers). We verify the array shape
    // by inserting our payload-built table into a real document — the
    // same path the create handler uses.
    let payload = UplinkPayload {
        name: Some("edge".into()),
        transport: Some("vless".into()),
        vless_xhttp_url: Some("https://primary.example.com/v".into()),
        vless_mode: Some("xhttp_h2".into()),
        ss_xhttp_url: None,
        ss_mode: None,
        vless_id: Some("00000000-0000-0000-0000-000000000000".into()),
        fallbacks: Some(vec![FallbackPayload {
            transport: Some("ss".into()),
            tcp_xhttp_url: Some("https://ws.example.com/tcp".into()),
            tcp_mode: Some("xhttp_h1".into()),
            ..Default::default()
        }]),
        ..Default::default()
    };
    let mut doc = r#"
[[uplink_group]]
name = "core"
"#
    .parse::<DocumentMut>()
    .unwrap();
    let arr = get_or_init_outline_uplinks(&mut doc).unwrap();
    arr.push(payload_to_table(&payload));
    let rendered = doc.to_string();
    assert!(
        rendered.contains("[[outline.uplinks.fallbacks]]"),
        "rendered TOML must contain fallbacks array-of-tables:\n{rendered}",
    );
    assert!(rendered.contains("transport = \"ss\""));
    assert!(rendered.contains("tcp_xhttp_url = \"https://ws.example.com/tcp\""));
}

#[test]
fn patch_replaces_fallbacks_when_present() {
    let mut doc = r#"
[[uplink_group]]
name = "core"

[[outline.uplinks]]
name = "edge"
group = "core"
transport = "vless"
vless_xhttp_url = "https://primary.example.com/v"
vless_mode = "xhttp_h2"
vless_id = "00000000-0000-0000-0000-000000000000"
method = "chacha20-ietf-poly1305"
password = "some-long-password"

[[outline.uplinks.fallbacks]]
transport = "ss"
tcp_xhttp_url = "https://old.example.com:8388/tcp"
"#
    .parse::<DocumentMut>()
    .unwrap();
    let arr = get_or_init_outline_uplinks(&mut doc).unwrap();
    let idx = find_outline_uplink_index(arr, "core", "edge").unwrap();
    let tbl = arr.get_mut(idx).unwrap();
    let patch = UplinkPayload {
        fallbacks: Some(vec![FallbackPayload {
            transport: Some("ss".into()),
            tcp_xhttp_url: Some("https://newws.example.com/tcp".into()),
            tcp_mode: Some("xhttp_h1".into()),
            ..Default::default()
        }]),
        ..Default::default()
    };
    merge_patch_into_table(tbl, &patch);
    // Render the full document — `Table::to_string()` doesn't surface
    // nested ArrayOfTables without a parent path, so we ask the
    // document (which knows the path) to render the patched state.
    let rendered = doc.to_string();
    assert!(rendered.contains("https://newws.example.com/tcp"));
    assert!(
        !rendered.contains("old.example.com"),
        "patch must replace the existing fallbacks list:\n{rendered}",
    );
}

#[test]
fn empty_patch_array_clears_fallbacks() {
    let mut doc = r#"
[[uplink_group]]
name = "core"

[[outline.uplinks]]
name = "edge"
group = "core"
transport = "vless"
vless_xhttp_url = "https://primary.example.com/v"
vless_mode = "xhttp_h2"
vless_id = "00000000-0000-0000-0000-000000000000"
method = "chacha20-ietf-poly1305"
password = "some-long-password"

[[outline.uplinks.fallbacks]]
transport = "ss"
tcp_xhttp_url = "https://old.example.com:8388/tcp"
"#
    .parse::<DocumentMut>()
    .unwrap();
    let arr = get_or_init_outline_uplinks(&mut doc).unwrap();
    let idx = find_outline_uplink_index(arr, "core", "edge").unwrap();
    let tbl = arr.get_mut(idx).unwrap();
    let patch = UplinkPayload {
        fallbacks: Some(Vec::new()),
        ..Default::default()
    };
    merge_patch_into_table(tbl, &patch);
    let rendered = tbl.to_string();
    assert!(
        !rendered.contains("fallbacks"),
        "empty array in patch must clear all fallbacks:\n{rendered}",
    );
}

#[test]
fn omitting_fallbacks_in_patch_preserves_existing() {
    let mut doc = r#"
[[uplink_group]]
name = "core"

[[outline.uplinks]]
name = "edge"
group = "core"
transport = "vless"
vless_xhttp_url = "https://primary.example.com/v"
vless_mode = "xhttp_h2"
vless_id = "00000000-0000-0000-0000-000000000000"
method = "chacha20-ietf-poly1305"
password = "some-long-password"

[[outline.uplinks.fallbacks]]
transport = "ss"
tcp_xhttp_url = "https://kept.example.com:8388/tcp"
"#
    .parse::<DocumentMut>()
    .unwrap();
    let arr = get_or_init_outline_uplinks(&mut doc).unwrap();
    let idx = find_outline_uplink_index(arr, "core", "edge").unwrap();
    let tbl = arr.get_mut(idx).unwrap();
    // Patch touches an unrelated field; fallbacks left out (None).
    let patch = UplinkPayload {
        password: Some("new-password".into()),
        ..Default::default()
    };
    merge_patch_into_table(tbl, &patch);
    let rendered = doc.to_string();
    assert!(rendered.contains("password = \"new-password\""));
    assert!(
        rendered.contains("kept.example.com"),
        "fallbacks must survive a patch that doesn't mention them:\n{rendered}",
    );
}

#[test]
fn payload_accepts_vless_xhttp_primary_with_vless_xhttp_fallback() {
    // The validator accepts same-transport fallbacks: a VLESS-XHTTP
    // primary can use a VLESS-XHTTP fallback at a distinct endpoint.
    // This test pins that the CRUD pipeline accepts the configuration
    // end-to-end and produces an UplinkConfig with the fallback wired.
    let payload = UplinkPayload {
        name: Some("edge".into()),
        transport: Some("vless".into()),
        vless_xhttp_url: Some("https://cdn.example.com/SECRET/xhttp".into()),
        vless_mode: Some("xhttp_h3".into()),
        ss_xhttp_url: None,
        ss_mode: None,
        vless_id: Some("00000000-0000-0000-0000-000000000000".into()),
        method: Some("chacha20-ietf-poly1305".into()),
        password: Some("some-long-password".into()),
        fallbacks: Some(vec![FallbackPayload {
            transport: Some("vless".into()),
            vless_xhttp_url: Some("https://vless-fallback.example.com/v".into()),
            vless_mode: Some("xhttp_h3".into()),
            ss_xhttp_url: None,
            ss_mode: None,
            vless_id: Some("11111111-2222-3333-4444-555555555555".into()),
            ..Default::default()
        }]),
        ..Default::default()
    };
    let section = payload_to_section(&payload, Some("core")).unwrap();
    let cfg = validate_uplink_section(&section, 0).unwrap();
    assert_eq!(cfg.fallbacks.len(), 1);
    assert!(matches!(cfg.fallbacks[0].transport, outline_uplink::UplinkTransport::Vless));
    // The fallback preserves its explicitly configured XHTTP mode.
    assert!(matches!(cfg.fallbacks[0].vless_mode, outline_uplink::TransportMode::XhttpH3));
}

// ── Share links in fallback payloads ────────────────────────────────────────

#[test]
fn fallback_payload_accepts_share_link_without_transport() {
    let payload = UplinkPayload {
        name: Some("edge".into()),
        link: Some(
            "vless://11111111-2222-3333-4444-555555555555@vless.example.com:443\
             ?type=xhttp&security=tls&path=%2Fxhttp&alpn=h3"
                .into(),
        ),
        fallbacks: Some(vec![FallbackPayload {
            link: Some(
                "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpzZWNyZXQ@ss.example.com:443\
                 ?type=xhttp&security=tls&path=%2Fss&alpn=h3"
                    .into(),
            ),
            ..Default::default()
        }]),
        ..Default::default()
    };
    let section = payload_to_section(&payload, Some("core")).unwrap();
    let fbs = section.fallbacks.as_ref().expect("fallbacks must round-trip");
    assert_eq!(fbs.len(), 1);
    assert!(fbs[0].transport.is_none(), "transport comes from the link scheme");
    assert!(fbs[0].link.is_some(), "link must survive the JSON → TOML round-trip");
    // Validation walks the same pipeline as the TOML loader.
    validate_uplink_section(&section, 0).unwrap();
}

#[test]
fn rendered_fallback_toml_carries_link_and_omits_absent_transport() {
    let payload = UplinkPayload {
        name: Some("edge".into()),
        link: Some(
            "vless://11111111-2222-3333-4444-555555555555@vless.example.com:443\
             ?type=xhttp&security=tls&path=%2Fv&alpn=h3"
                .into(),
        ),
        fallbacks: Some(vec![FallbackPayload {
            link: Some(
                "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpzZWNyZXQ@ss.example.com:443\
                 ?type=xhttp&security=tls&path=%2Fss&alpn=h3"
                    .into(),
            ),
            ..Default::default()
        }]),
        ..Default::default()
    };
    let mut doc = r#"
[[uplink_group]]
name = "core"
"#
    .parse::<DocumentMut>()
    .unwrap();
    let arr = get_or_init_outline_uplinks(&mut doc).unwrap();
    arr.push(payload_to_table(&payload));
    let rendered = doc.to_string();
    assert!(
        rendered.contains("[[outline.uplinks.fallbacks]]"),
        "rendered TOML must contain fallbacks array-of-tables:\n{rendered}",
    );
    assert!(
        rendered.contains("link = \"ss://"),
        "fallback link must be rendered:\n{rendered}"
    );
    assert!(
        !rendered.contains("transport = \"\""),
        "absent transport must be omitted, not rendered empty:\n{rendered}",
    );
}

#[test]
fn patch_replaces_fallbacks_with_share_link_entry() {
    let mut doc = r#"
[[uplink_group]]
name = "core"

[[outline.uplinks]]
name = "edge"
group = "core"
transport = "vless"
vless_xhttp_url = "https://primary.example.com/v"
vless_mode = "xhttp_h2"
vless_id = "00000000-0000-0000-0000-000000000000"
method = "chacha20-ietf-poly1305"
password = "some-long-password"

[[outline.uplinks.fallbacks]]
transport = "ss"
tcp_xhttp_url = "https://old.example.com:8388/tcp"
"#
    .parse::<DocumentMut>()
    .unwrap();
    let arr = get_or_init_outline_uplinks(&mut doc).unwrap();
    let idx = find_outline_uplink_index(arr, "core", "edge").unwrap();
    let tbl = arr.get_mut(idx).unwrap();
    let patch = UplinkPayload {
        fallbacks: Some(vec![FallbackPayload {
            link: Some(
                "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpzZWNyZXQ@ss.example.com:443\
                 ?type=xhttp&security=tls&path=%2Fss&alpn=h3"
                    .into(),
            ),
            ..Default::default()
        }]),
        ..Default::default()
    };
    merge_patch_into_table(tbl, &patch);
    let rendered = doc.to_string();
    assert!(
        rendered.contains("link = \"ss://"),
        "patched link must be rendered:\n{rendered}"
    );
    assert!(
        !rendered.contains("old.example.com"),
        "patch must replace the existing fallbacks list:\n{rendered}",
    );
}

/// End-to-end proof that the config writer routes through the hardened atomic
/// write: an admin-set restrictive mode on `config.toml` survives a mutation,
/// and no world-readable temp file is left behind. Without it the plain
/// `write` + `rename` decayed the target to the ambient umask on every write,
/// exposing the SOCKS5/uplink passwords and control tokens to any local user.
#[cfg(unix)]
#[tokio::test]
async fn write_document_atomic_preserves_mode_and_leaves_no_temp() {
    use std::os::unix::fs::PermissionsExt;

    use super::mutate::write_document_atomic;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(&path, sample_config()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

    // A real control-plane mutation: patch u1's password, then persist.
    let mut doc = sample_config().parse::<DocumentMut>().unwrap();
    let arr = get_or_init_outline_uplinks(&mut doc).unwrap();
    let idx = find_outline_uplink_index(arr, "core", "u1").unwrap();
    merge_patch_into_table(
        arr.get_mut(idx).unwrap(),
        &UplinkPayload {
            password: Some("rotated-password".into()),
            ..Default::default()
        },
    );

    write_document_atomic(&path, &doc).await.expect("atomic write");

    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "control mutation widened config mode to {mode:o}");

    let written = std::fs::read_to_string(&path).unwrap();
    assert!(written.contains("rotated-password"), "mutation not persisted:\n{written}");
    written
        .parse::<DocumentMut>()
        .expect("persisted config must stay valid TOML");
    assert!(!dir.path().join(".config.toml.tmp").exists(), "temp file left behind");
}

// ── Reorder within a group ──────────────────────────────────────────────────

fn three_uplink_config() -> &'static str {
    r#"
[[uplink_group]]
name = "core"

[[outline.uplinks]]
name = "a"
group = "core"
transport = "ss"
tcp_xhttp_url = "https://a.example.com:8388/tcp"
method = "chacha20-ietf-poly1305"
password = "pw-a"

[[outline.uplinks]]
name = "b"
group = "core"
transport = "ss"
tcp_xhttp_url = "https://b.example.com:8388/tcp"
method = "chacha20-ietf-poly1305"
password = "pw-b"

[[outline.uplinks]]
name = "c"
group = "core"
transport = "ss"
tcp_xhttp_url = "https://c.example.com:8388/tcp"
method = "chacha20-ietf-poly1305"
password = "pw-c"
"#
}

#[test]
fn reorder_changes_rendered_order_within_group() {
    let mut doc = three_uplink_config().parse::<DocumentMut>().unwrap();
    let arr = get_or_init_outline_uplinks(&mut doc).unwrap();
    // Move "c" (index 2 in the group) to the front.
    apply_reorder(arr, "core", "c", 0).expect("reorder ok");
    // The RENDERED order must reflect the move — toml_edit encodes tables by
    // their stored position, so a Vec-only move is a silent no-op on disk.
    // This asserts the real rendered order, the property the routes reorder
    // bug once broke.
    let rendered = doc.to_string();
    let at = |needle: &str| rendered.find(needle).unwrap_or_else(|| panic!("{needle} present"));
    assert!(
        at("name = \"c\"") < at("name = \"a\"") && at("name = \"a\"") < at("name = \"b\""),
        "expected rendered order c, a, b:\n{rendered}"
    );
}

#[test]
fn reorder_leaves_other_groups_untouched() {
    let mut doc = r#"
[[uplink_group]]
name = "core"
[[uplink_group]]
name = "alt"

[[outline.uplinks]]
name = "a"
group = "core"
transport = "ss"
tcp_xhttp_url = "https://a.example.com:8388/tcp"
method = "chacha20-ietf-poly1305"
password = "pw-a"

[[outline.uplinks]]
name = "b"
group = "core"
transport = "ss"
tcp_xhttp_url = "https://b.example.com:8388/tcp"
method = "chacha20-ietf-poly1305"
password = "pw-b"

[[outline.uplinks]]
name = "z"
group = "alt"
transport = "ss"
tcp_xhttp_url = "https://z.example.com:8388/tcp"
method = "chacha20-ietf-poly1305"
password = "pw-z"
"#
    .parse::<DocumentMut>()
    .unwrap();
    let arr = get_or_init_outline_uplinks(&mut doc).unwrap();
    // Swap a/b within "core"; "z" in "alt" must keep its slot.
    apply_reorder(arr, "core", "b", 0).expect("reorder ok");
    let rendered = doc.to_string();
    let at = |needle: &str| rendered.find(needle).unwrap_or_else(|| panic!("{needle} present"));
    assert!(at("name = \"b\"") < at("name = \"a\""), "core reordered to b, a:\n{rendered}");
    // "z" stays after both core entries — its slot never changed.
    assert!(
        at("name = \"a\"") < at("name = \"z\""),
        "alt group entry must not move:\n{rendered}"
    );
}

#[test]
fn reorder_rejects_unknown_uplink() {
    let mut doc = three_uplink_config().parse::<DocumentMut>().unwrap();
    let arr = get_or_init_outline_uplinks(&mut doc).unwrap();
    let err = apply_reorder(arr, "core", "ghost", 0).expect_err("unknown name");
    assert!(err.contains("ghost"), "got: {err}");
}

#[test]
fn reorder_rejects_out_of_range_target() {
    let mut doc = three_uplink_config().parse::<DocumentMut>().unwrap();
    let arr = get_or_init_outline_uplinks(&mut doc).unwrap();
    let err = apply_reorder(arr, "core", "a", 3).expect_err("target out of range");
    assert!(err.contains("out of range"), "got: {err}");
}

#[test]
fn reorder_same_position_is_noop() {
    let mut doc = three_uplink_config().parse::<DocumentMut>().unwrap();
    let before = doc.to_string();
    let arr = get_or_init_outline_uplinks(&mut doc).unwrap();
    apply_reorder(arr, "core", "a", 0).expect("noop ok");
    assert_eq!(doc.to_string(), before, "moving to the same slot must not change the doc");
}

#[test]
fn shuffle_wires_and_timer_and_padding_round_trip() {
    let payload = UplinkPayload {
        name: Some("u-shuffle".into()),
        transport: Some("ss".into()),
        tcp_xhttp_url: Some("https://1.2.3.4:8388/tcp".into()),
        method: Some("chacha20-ietf-poly1305".into()),
        password: Some("secret-password".into()),
        shuffle_wires: Some(true),
        shuffle_timer: Some("10m".into()),
        padding: Some(true),
        ..Default::default()
    };
    let tbl = payload_to_table(&payload);
    let rendered = tbl.to_string();
    assert!(rendered.contains("shuffle_wires = true"), "rendered:\n{rendered}");
    assert!(rendered.contains("shuffle_timer = \"10m\""), "rendered:\n{rendered}");
    assert!(rendered.contains("padding = true"), "rendered:\n{rendered}");

    let section = payload_to_section(&payload, Some("core")).expect("valid section");
    assert_eq!(section.shuffle_wires, Some(true));
    assert_eq!(section.shuffle_timer.as_deref(), Some("10m"));
    assert_eq!(section.padding, Some(true));
    let validated = validate_uplink_section(&section, 0).expect("validation passes");
    assert!(validated.shuffle_wires);
    assert!(validated.shuffle_timer.is_some());
    assert_eq!(validated.padding, Some(true));
}

#[test]
fn merge_patch_updates_shuffle_and_padding() {
    let mut doc = r#"
[[uplink_group]]
name = "core"

[[outline.uplinks]]
name = "u-rot"
group = "core"
transport = "ss"
tcp_xhttp_url = "https://1.2.3.4:8388/tcp"
method = "chacha20-ietf-poly1305"
password = "secret-password"
shuffle_wires = false
shuffle_timer = "5m"
padding = false
"#
    .parse::<DocumentMut>()
    .unwrap();
    let arr = get_or_init_outline_uplinks(&mut doc).unwrap();
    let idx = find_outline_uplink_index(arr, "core", "u-rot").unwrap();

    // 1. Update shuffle_wires, shuffle_timer, padding
    let patch = UplinkPayload {
        shuffle_wires: Some(true),
        shuffle_timer: Some("1h30m".into()),
        padding: Some(true),
        ..Default::default()
    };
    merge_patch_into_table(arr.get_mut(idx).unwrap(), &patch);
    let rendered = doc.to_string();
    assert!(rendered.contains("shuffle_wires = true"));
    assert!(rendered.contains("shuffle_timer = \"1h30m\""));
    assert!(rendered.contains("padding = true"));

    // 2. Clear shuffle_timer with empty string
    let arr = get_or_init_outline_uplinks(&mut doc).unwrap();
    let clear_timer_patch = UplinkPayload {
        shuffle_timer: Some("".into()),
        ..Default::default()
    };
    merge_patch_into_table(arr.get_mut(idx).unwrap(), &clear_timer_patch);
    let rendered2 = doc.to_string();
    assert!(
        !rendered2.contains("shuffle_timer"),
        "cleared timer must be removed:\n{rendered2}"
    );
}

#[test]
fn invalid_shuffle_timer_fails_validation() {
    let payload = UplinkPayload {
        name: Some("u-bad-timer".into()),
        transport: Some("ss".into()),
        tcp_xhttp_url: Some("https://1.2.3.4:8388/tcp".into()),
        method: Some("chacha20-ietf-poly1305".into()),
        password: Some("secret-password".into()),
        shuffle_timer: Some("invalid-duration".into()),
        ..Default::default()
    };
    let section = payload_to_section(&payload, Some("core")).unwrap();
    let err = validate_uplink_section(&section, 0).unwrap_err();
    assert!(err.to_string().contains("shuffle_timer"), "error was: {err:#}");
}

/// `disable_udp_gso` travels through a PATCH on the uplink and on each
/// fallback, and comes back in the JSON view, so a UI edit of the fallbacks
/// list neither drops the opt-out nor hides it.
#[test]
fn patch_carries_disable_udp_gso_on_the_uplink_and_its_fallbacks() {
    let mut doc = r#"
[[uplink_group]]
name = "core"

[[outline.uplinks]]
name = "edge"
group = "core"
transport = "vless"
vless_xhttp_url = "https://primary.example.com/v"
vless_mode = "xhttp_h3"
vless_id = "00000000-0000-0000-0000-000000000000"
method = "chacha20-ietf-poly1305"
password = "some-long-password"
"#
    .parse::<DocumentMut>()
    .unwrap();
    let arr = get_or_init_outline_uplinks(&mut doc).unwrap();
    let idx = find_outline_uplink_index(arr, "core", "edge").unwrap();
    let tbl = arr.get_mut(idx).unwrap();
    let patch = UplinkPayload {
        disable_udp_gso: Some(true),
        fallbacks: Some(vec![FallbackPayload {
            transport: Some("ss".into()),
            tcp_xhttp_url: Some("https://fallback.example.com/tcp".into()),
            tcp_mode: Some("xhttp_h3".into()),
            disable_udp_gso: Some(false),
            ..Default::default()
        }]),
        ..Default::default()
    };
    merge_patch_into_table(tbl, &patch);
    let json = table_to_json(tbl).expect("the patched uplink renders as JSON");
    assert_eq!(json["disable_udp_gso"], serde_json::Value::Bool(true), "{json}");
    assert_eq!(
        json["fallbacks"][0]["disable_udp_gso"],
        serde_json::Value::Bool(false),
        "{json}"
    );

    let rendered = doc.to_string();
    let (uplink, fallback) = rendered
        .split_once("[[outline.uplinks.fallbacks]]")
        .expect("the fallback is rendered as an array-of-tables entry");
    assert!(uplink.contains("disable_udp_gso = true"), "{rendered}");
    assert!(fallback.contains("disable_udp_gso = false"), "{rendered}");
}

#[test]
fn redact_uplink_config_json_hides_sensitive_fields() {
    let mut config = serde_json::json!({
        "name": "secret-uplink",
        "group": "core",
        "transport": "ss",
        "password": "super-secret-password",
        "vless_id": "c19be163-9a92-4dc5-9bea-91922544e9a6",
        "link": "vless://c19be163-9a92-4dc5-9bea-91922544e9a6@example.com:443?type=ws",
        "ss_link": "ss://YWVzLTEyOC1nY206dGVzdA@1.2.3.4:8388",
        "raw_ss_link": "ss://YWVzLTEyOC1nY206dGVzdA#tag",
        "tcp_xhttp_url": "https://user:pass@example.com/ws",
        "fallbacks": [
            {
                "password": "fallback-password",
                "link": "vless://another-uuid@example.com:443"
            }
        ]
    });

    redact_uplink_config_json(&mut config);

    assert_eq!(config["password"], "[REDACTED]");
    assert_eq!(config["vless_id"], "[REDACTED]");
    assert_eq!(config["link"], "vless://[REDACTED]@example.com:443?type=ws");
    assert_eq!(config["tcp_xhttp_url"], "https://[REDACTED]@example.com/ws");
    assert_eq!(config["fallbacks"][0]["password"], "[REDACTED]");
    assert_eq!(config["fallbacks"][0]["link"], "vless://[REDACTED]@example.com:443");
}

#[test]
fn get_or_init_outline_uplinks_rejects_non_table_outline() {
    let mut doc = "outline = 42\n".parse::<DocumentMut>().unwrap();
    assert!(get_or_init_outline_uplinks(&mut doc).is_err());
}

#[test]
fn uplink_and_fallback_dscp_round_trip_and_clear_null() {
    let create: UplinkPayload = serde_json::from_value(serde_json::json!({
        "name": "edge",
        "transport": "vless",
        "vless_xhttp_url": "https://primary.example.com/v",
        "vless_id": "00000000-0000-0000-0000-000000000000",
        "method": "chacha20-ietf-poly1305",
        "password": "some-long-password",
        "dscp": 59,
        "fallbacks": [
            {
                "transport": "ss",
                "tcp_xhttp_url": "https://fb1.example.com/tcp",
                "dscp": 0
            },
            {
                "transport": "ss",
                "tcp_xhttp_url": "https://fb2.example.com/tcp",
                "dscp": 63
            }
        ]
    }))
    .unwrap();

    let mut tbl = payload_to_table(&create);
    let json = table_to_json(&tbl).unwrap();
    assert_eq!(json["dscp"], 59);
    assert_eq!(json["fallbacks"][0]["dscp"], 0);
    assert_eq!(json["fallbacks"][1]["dscp"], 63);

    let section = payload_to_section(&create, Some("core")).unwrap();
    validate_uplink_section(&section, 0).unwrap();

    // Omitting `dscp` preserves existing `dscp`.
    let omit_patch: UplinkPayload = serde_json::from_value(serde_json::json!({})).unwrap();
    merge_patch_into_table(&mut tbl, &omit_patch);
    assert_eq!(table_to_json(&tbl).unwrap()["dscp"], 59);

    // Explicit `null` removes `dscp` from TOML.
    let clear_patch: UplinkPayload =
        serde_json::from_value(serde_json::json!({ "dscp": null })).unwrap();
    merge_patch_into_table(&mut tbl, &clear_patch);
    assert!(tbl.get("dscp").is_none());
}

#[test]
fn redact_uplink_config_json_hides_owf_secret_and_owf_link_in_uplink_and_fallbacks() {
    let mut config = serde_json::json!({
        "name": "owf-edge",
        "group": "core",
        "transport": "owf",
        "owf_secret": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "owf_url": "https://user:pass@example.com:443/api/v1/sync",
        "link": "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@example.com:443/api/v1/sync",
        "fallbacks": [
            {
                "transport": "owf",
                "owf_secret": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
                "link": "owf://BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB@example.com:443/api/v1/sync"
            }
        ]
    });

    redact_uplink_config_json(&mut config);

    assert_eq!(config["owf_secret"], "[REDACTED]");
    assert_eq!(config["owf_url"], "https://[REDACTED]@example.com:443/api/v1/sync");
    assert_eq!(config["link"], "owf://[REDACTED]@example.com:443/api/v1/sync");
    assert_eq!(config["fallbacks"][0]["owf_secret"], "[REDACTED]");
    assert_eq!(config["fallbacks"][0]["link"], "owf://[REDACTED]@example.com:443/api/v1/sync");
}

#[tokio::test]
async fn control_uplinks_http_supports_owf_link_explicit_owf_and_redaction() {
    use clap::Parser;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use crate::http::control::server::{ControlState, handle_connection};

    let tmp = tempfile::tempdir().unwrap();
    let cfg_path = tmp.path().join("config.toml");
    tokio::fs::write(
        &cfg_path,
        r#"[socks5]
listen = "127.0.0.1:1080"

[[uplink_group]]
name = "core"

[[outline.uplinks]]
name = "seed-owf-link"
group = "core"
link = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@example.com:443/api/v1/sync"

[[outline.uplinks.fallbacks]]
link = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@example.com:443/api/v1/sync"

[[outline.uplinks]]
name = "seed-owf-explicit"
group = "core"
transport = "owf"
owf_url = "https://example.com:443/api/v1/sync"
owf_mode = "xhttp_h2"
owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
owf_cookie_name = "sid"

[[outline.uplinks.fallbacks]]
transport = "owf"
owf_url = "https://example.com:443/api/v1/sync"
owf_mode = "xhttp_h1"
owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
owf_cookie_name = "__Host-fb"
"#,
    )
    .await
    .unwrap();

    let args = crate::config::Args::parse_from(["test"]);
    let loaded = crate::config::load_config(&cfg_path, &args).await.unwrap();
    let registry = outline_uplink::UplinkRegistry::new_for_test(loaded.groups).unwrap();

    let state = Arc::new(ControlState {
        token: "token".to_string(),
        uplinks: registry,
        config_path: Some(cfg_path.clone()),
        config_write_lock: tokio::sync::Mutex::new(()),
        apply: None,
    });

    async fn http_req(state: Arc<ControlState>, method: &str, body: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_connection(stream, state).await.unwrap();
        });
        let raw = format!(
            "{method} /control/uplinks HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer token\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client.write_all(raw.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        srv.await.unwrap();
        String::from_utf8(resp).unwrap()
    }

    // 1. GET /control/uplinks masks owf_secret and owf:// links on both uplink and fallbacks[].
    let get_resp = http_req(Arc::clone(&state), "GET", "").await;
    assert!(get_resp.contains("200 OK"), "{get_resp}");
    let (_, body_str) = get_resp.split_once("\r\n\r\n").unwrap();
    let list_json: serde_json::Value = serde_json::from_str(body_str).unwrap();
    let uplinks = list_json["uplinks"].as_array().unwrap();

    let link_entry = uplinks
        .iter()
        .find(|u| u["name"] == "seed-owf-link")
        .expect("seed-owf-link present");
    assert_eq!(link_entry["config"]["link"], "owf://[REDACTED]@example.com:443/api/v1/sync");
    assert_eq!(
        link_entry["config"]["fallbacks"][0]["link"],
        "owf://[REDACTED]@example.com:443/api/v1/sync"
    );

    let explicit_entry = uplinks
        .iter()
        .find(|u| u["name"] == "seed-owf-explicit")
        .expect("seed-owf-explicit present");
    assert_eq!(explicit_entry["config"]["owf_secret"], "[REDACTED]");
    assert_eq!(explicit_entry["config"]["fallbacks"][0]["owf_secret"], "[REDACTED]");

    // 2. POST /control/uplinks with link: "owf://..."
    let post_link = http_req(
        Arc::clone(&state),
        "POST",
        r#"{"group":"core","uplink":{"name":"owf-by-link","link":"owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@example.com:443/api/v1/sync?alpn=h2&fp=chrome","fingerprint_profile":"stable"}}"#,
    )
    .await;
    assert!(post_link.contains("202 Accepted"), "{post_link}");

    // 3. POST /control/uplinks with explicit owf_* fields
    let post_explicit = http_req(
        Arc::clone(&state),
        "POST",
        r#"{"group":"core","uplink":{"name":"owf-by-fields","transport":"owf","owf_url":"https://example.com:443/api/v1/sync","owf_mode":"xhttp_h2","owf_secret":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","owf_cookie_name":"__Host-owf","fallbacks":[{"transport":"owf","owf_url":"https://fb.example.com:443/api/v1/sync","owf_mode":"xhttp_h1","owf_secret":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","owf_cookie_name":"__Host-fb"}]}}"#,
    )
    .await;
    assert!(post_explicit.contains("202 Accepted"), "{post_explicit}");

    // 4. PATCH /control/uplinks with link: "owf://..." and with explicit owf_* fields
    let patch_link = http_req(
        Arc::clone(&state),
        "PATCH",
        r#"{"group":"core","name":"owf-by-link","patch":{"link":"owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge2.example.com:443/api/v1/sync?alpn=h1","fingerprint_profile":"random"}}"#,
    )
    .await;
    assert!(patch_link.contains("202 Accepted"), "{patch_link}");

    let patch_explicit = http_req(
        Arc::clone(&state),
        "PATCH",
        r#"{"group":"core","name":"owf-by-fields","patch":{"owf_url":"https://edge3.example.com:443/api/v1/sync","owf_mode":"xhttp_h1","owf_secret":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","owf_cookie_name":"__Host-v2"}}"#,
    )
    .await;
    assert!(patch_explicit.contains("202 Accepted"), "{patch_explicit}");

    let rendered = tokio::fs::read_to_string(&cfg_path).await.unwrap();
    assert!(rendered.contains("edge2.example.com"), "{rendered}");
    assert!(rendered.contains("edge3.example.com"), "{rendered}");
    assert!(rendered.contains("__Host-v2"), "{rendered}");

    // 5. Round-trip PATCH with redacted GET payloads (simulating outline-ui UplinkDrawer edit)
    //    must preserve real secrets on both primary and fallbacks[], and even allow editing
    //    host/query around `owf://[REDACTED]@...`.
    let mut patch_redacted_link = link_entry["config"].clone();
    patch_redacted_link.as_object_mut().unwrap().remove("group");
    patch_redacted_link.as_object_mut().unwrap().remove("name");
    patch_redacted_link["weight"] = serde_json::json!(2.5);
    patch_redacted_link["link"] =
        serde_json::json!("owf://[REDACTED]@example.com:443/api/v1/sync?fp=firefox");
    let resp_redacted_link = http_req(
        Arc::clone(&state),
        "PATCH",
        &serde_json::json!({
            "group": "core",
            "name": "seed-owf-link",
            "patch": patch_redacted_link,
        })
        .to_string(),
    )
    .await;
    assert!(resp_redacted_link.contains("202 Accepted"), "{resp_redacted_link}");

    let mut patch_redacted_explicit = explicit_entry["config"].clone();
    patch_redacted_explicit.as_object_mut().unwrap().remove("group");
    patch_redacted_explicit.as_object_mut().unwrap().remove("name");
    patch_redacted_explicit["weight"] = serde_json::json!(3.0);
    let resp_redacted_explicit = http_req(
        Arc::clone(&state),
        "PATCH",
        &serde_json::json!({
            "group": "core",
            "name": "seed-owf-explicit",
            "patch": patch_redacted_explicit,
        })
        .to_string(),
    )
    .await;
    assert!(resp_redacted_explicit.contains("202 Accepted"), "{resp_redacted_explicit}");

    // 6. Mode switch via PATCH: share-link -> explicit transport, and explicit -> share-link.
    let switch_to_explicit = http_req(
        Arc::clone(&state),
        "PATCH",
        r#"{"group":"core","name":"owf-by-link","patch":{"transport":"owf","owf_url":"https://switched.example.com:443/api/v1/sync","owf_mode":"xhttp_h2","owf_secret":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}"#,
    )
    .await;
    assert!(switch_to_explicit.contains("202 Accepted"), "{switch_to_explicit}");

    let switch_to_link = http_req(
        Arc::clone(&state),
        "PATCH",
        r#"{"group":"core","name":"owf-by-fields","patch":{"link":"owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@switched-link.example.com:443/api/v1/sync?fp=chrome"}}"#,
    )
    .await;
    assert!(switch_to_link.contains("202 Accepted"), "{switch_to_link}");

    let after_redacted = tokio::fs::read_to_string(&cfg_path).await.unwrap();
    assert!(
        !after_redacted.contains("[REDACTED]"),
        "REDACTED sentinel must never be written to config.toml:\n{after_redacted}"
    );
    assert!(
        after_redacted.contains(
            "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@example.com:443/api/v1/sync?fp=firefox"
        ),
        "edited link around [REDACTED]@ must preserve secret:\n{after_redacted}"
    );
    assert!(after_redacted.contains("switched.example.com"), "{after_redacted}");
    assert!(after_redacted.contains("switched-link.example.com"), "{after_redacted}");
}

#[tokio::test]
async fn default_group_reorder_delete_and_redacted_fallback_swap_do_not_panic_or_corrupt_secrets() {
    use clap::Parser as _;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use crate::http::control::server::{ControlState, handle_connection};

    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("client.toml");
    tokio::fs::write(
        &cfg_path,
        r#"
[socks5]
listen = "127.0.0.1:1080"

[[outline.uplinks]]
link = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@primary.example.com:443/api/v1/sync#node-100%25fast"

  [[outline.uplinks.fallbacks]]
  link = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@fb1.example.com:443/api/v1/sync"

  [[outline.uplinks.fallbacks]]
  link = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQ@fb2.example.com:443/api/v1/sync"

[[outline.uplinks]]
name = "explicit-default"
group = "default"
transport = "owf"
owf_url = "https://explicit.example.com:443/api/v1/sync"
owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
"#,
    )
    .await
    .unwrap();

    let args = crate::config::Args::parse_from(["test"]);
    let loaded = crate::config::load_config(&cfg_path, &args).await.unwrap();
    let registry = outline_uplink::UplinkRegistry::new_for_test(loaded.groups).unwrap();
    let state = Arc::new(ControlState {
        token: "token".to_string(),
        uplinks: registry,
        config_path: Some(cfg_path.clone()),
        config_write_lock: tokio::sync::Mutex::new(()),
        apply: None,
    });

    async fn http_req(state: Arc<ControlState>, method: &str, path: &str, body: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_connection(stream, state).await.unwrap();
        });
        let raw = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer token\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client.write_all(raw.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        srv.await.unwrap();
        String::from_utf8(resp).unwrap()
    }

    // 1. Reorder implicit "default" entry to index 1 must not panic.
    let reorder_resp = http_req(
        Arc::clone(&state),
        "POST",
        "/control/uplinks/reorder",
        r#"{"group":"default","name":"node-100%fast","to":1}"#,
    )
    .await;
    assert!(
        reorder_resp.contains("202 Accepted"),
        "reorder with implicit default group and literal % in fragment must succeed: {reorder_resp}"
    );

    // 2. Swap fallbacks with [REDACTED] must keep fb2's AA...Q secret, not overwrite with AAA...!
    let swap_fb = http_req(
        Arc::clone(&state),
        "PATCH",
        "/control/uplinks",
        r#"{"group":"default","name":"node-100%fast","patch":{"fallbacks":[{"link":"owf://[REDACTED]@fb2.example.com:443/api/v1/sync"},{"link":"owf://[REDACTED]@fb1.example.com:443/api/v1/sync"}]}}"#,
    )
    .await;
    assert!(swap_fb.contains("202 Accepted"), "{swap_fb}");

    let after_swap = tokio::fs::read_to_string(&cfg_path).await.unwrap();
    assert!(
        after_swap.contains(
            "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQ@fb2.example.com:443/api/v1/sync"
        ),
        "swapping redacted fallbacks must preserve fb2 secret:\n{after_swap}"
    );
    assert!(
        after_swap.contains(
            "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@fb1.example.com:443/api/v1/sync"
        ),
        "swapping redacted fallbacks must preserve fb1 secret:\n{after_swap}"
    );

    // 3. Switching link->explicit on an uplink without explicit `name` must materialize `name`.
    let switch_resp = http_req(
        Arc::clone(&state),
        "PATCH",
        "/control/uplinks",
        r#"{"group":"default","name":"node-100%fast","patch":{"transport":"owf","owf_url":"https://new.example.com:443/api/v1/sync","owf_secret":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}"#,
    )
    .await;
    assert!(switch_resp.contains("202 Accepted"), "{switch_resp}");
    let after_switch = tokio::fs::read_to_string(&cfg_path).await.unwrap();
    assert!(
        after_switch.contains(r#"name = "node-100%fast""#),
        "switching link->explicit must preserve effective name:\n{after_switch}"
    );

    // 4. redact_link_or_url must mask uppercase SS:// and preserve @ in path.
    assert!(
        crate::http::control::uplinks_crud::payload::redact_link_or_url(
            "SS://c2VjcmV0@1.2.3.4:8388#n"
        )
        .contains("[REDACTED]"),
        "uppercase SS:// must be redacted"
    );
    assert_eq!(
        crate::http::control::uplinks_crud::payload::redact_link_or_url(
            "https://example.com/api/@v1/sync"
        ),
        "https://example.com/api/@v1/sync",
        "@ in URL path must not be treated as userinfo"
    );
}

async fn setup_r4_17_crud(
    toml: &str,
) -> (
    tempfile::TempDir,
    std::path::PathBuf,
    std::sync::Arc<crate::http::control::server::ControlState>,
) {
    use crate::http::control::server::ControlState;
    use clap::Parser as _;
    use std::sync::Arc;

    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("client.toml");
    tokio::fs::write(&cfg_path, toml).await.unwrap();
    let args = crate::config::Args::parse_from(["test"]);
    let loaded = crate::config::load_config(&cfg_path, &args).await.unwrap();
    let registry = outline_uplink::UplinkRegistry::new_for_test(loaded.groups).unwrap();
    let state = Arc::new(ControlState {
        token: "token".to_string(),
        uplinks: registry,
        config_path: Some(cfg_path.clone()),
        config_write_lock: tokio::sync::Mutex::new(()),
        apply: None,
    });
    (dir, cfg_path, state)
}

async fn send_crud_req(
    state: std::sync::Arc<crate::http::control::server::ControlState>,
    method: &str,
    path: &str,
    body: &str,
) -> String {
    use crate::http::control::server::handle_connection;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        handle_connection(stream, state).await.unwrap();
    });
    let raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer token\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    client.write_all(raw.as_bytes()).await.unwrap();
    let mut out = String::new();
    client.read_to_string(&mut out).await.unwrap();
    let _ = srv.await;
    out
}

#[tokio::test]
async fn uplinks_crud_explicit_redacted_fallbacks_match_by_url_not_only_index() {
    let (_dir, cfg_path, state) = setup_r4_17_crud(
        r#"
[socks5]
listen = "127.0.0.1:1080"

[[outline.uplinks]]
name = "owf-main"
group = "default"
transport = "owf"
owf_url = "https://primary.example.com:443/api/v1/sync"
owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

  [[outline.uplinks.fallbacks]]
  transport = "owf"
  owf_url = "https://fb1.example.com:443/api/v1/sync"
  owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

  [[outline.uplinks.fallbacks]]
  transport = "owf"
  owf_url = "https://fb2.example.com:443/api/v1/sync"
  owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQ"
"#,
    )
    .await;

    // Swap fb2 and fb1 in PATCH with [REDACTED] secrets.
    let resp = send_crud_req(
        state,
        "PATCH",
        "/control/uplinks",
        r#"{"group":"default","name":"owf-main","patch":{"fallbacks":[{"transport":"owf","owf_url":"https://fb2.example.com:443/api/v1/sync","owf_secret":"[REDACTED]"},{"transport":"owf","owf_url":"https://fb1.example.com:443/api/v1/sync","owf_secret":"[REDACTED]"}]}}"#,
    )
    .await;
    assert!(resp.contains("202 Accepted"), "{resp}");
    let after = tokio::fs::read_to_string(&cfg_path).await.unwrap();
    assert!(
        after.contains(
            "owf_url = \"https://fb2.example.com:443/api/v1/sync\"\nowf_secret = \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQ\""
        ),
        "fb2 must retain its own secret (...Q) after swap:\n{after}"
    );
}

#[tokio::test]
async fn uplinks_crud_roundtrips_carrier_downgrade_in_create_and_patch() {
    let (_dir, cfg_path, state) = setup_r4_17_crud(
        r#"
[socks5]
listen = "127.0.0.1:1080"

[[outline.uplinks]]
name = "seed"
group = "default"
transport = "owf"
owf_url = "https://seed.example.com:443/api/v1/sync"
owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
"#,
    )
    .await;

    let create_resp = send_crud_req(
        std::sync::Arc::clone(&state),
        "POST",
        "/control/uplinks",
        r#"{"group":"default","uplink":{"name":"no-dg","transport":"owf","owf_url":"https://edge.example.com:443/api/v1/sync","owf_secret":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","carrier_downgrade":false}}"#,
    )
    .await;
    assert!(
        create_resp.contains("202 Accepted"),
        "create must accept carrier_downgrade: {create_resp}"
    );

    let patch_resp = send_crud_req(
        state,
        "PATCH",
        "/control/uplinks",
        r#"{"group":"default","name":"no-dg","patch":{"carrier_downgrade":true}}"#,
    )
    .await;
    assert!(
        patch_resp.contains("202 Accepted"),
        "patch must accept carrier_downgrade: {patch_resp}"
    );
    let after = tokio::fs::read_to_string(&cfg_path).await.unwrap();
    assert!(after.contains("carrier_downgrade = true"), "{after}");
}

#[tokio::test]
async fn uplinks_crud_roundtrips_allow_exit_in_create_and_patch() {
    let (_dir, cfg_path, state) = setup_r4_17_crud(
        r#"
[socks5]
listen = "127.0.0.1:1080"

[[outline.uplinks]]
name = "seed"
group = "default"
transport = "owf"
owf_url = "https://seed.example.com:443/api/v1/sync"
owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
"#,
    )
    .await;

    let create_resp = send_crud_req(
        std::sync::Arc::clone(&state),
        "POST",
        "/control/uplinks",
        r#"{"group":"default","uplink":{"name":"garage","transport":"owf","owf_url":"https://garage.example.com:443/api/v1/sync","owf_secret":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","allow_exit":false}}"#,
    )
    .await;
    assert!(
        create_resp.contains("202 Accepted"),
        "create must accept allow_exit: {create_resp}"
    );
    let after_create = tokio::fs::read_to_string(&cfg_path).await.unwrap();
    assert!(after_create.contains("allow_exit = false"), "{after_create}");

    let patch_resp = send_crud_req(
        state,
        "PATCH",
        "/control/uplinks",
        r#"{"group":"default","name":"garage","patch":{"allow_exit":true}}"#,
    )
    .await;
    assert!(
        patch_resp.contains("202 Accepted"),
        "patch must accept allow_exit: {patch_resp}"
    );
    let after_patch = tokio::fs::read_to_string(&cfg_path).await.unwrap();
    assert!(after_patch.contains("allow_exit = true"), "{after_patch}");
}

#[tokio::test]
async fn uplinks_crud_patch_transport_and_link_clears_stale_fields_and_rejects_owf_padding_false() {
    let (_dir, cfg_path, state) = setup_r4_17_crud(
        r#"
[socks5]
listen = "127.0.0.1:1080"

[[outline.uplinks]]
name = "ss-u"
group = "default"
transport = "ss"
tcp_xhttp_url = "https://ss.example.com:443/ws"
udp_xhttp_url = "https://ss.example.com:443/ws"
method = "chacha20-ietf-poly1305"
password = "secret"
padding = false
"#,
    )
    .await;

    // 1. Explicit padding=false on OWF must be rejected.
    let bad_resp = send_crud_req(
        std::sync::Arc::clone(&state),
        "PATCH",
        "/control/uplinks",
        r#"{"group":"default","name":"ss-u","patch":{"transport":"owf","link":"owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@owf.example.com:443/api/v1/sync","padding":false}}"#,
    )
    .await;
    assert!(
        bad_resp.contains("400 Bad Request"),
        "explicit padding=false for OWF must fail: {bad_resp}"
    );

    // 2. Switching SS (padding=false) -> OWF via BOTH transport+link without padding must clear stale SS keys & padding=false.
    let ok_resp = send_crud_req(
        state,
        "PATCH",
        "/control/uplinks",
        r#"{"group":"default","name":"ss-u","patch":{"transport":"owf","link":"owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@owf.example.com:443/api/v1/sync"}}"#,
    )
    .await;
    assert!(
        ok_resp.contains("202 Accepted"),
        "switching SS->OWF with transport+link must clear stale fields and padding=false: {ok_resp}"
    );
    let after = tokio::fs::read_to_string(&cfg_path).await.unwrap();
    assert!(!after.contains("tcp_xhttp_url"), "{after}");
    assert!(!after.contains("padding = false"), "{after}");
}

#[tokio::test]
async fn uplinks_crud_create_rejects_cross_group_duplicate_name_on_disk() {
    let (_dir, _cfg_path, state) = setup_r4_17_crud(
        r#"
[socks5]
listen = "127.0.0.1:1080"

[[uplink_group]]
name = "group_a"

[[uplink_group]]
name = "group_b"

[[outline.uplinks]]
name = "seed-a"
group = "group_a"
transport = "owf"
owf_url = "https://a.example.com:443/api/v1/sync"
owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

[[outline.uplinks]]
name = "seed-b"
group = "group_b"
transport = "owf"
owf_url = "https://b.example.com:443/api/v1/sync"
owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
"#,
    )
    .await;

    // Create staged uplink "dup" in group_a (not yet in runtime snapshots).
    let r1 = send_crud_req(
        std::sync::Arc::clone(&state),
        "POST",
        "/control/uplinks",
        r#"{"group":"group_a","uplink":{"name":"dup","transport":"owf","owf_url":"https://dup1.example.com:443/api/v1/sync","owf_secret":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}"#,
    )
    .await;
    assert!(r1.contains("202 Accepted"), "{r1}");

    // Creating "dup" in group_b while it is already staged on disk in group_a must conflict.
    let r2 = send_crud_req(
        state,
        "POST",
        "/control/uplinks",
        r#"{"group":"group_b","uplink":{"name":"dup","transport":"owf","owf_url":"https://dup2.example.com:443/api/v1/sync","owf_secret":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}"#,
    )
    .await;
    assert!(
        r2.contains("409 Conflict") || r2.contains("already exists"),
        "cross-group duplicate staged on disk must be rejected: {r2}"
    );
}

#[test]
fn uplinks_crud_percent_decode_fragment_handles_utf8_and_literal_percent() {
    use toml_edit::{Item, Table, Value};

    let mut tbl = Table::new();
    tbl.insert(
        "link",
        Item::Value(Value::from(
            "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@example.com:443/api#node%ZZ1",
        )),
    );
    let name = crate::http::control::uplinks_crud::mutate::effective_table_uplink_name(&tbl, 0);
    assert_eq!(
        name, "node%ZZ1",
        "non-hex %ZZ must be preserved literally instead of falling back to uplink-1"
    );

    let mut tbl_utf8 = Table::new();
    tbl_utf8.insert(
        "link",
        Item::Value(Value::from(
            "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@example.com:443/api#%D0%A2%D0%B5%D1%81%D1%82",
        )),
    );
    let name_utf8 =
        crate::http::control::uplinks_crud::mutate::effective_table_uplink_name(&tbl_utf8, 0);
    assert_eq!(name_utf8, "Тест");
}

#[test]
fn patch_reordered_redacted_fallbacks_never_steals_sibling_secret() {
    let mut doc: toml_edit::DocumentMut = r#"
[outline]
[[outline.uplinks]]
name = "owf-main"
transport = "owf"
owf_url = "https://main.example.com:443/api/v1/sync"
owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

  [[outline.uplinks.fallbacks]]
  transport = "owf"
  owf_url = "https://fb1.example.com:443/api/v1/sync"
  owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE"

  [[outline.uplinks.fallbacks]]
  transport = "owf"
  owf_url = "https://fb2.example.com:443/api/v1/sync"
  owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAI"
"#
    .parse()
    .unwrap();
    let arr = doc["outline"]["uplinks"].as_array_of_tables_mut().unwrap();
    let tbl = arr.get_mut(0).unwrap();
    let patch: UplinkPayload = serde_json::from_str(
        r#"{"fallbacks":[{"transport":"owf","owf_url":"https://fb2-renamed.example.com:443/api/v1/sync","owf_secret":"[REDACTED]"},{"transport":"owf","owf_url":"https://fb1.example.com:443/api/v1/sync","owf_secret":"[REDACTED]"}]}"#,
    )
    .unwrap();
    super::payload::merge_patch_into_table(tbl, &patch);
    let rendered = doc.to_string();
    assert!(
        !rendered.contains("owf_url = \"https://fb2-renamed.example.com:443/api/v1/sync\"\nowf_secret = \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE\""),
        "renamed fallback at idx 0 must NOT steal fb1's secret: {rendered}"
    );
}

#[test]
fn patch_two_identical_owf_url_fallbacks_preserves_distinct_secrets() {
    let mut doc: toml_edit::DocumentMut = r#"
[outline]
[[outline.uplinks]]
name = "owf-main"
transport = "owf"
owf_url = "https://main.example.com:443/api/v1/sync"
owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

  [[outline.uplinks.fallbacks]]
  transport = "owf"
  owf_url = "https://shared.example.com:443/api/v1/sync"
  owf_mode = "xhttp_h2"
  owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE"

  [[outline.uplinks.fallbacks]]
  transport = "owf"
  owf_url = "https://shared.example.com:443/api/v1/sync"
  owf_mode = "xhttp_h1"
  owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAI"
"#
    .parse()
    .unwrap();
    let arr = doc["outline"]["uplinks"].as_array_of_tables_mut().unwrap();
    let tbl = arr.get_mut(0).unwrap();
    let patch: UplinkPayload = serde_json::from_str(
        r#"{"fallbacks":[{"transport":"owf","owf_url":"https://shared.example.com:443/api/v1/sync","owf_mode":"xhttp_h2","owf_secret":"[REDACTED]"},{"transport":"owf","owf_url":"https://shared.example.com:443/api/v1/sync","owf_mode":"xhttp_h1","owf_secret":"[REDACTED]"}]}"#,
    )
    .unwrap();
    super::payload::merge_patch_into_table(tbl, &patch);
    let fbs = tbl["fallbacks"].as_array_of_tables().unwrap();
    assert_eq!(
        fbs.get(0).unwrap().get("owf_secret").and_then(|v| v.as_str()),
        Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE")
    );
    assert_eq!(
        fbs.get(1).unwrap().get("owf_secret").and_then(|v| v.as_str()),
        Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAI")
    );
}

#[test]
fn patch_fallback_switch_link_and_explicit_preserves_redacted_secret() {
    let mut doc: toml_edit::DocumentMut = r#"
[outline]
[[outline.uplinks]]
name = "owf-main"
transport = "owf"
owf_url = "https://main.example.com:443/api/v1/sync"
owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

  [[outline.uplinks.fallbacks]]
  link = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE@fb1.example.com:443/api/v1/sync#fb1"

  [[outline.uplinks.fallbacks]]
  transport = "owf"
  owf_url = "https://fb2.example.com:443/api/v1/sync"
  owf_secret = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAI"
"#
    .parse()
    .unwrap();
    let arr = doc["outline"]["uplinks"].as_array_of_tables_mut().unwrap();
    let tbl = arr.get_mut(0).unwrap();
    let patch: UplinkPayload = serde_json::from_str(
        r#"{"fallbacks":[{"transport":"owf","owf_url":"https://fb1.example.com:443/api/v1/sync","owf_secret":"[REDACTED]"},{"link":"owf://[REDACTED]@fb2.example.com:443/api/v1/sync#fb2"}]}"#,
    )
    .unwrap();
    super::payload::merge_patch_into_table(tbl, &patch);
    let fbs = tbl["fallbacks"].as_array_of_tables().unwrap();
    assert_eq!(
        fbs.get(0).unwrap().get("owf_secret").and_then(|v| v.as_str()),
        Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE"),
        "switching fallback from link to explicit with [REDACTED] must preserve secret"
    );
    assert_eq!(
        fbs.get(1).unwrap().get("link").and_then(|v| v.as_str()),
        Some(
            "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAI@fb2.example.com:443/api/v1/sync#fb2"
        ),
        "switching fallback from explicit to link with [REDACTED] must preserve secret"
    );
}
