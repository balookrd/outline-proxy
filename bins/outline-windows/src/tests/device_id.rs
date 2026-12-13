use tempfile::TempDir;

use crate::config_generator::ConfigGenerator;
use crate::device_id::{derive_from_host_id, inject_into_toml, load_or_create_fallback_file};
use crate::profile_store::ServerProfile;

#[test]
fn derive_from_host_id_matches_cross_platform_sha256_vector() {
    let derived = derive_from_host_id("test-host-id");
    assert_eq!(derived, "06b0ba6d5b6227ac");
    assert_eq!(derived.len(), 16);
    assert_ne!(derived, derive_from_host_id("other-host-id"));
}

#[test]
fn fallback_file_persists_valid_16_hex_id() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("OutlineProxy").join("device_id");
    let first = load_or_create_fallback_file(&path);
    assert_eq!(first.len(), 16);
    assert!(first.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    let second = load_or_create_fallback_file(&path);
    assert_eq!(first, second);
}

#[test]
fn inject_into_toml_prepends_without_duplicating() {
    let id = "0123456789abcdef";
    let base = "[socks5]\nlisten = \"127.0.0.1:1080\"\n";
    let injected = inject_into_toml(base, id);
    assert!(injected.starts_with("device_id = \"0123456789abcdef\"\n[socks5]"));

    let already = "device_id = \"fedcba9876543210\"\n[socks5]\nlisten = \"127.0.0.1:1080\"\n";
    assert_eq!(inject_into_toml(already, id), already);

    let under_outline = "[outline]\ndevice_id = \"fedcba9876543210\"\n";
    assert_eq!(inject_into_toml(under_outline, id), under_outline);

    let commented = "# device_id = \"0000000000000000\"\n[socks5]\n";
    assert!(inject_into_toml(commented, id).starts_with("device_id = \"0123456789abcdef\"\n"));
}

#[test]
fn config_generator_injects_device_id_across_all_three_branches() {
    let id = "0123456789abcdef";

    // 1. Generated profile
    let mut profile = ServerProfile::default();
    profile.name = "test".to_string();
    profile.transport = "owf".to_string();
    profile.link =
        "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@example.com:443/api/v1/sync".to_string();
    let generated = ConfigGenerator::generate_with_device_id(&profile, false, 1080, false, id);
    assert!(generated.starts_with("device_id = \"0123456789abcdef\"\n"));

    // 2. raw_toml_override
    let mut raw_profile = ServerProfile::default();
    raw_profile.raw_toml_override = "[socks5]\nlisten = \"127.0.0.1:1080\"\n".to_string();
    let raw_out = ConfigGenerator::generate_with_device_id(&raw_profile, false, 1080, false, id);
    assert!(raw_out.starts_with("device_id = \"0123456789abcdef\"\n"));

    // 3. cached_toml (subscription)
    let mut sub_profile = ServerProfile::default();
    sub_profile.config_url = "https://example.com/sub".to_string();
    sub_profile.cached_toml = "[socks5]\nlisten = \"127.0.0.1:1080\"\n".to_string();
    let sub_out = ConfigGenerator::generate_with_device_id(&sub_profile, false, 1080, false, id);
    assert!(sub_out.starts_with("device_id = \"0123456789abcdef\"\n"));
}
