use super::FileConfig;

// The per-user path model and the `[websocket]` section are gone: paths now
// come only from `[[endpoint]]`. Because the config structs are
// `deny_unknown_fields`, the retired keys must now fail to parse — that is the
// intended breaking behaviour of the endpoint refactor.
#[test]
fn legacy_websocket_paths_are_rejected() {
    let toml = "[websocket]\nws_path_tcp = \"/tcp\"\n";
    assert!(toml::from_str::<FileConfig>(toml).is_err());
}

#[test]
fn legacy_user_path_is_rejected() {
    let toml = "[[users]]\nid = \"a\"\npassword = \"p\"\nws_path_tcp = \"/a\"\n";
    assert!(toml::from_str::<FileConfig>(toml).is_err());
}

#[test]
fn legacy_padding_paths_key_is_rejected() {
    let toml = "[padding]\npaths = [\"/x\"]\n";
    assert!(toml::from_str::<FileConfig>(toml).is_err());
}

/// The `[http_root]` section and `[[users]]` still parse after the per-user
/// path model was retired — only the path keys are gone.
#[test]
fn parses_http_root_and_users_without_paths() {
    let config: FileConfig = toml::from_str(
        r#"
[server]
listen = "0.0.0.0:3000"

[http_root]
auth = true
realm = "VPN"

[[users]]
id = "alice"
password = "secret"
"#,
    )
    .unwrap();

    let http_root = config.http_root.unwrap();
    assert_eq!(http_root.auth, Some(true));
    assert_eq!(http_root.realm.as_deref(), Some("VPN"));
    let users = config.users.unwrap();
    assert_eq!(users[0].id, "alice");
    assert_eq!(users[0].password.as_deref(), Some("secret"));
}

#[test]
fn parses_user_ip_aliases_scalar_and_array() {
    let config: FileConfig = toml::from_str(
        r#"
[server]
listen = "0.0.0.0:3000"

[[users]]
id = "team"
password = "secret"

[users.aliases]
office = "192.0.2.0/24"
mobile = ["10.0.0.0/8", "2001:db8::/48"]
"#,
    )
    .unwrap();

    let users = config.users.unwrap();
    let aliases = users[0].aliases.as_ref().unwrap();
    // Scalar value and array value both parse.
    assert_eq!(aliases["office"].as_slice(), &["192.0.2.0/24".to_string()][..]);
    assert_eq!(
        aliases["mobile"].as_slice(),
        &["10.0.0.0/8".to_string(), "2001:db8::/48".to_string()][..]
    );
    // The runtime table resolves a v4 and a v6 member of the array alias.
    let table = users[0].build_ip_aliases().unwrap().unwrap();
    assert_eq!(table.resolve("10.1.2.3".parse().unwrap()).as_deref(), Some("mobile"));
    assert_eq!(table.resolve("2001:db8::1".parse().unwrap()).as_deref(), Some("mobile"));
    assert_eq!(table.resolve("192.0.2.9".parse().unwrap()).as_deref(), Some("office"));
}

#[test]
fn user_without_aliases_parses_to_none() {
    let config: FileConfig = toml::from_str(
        r#"
[server]
listen = "0.0.0.0:3000"

[[users]]
id = "team"
password = "secret"
"#,
    )
    .unwrap();
    assert!(config.users.unwrap()[0].aliases.is_none());
}

/// Step one of retiring `padding.throttle_edge_min_bytes_per_sec`: the key it
/// tuned is gone, but `[padding]` is `deny_unknown_fields`, so dropping the
/// field from the schema would refuse to load a deployed config that still sets
/// it. It must keep parsing and resolve to exactly the config it would without
/// the key — accepted and inert, never accepted and half-applied.
/// Every deployed config carries `[access_keys]`, and the sections are
/// `deny_unknown_fields`, so the section must keep parsing even though
/// access-keys owns it now. `write_dir` matters most: while the binary
/// read it, its presence turned the process into a one-shot key generator
/// that never served, so a node picking up a new binary with that key in its
/// config would have died at the next restart.
#[test]
fn access_keys_section_is_accepted_and_never_switches_the_mode() {
    let config: FileConfig = toml::from_str(
        r#"
[server]
listen = "0.0.0.0:3000"

[access_keys]
public_host = "vpn.example.com"
public_scheme = "wss"
url_base = "https://vpn.example.com/secret"
print = true
write_dir = "/var/www/html/secret"

[[users]]
id = "alice"
password = "secret"
"#,
    )
    .expect("a deployed config carrying [access_keys] must still load");

    let section = config.access_keys.expect("the section must be parsed, not rejected");
    assert_eq!(section.public_host.as_deref(), Some("vpn.example.com"));
    assert_eq!(section.write_dir.as_deref(), Some(std::path::Path::new("/var/www/html/secret")));
    assert_eq!(section.print, Some(true));
}

/// `file_extension` was the Outline App `.conf` generator flag and existed only
/// for the removed split-WS endpoints. It must now fail to parse rather than
/// being silently dropped.
#[test]
fn access_keys_file_extension_is_rejected() {
    let err = toml::from_str::<FileConfig>(
        r#"
[server]
listen = "0.0.0.0:3000"

[access_keys]
file_extension = ".conf"
"#,
    )
    .unwrap_err();
    assert!(err.to_string().contains("file_extension"));
}

#[test]
fn retired_padding_throttle_edge_floor_is_accepted_and_ignored() {
    let with_key: FileConfig = toml::from_str(
        r#"
[server]
listen = "0.0.0.0:3000"

[padding]
throttle_detect_enabled = true
throttle_edge_min_bytes_per_sec = 12345
"#,
    )
    .expect("a config still carrying the retired key must load");
    let without_key: FileConfig = toml::from_str(
        r#"
[server]
listen = "0.0.0.0:3000"

[padding]
throttle_detect_enabled = true
"#,
    )
    .unwrap();

    assert_eq!(
        crate::config::PaddingConfig::from_section(with_key.padding.unwrap()),
        crate::config::PaddingConfig::from_section(without_key.padding.unwrap()),
        "the retired key must not reach the resolved padding config",
    );
}

#[test]
fn parses_server_sections() {
    let config: FileConfig = toml::from_str(
        r#"
[server]
listen = "0.0.0.0:3000"
tls_cert_path = "./cert.pem"
tls_key_path = "./key.pem"

[server.h3]
listen = "0.0.0.0:3000"
cert_path = "./cert.pem"
key_path = "./key.pem"
"#,
    )
    .unwrap();

    let server = config.server.unwrap();
    assert_eq!(server.listen.unwrap().to_string(), "0.0.0.0:3000");
    let h3 = server.h3.unwrap();
    assert_eq!(h3.listen.unwrap().to_string(), "0.0.0.0:3000");
    assert!(h3.cert_path.is_some());
}

#[test]
fn parses_server_certs_with_unified_names() {
    // New canonical naming: `cert_path` / `key_path` in [server], same
    // as in [server.h3]. Plus an array of additional cert/key/sni
    // triples for SNI-based selection.
    let config: FileConfig = toml::from_str(
        r#"
[server]
listen = "0.0.0.0:443"
cert_path = "./default.pem"
key_path  = "./default.key"

[[server.certs]]
cert_path = "./api.pem"
key_path  = "./api.key"
sni = ["api.example.com", "api2.example.com"]

[[server.certs]]
cert_path = "./derived-from-san.pem"
key_path  = "./derived-from-san.key"

[server.h3]
listen = "0.0.0.0:443"

[[server.h3.certs]]
cert_path = "./h3.pem"
key_path  = "./h3.key"
"#,
    )
    .unwrap();

    let server = config.server.unwrap();
    assert!(server.cert_path.is_some());
    assert!(server.key_path.is_some());
    let certs = server.certs.unwrap();
    assert_eq!(certs.len(), 2);
    assert_eq!(certs[0].sni.as_deref().map(|s| s.len()), Some(2));
    assert!(certs[1].sni.is_none());
    let h3 = server.h3.unwrap();
    assert_eq!(h3.certs.unwrap().len(), 1);
}

#[test]
fn legacy_tls_cert_path_aliases_are_accepted() {
    // The old `tls_cert_path` / `tls_key_path` keys still parse — they
    // are serde aliases of the new `cert_path` / `key_path`.
    let config: FileConfig = toml::from_str(
        r#"
[server]
listen = "0.0.0.0:3000"
tls_cert_path = "./old.pem"
tls_key_path  = "./old.key"
"#,
    )
    .unwrap();
    let server = config.server.unwrap();
    assert_eq!(server.cert_path.as_deref().and_then(|p| p.to_str()), Some("./old.pem"));
    assert_eq!(server.key_path.as_deref().and_then(|p| p.to_str()), Some("./old.key"));
}

#[test]
fn parses_tuning_profile_and_overrides() {
    let config: FileConfig = toml::from_str(
        r#"
tuning_profile = "medium"

[server]
listen = "0.0.0.0:3000"

[tuning]
h3_udp_socket_buffer_bytes = 2097152
h3_max_concurrent_bidi_streams = 128
"#,
    )
    .unwrap();

    assert_eq!(config.tuning_profile, Some(super::TuningPreset::Medium));
    let tuning = config.tuning.unwrap();
    assert_eq!(tuning.h3_udp_socket_buffer_bytes, Some(2_097_152));
    assert_eq!(tuning.h3_max_concurrent_bidi_streams, Some(128));
    assert_eq!(tuning.h3_connection_window_bytes, None);
}

#[test]
fn rejects_unknown_tuning_fields() {
    let error = toml::from_str::<FileConfig>(
        r#"
[server]
listen = "0.0.0.0:3000"

[tuning]
not_a_real_field = 123
"#,
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("unknown field"));
    assert!(error.contains("not_a_real_field"));
}

#[test]
fn rejects_legacy_top_level_keys() {
    let error = toml::from_str::<FileConfig>(
        r#"
listen = "0.0.0.0:3000"
ws_path_tcp = "/tcp"
"#,
    )
    .unwrap_err()
    .to_string();

    assert!(error.contains("unknown field"));
}

#[test]
fn endpoint_array_of_tables_parses_singular_key() {
    let cfg: FileConfig =
        toml::from_str("[[endpoint]]\npath = \"/pss\"\nkind = \"xhttp_ss\"\npadded = true\n")
            .unwrap();
    let eps = cfg.endpoints.expect("endpoints parsed");
    assert_eq!(eps.len(), 1);
    assert_eq!(eps[0].path, "/pss");
}

#[test]
fn server_h3_udp_datagrams_defaults_to_unset_and_parses() {
    let h3 = |toml: &str| {
        toml::from_str::<FileConfig>(toml)
            .unwrap()
            .server
            .unwrap()
            .h3
            .unwrap()
            .udp_datagrams
    };
    // Unset stays `None`; the loader resolves it to `true`.
    assert_eq!(h3("[server.h3]\nlisten = \"0.0.0.0:443\"\n"), None);
    assert_eq!(h3("[server.h3]\nudp_datagrams = false\n"), Some(false));
    assert_eq!(h3("[server.h3]\nudp_datagrams = true\n"), Some(true));
}

#[test]
fn server_h3_rejects_unknown_key_next_to_udp_datagrams() {
    let toml = "[server.h3]\nudp_datagrams = true\nudp_datagram = true\n";
    assert!(toml::from_str::<FileConfig>(toml).is_err());
}

#[test]
fn access_keys_parses_nodes_and_rejects_unknown_fields() {
    let cfg: FileConfig = toml::from_str(
        r#"
[access_keys]
public_host = "edge.fleet.example"
nodes = ["relay-a.fleet.example", "relay-b.fleet.example"]
"#,
    )
    .unwrap();
    let ak = cfg.access_keys.unwrap();
    assert_eq!(ak.public_host.as_deref(), Some("edge.fleet.example"));
    assert_eq!(
        ak.nodes.as_deref(),
        Some(&["relay-a.fleet.example".to_string(), "relay-b.fleet.example".to_string()][..])
    );

    let err = toml::from_str::<FileConfig>("[access_keys]\nunknown_key = true\n").unwrap_err();
    assert!(err.to_string().contains("unknown field"));
}
