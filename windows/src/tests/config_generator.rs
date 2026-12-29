use crate::config_generator::{ConfigGenerator, TcpOnlyConfig};
use crate::profile_store::{ServerProfile, normalize_subscription_payload};

const OWF_SECRET_A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

#[test]
fn test_generate_socks5_config_vless() {
    let profile = ServerProfile {
        id: "test-1".into(),
        name: "Test Node".into(),
        transport: "vless".into(),
        link: "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&alpn=h2&type=xhttp&path=/xhttp#Test%20Node".into(),
        padding_enabled: true,
        tcp_only: false,
        raw_toml_override: "".into(),
        config_url: "".into(),
        cached_toml: "".into(),
        updated_at: 0.0,
        update_interval_hours: None,
    };

    let toml = ConfigGenerator::generate(&profile, false, 1080, false).expect("generate config");

    assert!(toml.contains("[socks5]"));
    assert!(toml.contains("listen = \"127.0.0.1:1080\""));
    assert!(!toml.contains("[tun]"));
    assert!(toml.contains("[[outline.uplinks]]"));
    assert!(toml.contains("name = \"Test Node\""));
    assert!(toml.contains("transport = \"vless\""));
    assert!(toml.contains("link = \"vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&alpn=h2&type=xhttp&path=/xhttp#Test%20Node\""));
    assert!(toml.contains("[padding]\nenabled = true"));
}

#[test]
fn test_generate_tun_config_vless() {
    let profile = ServerProfile {
        id: "test-2".into(),
        name: "TUN Node".into(),
        transport: "vless".into(),
        link: "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=xhttp".into(),
        padding_enabled: false,
        tcp_only: false,
        raw_toml_override: "".into(),
        config_url: "".into(),
        cached_toml: "".into(),
        updated_at: 0.0,
        update_interval_hours: None,
    };

    let toml = ConfigGenerator::generate(&profile, false, 2080, true).expect("generate config");

    assert!(toml.contains("[socks5]"));
    assert!(toml.contains("listen = \"127.0.0.1:2080\""));
    assert!(toml.contains("[tun]"));
    assert!(toml.contains("name = \"OutlineProxy\""));
    assert!(toml.contains("mtu = 1280"));
    assert!(toml.contains("sniff_quic = true"));
    assert!(toml.contains("[tun.tcp]"));
    assert!(toml.contains("sniffing = true"));
}

#[test]
fn test_generate_tcp_only_replaces_h3_and_alpn() {
    let profile = ServerProfile {
        id: "test-3".into(),
        name: "H3 Node".into(),
        transport: "xhttp_h3".into(),
        link: "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&alpn=h3,h2&type=xhttp#H3%20Node".into(),
        padding_enabled: false,
        tcp_only: false,
        raw_toml_override: "".into(),
        config_url: "".into(),
        cached_toml: "".into(),
        updated_at: 0.0,
        update_interval_hours: None,
    };

    let toml = ConfigGenerator::generate(&profile, true, 1080, false).expect("generate config");

    assert!(toml.contains("transport = \"xhttp_h2\""));
    assert!(!toml.contains("xhttp_h3"));
    assert!(toml.contains("alpn=h2"));
    assert!(!toml.contains("alpn=h3"));
}

#[test]
fn test_generate_from_cached_toml_strips_tun_when_socks_only() {
    let cached = r#"
[tun]
path = "utun"
mtu = 1500

[[outline.uplinks]]
name = "cached-up"
transport = "xhttp_h3"
link = "vless://uuid@host:443?type=xhttp&alpn=h3"
"#;

    let profile = ServerProfile {
        id: "sub-1".into(),
        name: "Subscription".into(),
        transport: "subscription".into(),
        link: "".into(),
        padding_enabled: false,
        tcp_only: true,
        raw_toml_override: "".into(),
        config_url: "https://sub.example.com/api".into(),
        cached_toml: cached.into(),
        updated_at: 0.0,
        update_interval_hours: None,
    };

    let toml = ConfigGenerator::generate(&profile, false, 1080, false).expect("generate config");

    assert!(!toml.contains("[tun]"));
    assert!(toml.contains("[socks5]"));
    assert!(toml.contains("transport = \"xhttp_h2\""));
    assert!(!toml.contains("ws_h"));
    assert!(toml.contains("alpn=h2"));
}

#[test]
fn test_generate_rejects_subscription_without_cached_toml() {
    let profile = ServerProfile {
        id: "sub-empty".into(),
        name: "Subscription".into(),
        transport: "subscription".into(),
        link: "".into(),
        padding_enabled: false,
        tcp_only: false,
        raw_toml_override: "".into(),
        config_url: "https://sub.example.com/api".into(),
        cached_toml: "".into(),
        updated_at: 0.0,
        update_interval_hours: None,
    };

    let err = ConfigGenerator::generate(&profile, false, 1080, true)
        .expect_err("empty subscription cache must be rejected");

    let message = format!("{err:#}");
    assert!(
        message.contains("subscription cache is empty"),
        "error must explain the empty cache: {message}"
    );
}

#[test]
fn test_generate_from_cached_toml_replaces_wintun_adapter_name() {
    let cached = r#"
[socks5]
listen = "127.0.0.1:1080"

[tun]
path = "utun"
mtu = 1500
"#;

    let profile = ServerProfile {
        id: "sub-2".into(),
        name: "Subscription".into(),
        transport: "subscription".into(),
        link: "".into(),
        padding_enabled: false,
        tcp_only: false,
        raw_toml_override: "".into(),
        config_url: "https://sub.example.com/api".into(),
        cached_toml: cached.into(),
        updated_at: 0.0,
        update_interval_hours: None,
    };

    let toml = ConfigGenerator::generate(&profile, false, 1080, true).expect("generate config");

    assert!(toml.contains("[tun]"));
    assert!(toml.contains("name = \"OutlineProxy\""));
    assert!(!toml.contains("path = \"utun\""));
}

#[test]
fn test_generate_owf_config_forces_padding_and_tcp_only_alpn() {
    let link = format!(
        "owf://{OWF_SECRET_A}@edge.example.com:443/api/v1/sync?sni=edge.example.com&fp=chrome#Edge%20OWF"
    );
    let profile = ServerProfile {
        id: "owf-1".into(),
        name: "Edge OWF".into(),
        transport: "owf".into(),
        link: link.clone(),
        padding_enabled: false, // OWF padding is mandatory even if field is false
        tcp_only: false,
        raw_toml_override: "".into(),
        config_url: "".into(),
        cached_toml: "".into(),
        updated_at: 0.0,
        update_interval_hours: None,
    };

    let normal_toml =
        ConfigGenerator::generate(&profile, false, 1080, false).expect("generate config");
    assert!(normal_toml.contains("transport = \"owf\""));
    assert!(normal_toml.contains(&format!("link = \"{link}\"")));
    assert!(normal_toml.contains("[padding]\nenabled = true"));

    let tcp_only_toml =
        ConfigGenerator::generate(&profile, true, 1080, false).expect("generate config");
    assert!(tcp_only_toml.contains("transport = \"owf\""));
    assert!(tcp_only_toml.contains("[padding]\nenabled = true"));
    assert!(tcp_only_toml.contains(
        &format!("link = \"owf://{OWF_SECRET_A}@edge.example.com:443/api/v1/sync?sni=edge.example.com&fp=chrome&alpn=h2#Edge%20OWF\"")
    ));
}

#[test]
fn test_tcp_only_rewrites_owf_mode_and_owf_links() {
    let raw_toml = format!(
        r#"
[[outline.uplinks]]
name = "owf-direct"
transport = "owf"
owf_url = "https://owf.example.com:443/api/v1/sync"
owf_mode = "xhttp_h3"

[[outline.uplinks]]
name = "owf-link"
transport = "owf"
link = "owf://{OWF_SECRET_A}@edge.example.com:443/api/v1/sync?sni=edge.example.com&fp=chrome#Edge"
"#
    );

    let applied = TcpOnlyConfig::apply(&raw_toml);
    assert!(applied.contains("owf_mode = \"xhttp_h2\""));
    assert!(!applied.contains("owf_mode = \"xhttp_h3\""));
    assert!(applied.contains(&format!(
        "link = \"owf://{OWF_SECRET_A}@edge.example.com:443/api/v1/sync?sni=edge.example.com&fp=chrome&alpn=h2#Edge\""
    )));

    assert_eq!(
        TcpOnlyConfig::enforce_link(&format!(
            "owf://{OWF_SECRET_A}@edge.example.com:443/api/v1/sync#Edge"
        )),
        format!("owf://{OWF_SECRET_A}@edge.example.com:443/api/v1/sync?alpn=h2#Edge")
    );
    assert_eq!(
        TcpOnlyConfig::enforce_link(&format!(
            "owf://{OWF_SECRET_A}@edge.example.com:443/api/v1/sync?alpn=h3%2Ch2#Edge"
        )),
        format!("owf://{OWF_SECRET_A}@edge.example.com:443/api/v1/sync?alpn=h2#Edge")
    );
    assert_eq!(
        TcpOnlyConfig::enforce_link(&format!(
            "owf://{OWF_SECRET_A}@edge.example.com:443/api/v1/sync?alpn=h1#Edge"
        )),
        format!("owf://{OWF_SECRET_A}@edge.example.com:443/api/v1/sync?alpn=h1#Edge")
    );
    let plain_vless =
        "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=xhttp#XHTTP";
    assert_eq!(TcpOnlyConfig::enforce_link(plain_vless), plain_vless);

    let implicit_owf = r#"
[[outline.uplinks]]
name = "owf-implicit"
transport = "owf"
owf_url = "https://owf.example.com:443/api/v1/sync"

  [[outline.uplinks.fallbacks]]
  transport = "owf"
  owf_url = "https://owf-fb.example.com:443/api/v1/sync"
"#;
    let applied_implicit = TcpOnlyConfig::apply(implicit_owf);
    assert_eq!(
        applied_implicit.matches("owf_mode = \"xhttp_h2\"").count(),
        2,
        "TcpOnlyConfig::apply must inject owf_mode = \"xhttp_h2\" into structured OWF blocks without owf_mode:\n{applied_implicit}"
    );
}

#[test]
fn test_normalized_txt_subscription_respects_custom_socks_port() {
    let raw_txt = format!("owf://{OWF_SECRET_A}@edge.example.com:443/api/v1/sync?fp=chrome#Edge\n");
    let cached_toml = normalize_subscription_payload(&raw_txt).expect("normalize txt subscription");
    let profile = ServerProfile {
        id: "sub-txt".into(),
        name: "TXT Sub".into(),
        transport: "subscription".into(),
        link: "".into(),
        padding_enabled: false,
        tcp_only: true,
        raw_toml_override: "".into(),
        config_url: "https://sub.example.com/list.txt".into(),
        cached_toml,
        updated_at: 0.0,
        update_interval_hours: None,
    };

    let socks_toml =
        ConfigGenerator::generate(&profile, false, 1081, false).expect("generate config");
    assert!(socks_toml.contains("listen = \"127.0.0.1:1081\""));
    assert!(!socks_toml.contains("127.0.0.1:1080"));
    assert!(socks_toml.contains("alpn=h2"));

    let tun_toml = ConfigGenerator::generate(&profile, false, 1081, true).expect("generate config");
    assert!(tun_toml.contains("listen = \"127.0.0.1:1081\""));
    assert!(!tun_toml.contains("127.0.0.1:1080"));
    assert!(tun_toml.contains("[tun]"));
}

#[test]
fn test_tcp_only_handles_aligned_equals_comments_and_escape_toml() {
    let aligned_owf = r#"
[[outline.uplinks]]
name = "aligned"
transport   = "xhttp_h3"
owf_url   = "https://owf.example.com:443/api/v1/sync"
"#;
    let out = TcpOnlyConfig::apply(aligned_owf);
    assert!(
        out.contains("transport   = \"xhttp_h2\""),
        "must rewrite aligned transport:\n{out}"
    );
    assert!(
        out.contains("owf_mode = \"xhttp_h2\""),
        "must inject owf_mode for aligned owf_url:\n{out}"
    );

    let aligned_explicit = r#"
[[outline.uplinks]]
name = "explicit"
transport = "owf"
owf_url = "https://owf.example.com:443/api/v1/sync"
owf_mode   = "xhttp_h1"
"#;
    let out_explicit = TcpOnlyConfig::apply(aligned_explicit);
    assert!(
        !out_explicit.contains("owf_mode = \"xhttp_h2\""),
        "must not duplicate aligned owf_mode:\n{out_explicit}"
    );

    let link_with_comment_and_unicode = format!(
        "\u{00a0}link   = \"owf://{OWF_SECRET_A}@edge.example.com:443/sync\" # \"primary\""
    );
    let out_link = TcpOnlyConfig::apply(&link_with_comment_and_unicode);
    assert!(
        out_link.contains("sync?alpn=h2\" # \"primary\""),
        "must insert ?alpn=h2 inside link quotes without touching trailing comment:\n{out_link}"
    );

    let escaped = crate::config_generator::escape_toml("a\\b\"c\nd\re\tf\u{0008}\u{000c}\u{0001}");
    assert_eq!(escaped, "a\\\\b\\\"c\\nd\\re\\tf\\b\\f\\u0001");
}

#[test]
fn test_generate_strips_utf8_bom_before_apply_mode_configuration() {
    let profile = ServerProfile {
        id: "bom".into(),
        name: "BOM".into(),
        transport: "owf".into(),
        link: "".into(),
        padding_enabled: true,
        tcp_only: false,
        raw_toml_override: "\u{feff}[outline]\n[[outline.uplinks]]\nname = \"a\"\n".into(),
        config_url: "".into(),
        cached_toml: "".into(),
        updated_at: 0.0,
        update_interval_hours: None,
    };
    let rendered =
        ConfigGenerator::generate(&profile, false, 1080, false).expect("generate config");
    assert!(
        !rendered.contains('\u{feff}'),
        "ConfigGenerator must strip UTF-8 BOM before apply_mode_configuration:\n{rendered}"
    );
}
