//! Parsing / Display contract for [`UplinkTransport`]. The deprecated
//! `ws` / `websocket` aliases were removed together with the WebSocket
//! carrier; only `ss` / `shadowsocks` / `vless` / `owf` parse now.

use crate::config::UplinkTransport;

#[test]
fn from_str_maps_canonical_and_alias_to_ss() {
    // `ss` is canonical; `shadowsocks` is an equal alias.
    for s in ["ss", "shadowsocks"] {
        assert_eq!(
            s.parse::<UplinkTransport>().unwrap(),
            UplinkTransport::Ss,
            "{s} should parse to Ss"
        );
    }
    assert_eq!("vless".parse::<UplinkTransport>().unwrap(), UplinkTransport::Vless);
    assert_eq!("owf".parse::<UplinkTransport>().unwrap(), UplinkTransport::Owf);
    assert!("nope".parse::<UplinkTransport>().is_err());
}

#[test]
fn ws_aliases_are_rejected() {
    // The `ws` / `websocket` aliases were removed with the WebSocket carrier.
    for s in ["ws", "websocket"] {
        assert!(s.parse::<UplinkTransport>().is_err(), "{s} must no longer parse as a transport");
    }
}

#[test]
fn display_emits_canonical_names() {
    assert_eq!(UplinkTransport::Ss.to_string(), "ss");
    assert_eq!(UplinkTransport::Vless.to_string(), "vless");
    assert_eq!(UplinkTransport::Owf.to_string(), "owf");
}

#[test]
fn deserialises_canonical_and_alias_to_ss() {
    #[derive(serde::Deserialize)]
    struct Wrap {
        transport: UplinkTransport,
    }
    for s in ["ss", "shadowsocks"] {
        let w: Wrap = toml::from_str(&format!("transport = \"{s}\"")).unwrap();
        assert_eq!(w.transport, UplinkTransport::Ss, "{s} should deserialise to Ss");
    }
    let w: Wrap = toml::from_str("transport = \"vless\"").unwrap();
    assert_eq!(w.transport, UplinkTransport::Vless);
}

#[test]
fn deserialising_ws_alias_is_rejected() {
    #[derive(serde::Deserialize)]
    struct Wrap {
        #[allow(dead_code)]
        transport: UplinkTransport,
    }
    for s in ["ws", "websocket"] {
        let result: Result<Wrap, _> = toml::from_str(&format!("transport = \"{s}\""));
        assert!(result.is_err(), "{s} must no longer deserialise as a transport");
    }
}
