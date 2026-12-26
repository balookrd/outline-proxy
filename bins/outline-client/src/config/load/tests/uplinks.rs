//! Tests for the per-uplink fallback validation pipeline:
//! `UplinkSection (TOML) → ResolvedUplinkInput → UplinkConfig`.
//!
//! These pin the validation contract: required wire fields per fallback
//! transport, transport-disjoint field gating, parent-inheritance for
//! `cipher` / `password` / `fwmark` / `ipv6_first` / `fingerprint_profile`,
//! and the per-list "primary ≠ fallback transport, no duplicate fallback
//! transport" rules.

use shadowsocks_crypto::CipherKind;
use url::Url;

use outline_uplink::{TransportMode, UplinkConfig, UplinkTransport};

use super::super::super::schema::{FallbackSection, UplinkSection};
use super::super::uplinks::{ResolvedUplinkInput, parse_human_duration};

fn ws_uplink_section(name: &str, url: &str, fallbacks: Vec<FallbackSection>) -> UplinkSection {
    UplinkSection {
        name: Some(name.to_string()),
        transport: Some(UplinkTransport::Ss),
        tcp_ws_url: Some(Url::parse(url).unwrap()),
        tcp_xhttp_url: None,
        tcp_mode: Some(TransportMode::WsH1),
        udp_ws_url: Some(Url::parse(&(url.to_string() + "/udp")).unwrap()),
        udp_xhttp_url: None,
        udp_mode: Some(TransportMode::WsH1),
        vless_ws_url: None,
        vless_xhttp_url: None,
        vless_mode: None,
        ss_ws_url: None,
        ss_xhttp_url: None,
        ss_mode: None,
        owf_url: None,
        owf_mode: None,
        owf_secret: None,
        owf_cookie_name: None,
        link: None,
        method: Some(CipherKind::Chacha20IetfPoly1305),
        password: Some("secret".to_string()),
        weight: Some(1.0),
        fwmark: None,
        dscp: None,
        disable_udp_gso: None,
        ipv6_first: None,
        ipv4_only: None,
        vless_id: None,
        group: None,
        fingerprint_profile: None,
        fallbacks: if fallbacks.is_empty() { None } else { Some(fallbacks) },
        shuffle_wires: None,
        carrier_downgrade: None,
        padding: None,
        shuffle_timer: None,
        allow_exit: None,
    }
}

fn vless_uplink_section(
    name: &str,
    xhttp_url: &str,
    fallbacks: Vec<FallbackSection>,
) -> UplinkSection {
    UplinkSection {
        name: Some(name.to_string()),
        transport: Some(UplinkTransport::Vless),
        tcp_ws_url: None,
        tcp_xhttp_url: None,
        tcp_mode: None,
        udp_ws_url: None,
        udp_xhttp_url: None,
        udp_mode: None,
        vless_ws_url: None,
        vless_xhttp_url: Some(Url::parse(xhttp_url).unwrap()),
        vless_mode: Some(TransportMode::XhttpH1),
        ss_ws_url: None,
        ss_xhttp_url: None,
        ss_mode: None,
        owf_url: None,
        owf_mode: None,
        owf_secret: None,
        owf_cookie_name: None,
        link: None,
        method: Some(CipherKind::Chacha20IetfPoly1305),
        password: Some("secret".to_string()),
        weight: Some(1.0),
        fwmark: Some(99),
        dscp: None,
        disable_udp_gso: None,
        ipv6_first: Some(true),
        ipv4_only: None,
        vless_id: Some("00000000-0000-0000-0000-000000000000".to_string()),
        group: None,
        fingerprint_profile: None,
        fallbacks: if fallbacks.is_empty() { None } else { Some(fallbacks) },
        shuffle_wires: None,
        carrier_downgrade: None,
        padding: None,
        shuffle_timer: None,
        allow_exit: None,
    }
}

fn empty_fallback() -> FallbackSection {
    FallbackSection {
        transport: Some(UplinkTransport::Ss),
        tcp_ws_url: None,
        tcp_xhttp_url: None,
        tcp_mode: None,
        udp_ws_url: None,
        udp_xhttp_url: None,
        udp_mode: None,
        vless_ws_url: None,
        vless_xhttp_url: None,
        vless_mode: None,
        ss_ws_url: None,
        ss_xhttp_url: None,
        ss_mode: None,
        owf_url: None,
        owf_mode: None,
        owf_secret: None,
        owf_cookie_name: None,
        link: None,
        method: None,
        password: None,
        fwmark: None,
        dscp: None,
        disable_udp_gso: None,
        ipv6_first: None,
        ipv4_only: None,
        vless_id: None,
        fingerprint_profile: None,
    }
}

fn resolve(section: UplinkSection) -> Result<UplinkConfig, anyhow::Error> {
    ResolvedUplinkInput::from_section(0, &section, None).try_into()
}

/// Resolve a single section AND run the per-group shuffle pass on
/// it. Mirrors the full `load_uplinks` pipeline for a one-uplink
/// configuration so the shuffle tests still exercise the real wire
/// permutation after `shuffle_wire_chains_per_group` was lifted out
/// of `TryFrom<ResolvedUplinkInput>` into the group-aware loader.
fn resolve_and_shuffle(section: UplinkSection) -> Result<UplinkConfig, anyhow::Error> {
    let group = section.group.clone();
    let cfg: UplinkConfig = ResolvedUplinkInput::from_section(0, &section, None).try_into()?;
    let mut buf = [cfg];
    super::super::uplinks::shuffle_wire_chains_per_group(&mut buf, &[group]);
    let [cfg] = buf;
    Ok(cfg)
}

// ── Happy paths ─────────────────────────────────────────────────────────────

#[test]
fn vless_primary_with_two_ws_fallbacks_inherits_password_and_fwmark() {
    let ws_fb = FallbackSection {
        transport: Some(UplinkTransport::Ss),
        tcp_ws_url: Some(Url::parse("wss://ws.example.com/tcp").unwrap()),
        tcp_xhttp_url: None,
        udp_ws_url: Some(Url::parse("wss://ws.example.com/udp").unwrap()),
        udp_xhttp_url: None,
        tcp_mode: Some(TransportMode::WsH2),
        udp_mode: Some(TransportMode::WsH1),
        ..empty_fallback()
    };
    let ws_fb_2 = FallbackSection {
        transport: Some(UplinkTransport::Ss),
        tcp_ws_url: Some(Url::parse("wss://ws2.example.com/tcp").unwrap()),
        tcp_xhttp_url: None,
        ..empty_fallback()
    };
    let cfg = resolve(vless_uplink_section(
        "edge",
        "https://cdn.example.com/SECRET/xhttp",
        vec![ws_fb, ws_fb_2],
    ))
    .unwrap();

    assert_eq!(cfg.fallbacks.len(), 2);
    let ws = &cfg.fallbacks[0];
    assert_eq!(ws.transport, UplinkTransport::Ss);
    assert_eq!(ws.tcp_mode, TransportMode::WsH2);
    assert_eq!(ws.udp_mode, TransportMode::WsH1);
    assert_eq!(ws.password, "secret", "password inherited from parent");
    assert_eq!(ws.fwmark, Some(99), "fwmark inherited from parent");
    assert!(ws.ipv6_first, "ipv6_first inherited (parent set true)");
    assert!(ws.vless_id.is_none());

    let ws2 = &cfg.fallbacks[1];
    assert_eq!(ws2.transport, UplinkTransport::Ss);
    assert_eq!(ws2.password, "secret");
    assert_eq!(ws2.fwmark, Some(99));
}

#[test]
fn fallback_can_override_inherited_password_and_fwmark() {
    let fb = FallbackSection {
        transport: Some(UplinkTransport::Ss),
        tcp_ws_url: Some(Url::parse("wss://fb.example.com/tcp").unwrap()),
        tcp_xhttp_url: None,
        password: Some("override-secret".to_string()),
        fwmark: Some(7),
        dscp: None,
        disable_udp_gso: None,
        ipv6_first: Some(false),
        ipv4_only: None,
        ..empty_fallback()
    };
    let cfg =
        resolve(vless_uplink_section("edge", "https://cdn.example.com/SECRET/xhttp", vec![fb]))
            .unwrap();

    let fb = &cfg.fallbacks[0];
    assert_eq!(fb.password, "override-secret");
    assert_eq!(fb.fwmark, Some(7));
    assert!(!fb.ipv6_first);
}

#[test]
fn fallback_inherits_ipv4_only_from_parent() {
    let ws_fb = FallbackSection {
        transport: Some(UplinkTransport::Ss),
        tcp_ws_url: Some(Url::parse("wss://fb.example.com/tcp").unwrap()),
        tcp_xhttp_url: None,
        ..empty_fallback()
    };
    let mut uplink =
        vless_uplink_section("edge", "https://cdn.example.com/SECRET/xhttp", vec![ws_fb]);
    uplink.ipv4_only = Some(true);
    let cfg = resolve(uplink).unwrap();

    assert!(cfg.ipv4_only, "parent has ipv4_only = true");
    assert_eq!(cfg.fallbacks.len(), 1);
    assert!(cfg.fallbacks[0].ipv4_only, "fallback must inherit ipv4_only = true from parent");
}

#[test]
fn fallback_can_override_inherited_ipv4_only() {
    let ws_fb = FallbackSection {
        transport: Some(UplinkTransport::Ss),
        tcp_ws_url: Some(Url::parse("wss://fb.example.com/tcp").unwrap()),
        tcp_xhttp_url: None,
        ipv4_only: Some(false),
        ..empty_fallback()
    };
    let mut uplink =
        vless_uplink_section("edge", "https://cdn.example.com/SECRET/xhttp", vec![ws_fb]);
    uplink.ipv4_only = Some(true);
    let cfg = resolve(uplink).unwrap();

    assert!(cfg.ipv4_only, "parent has ipv4_only = true");
    assert_eq!(cfg.fallbacks.len(), 1);
    assert!(!cfg.fallbacks[0].ipv4_only, "fallback explicitly overrides ipv4_only to false");
}

// ── Error paths ─────────────────────────────────────────────────────────────

// ── Same-transport-as-parent fallbacks are now allowed ─────────────────────
//
// The validator no longer rejects fallbacks whose `transport` matches the
// parent's primary. The motivating use case is a VLESS primary on
// `xhttp_h*` that wants to fall back to a *different VLESS endpoint* on
// `ws_h*` — same `transport = "vless"`, different carrier family. The dial
// loop and per-wire mode tracking treat each fallback as its own wire
// regardless of `transport`, so the relaxation is safe; uniqueness of
// identity is now the operator's responsibility.

#[test]
fn allows_vless_xhttp_primary_with_vless_ws_fallback() {
    let ws_fb = FallbackSection {
        transport: Some(UplinkTransport::Vless),
        vless_ws_url: Some(Url::parse("wss://vless-ws.example.com/v").unwrap()),
        vless_mode: Some(TransportMode::WsH3),
        ss_ws_url: None,
        ss_xhttp_url: None,
        ss_mode: None,
        owf_url: None,
        owf_mode: None,
        owf_secret: None,
        owf_cookie_name: None,
        vless_id: Some("11111111-2222-3333-4444-555555555555".into()),
        ..empty_fallback()
    };
    let cfg = resolve(vless_uplink_section(
        "edge",
        "https://cdn.example.com/SECRET/xhttp",
        vec![ws_fb],
    ))
    .unwrap();
    assert_eq!(cfg.fallbacks.len(), 1);
    assert_eq!(cfg.fallbacks[0].transport, UplinkTransport::Vless);
    assert_eq!(cfg.fallbacks[0].vless_mode, TransportMode::WsH3);
    // Distinct dial URL from primary's xhttp endpoint.
    assert_eq!(
        cfg.fallbacks[0].vless_ws_url.as_ref().unwrap().as_str(),
        "wss://vless-ws.example.com/v",
    );
}

#[test]
fn allows_two_ws_fallbacks_at_distinct_endpoints() {
    let ws_fb_1 = FallbackSection {
        transport: Some(UplinkTransport::Ss),
        tcp_ws_url: Some(Url::parse("wss://a.example.com/tcp").unwrap()),
        tcp_xhttp_url: None,
        ..empty_fallback()
    };
    let ws_fb_2 = FallbackSection {
        transport: Some(UplinkTransport::Ss),
        tcp_ws_url: Some(Url::parse("wss://b.example.com/tcp").unwrap()),
        tcp_xhttp_url: None,
        ..empty_fallback()
    };
    let cfg = resolve(vless_uplink_section(
        "edge",
        "https://cdn.example.com/SECRET/xhttp",
        vec![ws_fb_1, ws_fb_2],
    ))
    .unwrap();
    assert_eq!(cfg.fallbacks.len(), 2);
    assert_eq!(cfg.fallbacks[0].tcp_ws_url.as_ref().unwrap().host_str(), Some("a.example.com"));
    assert_eq!(cfg.fallbacks[1].tcp_ws_url.as_ref().unwrap().host_str(), Some("b.example.com"));
}

#[test]
fn rejects_ws_fallback_missing_tcp_ws_url() {
    let bad = FallbackSection {
        transport: Some(UplinkTransport::Ss),
        // tcp_ws_url omitted — required
        ..empty_fallback()
    };
    let err =
        resolve(vless_uplink_section("edge", "https://cdn.example.com/SECRET/xhttp", vec![bad]))
            .unwrap_err()
            .to_string();
    assert!(err.contains("requires `tcp_ws_url`"), "got: {err}");
}

#[test]
fn rejects_vless_fallback_missing_vless_id() {
    let bad = FallbackSection {
        transport: Some(UplinkTransport::Vless),
        vless_xhttp_url: Some(Url::parse("https://other.example.com/x").unwrap()),
        vless_mode: Some(TransportMode::XhttpH1),
        ss_ws_url: None,
        ss_xhttp_url: None,
        ss_mode: None,
        owf_url: None,
        owf_mode: None,
        owf_secret: None,
        owf_cookie_name: None,
        // vless_id omitted — required and not inherited
        ..empty_fallback()
    };
    let err = resolve(ws_uplink_section("edge", "wss://primary.example.com/tcp", vec![bad]))
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("requires `vless_id`") && err.contains("not inherited"),
        "got: {err}"
    );
}

#[test]
fn no_fallbacks_yields_empty_list() {
    let cfg = resolve(ws_uplink_section("edge", "wss://primary.example.com/tcp", vec![])).unwrap();
    assert!(cfg.fallbacks.is_empty());
}

// ── shuffle_wires ──────────────────────────────────────────────────────────

#[test]
fn shuffle_wires_defaults_to_false_when_unset() {
    let cfg = resolve(ws_uplink_section("edge", "wss://primary.example.com/tcp", vec![])).unwrap();
    assert!(!cfg.shuffle_wires);
}

#[test]
fn shuffle_wires_off_preserves_operator_ordering() {
    // Three distinct WS fallback URLs let us assert ordering after resolve.
    let fb_a = FallbackSection {
        transport: Some(UplinkTransport::Ss),
        tcp_ws_url: Some(Url::parse("wss://fb-a.example.com/tcp").unwrap()),
        tcp_xhttp_url: None,
        ..empty_fallback()
    };
    let fb_b = FallbackSection {
        transport: Some(UplinkTransport::Ss),
        tcp_ws_url: Some(Url::parse("wss://fb-b.example.com/tcp").unwrap()),
        tcp_xhttp_url: None,
        ..empty_fallback()
    };
    let fb_c = FallbackSection {
        transport: Some(UplinkTransport::Ss),
        tcp_ws_url: Some(Url::parse("wss://fb-c.example.com/tcp").unwrap()),
        tcp_xhttp_url: None,
        ..empty_fallback()
    };
    let mut section =
        ws_uplink_section("edge", "wss://primary.example.com/tcp", vec![fb_a, fb_b, fb_c]);
    section.shuffle_wires = Some(false);
    let cfg = resolve(section).unwrap();
    assert!(!cfg.shuffle_wires);
    assert_eq!(cfg.tcp_ws_url.as_ref().unwrap().as_str(), "wss://primary.example.com/tcp");
    let fb_urls: Vec<_> = cfg
        .fallbacks
        .iter()
        .map(|f| f.tcp_ws_url.as_ref().unwrap().as_str().to_string())
        .collect();
    assert_eq!(
        fb_urls,
        vec![
            "wss://fb-a.example.com/tcp",
            "wss://fb-b.example.com/tcp",
            "wss://fb-c.example.com/tcp",
        ]
    );
}

#[test]
fn shuffle_wires_on_keeps_full_wire_set_intact() {
    // The shuffle must not drop, duplicate, or corrupt wires — we resolve
    // many times and assert the multi-set of dial URLs is always the same
    // four URLs (primary + 3 fallbacks). This guards the conversion path
    // (primary ↔ FallbackTransport) without being flaky on the specific
    // ordering, which is intentionally random.
    let fb_a = FallbackSection {
        transport: Some(UplinkTransport::Ss),
        tcp_ws_url: Some(Url::parse("wss://fb-a.example.com/tcp").unwrap()),
        tcp_xhttp_url: None,
        ..empty_fallback()
    };
    let fb_b = FallbackSection {
        transport: Some(UplinkTransport::Ss),
        tcp_ws_url: Some(Url::parse("wss://fb-b.example.com/tcp").unwrap()),
        tcp_xhttp_url: None,
        ..empty_fallback()
    };
    let fb_c = FallbackSection {
        transport: Some(UplinkTransport::Ss),
        tcp_ws_url: Some(Url::parse("wss://fb-c.example.com/tcp").unwrap()),
        tcp_xhttp_url: None,
        ..empty_fallback()
    };
    let expected: std::collections::BTreeSet<String> = [
        "wss://primary.example.com/tcp",
        "wss://fb-a.example.com/tcp",
        "wss://fb-b.example.com/tcp",
        "wss://fb-c.example.com/tcp",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();

    for _ in 0..32 {
        let mut section = ws_uplink_section(
            "edge",
            "wss://primary.example.com/tcp",
            vec![fb_a.clone(), fb_b.clone(), fb_c.clone()],
        );
        section.shuffle_wires = Some(true);
        let cfg = resolve_and_shuffle(section).unwrap();
        assert!(cfg.shuffle_wires);
        // All four wires must still be Ws (transport unchanged for this
        // single-family setup) so the shuffle did not corrupt fields.
        assert_eq!(cfg.transport, UplinkTransport::Ss);
        for fb in &cfg.fallbacks {
            assert_eq!(fb.transport, UplinkTransport::Ss);
        }
        let mut wires: std::collections::BTreeSet<String> = cfg
            .fallbacks
            .iter()
            .map(|f| f.tcp_ws_url.as_ref().unwrap().as_str().to_string())
            .collect();
        wires.insert(cfg.tcp_ws_url.as_ref().unwrap().as_str().to_string());
        assert_eq!(wires, expected, "shuffle must preserve the wire set exactly");
    }
}

#[test]
fn shuffle_wires_on_eventually_promotes_a_fallback_to_primary() {
    // Probabilistic guard against a "shuffle that always lands primary at 0"
    // bug: with 3 wires and 64 attempts, the probability of NEVER seeing
    // primary moved off slot 0 is (1/3)^64 ≈ 3.4e-31 — negligible.
    let fb_a = FallbackSection {
        transport: Some(UplinkTransport::Ss),
        tcp_ws_url: Some(Url::parse("wss://fb-a.example.com/tcp").unwrap()),
        tcp_xhttp_url: None,
        ..empty_fallback()
    };
    let fb_b = FallbackSection {
        transport: Some(UplinkTransport::Ss),
        tcp_ws_url: Some(Url::parse("wss://fb-b.example.com/tcp").unwrap()),
        tcp_xhttp_url: None,
        ..empty_fallback()
    };

    let mut saw_primary_displaced = false;
    for _ in 0..64 {
        let mut section = ws_uplink_section(
            "edge",
            "wss://primary.example.com/tcp",
            vec![fb_a.clone(), fb_b.clone()],
        );
        section.shuffle_wires = Some(true);
        let cfg = resolve_and_shuffle(section).unwrap();
        if cfg.tcp_ws_url.as_ref().unwrap().as_str() != "wss://primary.example.com/tcp" {
            saw_primary_displaced = true;
            break;
        }
    }
    assert!(
        saw_primary_displaced,
        "shuffle_wires=true never moved primary off slot 0 in 64 attempts"
    );
}

#[test]
fn shuffle_wires_on_with_no_fallbacks_is_a_no_op() {
    let mut section = ws_uplink_section("edge", "wss://primary.example.com/tcp", vec![]);
    section.shuffle_wires = Some(true);
    let cfg = resolve_and_shuffle(section).unwrap();
    assert!(cfg.shuffle_wires);
    assert!(cfg.fallbacks.is_empty());
    assert_eq!(cfg.tcp_ws_url.as_ref().unwrap().as_str(), "wss://primary.example.com/tcp");
}

#[test]
fn shuffle_keeps_combined_ss_fallback_dialable_when_promoted_to_primary() {
    // Repro of the dashboard "uplink edge-a missing tcp dial URL" report.
    // Topology: a VLESS-XHTTP primary with a combined-path SS fallback
    // (`ss_xhttp_url` + `ss_mode`, no split `tcp_*`/`udp_*`). When
    // `shuffle_wires` promoted the SS wire into the primary slot the
    // primary<->fallback shape round-trip dropped the `ss_*` fields, so
    // `is_combined_ss()` turned false and `tcp_dial_url()` returned None —
    // but only on the restarts whose shuffle landed this wire at index 0,
    // which is why the chip came and went across restarts.
    let combined = FallbackSection {
        transport: Some(UplinkTransport::Ss),
        ss_xhttp_url: Some(Url::parse("https://edge-a.example.com/ssx").unwrap()),
        ss_mode: Some(TransportMode::XhttpH3),
        owf_url: None,
        owf_mode: None,
        owf_secret: None,
        owf_cookie_name: None,
        method: Some(CipherKind::Chacha20IetfPoly1305),
        password: Some("secret".to_string()),
        ..empty_fallback()
    };
    let combined_url = Url::parse("https://edge-a.example.com/ssx").unwrap();

    let mut saw_ss_primary = false;
    for _ in 0..256 {
        let mut section = vless_uplink_section(
            "edge-a",
            "https://edge-a.example.com/xhttp",
            vec![combined.clone()],
        );
        section.shuffle_wires = Some(true);
        let cfg = resolve_and_shuffle(section).unwrap();

        // Whichever wire landed at the primary slot: if it is the combined
        // SS one, it must still dial both legs through the shared URL.
        if cfg.transport == UplinkTransport::Ss {
            saw_ss_primary = true;
            assert!(cfg.is_combined_ss(), "promoted SS wire lost its combined marker");
            assert_eq!(cfg.tcp_dial_url(), Some(&combined_url), "promoted SS lost tcp dial URL");
            assert_eq!(cfg.udp_dial_url(), Some(&combined_url), "promoted SS lost udp dial URL");
        }
    }
    assert!(
        saw_ss_primary,
        "shuffle never promoted the combined SS wire to primary in 256 tries"
    );
}

#[test]
fn shuffle_keeps_combined_ss_primary_dialable_when_demoted_to_fallback() {
    // Symmetric guard: a combined-path SS *primary* must keep its `ss_*`
    // URL when `shuffle_wires` demotes it into the fallback list. The
    // primary->fallback shape extraction used to null the combined fields.
    let vless_fb = FallbackSection {
        transport: Some(UplinkTransport::Vless),
        vless_ws_url: Some(Url::parse("wss://edge-a.example.com/vless").unwrap()),
        vless_mode: Some(TransportMode::WsH3),
        vless_id: Some("d9ac06ee-c80b-4938-894b-328fff73222e".to_string()),
        ..empty_fallback()
    };
    let combined_url = Url::parse("https://edge-a.example.com/ssx").unwrap();

    let mut saw_ss_demoted = false;
    for _ in 0..256 {
        let mut section = ss_xhttp_uplink_section(
            "edge-a",
            "https://edge-a.example.com/ssx",
            TransportMode::XhttpH3,
        );
        // Convert the split SS-XHTTP section into a combined one.
        section.tcp_xhttp_url = None;
        section.tcp_mode = None;
        section.ss_xhttp_url = Some(combined_url.clone());
        section.ss_mode = Some(TransportMode::XhttpH3);
        section.fallbacks = Some(vec![vless_fb.clone()]);
        section.shuffle_wires = Some(true);
        let cfg = resolve_and_shuffle(section).unwrap();

        if cfg.transport == UplinkTransport::Ss {
            // Combined SS stayed primary — still dials.
            assert!(cfg.is_combined_ss(), "combined SS primary lost its marker");
            assert_eq!(cfg.tcp_dial_url(), Some(&combined_url));
        } else {
            // Combined SS was demoted into the fallback list — must survive.
            saw_ss_demoted = true;
            let fb = cfg
                .fallbacks
                .iter()
                .find(|f| f.transport == UplinkTransport::Ss)
                .expect("combined SS wire vanished from the chain after demotion");
            assert!(fb.is_combined_ss(), "demoted SS wire lost its combined marker");
            assert_eq!(fb.tcp_dial_url(), Some(&combined_url), "demoted combined SS lost dial URL");
        }
    }
    assert!(saw_ss_demoted, "shuffle never demoted the combined SS primary in 256 tries");
}

#[test]
fn shuffle_wires_per_group_avoids_collisions_in_the_same_group() {
    // Three identical 3-wire uplinks in the same `main` group. Naive
    // independent shuffles would land on the same permutation ~17% of
    // the time per pair, so two of the three uplinks coincidentally
    // matching is ≈ 44% likely. The collision-free per-group pass
    // must do strictly better than that: with 6 distinct permutations
    // for 3 uplinks the loader can ALWAYS pick three distinct ones,
    // so the assertion is hard. We run it for many seeds to make
    // sure the dedup actually kicks in instead of relying on luck.
    let fb_a = FallbackSection {
        transport: Some(UplinkTransport::Ss),
        tcp_ws_url: Some(Url::parse("wss://fb-a.example.com/tcp").unwrap()),
        tcp_xhttp_url: None,
        ..empty_fallback()
    };
    let fb_b = FallbackSection {
        transport: Some(UplinkTransport::Ss),
        tcp_ws_url: Some(Url::parse("wss://fb-b.example.com/tcp").unwrap()),
        tcp_xhttp_url: None,
        ..empty_fallback()
    };
    let make_section = |name: &str| {
        let mut s = ws_uplink_section(
            name,
            "wss://primary.example.com/tcp",
            vec![fb_a.clone(), fb_b.clone()],
        );
        s.group = Some("main".to_string());
        s.shuffle_wires = Some(true);
        s
    };

    for _ in 0..64 {
        let sections = [make_section("alpha"), make_section("beta"), make_section("gamma")];
        let group_labels: Vec<Option<String>> = sections.iter().map(|s| s.group.clone()).collect();
        let mut resolved: Vec<UplinkConfig> = sections
            .iter()
            .enumerate()
            .map(|(i, s)| ResolvedUplinkInput::from_section(i, s, None).try_into().unwrap())
            .collect();
        super::super::uplinks::shuffle_wire_chains_per_group(&mut resolved, &group_labels);

        let orderings: Vec<Vec<String>> = resolved
            .iter()
            .map(|u| {
                let mut v = vec![u.tcp_ws_url.as_ref().unwrap().as_str().to_string()];
                v.extend(
                    u.fallbacks
                        .iter()
                        .map(|fb| fb.tcp_ws_url.as_ref().unwrap().as_str().to_string()),
                );
                v
            })
            .collect();
        let unique: std::collections::HashSet<_> = orderings.iter().collect();
        assert_eq!(
            unique.len(),
            orderings.len(),
            "three 3-wire uplinks in the same group must end up with three distinct wire orderings (got {:?})",
            orderings,
        );
    }
}

#[test]
fn shuffle_wires_per_group_isolates_groups() {
    // Two uplinks in DIFFERENT groups must be allowed to coincidentally
    // share a permutation — the collision-free guarantee is per-group
    // and groups don't share state.
    let fb_a = FallbackSection {
        transport: Some(UplinkTransport::Ss),
        tcp_ws_url: Some(Url::parse("wss://fb-a.example.com/tcp").unwrap()),
        tcp_xhttp_url: None,
        ..empty_fallback()
    };
    let fb_b = FallbackSection {
        transport: Some(UplinkTransport::Ss),
        tcp_ws_url: Some(Url::parse("wss://fb-b.example.com/tcp").unwrap()),
        tcp_xhttp_url: None,
        ..empty_fallback()
    };
    let make_section = |name: &str, group: &str| {
        let mut s = ws_uplink_section(
            name,
            "wss://primary.example.com/tcp",
            vec![fb_a.clone(), fb_b.clone()],
        );
        s.group = Some(group.to_string());
        s.shuffle_wires = Some(true);
        s
    };
    // We can't directly observe "the loader does not consult the other
    // group's seen set" — assert it indirectly by checking that the
    // dedup state never bleeds into the second group's seen entry.
    // Concretely: run with one uplink per group and confirm both ran
    // through the shuffle without panicking (the seen-set lookup must
    // use the group key, not a single global one).
    let sections = [make_section("alpha", "group-a"), make_section("beta", "group-b")];
    let group_labels: Vec<Option<String>> = sections.iter().map(|s| s.group.clone()).collect();
    let mut resolved: Vec<UplinkConfig> = sections
        .iter()
        .enumerate()
        .map(|(i, s)| ResolvedUplinkInput::from_section(i, s, None).try_into().unwrap())
        .collect();
    super::super::uplinks::shuffle_wire_chains_per_group(&mut resolved, &group_labels);
    // No panic, both uplinks still have all three wires.
    for cfg in &resolved {
        assert_eq!(1 + cfg.fallbacks.len(), 3);
    }
}

// ── SS-over-XHTTP ─────────────────────────────────────────────────────────────

/// Build an SS uplink that dials over XHTTP: `tcp_mode = xhttp_*` with a
/// matching `tcp_xhttp_url` and no `tcp_ws_url`.
fn ss_xhttp_uplink_section(name: &str, xhttp_url: &str, mode: TransportMode) -> UplinkSection {
    UplinkSection {
        name: Some(name.to_string()),
        transport: Some(UplinkTransport::Ss),
        tcp_ws_url: None,
        tcp_xhttp_url: Some(Url::parse(xhttp_url).unwrap()),
        tcp_mode: Some(mode),
        udp_ws_url: None,
        udp_xhttp_url: None,
        udp_mode: None,
        vless_ws_url: None,
        vless_xhttp_url: None,
        vless_mode: None,
        ss_ws_url: None,
        ss_xhttp_url: None,
        ss_mode: None,
        owf_url: None,
        owf_mode: None,
        owf_secret: None,
        owf_cookie_name: None,
        link: None,
        method: Some(CipherKind::Chacha20IetfPoly1305),
        password: Some("secret".to_string()),
        weight: Some(1.0),
        fwmark: None,
        dscp: None,
        disable_udp_gso: None,
        ipv6_first: None,
        ipv4_only: None,
        vless_id: None,
        group: None,
        fingerprint_profile: None,
        fallbacks: None,
        shuffle_wires: None,
        carrier_downgrade: None,
        padding: None,
        shuffle_timer: None,
        allow_exit: None,
    }
}

#[test]
fn ss_xhttp_primary_parses_and_dials_xhttp_url() {
    let cfg = resolve(ss_xhttp_uplink_section(
        "ss-xhttp",
        "https://cdn.example.com/ss",
        TransportMode::XhttpH2,
    ))
    .expect("ss-over-xhttp uplink should parse");
    assert_eq!(cfg.transport, UplinkTransport::Ss);
    assert_eq!(cfg.tcp_dial_mode(), TransportMode::XhttpH2);
    // The XHTTP mode must select `tcp_xhttp_url`, not `tcp_ws_url`.
    assert_eq!(cfg.tcp_dial_url().map(|u| u.as_str()), Some("https://cdn.example.com/ss"));
    assert!(cfg.tcp_ws_url.is_none());
}

#[test]
fn ss_xhttp_mode_requires_tcp_xhttp_url() {
    let mut section =
        ss_xhttp_uplink_section("ss-xhttp", "https://cdn.example.com/ss", TransportMode::XhttpH2);
    section.tcp_xhttp_url = None;
    let err = resolve(section).expect_err("xhttp mode without tcp_xhttp_url must fail");
    assert!(err.to_string().contains("tcp_xhttp_url"), "unexpected error: {err}");
}

#[test]
fn ss_xhttp_mode_rejects_tcp_ws_url() {
    let mut section =
        ss_xhttp_uplink_section("ss-xhttp", "https://cdn.example.com/ss", TransportMode::XhttpH2);
    section.tcp_ws_url = Some(Url::parse("wss://cdn.example.com/ws").unwrap());
    let err = resolve(section).expect_err("xhttp mode with tcp_ws_url must fail");
    assert!(err.to_string().contains("tcp_ws_url"), "unexpected error: {err}");
}

#[test]
fn ss_ws_mode_rejects_tcp_xhttp_url() {
    // A WS-family `tcp_mode` must not carry an XHTTP URL.
    let mut section = ws_uplink_section("ss-ws", "wss://cdn.example.com/ws", Vec::new());
    section.tcp_xhttp_url = Some(Url::parse("https://cdn.example.com/ss").unwrap());
    let err = resolve(section).expect_err("ws mode with tcp_xhttp_url must fail");
    assert!(err.to_string().contains("tcp_xhttp_url"), "unexpected error: {err}");
}

#[test]
fn ss_xhttp_fallback_after_ss_ws_primary_parses() {
    let xhttp_fb = FallbackSection {
        transport: Some(UplinkTransport::Ss),
        tcp_xhttp_url: Some(Url::parse("https://cdn.example.com/ss").unwrap()),
        tcp_mode: Some(TransportMode::XhttpH2),
        ..empty_fallback()
    };
    let cfg = resolve(ws_uplink_section("ss", "wss://main.example.com/tcp", vec![xhttp_fb]))
        .expect("ss-ws primary with ss-xhttp fallback should parse");
    assert_eq!(cfg.fallbacks.len(), 1);
    let fb = &cfg.fallbacks[0];
    assert_eq!(fb.tcp_dial_mode(), TransportMode::XhttpH2);
    assert_eq!(fb.tcp_dial_url().map(|u| u.as_str()), Some("https://cdn.example.com/ss"));
}

#[test]
fn ss_udp_xhttp_parses_and_dials_udp_xhttp_url() {
    let mut section =
        ss_xhttp_uplink_section("ss-xhttp", "https://cdn.example.com/ss", TransportMode::XhttpH2);
    section.udp_xhttp_url = Some(Url::parse("https://cdn.example.com/ss-udp").unwrap());
    section.udp_mode = Some(TransportMode::XhttpH2);
    let cfg = resolve(section).expect("ss-over-xhttp uplink with UDP should parse");
    assert_eq!(cfg.udp_dial_mode(), TransportMode::XhttpH2);
    assert_eq!(cfg.udp_dial_url().map(|u| u.as_str()), Some("https://cdn.example.com/ss-udp"));
    assert!(cfg.supports_udp(), "udp_xhttp_url should enable UDP");
}

#[test]
fn ss_udp_xhttp_mode_rejects_udp_ws_url() {
    let mut section =
        ss_xhttp_uplink_section("ss-xhttp", "https://cdn.example.com/ss", TransportMode::XhttpH2);
    section.udp_mode = Some(TransportMode::XhttpH2);
    section.udp_ws_url = Some(Url::parse("wss://cdn.example.com/udp").unwrap());
    let err = resolve(section).expect_err("udp xhttp mode with udp_ws_url must fail");
    assert!(err.to_string().contains("udp_ws_url"), "unexpected error: {err}");
}

#[test]
fn combined_ss_xhttp_url_dials_one_url_for_both_legs() {
    // Combined XHTTP: no split tcp_*/udp_*, just ss_xhttp_url + ss_mode.
    let mut section =
        ss_xhttp_uplink_section("combined", "https://cdn.example.com/ss", TransportMode::XhttpH2);
    section.tcp_xhttp_url = None;
    section.tcp_mode = None;
    section.ss_xhttp_url = Some(Url::parse("https://cdn.example.com/ssc").unwrap());
    section.ss_mode = Some(TransportMode::XhttpH2);
    let cfg = resolve(section).expect("combined ss_xhttp_url should resolve");
    assert!(cfg.is_combined_ss(), "ss_xhttp_url should mark the uplink combined");
    let expected = Url::parse("https://cdn.example.com/ssc").unwrap();
    assert_eq!(cfg.tcp_dial_url(), Some(&expected), "tcp leg dials the combined URL");
    assert_eq!(cfg.udp_dial_url(), Some(&expected), "udp leg dials the same combined URL");
    assert_eq!(cfg.tcp_dial_mode(), TransportMode::XhttpH2);
    assert_eq!(cfg.udp_dial_mode(), TransportMode::XhttpH2);
}

#[test]
fn combined_ss_ws_url_uses_ws_carrier() {
    let mut section = ss_xhttp_uplink_section(
        "combined-ws",
        "https://cdn.example.com/ss",
        TransportMode::XhttpH2,
    );
    section.tcp_xhttp_url = None;
    section.tcp_mode = None;
    section.ss_ws_url = Some(Url::parse("wss://cdn.example.com/ws").unwrap());
    section.ss_mode = Some(TransportMode::WsH2);
    let cfg = resolve(section).expect("combined ss_ws_url should resolve");
    assert!(cfg.is_combined_ss());
    let expected = Url::parse("wss://cdn.example.com/ws").unwrap();
    assert_eq!(cfg.tcp_dial_url(), Some(&expected));
    assert_eq!(cfg.udp_dial_url(), Some(&expected));
}

#[test]
fn combined_ss_xhttp_url_requires_xhttp_ss_mode() {
    let mut section =
        ss_xhttp_uplink_section("bad", "https://cdn.example.com/ss", TransportMode::XhttpH2);
    section.tcp_xhttp_url = None;
    section.tcp_mode = None;
    section.ss_xhttp_url = Some(Url::parse("https://cdn.example.com/ssc").unwrap());
    section.ss_mode = Some(TransportMode::WsH2); // WS mode for an XHTTP URL
    let err = resolve(section).expect_err("carrier mismatch must fail");
    assert!(err.to_string().contains("requires an XHTTP"), "unexpected error: {err}");
}

#[test]
fn combined_ss_url_rejects_split_url_fields() {
    // ss_xhttp_url + a leftover tcp_xhttp_url → mutual-exclusion error.
    let mut section =
        ss_xhttp_uplink_section("bad", "https://cdn.example.com/ss", TransportMode::XhttpH2);
    section.ss_xhttp_url = Some(Url::parse("https://cdn.example.com/combined").unwrap());
    section.ss_mode = Some(TransportMode::XhttpH2);
    let err = resolve(section).expect_err("split + combined must fail");
    assert!(
        err.to_string().contains("mutually exclusive with the split"),
        "unexpected error: {err}"
    );
}

#[test]
fn combined_ss_fallback_does_not_require_tcp_ws_url() {
    // Repro of the production bug: a combined SS fallback (`ss_ws_url` +
    // `ss_mode`) was validated as a split wire and wrongly demanded
    // `tcp_ws_url`. It must resolve to a combined wire instead.
    let fb = FallbackSection {
        transport: Some(UplinkTransport::Ss),
        ss_ws_url: Some(Url::parse("wss://fb.example.com/ws").unwrap()),
        ss_mode: Some(TransportMode::WsH3),
        owf_url: None,
        owf_mode: None,
        owf_secret: None,
        owf_cookie_name: None,
        ..empty_fallback()
    };
    let mut section =
        ss_xhttp_uplink_section("p", "https://cdn.example.com/ss", TransportMode::XhttpH2);
    section.fallbacks = Some(vec![fb]);
    let cfg = resolve(section).expect("combined ss fallback should resolve");
    let wire = &cfg.fallbacks[0];
    assert!(wire.is_combined_ss(), "fallback should be combined");
    let expected = Url::parse("wss://fb.example.com/ws").unwrap();
    assert_eq!(wire.tcp_dial_url(), Some(&expected));
    assert_eq!(wire.udp_dial_url(), Some(&expected));
    assert_eq!(wire.tcp_dial_mode(), TransportMode::WsH3);
}

#[test]
fn combined_ss_xhttp_fallback_resolves() {
    // Same on the XHTTP carrier: `ss_xhttp_url` + an XHTTP `ss_mode`.
    let fb = FallbackSection {
        transport: Some(UplinkTransport::Ss),
        ss_xhttp_url: Some(Url::parse("https://fb.example.com/xh").unwrap()),
        ss_mode: Some(TransportMode::XhttpH3),
        owf_url: None,
        owf_mode: None,
        owf_secret: None,
        owf_cookie_name: None,
        ..empty_fallback()
    };
    let mut section = ws_uplink_section("p", "wss://cdn.example.com/ws", Vec::new());
    section.fallbacks = Some(vec![fb]);
    let cfg = resolve(section).expect("combined ss-xhttp fallback should resolve");
    let wire = &cfg.fallbacks[0];
    assert!(wire.is_combined_ss());
    let expected = Url::parse("https://fb.example.com/xh").unwrap();
    assert_eq!(wire.tcp_dial_url(), Some(&expected));
    assert_eq!(wire.tcp_dial_mode(), TransportMode::XhttpH3);
}

// ── SS share-link (`link = "ss://…"`) ─────────────────────────────────────────

// base64url of "chacha20-ietf-poly1305:secret" (SIP002 userinfo).
const SS_USERINFO: &str = "Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpzZWNyZXQ";

/// An uplink section carrying nothing but a share-link `link` field, mirroring
/// the minimal `[[outline.uplinks]] link = "…"` shape.
fn link_only_section(name: &str, link: &str) -> UplinkSection {
    let mut section = ws_uplink_section(name, "wss://placeholder.example.com/ws", Vec::new());
    section.transport = None;
    section.tcp_ws_url = None;
    section.tcp_mode = None;
    section.udp_ws_url = None;
    section.udp_mode = None;
    section.method = None;
    section.password = None;
    section.link = Some(link.to_string());
    section
}

#[test]
fn ss_share_link_expands_into_combined_ws_uplink() {
    let cfg = resolve(link_only_section(
        "ss-share",
        &format!(
            "ss://{SS_USERINFO}@ss.example.com:443?type=ws&security=tls&path=%2Fsecret%2Fss&alpn=h2#edge"
        ),
    ))
    .expect("ss share link should resolve");

    assert_eq!(cfg.transport, UplinkTransport::Ss);
    assert!(cfg.is_combined_ss());
    assert_eq!(cfg.cipher, CipherKind::Chacha20IetfPoly1305);
    assert_eq!(cfg.password, "secret");
    assert_eq!(cfg.ss_mode, Some(TransportMode::WsH2));
    let expected = Url::parse("wss://ss.example.com:443/secret/ss").unwrap();
    assert_eq!(cfg.tcp_dial_url(), Some(&expected));
    assert_eq!(cfg.udp_dial_url(), Some(&expected));
    assert_eq!(cfg.tcp_dial_mode(), TransportMode::WsH2);
}

#[test]
fn ss_share_link_xhttp_targets_ss_xhttp_url() {
    let cfg = resolve(link_only_section(
        "ss-share-xhttp",
        &format!("ss://{SS_USERINFO}@ss.example.com:443?type=xhttp&security=tls&path=%2Fxhttp"),
    ))
    .expect("ss xhttp share link should resolve");

    assert_eq!(cfg.transport, UplinkTransport::Ss);
    assert!(cfg.is_combined_ss());
    assert_eq!(cfg.ss_mode, Some(TransportMode::XhttpH2));
    let expected = Url::parse("https://ss.example.com:443/xhttp").unwrap();
    assert_eq!(cfg.tcp_dial_url(), Some(&expected));
}

#[test]
fn ss_share_link_rejects_explicit_credentials() {
    let mut section = link_only_section(
        "ss-share",
        &format!("ss://{SS_USERINFO}@ss.example.com:443?type=ws&security=tls"),
    );
    section.password = Some("override".to_string());
    let err = resolve(section).expect_err("explicit password must conflict with ss:// link");
    assert!(format!("{err:#}").contains("password"));
}

#[test]
fn ss_share_link_rejects_transport_vless() {
    let mut section = link_only_section(
        "ss-share",
        &format!("ss://{SS_USERINFO}@ss.example.com:443?type=ws&security=tls"),
    );
    section.transport = Some(UplinkTransport::Vless);
    let err = resolve(section).expect_err("ss:// link with transport=vless must error");
    assert!(format!("{err:#}").contains("transport=ss"));
}

// ── parse_human_duration key parameterization ──────────────────────────────
//
// The bulk of `parse_human_duration`'s behaviour is covered by the
// pre-existing `duration_tests` inline module in `uplinks/mod.rs` (kept
// there, out of scope for this test's relocation). This test only pins the
// `key` parameter itself: error messages must name the caller-supplied key,
// not a stale hardcoded one.
#[test]
fn parse_human_duration_error_message_uses_the_given_key() {
    let err = parse_human_duration("reselect_interval", "0")
        .unwrap_err()
        .to_string();
    assert!(err.contains("reselect_interval"), "{err}");
    assert!(!err.contains("shuffle_timer"), "{err}");
}

// ── Fallback transport is validated, not deserialised ───────────────────────

#[test]
fn fallback_without_transport_is_rejected() {
    let fb = FallbackSection {
        transport: None,
        tcp_ws_url: Some(Url::parse("wss://fb.example.com/tcp").unwrap()),
        tcp_mode: Some(TransportMode::WsH1),
        ..empty_fallback()
    };
    let err = resolve(ws_uplink_section("ss", "wss://main.example.com/tcp", vec![fb]))
        .expect_err("fallback without transport must fail");
    assert!(format!("{err:#}").contains("transport"), "unexpected error: {err}");
}

// ── Share links inside fallbacks ────────────────────────────────────────────

const VLESS_UUID: &str = "11111111-2222-3333-4444-555555555555";

/// A fallback carrying nothing but `link`, mirroring the minimal
/// `[[outline.uplinks.fallbacks]] link = "…"` shape.
fn link_only_fallback(link: &str) -> FallbackSection {
    FallbackSection {
        transport: None,
        link: Some(link.to_string()),
        ..empty_fallback()
    }
}

#[test]
fn ss_share_link_fallback_expands_into_combined_ss_wire() {
    // The parent is VLESS and carries no usable SS secret for this wire — the
    // link's own credentials must be what lands on it. `#edge` in the link is
    // ignored: identity belongs to the parent uplink.
    let fb = link_only_fallback(&format!(
        "ss://{SS_USERINFO}@ss.example.com:443?type=ws&security=tls&path=%2Fsecret%2Fss&alpn=h3#edge"
    ));
    let cfg = resolve(vless_uplink_section("parent", "https://cdn.example.com/xhttp", vec![fb]))
        .expect("ss share link in a fallback should resolve");

    assert_eq!(cfg.name, "parent", "a fallback link's #NAME must not rename the uplink");
    assert_eq!(cfg.fallbacks.len(), 1);
    let wire = &cfg.fallbacks[0];
    assert_eq!(wire.transport, UplinkTransport::Ss);
    assert_eq!(wire.ss_mode, Some(TransportMode::WsH3));
    assert_eq!(wire.cipher, CipherKind::Chacha20IetfPoly1305);
    assert_eq!(wire.password, "secret");
    let expected = Url::parse("wss://ss.example.com:443/secret/ss").unwrap();
    assert_eq!(wire.ss_ws_url.as_ref(), Some(&expected));
}

#[test]
fn ss_xhttp_share_link_fallback_targets_ss_xhttp_url() {
    let fb = link_only_fallback(&format!(
        "ss://{SS_USERINFO}@ss.example.com:443?type=xhttp&security=tls&path=%2Fxhttp&alpn=h3&mode=stream-one"
    ));
    let cfg = resolve(vless_uplink_section("edge", "https://cdn.example.com/xhttp", vec![fb]))
        .expect("ss xhttp share link in a fallback should resolve");

    let wire = &cfg.fallbacks[0];
    assert_eq!(wire.ss_mode, Some(TransportMode::XhttpH3));
    let expected = Url::parse("https://ss.example.com:443/xhttp?mode=stream-one").unwrap();
    assert_eq!(wire.ss_xhttp_url.as_ref(), Some(&expected));
    assert!(wire.ss_ws_url.is_none());
}

#[test]
fn vless_share_link_fallback_expands_into_vless_wire() {
    let fb = link_only_fallback(&format!(
        "vless://{VLESS_UUID}@vless.example.com:443?type=ws&security=tls&path=%2Fsecret%2Fvless&alpn=h3"
    ));
    let cfg = resolve(vless_uplink_section("edge", "https://cdn.example.com/xhttp", vec![fb]))
        .expect("vless share link in a fallback should resolve");

    let wire = &cfg.fallbacks[0];
    assert_eq!(wire.transport, UplinkTransport::Vless);
    assert_eq!(wire.vless_mode, TransportMode::WsH3);
    assert!(wire.vless_id.is_some(), "vless_id must come from the link");
    let expected = Url::parse("wss://vless.example.com:443/secret/vless").unwrap();
    assert_eq!(wire.vless_ws_url.as_ref(), Some(&expected));
}

#[test]
fn share_link_fallback_rejects_explicit_wire_field() {
    let mut fb =
        link_only_fallback(&format!("ss://{SS_USERINFO}@ss.example.com:443?type=ws&security=tls"));
    fb.ss_ws_url = Some(Url::parse("wss://other.example.com/ss").unwrap());
    let err = resolve(vless_uplink_section("edge", "https://cdn.example.com/xhttp", vec![fb]))
        .expect_err("explicit ss_ws_url must conflict with the link");
    let msg = format!("{err:#}");
    assert!(msg.contains("mutually exclusive"), "unexpected error: {msg}");
    assert!(msg.contains("fallbacks[0]"), "error must name the fallback: {msg}");
}

#[test]
fn share_link_fallback_rejects_mismatched_transport() {
    let mut fb =
        link_only_fallback(&format!("ss://{SS_USERINFO}@ss.example.com:443?type=ws&security=tls"));
    fb.transport = Some(UplinkTransport::Vless);
    let err = resolve(vless_uplink_section("edge", "https://cdn.example.com/xhttp", vec![fb]))
        .expect_err("ss:// link with transport=vless must error");
    assert!(format!("{err:#}").contains("transport=ss"), "unexpected error: {err}");
}

#[test]
fn share_link_fallback_keeps_inherited_non_wire_fields() {
    // `vless_uplink_section` sets fwmark = 99 / ipv6_first = true on the parent.
    let fb =
        link_only_fallback(&format!("ss://{SS_USERINFO}@ss.example.com:443?type=ws&security=tls"));
    let cfg = resolve(vless_uplink_section("edge", "https://cdn.example.com/xhttp", vec![fb]))
        .expect("link fallback should inherit non-wire fields");

    let wire = &cfg.fallbacks[0];
    assert_eq!(wire.fwmark, Some(99), "fwmark must still be inherited");
    assert!(wire.ipv6_first, "ipv6_first must still be inherited");
}

#[test]
fn uplink_section_inherits_ipv4_only_from_outline() {
    use super::super::super::schema::OutlineSection;

    let outline = OutlineSection {
        transport: None,
        tcp_ws_url: None,
        tcp_xhttp_url: None,
        tcp_mode: None,
        udp_ws_url: None,
        udp_xhttp_url: None,
        udp_mode: None,
        vless_ws_url: None,
        vless_xhttp_url: None,
        vless_mode: None,
        ss_ws_url: None,
        ss_xhttp_url: None,
        ss_mode: None,
        owf_url: None,
        owf_mode: None,
        owf_secret: None,
        owf_cookie_name: None,
        device_id: None,
        link: None,
        method: None,
        password: None,
        fwmark: Some(42),
        dscp: Some(10),
        ipv6_first: Some(true),
        ipv4_only: Some(true),
        uplinks: None,
        probe: None,
        load_balancing: None,
    };

    let section = ws_uplink_section("primary", "wss://example.com/ss", Vec::new());
    let cfg: UplinkConfig = ResolvedUplinkInput::from_section(0, &section, Some(&outline))
        .try_into()
        .unwrap();

    assert_eq!(cfg.fwmark, Some(42));
    assert!(cfg.ipv6_first);
    assert!(cfg.ipv4_only);

    // Explicit override in uplink takes precedence over [outline]
    let mut overridden = section;
    overridden.ipv4_only = Some(false);
    overridden.ipv6_first = Some(false);
    overridden.fwmark = Some(77);
    let cfg2: UplinkConfig = ResolvedUplinkInput::from_section(0, &overridden, Some(&outline))
        .try_into()
        .unwrap();

    assert_eq!(cfg2.fwmark, Some(77));
    assert_eq!(cfg2.dscp, Some(10));
    assert!(!cfg2.ipv6_first);
    assert!(!cfg2.ipv4_only);
}

#[test]
fn uplink_and_fallback_dscp_inheritance_boundaries_and_validation() {
    use super::super::super::schema::OutlineSection;

    let outline = OutlineSection {
        transport: None,
        tcp_ws_url: None,
        tcp_xhttp_url: None,
        tcp_mode: None,
        udp_ws_url: None,
        udp_xhttp_url: None,
        udp_mode: None,
        vless_ws_url: None,
        vless_xhttp_url: None,
        vless_mode: None,
        ss_ws_url: None,
        ss_xhttp_url: None,
        ss_mode: None,
        owf_url: None,
        owf_mode: None,
        owf_secret: None,
        owf_cookie_name: None,
        device_id: None,
        link: None,
        method: None,
        password: None,
        fwmark: None,
        dscp: Some(10),
        ipv6_first: None,
        ipv4_only: None,
        uplinks: None,
        probe: None,
        load_balancing: None,
    };

    let mut fb_inherited = empty_fallback();
    fb_inherited.transport = Some(UplinkTransport::Ss);
    fb_inherited.tcp_ws_url = Some(Url::parse("wss://fb1.example.com/tcp").unwrap());

    let mut fb_zero = empty_fallback();
    fb_zero.transport = Some(UplinkTransport::Ss);
    fb_zero.tcp_ws_url = Some(Url::parse("wss://fb2.example.com/tcp").unwrap());
    fb_zero.dscp = Some(0);

    let mut section =
        ws_uplink_section("primary", "wss://example.com/ss", vec![fb_inherited, fb_zero]);
    section.dscp = Some(63);

    let cfg: UplinkConfig = ResolvedUplinkInput::from_section(0, &section, Some(&outline))
        .try_into()
        .unwrap();
    assert_eq!(cfg.dscp, Some(63));
    assert_eq!(cfg.fallbacks[0].dscp, Some(63));
    assert_eq!(cfg.fallbacks[1].dscp, Some(0));

    let mut bad_uplink = section.clone();
    bad_uplink.dscp = Some(64);
    let err =
        UplinkConfig::try_from(ResolvedUplinkInput::from_section(0, &bad_uplink, Some(&outline)))
            .unwrap_err();
    assert!(format!("{err:#}").contains("0..=63"), "unexpected uplink err: {err:#}");

    let mut bad_fb = section;
    bad_fb.fallbacks.as_mut().unwrap()[0].dscp = Some(64);
    let err = UplinkConfig::try_from(ResolvedUplinkInput::from_section(0, &bad_fb, Some(&outline)))
        .unwrap_err();
    assert!(format!("{err:#}").contains("0..=63"), "unexpected fallback err: {err:#}");
}

// ── OWF share-link (`link = "owf://…"`) ────────────────────────────────────────

const OWF_SECRET_B64: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

#[test]
fn owf_share_link_expands_into_owf_uplink() {
    let section = link_only_section(
        "owf-share",
        &format!(
            "owf://{OWF_SECRET_B64}@example.com:443/api/v1/sync?sni=example.com&fp=chrome&cookie=__Host-sess#edge-1"
        ),
    );
    let cfg = resolve(section).expect("owf share link should resolve");

    assert_eq!(cfg.transport, UplinkTransport::Owf);
    assert_eq!(
        cfg.owf_mode,
        if cfg!(feature = "h3") {
            TransportMode::XhttpH3
        } else {
            TransportMode::XhttpH2
        }
    );
    assert_eq!(
        cfg.owf_url.as_ref().map(|u| u.as_str()),
        Some("https://example.com/api/v1/sync?fp=chrome")
    );
    assert_eq!(cfg.owf_cookie_name, "__Host-sess");
    assert_eq!(
        cfg.owf_secret.as_ref().map(|s| s.to_base64url()),
        Some(OWF_SECRET_B64.to_string())
    );

    #[cfg(not(feature = "h3"))]
    {
        let explicit_h3 = link_only_section(
            "owf-explicit-h3",
            &format!("owf://{OWF_SECRET_B64}@example.com:443/api/v1/sync?alpn=h3"),
        );
        let err = resolve(explicit_h3).expect_err("explicit alpn=h3 without h3 feature must fail");
        assert!(format!("{err:#}").contains("h3"), "unexpected error: {err:#}");
    }
}

#[test]
fn owf_share_link_fallback_resolves_under_vless_and_owf_parents() {
    let owf_fb = link_only_fallback(&format!(
        "owf://{OWF_SECRET_B64}@fb.example.com:443/api/v1/sync?alpn=h2&fp=firefox"
    ));

    // Under VLESS parent
    let vless_cfg = resolve(vless_uplink_section(
        "vless-parent",
        "https://cdn.example.com/xhttp",
        vec![owf_fb.clone()],
    ))
    .expect("owf share link fallback under VLESS parent should resolve");
    assert_eq!(vless_cfg.fallbacks.len(), 1);
    let fb = &vless_cfg.fallbacks[0];
    assert_eq!(fb.transport, UplinkTransport::Owf);
    assert_eq!(fb.owf_mode, TransportMode::XhttpH2);
    assert_eq!(
        fb.owf_url.as_ref().map(|u| u.as_str()),
        Some("https://fb.example.com/api/v1/sync?fp=firefox")
    );
    assert_eq!(fb.owf_cookie_name, "sid");
    assert_eq!(
        fb.owf_secret.as_ref().map(|s| s.to_base64url()),
        Some(OWF_SECRET_B64.to_string())
    );

    // Under OWF parent
    let mut owf_parent = link_only_section(
        "owf-parent",
        &format!("owf://{OWF_SECRET_B64}@primary.example.com:443/api/v1/sync?alpn=h2"),
    );
    owf_parent.fallbacks = Some(vec![owf_fb]);
    let owf_cfg =
        resolve(owf_parent).expect("owf share link fallback under OWF parent should resolve");
    assert_eq!(owf_cfg.fallbacks.len(), 1);
    assert_eq!(owf_cfg.fallbacks[0].transport, UplinkTransport::Owf);
    assert_eq!(owf_cfg.fallbacks[0].owf_mode, TransportMode::XhttpH2);
}

#[test]
fn owf_share_link_rejects_conflicting_fields_and_mismatched_transport() {
    let base_link = format!("owf://{OWF_SECRET_B64}@example.com:443/api/v1/sync");

    let mut with_url = link_only_section("bad-url", &base_link);
    with_url.owf_url = Some(Url::parse("https://other.example.com/sync").unwrap());
    assert!(format!("{:#}", resolve(with_url).unwrap_err()).contains("owf_url"));

    let mut with_secret = link_only_section("bad-secret", &base_link);
    with_secret.owf_secret = Some(OWF_SECRET_B64.to_string());
    assert!(format!("{:#}", resolve(with_secret).unwrap_err()).contains("owf_secret"));

    let mut with_mode = link_only_section("bad-mode", &base_link);
    with_mode.owf_mode = Some(TransportMode::XhttpH2);
    assert!(format!("{:#}", resolve(with_mode).unwrap_err()).contains("owf_mode"));

    let mut with_cookie = link_only_section("bad-cookie", &base_link);
    with_cookie.owf_cookie_name = Some("custom".to_string());
    assert!(format!("{:#}", resolve(with_cookie).unwrap_err()).contains("owf_cookie_name"));

    let mut with_vless_id = link_only_section("bad-vless-id", &base_link);
    with_vless_id.vless_id = Some(VLESS_UUID.to_string());
    assert!(format!("{:#}", resolve(with_vless_id).unwrap_err()).contains("vless_id"));

    let mut with_vless_transport = link_only_section("bad-transport", &base_link);
    with_vless_transport.transport = Some(UplinkTransport::Vless);
    assert!(format!("{:#}", resolve(with_vless_transport).unwrap_err()).contains("transport=owf"));
}

#[test]
fn vless_and_ss_share_links_reject_explicit_owf_fields() {
    let vless_link = format!("vless://{VLESS_UUID}@vless.example.com:443?type=ws&security=tls");
    let mut vless_with_url = link_only_section("vless-owf-url", &vless_link);
    vless_with_url.owf_url = Some(Url::parse("https://example.com/sync").unwrap());
    assert!(format!("{:#}", resolve(vless_with_url).unwrap_err()).contains("owf_url"));

    let mut vless_with_secret = link_only_section("vless-owf-secret", &vless_link);
    vless_with_secret.owf_secret = Some(OWF_SECRET_B64.to_string());
    assert!(format!("{:#}", resolve(vless_with_secret).unwrap_err()).contains("owf_secret"));

    let ss_link = format!("ss://{SS_USERINFO}@ss.example.com:443?type=ws&security=tls");
    let mut ss_with_url = link_only_section("ss-owf-url", &ss_link);
    ss_with_url.owf_url = Some(Url::parse("https://example.com/sync").unwrap());
    assert!(format!("{:#}", resolve(ss_with_url).unwrap_err()).contains("owf_url"));

    let mut ss_with_secret = link_only_section("ss-owf-secret", &ss_link);
    ss_with_secret.owf_secret = Some(OWF_SECRET_B64.to_string());
    assert!(format!("{:#}", resolve(ss_with_secret).unwrap_err()).contains("owf_secret"));
}

#[test]
fn owf_fallback_rejects_padding_false() {
    let mut fb = empty_fallback();
    fb.transport = Some(UplinkTransport::Owf);
    fb.owf_url = Some(Url::parse("https://fb.example.com:443/api/v1/sync").unwrap());
    fb.owf_secret = Some(OWF_SECRET_B64.to_string());

    let mut section = ws_uplink_section("owf-fb-pad", "wss://primary.example.com:443/ws", vec![fb]);
    section.padding = Some(false);

    let err = resolve(section).unwrap_err();
    assert!(
        format!("{err:#}").contains("padding"),
        "OWF fallback with parent padding = false must be rejected: {err:#}"
    );
}

#[test]
fn validate_owf_dial_url_rejects_encoded_controls_and_invalid_fp() {
    for bad_url in [
        "https://example.com:443/api/v1/sync%09",
        "https://example.com:443/api/v1/sync%0a",
        "https://example.com:443/api/v1/sync%0d",
        "https://example.com:443/api/v1/sync%00",
        "https://example.com:443/api/v1/sync%7f",
        "https://example.com:443/api/v1/sync?fp=",
        "https://example.com:443/api/v1/sync?fp=chrome&fp=firefox",
    ] {
        let mut section =
            ws_uplink_section("owf-bad-url", "wss://primary.example.com:443/ws", Vec::new());
        section.tcp_ws_url = None;
        section.tcp_mode = None;
        section.udp_ws_url = None;
        section.udp_mode = None;
        section.method = None;
        section.password = None;
        section.transport = Some(UplinkTransport::Owf);
        section.owf_url = Some(Url::parse(bad_url).unwrap());
        section.owf_secret = Some(OWF_SECRET_B64.to_string());
        assert!(
            resolve(section).is_err(),
            "owf_url {bad_url:?} must be rejected by validate_owf_dial_url"
        );
    }
}

#[test]
fn validate_owf_dial_url_rejects_dot_segments_encoded_slashes_and_braces() {
    for bad_url in [
        "https://example.com:443/api/%2f/sync",
        "https://example.com:443/api/%2F/sync",
        "https://example.com:443/api/%5c/sync",
        "https://example.com:443/api/%5C/sync",
        "https://example.com:443/api/{id}/sync",
    ] {
        let mut section =
            ws_uplink_section("owf-bad-path", "wss://primary.example.com:443/ws", Vec::new());
        section.tcp_ws_url = None;
        section.tcp_mode = None;
        section.udp_ws_url = None;
        section.udp_mode = None;
        section.method = None;
        section.password = None;
        section.transport = Some(UplinkTransport::Owf);
        section.owf_url = Some(Url::parse(bad_url).unwrap());
        section.owf_secret = Some(OWF_SECRET_B64.to_string());
        assert!(
            resolve(section).is_err(),
            "owf_url {bad_url:?} must be rejected by validate_owf_dial_url"
        );
    }
}

#[test]
fn validate_owf_dial_url_rejects_plaintext_http_for_non_loopback_hosts() {
    for bad_url in [
        "http://example.com:8080/api/v1/sync",
        "http://192.168.1.10:8080/api/v1/sync",
        "http://[2001:db8::1]:8080/api/v1/sync",
    ] {
        let mut section =
            ws_uplink_section("owf-plaintext", "wss://primary.example.com:443/ws", Vec::new());
        section.tcp_ws_url = None;
        section.tcp_mode = None;
        section.udp_ws_url = None;
        section.udp_mode = None;
        section.method = None;
        section.password = None;
        section.transport = Some(UplinkTransport::Owf);
        section.owf_url = Some(Url::parse(bad_url).unwrap());
        section.owf_secret = Some(OWF_SECRET_B64.to_string());
        let err = resolve(section).expect_err(&format!(
            "plaintext owf_url {bad_url:?} must be rejected outside loopback"
        ));
        assert!(format!("{err:#}").contains("https://"), "rejection must point at TLS: {err:#}");
    }

    for good_url in [
        "http://127.0.0.1:8080/api/v1/sync",
        "http://[::1]:8080/api/v1/sync",
        "http://localhost:8080/api/v1/sync",
    ] {
        let mut section =
            ws_uplink_section("owf-loopback", "wss://primary.example.com:443/ws", Vec::new());
        section.tcp_ws_url = None;
        section.tcp_mode = None;
        section.udp_ws_url = None;
        section.udp_mode = None;
        section.method = None;
        section.password = None;
        section.transport = Some(UplinkTransport::Owf);
        section.owf_url = Some(Url::parse(good_url).unwrap());
        section.owf_secret = Some(OWF_SECRET_B64.to_string());
        resolve(section).unwrap_or_else(|e| {
            panic!("loopback plaintext owf_url {good_url:?} must stay accepted: {e:#}")
        });
    }
}

#[test]
fn toml_deserialization_rejects_raw_owf_url_dot_segments() {
    for bad_url in [
        "https://example.com:443/api/../sync",
        "https://example.com:443/api/./sync",
        "https://example.com:443/api/%2e%2e/sync",
        "https://example.com:443/api/%2E/sync",
    ] {
        let primary_toml = format!(
            r#"
[[outline.uplinks]]
name = "owf-dot"
transport = "owf"
owf_url = "{bad_url}"
owf_secret = "{OWF_SECRET_B64}"
"#
        );
        assert!(
            toml::from_str::<crate::config::schema::ConfigFile>(&primary_toml).is_err(),
            "primary uplink raw owf_url {bad_url:?} must be rejected at TOML deserialization"
        );

        let fallback_toml = format!(
            r#"
[[outline.uplinks]]
name = "owf-fb-dot"
transport = "owf"
owf_url = "https://example.com:443/api/v1/sync"
owf_secret = "{OWF_SECRET_B64}"

  [[outline.uplinks.fallbacks]]
  transport = "owf"
  owf_url = "{bad_url}"
  owf_secret = "{OWF_SECRET_B64}"
"#
        );
        assert!(
            toml::from_str::<crate::config::schema::ConfigFile>(&fallback_toml).is_err(),
            "fallback raw owf_url {bad_url:?} must be rejected at TOML deserialization"
        );
    }
}
