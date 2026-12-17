use url::Url;

use outline_transport::{FingerprintProfileStrategy, TransportMode};
use outline_uplink::UplinkTransport;
use shadowsocks_crypto::CipherKind;

use crate::config::args::Args;
use crate::config::schema::{FallbackSection, OutlineSection, UplinkSection};

#[derive(Debug, Clone)]
pub(in crate::config::load) struct ResolvedUplinkInput {
    pub(super) name: String,
    pub(super) name_is_default: bool,
    pub(super) transport: Option<UplinkTransport>,
    pub(super) tcp_ws_url: Option<Url>,
    pub(super) tcp_xhttp_url: Option<Url>,
    pub(super) tcp_mode: Option<TransportMode>,
    pub(super) udp_ws_url: Option<Url>,
    pub(super) udp_xhttp_url: Option<Url>,
    pub(super) udp_mode: Option<TransportMode>,
    pub(super) vless_ws_url: Option<Url>,
    pub(super) vless_xhttp_url: Option<Url>,
    pub(super) vless_mode: Option<TransportMode>,
    pub(super) ss_ws_url: Option<Url>,
    pub(super) ss_xhttp_url: Option<Url>,
    pub(super) ss_mode: Option<TransportMode>,
    pub(super) owf_url: Option<Url>,
    pub(super) owf_mode: Option<TransportMode>,
    pub(super) owf_secret: Option<String>,
    pub(super) owf_cookie_name: Option<String>,
    pub(super) cipher: Option<CipherKind>,
    pub(super) password: Option<String>,
    pub(super) weight: Option<f64>,
    pub(super) fwmark: Option<u32>,
    pub(super) dscp: Option<u8>,
    pub(super) disable_udp_gso: Option<bool>,
    pub(super) ipv6_first: Option<bool>,
    pub(super) ipv4_only: Option<bool>,
    pub(super) vless_id: Option<String>,
    /// Optional share-link URI (`owf://`, `vless://`, or `ss://`). When set,
    /// expands during `TryFrom<ResolvedUplinkInput>` into the matching
    /// transport fields and fails if any of them is already populated.
    pub(super) link: Option<String>,
    /// Per-uplink fingerprint-profile strategy override; `None` means
    /// inherit the top-level config knob. Threaded all the way to the
    /// `UplinkConfig.fingerprint_profile` field.
    pub(super) fingerprint_profile: Option<FingerprintProfileStrategy>,
    /// Optional list of fallback transports parsed from
    /// `[[outline.uplinks.fallbacks]]`. Validated at TryFrom time.
    pub(super) fallbacks: Vec<FallbackSection>,
    /// When `Some(true)`, the wire chain `[primary, fallbacks…]` is
    /// reshuffled once at config load and the runtime state machine
    /// surrenders to uplink-failover after one full round-trip without
    /// a single successful wire dial. See `UplinkSection::shuffle_wires`
    /// for the full semantics.
    pub(super) shuffle_wires: Option<bool>,
    /// When `Some(false)`, the carrier-downgrade cascade
    /// (`h3 → h2 → h1`) is disabled on this uplink. `None` and
    /// `Some(true)` both keep the legacy descent. See
    /// `UplinkSection::carrier_downgrade` for the full semantics.
    pub(super) carrier_downgrade: Option<bool>,
    /// Per-uplink carrier-padding override. `None` inherits the global
    /// `[padding] enabled`; `Some(true)`/`Some(false)` force it on/off for
    /// this uplink. See `UplinkSection::padding` for the full semantics.
    pub(super) padding: Option<bool>,
    /// Periodic active-wire reroll interval, parsed at TryFrom time
    /// (`"1h"`, `"30m"`, …). `None` keeps the active wire sticky
    /// between failures. See `UplinkSection::shuffle_timer` for the
    /// full semantics.
    pub(super) shuffle_timer: Option<String>,
    pub(super) allow_exit: Option<bool>,
}

impl ResolvedUplinkInput {
    pub(super) fn from_cli(args: &Args, outline: Option<&OutlineSection>) -> Self {
        Self {
            name: "cli".to_string(),
            name_is_default: false,
            transport: args
                .transport
                .or_else(|| outline.and_then(|section| section.transport)),
            tcp_ws_url: args
                .tcp_ws_url
                .clone()
                .or_else(|| outline.and_then(|section| section.tcp_ws_url.clone())),
            tcp_xhttp_url: args
                .tcp_xhttp_url
                .clone()
                .or_else(|| outline.and_then(|section| section.tcp_xhttp_url.clone())),
            tcp_mode: args.tcp_mode.or_else(|| outline.and_then(|section| section.tcp_mode)),
            udp_ws_url: args
                .udp_ws_url
                .clone()
                .or_else(|| outline.and_then(|section| section.udp_ws_url.clone())),
            udp_xhttp_url: args
                .udp_xhttp_url
                .clone()
                .or_else(|| outline.and_then(|section| section.udp_xhttp_url.clone())),
            udp_mode: args.udp_mode.or_else(|| outline.and_then(|section| section.udp_mode)),
            vless_ws_url: args
                .vless_ws_url
                .clone()
                .or_else(|| outline.and_then(|section| section.vless_ws_url.clone())),
            vless_xhttp_url: args
                .vless_xhttp_url
                .clone()
                .or_else(|| outline.and_then(|section| section.vless_xhttp_url.clone())),
            vless_mode: args
                .vless_mode
                .or_else(|| outline.and_then(|section| section.vless_mode)),
            // Combined-path SS fields are TOML-only (like fallbacks /
            // fingerprint overrides); the CLI builds a single split uplink.
            ss_ws_url: outline.and_then(|section| section.ss_ws_url.clone()),
            ss_xhttp_url: outline.and_then(|section| section.ss_xhttp_url.clone()),
            ss_mode: outline.and_then(|section| section.ss_mode),
            owf_url: outline.and_then(|section| section.owf_url.clone()),
            owf_mode: outline.and_then(|section| section.owf_mode),
            owf_secret: outline.and_then(|section| section.owf_secret.clone()),
            owf_cookie_name: outline.and_then(|section| section.owf_cookie_name.clone()),
            cipher: args.method.or_else(|| outline.and_then(|section| section.method)),
            password: args
                .password
                .clone()
                .or_else(|| outline.and_then(|section| section.password.clone())),
            weight: Some(1.0),
            fwmark: args.fwmark.or_else(|| outline.and_then(|section| section.fwmark)),
            dscp: args.dscp.or_else(|| outline.and_then(|section| section.dscp)),
            // Per-uplink knob only: the legacy single-uplink form has no key.
            disable_udp_gso: None,
            ipv6_first: args
                .ipv6_first
                .or_else(|| outline.and_then(|section| section.ipv6_first)),
            ipv4_only: args
                .ipv4_only
                .or_else(|| outline.and_then(|section| section.ipv4_only)),
            vless_id: None,
            link: args
                .vless_link
                .clone()
                .or_else(|| outline.and_then(|section| section.link.clone())),
            // CLI surface does not carry per-uplink fingerprint overrides
            // — operators reach for that knob via `[[outline.uplinks]]` in
            // the TOML, where multiple uplinks coexist. CLI builds a single
            // anonymous uplink, so inheriting the top-level value is fine.
            fingerprint_profile: None,
            // CLI does not yet expose fallback transports either — declare
            // them via `[[outline.uplinks.fallbacks]]` in the TOML.
            fallbacks: Vec::new(),
            // No CLI toggle for shuffle_wires; it is per-uplink and only
            // meaningful with multiple wires, both of which are TOML-only.
            shuffle_wires: None,
            // Same TOML-only stance for the carrier_downgrade switch.
            carrier_downgrade: None,
            // Padding is per-uplink and TOML-only too; no CLI/env toggle.
            padding: None,
            // shuffle_timer is per-uplink only, so no CLI surface either.
            shuffle_timer: None,
            allow_exit: None,
        }
    }

    pub(in crate::config::load) fn from_section(
        index: usize,
        uplink: &UplinkSection,
        outline: Option<&OutlineSection>,
    ) -> Self {
        Self {
            name: uplink.name.clone().unwrap_or_else(|| format!("uplink-{}", index + 1)),
            name_is_default: uplink.name.is_none(),
            transport: uplink.transport,
            tcp_ws_url: uplink.tcp_ws_url.clone(),
            tcp_xhttp_url: uplink.tcp_xhttp_url.clone(),
            tcp_mode: uplink.tcp_mode,
            udp_ws_url: uplink.udp_ws_url.clone(),
            udp_xhttp_url: uplink.udp_xhttp_url.clone(),
            udp_mode: uplink.udp_mode,
            vless_ws_url: uplink.vless_ws_url.clone(),
            vless_xhttp_url: uplink.vless_xhttp_url.clone(),
            vless_mode: uplink.vless_mode,
            ss_ws_url: uplink.ss_ws_url.clone(),
            ss_xhttp_url: uplink.ss_xhttp_url.clone(),
            ss_mode: uplink.ss_mode,
            owf_url: uplink.owf_url.clone(),
            owf_mode: uplink.owf_mode,
            owf_secret: uplink.owf_secret.clone(),
            owf_cookie_name: uplink.owf_cookie_name.clone(),
            cipher: uplink.method,
            password: uplink.password.clone(),
            weight: uplink.weight,
            fwmark: uplink.fwmark.or_else(|| outline.and_then(|section| section.fwmark)),
            dscp: uplink.dscp.or_else(|| outline.and_then(|section| section.dscp)),
            disable_udp_gso: uplink.disable_udp_gso,
            ipv6_first: uplink
                .ipv6_first
                .or_else(|| outline.and_then(|section| section.ipv6_first)),
            ipv4_only: uplink
                .ipv4_only
                .or_else(|| outline.and_then(|section| section.ipv4_only)),
            vless_id: uplink.vless_id.clone(),
            link: uplink.link.clone(),
            fingerprint_profile: uplink.fingerprint_profile,
            fallbacks: uplink.fallbacks.clone().unwrap_or_default(),
            shuffle_wires: uplink.shuffle_wires,
            carrier_downgrade: uplink.carrier_downgrade,
            padding: uplink.padding,
            shuffle_timer: uplink.shuffle_timer.clone(),
            allow_exit: uplink.allow_exit,
        }
    }
}

pub(in crate::config::load) fn cli_uplink_override_requested(args: &Args) -> bool {
    args.tcp_ws_url.is_some()
        || args.tcp_xhttp_url.is_some()
        || args.transport.is_some()
        || args.tcp_mode.is_some()
        || args.udp_ws_url.is_some()
        || args.udp_xhttp_url.is_some()
        || args.udp_mode.is_some()
        || args.vless_ws_url.is_some()
        || args.vless_xhttp_url.is_some()
        || args.vless_mode.is_some()
        || args.vless_link.is_some()
        || args.method.is_some()
        || args.password.is_some()
        || args.fwmark.is_some()
        || args.dscp.is_some()
        || args.ipv6_first.is_some()
        || args.ipv4_only.is_some()
}
