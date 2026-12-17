//! Configuration compatibility layer.
//!
//! Normalises the two historically accepted shapes of uplink configuration
//! into a single canonical `OutlineSection`:
//!
//! 1. **Legacy flat shape** — uplink fields (`tcp_ws_url`, `method`, …) and
//!    `[[uplinks]]` / `[probe]` / `[load_balancing]` at the file's top level.
//! 2. **Grouped shape** — the same fields nested under `[outline]`.
//!
//! Downstream loaders only ever see the grouped shape. If both are present,
//! the explicit `[outline]` section wins field-by-field (top level acts as a
//! default). Legacy use logs a deprecation warning so operators can migrate.
//!
//! Additionally, when the resulting `OutlineSection` has uplink-definition
//! fields at its root but no explicit `[[uplinks]]`, a single synthetic
//! uplink entry named `default` is inserted so that downstream code only
//! has to iterate `outline.uplinks`.

use tracing::warn;

use super::schema::{ConfigFile, OutlineSection, UplinkSection};

/// Merge legacy top-level fields and the `[outline]` section into a single
/// canonical `OutlineSection`, and ensure `uplinks` is populated whenever
/// any uplink-definition fields are set.
pub(crate) fn normalize_outline_section(file: &ConfigFile) -> Option<OutlineSection> {
    let top_level_present = top_level_uplink_fields_present(file);

    if top_level_present {
        warn!(
            "config: top-level uplink fields (tcp_ws_url/method/password/[[uplinks]]/[probe]/\
             [load_balancing]/…) are deprecated; move them under an explicit [outline] section"
        );
    }

    let merged = match (top_level_present, file.outline.clone()) {
        (false, None) => None,
        (false, Some(mut outline)) => {
            outline.device_id = outline.device_id.or_else(|| file.device_id.clone());
            Some(outline)
        },
        (true, None) => Some(from_top_level(file)),
        (true, Some(outline)) => Some(merge_top_level_into(file, outline)),
    }?;

    Some(synthesize_default_uplink(merged))
}

pub(super) fn top_level_uplink_fields_present(file: &ConfigFile) -> bool {
    file.tcp_ws_url.is_some()
        || file.tcp_xhttp_url.is_some()
        || file.transport.is_some()
        || file.tcp_mode.is_some()
        || file.udp_ws_url.is_some()
        || file.udp_xhttp_url.is_some()
        || file.udp_mode.is_some()
        || file.vless_ws_url.is_some()
        || file.vless_xhttp_url.is_some()
        || file.vless_mode.is_some()
        || file.ss_ws_url.is_some()
        || file.ss_xhttp_url.is_some()
        || file.ss_mode.is_some()
        || file.owf_url.is_some()
        || file.owf_mode.is_some()
        || file.owf_secret.is_some()
        || file.owf_cookie_name.is_some()
        || file.link.is_some()
        || file.method.is_some()
        || file.password.is_some()
        || file.fwmark.is_some()
        || file.dscp.is_some()
        || file.ipv6_first.is_some()
        || file.ipv4_only.is_some()
        || file.uplinks.is_some()
        || file.probe.is_some()
        || file.load_balancing.is_some()
}

fn from_top_level(file: &ConfigFile) -> OutlineSection {
    OutlineSection {
        transport: file.transport,
        tcp_ws_url: file.tcp_ws_url.clone(),
        tcp_xhttp_url: file.tcp_xhttp_url.clone(),
        tcp_mode: file.tcp_mode,
        udp_ws_url: file.udp_ws_url.clone(),
        udp_xhttp_url: file.udp_xhttp_url.clone(),
        udp_mode: file.udp_mode,
        vless_ws_url: file.vless_ws_url.clone(),
        vless_xhttp_url: file.vless_xhttp_url.clone(),
        vless_mode: file.vless_mode,
        ss_ws_url: file.ss_ws_url.clone(),
        ss_xhttp_url: file.ss_xhttp_url.clone(),
        ss_mode: file.ss_mode,
        owf_url: file.owf_url.clone(),
        owf_mode: file.owf_mode,
        owf_secret: file.owf_secret.clone(),
        owf_cookie_name: file.owf_cookie_name.clone(),
        device_id: file.device_id.clone(),
        link: file.link.clone(),
        method: file.method,
        password: file.password.clone(),
        fwmark: file.fwmark,
        dscp: file.dscp,
        ipv6_first: file.ipv6_first,
        ipv4_only: file.ipv4_only,
        uplinks: file.uplinks.clone(),
        probe: file.probe.clone(),
        load_balancing: file.load_balancing.clone(),
    }
}

fn merge_top_level_into(file: &ConfigFile, outline: OutlineSection) -> OutlineSection {
    OutlineSection {
        transport: outline.transport.or(file.transport),
        tcp_ws_url: outline.tcp_ws_url.or_else(|| file.tcp_ws_url.clone()),
        tcp_xhttp_url: outline.tcp_xhttp_url.or_else(|| file.tcp_xhttp_url.clone()),
        tcp_mode: outline.tcp_mode.or(file.tcp_mode),
        udp_ws_url: outline.udp_ws_url.or_else(|| file.udp_ws_url.clone()),
        udp_xhttp_url: outline.udp_xhttp_url.or_else(|| file.udp_xhttp_url.clone()),
        udp_mode: outline.udp_mode.or(file.udp_mode),
        vless_ws_url: outline.vless_ws_url.or_else(|| file.vless_ws_url.clone()),
        vless_xhttp_url: outline.vless_xhttp_url.or_else(|| file.vless_xhttp_url.clone()),
        vless_mode: outline.vless_mode.or(file.vless_mode),
        ss_ws_url: outline.ss_ws_url.or_else(|| file.ss_ws_url.clone()),
        ss_xhttp_url: outline.ss_xhttp_url.or_else(|| file.ss_xhttp_url.clone()),
        ss_mode: outline.ss_mode.or(file.ss_mode),
        owf_url: outline.owf_url.or_else(|| file.owf_url.clone()),
        owf_mode: outline.owf_mode.or(file.owf_mode),
        owf_secret: outline.owf_secret.or_else(|| file.owf_secret.clone()),
        owf_cookie_name: outline.owf_cookie_name.or_else(|| file.owf_cookie_name.clone()),
        device_id: outline.device_id.or_else(|| file.device_id.clone()),
        link: outline.link.or_else(|| file.link.clone()),
        method: outline.method.or(file.method),
        password: outline.password.or_else(|| file.password.clone()),
        fwmark: outline.fwmark.or(file.fwmark),
        dscp: outline.dscp.or(file.dscp),
        ipv6_first: outline.ipv6_first.or(file.ipv6_first),
        ipv4_only: outline.ipv4_only.or(file.ipv4_only),
        uplinks: outline.uplinks.or_else(|| file.uplinks.clone()),
        probe: outline.probe.or_else(|| file.probe.clone()),
        load_balancing: outline.load_balancing.or_else(|| file.load_balancing.clone()),
    }
}

/// When the outline section declares uplink-definition fields inline but no
/// explicit `[[uplinks]]`, synthesise a single entry named `default` so that
/// downstream code only has to iterate `outline.uplinks`.
fn synthesize_default_uplink(mut outline: OutlineSection) -> OutlineSection {
    if outline.uplinks.is_some() {
        return outline;
    }
    if !outline_has_inline_uplink_fields(&outline) {
        return outline;
    }
    outline.uplinks = Some(vec![UplinkSection {
        name: Some("default".to_string()),
        transport: outline.transport,
        tcp_ws_url: outline.tcp_ws_url.clone(),
        tcp_xhttp_url: outline.tcp_xhttp_url.clone(),
        tcp_mode: outline.tcp_mode,
        udp_ws_url: outline.udp_ws_url.clone(),
        udp_xhttp_url: outline.udp_xhttp_url.clone(),
        udp_mode: outline.udp_mode,
        vless_ws_url: outline.vless_ws_url.clone(),
        vless_xhttp_url: outline.vless_xhttp_url.clone(),
        vless_mode: outline.vless_mode,
        ss_ws_url: outline.ss_ws_url.clone(),
        ss_xhttp_url: outline.ss_xhttp_url.clone(),
        ss_mode: outline.ss_mode,
        owf_url: outline.owf_url.clone(),
        owf_mode: outline.owf_mode,
        owf_secret: outline.owf_secret.clone(),
        owf_cookie_name: outline.owf_cookie_name.clone(),
        link: outline.link.clone(),
        method: outline.method,
        password: outline.password.clone(),
        weight: Some(1.0),
        fwmark: outline.fwmark,
        dscp: outline.dscp,
        // Per-uplink knob: the inline shorthand has no such key.
        disable_udp_gso: None,
        ipv6_first: outline.ipv6_first,
        ipv4_only: outline.ipv4_only,
        vless_id: None,
        group: None,
        fingerprint_profile: None,
        // Inline-shorthand `[outline]` does not yet expose fallback
        // configuration; explicit `[[outline.uplinks]]` is required to
        // declare fallbacks. See docs/UPLINK-CONFIGURATIONS.md.
        fallbacks: None,
        // shuffle_wires is meaningless on a single-wire uplink and only
        // surfaces via the explicit `[[outline.uplinks]]` form anyway.
        shuffle_wires: None,
        // Same: carrier_downgrade is per-uplink fine-grained policy,
        // omitted from the inline shorthand.
        carrier_downgrade: None,
        // Padding is per-uplink too; omitted from the inline shorthand
        // (inherits the global `[padding]` default).
        padding: None,
        shuffle_timer: None,
        allow_exit: None,
    }]);
    outline
}

fn outline_has_inline_uplink_fields(outline: &OutlineSection) -> bool {
    outline.transport.is_some()
        || outline.tcp_ws_url.is_some()
        || outline.tcp_xhttp_url.is_some()
        || outline.tcp_mode.is_some()
        || outline.udp_ws_url.is_some()
        || outline.udp_xhttp_url.is_some()
        || outline.udp_mode.is_some()
        || outline.vless_ws_url.is_some()
        || outline.vless_xhttp_url.is_some()
        || outline.vless_mode.is_some()
        || outline.ss_ws_url.is_some()
        || outline.ss_xhttp_url.is_some()
        || outline.ss_mode.is_some()
        || outline.owf_url.is_some()
        || outline.owf_mode.is_some()
        || outline.owf_secret.is_some()
        || outline.owf_cookie_name.is_some()
        || outline.link.is_some()
        || outline.method.is_some()
        || outline.password.is_some()
        || outline.fwmark.is_some()
        || outline.dscp.is_some()
        || outline.ipv6_first.is_some()
        || outline.ipv4_only.is_some()
}
