use std::borrow::Cow;

use anyhow::{Result, anyhow, bail};

use outline_transport::TransportMode;
use outline_uplink::{FallbackTransport, UplinkConfig, UplinkTransport};

use crate::config::schema::FallbackSection;

use super::credentials::{parse_owf_secret, parse_vless_id, validate_shared_secret};
use super::wire_shape::{LinkConflictFields, expand_share_link};

pub(super) fn resolve_fallbacks(
    parent: &UplinkConfig,
    sections: &[FallbackSection],
) -> Result<Vec<FallbackTransport>> {
    // Per-fallback validation runs against the now-resolved primary so error
    // messages can refer to the parent's `name`. Duplicate `transport`
    // entries are intentionally NOT rejected: a VLESS primary configured for
    // `xhttp_h*` may legitimately have a VLESS fallback configured for
    // `ws_h*`, and operators may also want multiple SS fallback hosts.
    let mut fallbacks = Vec::with_capacity(sections.len());
    for (idx, section) in sections.iter().enumerate() {
        fallbacks.push(resolve_fallback(parent, section, idx)?);
    }
    Ok(fallbacks)
}

/// Expand a fallback's `link = "…"` into its wire fields before the regular
/// validation runs, and resolve the wire's transport.
///
/// Filling the section rather than teaching `resolve_fallback` about links
/// keeps one description of a share link in the tree: the carrier↔URL checks,
/// the `h3`-feature gate and the parent-inheritance rules below then apply to
/// a link-configured wire exactly as they do to a hand-written one. The
/// credentials the link carries land in the section, so the inherit-from-parent
/// defaults never kick in for this wire — which is what lets an `ss://`
/// fallback sit under a VLESS parent with no explicit `method` / `password`.
fn apply_link<'a>(
    parent_name: &str,
    section: &'a FallbackSection,
    idx: usize,
) -> Result<(Cow<'a, FallbackSection>, UplinkTransport)> {
    let Some(raw_link) = section.link.as_deref() else {
        let transport = section.transport.ok_or_else(|| {
            anyhow!(
                "uplink {parent_name}: fallbacks[{idx}] requires `transport` (`ss`, `vless`, or `owf`)"
            )
        })?;
        return Ok((Cow::Borrowed(section), transport));
    };

    let expansion = expand_share_link(
        &format!("uplink {parent_name}: fallbacks[{idx}]"),
        raw_link,
        section.transport,
        LinkConflictFields {
            tcp_ws_url: section.tcp_ws_url.is_some(),
            tcp_xhttp_url: section.tcp_xhttp_url.is_some(),
            tcp_mode: section.tcp_mode.is_some(),
            udp_ws_url: section.udp_ws_url.is_some(),
            udp_xhttp_url: section.udp_xhttp_url.is_some(),
            udp_mode: section.udp_mode.is_some(),
            vless_ws_url: section.vless_ws_url.is_some(),
            vless_xhttp_url: section.vless_xhttp_url.is_some(),
            vless_mode: section.vless_mode.is_some(),
            ss_ws_url: section.ss_ws_url.is_some(),
            ss_xhttp_url: section.ss_xhttp_url.is_some(),
            ss_mode: section.ss_mode.is_some(),
            owf_url: section.owf_url.is_some(),
            owf_mode: section.owf_mode.is_some(),
            owf_secret: section.owf_secret.is_some(),
            owf_cookie_name: section.owf_cookie_name.is_some(),
            vless_id: section.vless_id.is_some(),
            method: section.method.is_some(),
            password: section.password.is_some(),
        },
    )?;

    let mut expanded = section.clone();
    expanded.transport = Some(expansion.transport);
    expanded.vless_ws_url = expansion.vless_ws_url;
    expanded.vless_xhttp_url = expansion.vless_xhttp_url;
    expanded.vless_mode = expansion.vless_mode;
    expanded.ss_ws_url = expansion.ss_ws_url;
    expanded.ss_xhttp_url = expansion.ss_xhttp_url;
    expanded.ss_mode = expansion.ss_mode;
    expanded.owf_url = expansion.owf_url;
    expanded.owf_mode = expansion.owf_mode;
    expanded.owf_secret = expansion.owf_secret;
    expanded.owf_cookie_name = expansion.owf_cookie_name;
    expanded.vless_id = expansion.vless_id;
    if expansion.cipher.is_some() {
        expanded.method = expansion.cipher;
    }
    if expansion.password.is_some() {
        expanded.password = expansion.password;
    }
    Ok((Cow::Owned(expanded), expansion.transport))
}

/// Validate a single `[[outline.uplinks.fallbacks]]` entry against the parent's
/// resolved shape. Inheritance: `cipher` / `password` / `fwmark` / `dscp` /
/// `disable_udp_gso` / `ipv6_first`
/// / `fingerprint_profile` default to the parent's value when omitted; URLs /
/// addrs / `vless_id` are not inherited (they are inherently per-wire).
fn resolve_fallback(
    parent: &UplinkConfig,
    section: &FallbackSection,
    idx: usize,
) -> Result<FallbackTransport> {
    let parent_name = &parent.name;
    let (section, transport) = apply_link(parent_name, section, idx)?;
    let section = section.as_ref();

    // Same-transport-as-parent fallbacks are explicitly allowed: the most
    // common shape is a VLESS primary on `xhttp_h*` falling back to a
    // *different VLESS endpoint* on `ws_h*` — same `transport = "vless"`,
    // different carrier family, different dial URL, different (or same)
    // vless_id. The dial loop's per-wire state machine and per-wire
    // mode-downgrade tracking treat each fallback entry as its own wire
    // regardless of the `transport` field, so cross-family fallbacks within
    // the same transport family work without special-casing.

    // Inherited fields (parent → fallback default).
    let cipher = section.method.unwrap_or(parent.cipher);
    let fwmark = section.fwmark.or(parent.fwmark);
    let dscp = section.dscp.or(parent.dscp);
    if let Some(dscp_val) = dscp {
        outline_net::validate_dscp(dscp_val).map_err(|e| {
            anyhow::anyhow!("uplink {parent_name}: fallbacks[{idx}] invalid dscp: {e}")
        })?;
    }
    let disable_udp_gso = section.disable_udp_gso.unwrap_or(parent.disable_udp_gso);
    let ipv6_first = section.ipv6_first.unwrap_or(parent.ipv6_first);
    let ipv4_only = section.ipv4_only.unwrap_or(parent.ipv4_only);
    let fingerprint_profile = section.fingerprint_profile.or(parent.fingerprint_profile);
    let password_inherited = section.password.clone().unwrap_or_else(|| parent.password.clone());

    let mut tcp_ws_url = section.tcp_ws_url.clone();
    let mut tcp_xhttp_url = section.tcp_xhttp_url.clone();
    let mut tcp_mode = section.tcp_mode;
    let mut udp_ws_url = section.udp_ws_url.clone();
    let mut udp_xhttp_url = section.udp_xhttp_url.clone();
    let mut udp_mode = section.udp_mode;
    let mut vless_ws_url = section.vless_ws_url.clone();
    let mut vless_xhttp_url = section.vless_xhttp_url.clone();
    let mut vless_mode = section.vless_mode;
    let mut owf_url = section.owf_url.clone();
    let mut owf_mode = section.owf_mode;
    let owf_cookie_name = section
        .owf_cookie_name
        .clone()
        .unwrap_or_else(|| outline_wire::owf::DEFAULT_COOKIE_NAME.to_owned());

    if transport != UplinkTransport::Owf
        && (owf_url.is_some()
            || owf_mode.is_some()
            || section.owf_secret.is_some()
            || section.owf_cookie_name.is_some())
    {
        bail!(
            "uplink {parent_name}: fallbacks[{idx}] `owf_url`/`owf_mode`/`owf_secret`/`owf_cookie_name` are only valid for transport=owf"
        );
    }

    // Per-transport gating: each wire family owns a disjoint subset of the
    // fields. Cross-population is rejected at parse time so misconfiguration
    // surfaces as a clear error rather than a confusing dial-time failure.
    let (final_password, final_vless_id, final_owf_secret) = match transport {
        // Combined fallback: ONE URL (`ss_xhttp_url` | `ss_ws_url`) + `ss_mode`
        // carries both legs, mirroring the primary `resolve_primary_wire_shape`.
        // The combined fields are read back by `FallbackTransport`'s
        // `is_combined_ss` / dial helpers at dial time; the split mode fields
        // are set to `ss_mode` so the per-wire mode tracking stays consistent.
        UplinkTransport::Ss if section.ss_xhttp_url.is_some() || section.ss_ws_url.is_some() => {
            if section.vless_ws_url.is_some()
                || section.vless_xhttp_url.is_some()
                || section.vless_mode.is_some()
                || section.vless_id.is_some()
            {
                bail!(
                    "uplink {parent_name}: fallbacks[{idx}] (transport=ss) must not set vless fields"
                );
            }
            if section.ss_xhttp_url.is_some() && section.ss_ws_url.is_some() {
                bail!(
                    "uplink {parent_name}: fallbacks[{idx}] `ss_xhttp_url` and `ss_ws_url` are \
                     mutually exclusive — pick one combined carrier"
                );
            }
            if tcp_ws_url.is_some()
                || tcp_xhttp_url.is_some()
                || udp_ws_url.is_some()
                || udp_xhttp_url.is_some()
            {
                bail!(
                    "uplink {parent_name}: fallbacks[{idx}] combined `ss_xhttp_url`/`ss_ws_url` is \
                     mutually exclusive with the split `tcp_*`/`udp_*` URL fields"
                );
            }
            let m = section.ss_mode.ok_or_else(|| {
                anyhow!(
                    "uplink {parent_name}: fallbacks[{idx}] combined \
                     `ss_xhttp_url`/`ss_ws_url` requires `ss_mode`"
                )
            })?;
            #[cfg(not(feature = "h3"))]
            if matches!(m, TransportMode::XhttpH3 | TransportMode::WsH3) {
                bail!(
                    "uplink {parent_name}: fallbacks[{idx}] ss_mode={m} requires the `h3` feature"
                );
            }
            if section.ss_xhttp_url.is_some() && !m.is_xhttp() {
                bail!(
                    "uplink {parent_name}: fallbacks[{idx}] `ss_xhttp_url` requires an XHTTP \
                     `ss_mode` (xhttp_h1/h2/h3), got {m}"
                );
            }
            if section.ss_ws_url.is_some() && m.is_xhttp() {
                bail!(
                    "uplink {parent_name}: fallbacks[{idx}] `ss_ws_url` requires a WS `ss_mode` \
                     (ws_h1/h2/h3), got {m}"
                );
            }
            tcp_mode = Some(m);
            udp_mode = Some(m);
            vless_mode = Some(TransportMode::default());
            validate_shared_secret(cipher, &password_inherited, || {
                format!(
                    "uplink {parent_name}: fallbacks[{idx}] invalid password/PSK \
                     for cipher {cipher}"
                )
            })?;
            (password_inherited, None, None)
        },
        UplinkTransport::Ss => {
            if vless_ws_url.is_some() || vless_xhttp_url.is_some() || vless_mode.is_some() {
                bail!(
                    "uplink {parent_name}: fallbacks[{idx}] (transport=ss) must not set \
                     `vless_ws_url`/`vless_xhttp_url`/`vless_mode`"
                );
            }
            if section.vless_id.is_some() {
                bail!(
                    "uplink {parent_name}: fallbacks[{idx}] (transport=ss) must not set \
                     `vless_id`"
                );
            }
            // Combined `ss_*` fields belong to the guard arm above; a split
            // fallback must not also set `ss_mode` without an ss URL.
            if section.ss_mode.is_some() {
                bail!(
                    "uplink {parent_name}: fallbacks[{idx}] `ss_mode` requires a combined \
                     `ss_xhttp_url` / `ss_ws_url`"
                );
            }
            let mode = tcp_mode.unwrap_or_default();
            let udp_mode_val = udp_mode.unwrap_or_default();
            #[cfg(not(feature = "h3"))]
            for m in [mode, udp_mode_val] {
                if matches!(m, TransportMode::XhttpH3 | TransportMode::WsH3) {
                    bail!(
                        "uplink {parent_name}: fallbacks[{idx}] mode={m} requires the \
                         `h3` feature"
                    );
                }
            }
            // Carrier ↔ URL cross-check, mirroring the primary wire: an XHTTP
            // mode dials `tcp_xhttp_url`, a WS mode dials `tcp_ws_url`.
            if mode.is_xhttp() {
                if tcp_ws_url.is_some() {
                    bail!(
                        "uplink {parent_name}: fallbacks[{idx}] (transport=ss mode={mode}) \
                         dials `tcp_xhttp_url`; remove `tcp_ws_url`"
                    );
                }
                if tcp_xhttp_url.is_none() {
                    bail!(
                        "uplink {parent_name}: fallbacks[{idx}] (transport=ss mode={mode}) \
                         requires `tcp_xhttp_url`"
                    );
                }
            } else {
                if tcp_xhttp_url.is_some() {
                    bail!(
                        "uplink {parent_name}: fallbacks[{idx}] (transport=ss mode={mode}) \
                         dials `tcp_ws_url`; remove `tcp_xhttp_url`"
                    );
                }
                if tcp_ws_url.is_none() {
                    bail!(
                        "uplink {parent_name}: fallbacks[{idx}] (transport=ss mode={mode}) \
                         requires `tcp_ws_url`"
                    );
                }
            }
            // UDP carrier ↔ URL cross-check. UDP is optional for SS, so
            // only the wrong-URL-for-mode pairing is rejected (no URL is
            // required — a TCP-only fallback leaves both unset).
            if udp_mode_val.is_xhttp() {
                if udp_ws_url.is_some() {
                    bail!(
                        "uplink {parent_name}: fallbacks[{idx}] (transport=ss udp_mode={udp_mode_val}) \
                         dials `udp_xhttp_url`; remove `udp_ws_url`"
                    );
                }
            } else if udp_xhttp_url.is_some() {
                bail!(
                    "uplink {parent_name}: fallbacks[{idx}] (transport=ss udp_mode={udp_mode_val}) \
                     dials `udp_ws_url`; remove `udp_xhttp_url`"
                );
            }
            tcp_mode = Some(mode);
            udp_mode = Some(udp_mode_val);
            vless_mode = Some(TransportMode::default());
            // Validate password against cipher (skipped on inherit-only path
            // when parent already validated).
            validate_shared_secret(cipher, &password_inherited, || {
                format!(
                    "uplink {parent_name}: fallbacks[{idx}] invalid password/PSK \
                     for cipher {cipher}"
                )
            })?;
            (password_inherited, None, None)
        },
        UplinkTransport::Vless => {
            if section.ss_xhttp_url.is_some()
                || section.ss_ws_url.is_some()
                || section.ss_mode.is_some()
            {
                bail!(
                    "uplink {parent_name}: fallbacks[{idx}] (transport=vless) must not set the \
                     combined SS fields `ss_xhttp_url`/`ss_ws_url`/`ss_mode`"
                );
            }
            if tcp_ws_url.is_some()
                || tcp_xhttp_url.is_some()
                || tcp_mode.is_some()
                || udp_ws_url.is_some()
                || udp_xhttp_url.is_some()
                || udp_mode.is_some()
            {
                bail!(
                    "uplink {parent_name}: fallbacks[{idx}] (transport=vless) must not set \
                     `tcp_ws_url`/`tcp_xhttp_url`/`tcp_mode`/`udp_ws_url`/`udp_xhttp_url`/`udp_mode`; \
                     use `vless_ws_url`/`vless_xhttp_url`/`vless_mode`"
                );
            }
            let mode = vless_mode.unwrap_or_default();
            #[cfg(not(feature = "h3"))]
            if matches!(mode, TransportMode::XhttpH3 | TransportMode::WsH3) {
                bail!(
                    "uplink {parent_name}: fallbacks[{idx}] mode={mode} requires the \
                     `h3` feature"
                );
            }
            let needs_xhttp_url = matches!(
                mode,
                TransportMode::XhttpH1 | TransportMode::XhttpH2 | TransportMode::XhttpH3
            );
            if needs_xhttp_url && vless_xhttp_url.is_none() {
                bail!(
                    "uplink {parent_name}: fallbacks[{idx}] (transport=vless mode={mode}) \
                     requires `vless_xhttp_url`"
                );
            }
            if !needs_xhttp_url && vless_ws_url.is_none() {
                bail!(
                    "uplink {parent_name}: fallbacks[{idx}] (transport=vless mode={mode}) \
                     requires `vless_ws_url`"
                );
            }
            // VLESS uuid is per-wire-credential and *not* inherited from
            // the parent (different VLESS endpoints use different uuids).
            let raw = section.vless_id.as_deref().ok_or_else(|| {
                anyhow!(
                    "uplink {parent_name}: fallbacks[{idx}] (transport=vless) requires \
                     `vless_id` (it is not inherited from the parent uplink)"
                )
            })?;
            let parsed_id = parse_vless_id(raw, || {
                format!("uplink {parent_name}: fallbacks[{idx}] invalid vless_id")
            })?;
            vless_mode = Some(mode);
            tcp_mode = Some(TransportMode::default());
            udp_mode = Some(TransportMode::default());
            // VLESS has no shared secret; password is irrelevant on this wire.
            (String::new(), Some(parsed_id), None)
        },
        UplinkTransport::Owf => {
            if section.ss_xhttp_url.is_some()
                || section.ss_ws_url.is_some()
                || section.ss_mode.is_some()
                || tcp_ws_url.is_some()
                || tcp_xhttp_url.is_some()
                || tcp_mode.is_some()
                || udp_ws_url.is_some()
                || udp_xhttp_url.is_some()
                || udp_mode.is_some()
                || vless_ws_url.is_some()
                || vless_xhttp_url.is_some()
                || vless_mode.is_some()
                || section.vless_id.is_some()
            {
                bail!(
                    "uplink {parent_name}: fallbacks[{idx}] (transport=owf) must not set ss/vless fields"
                );
            }
            let Some(ref u) = owf_url else {
                bail!("uplink {parent_name}: fallbacks[{idx}] (transport=owf) requires `owf_url`");
            };
            super::wire_shape::validate_owf_dial_url(
                u,
                &format!("uplink {parent_name}: fallbacks[{idx}]"),
            )?;
            let is_cleartext = u.scheme() == "http";
            let default_owf_mode = if is_cleartext {
                TransportMode::XhttpH2
            } else {
                TransportMode::XhttpH3
            };
            let mode = owf_mode.unwrap_or(default_owf_mode);
            if !matches!(
                mode,
                TransportMode::XhttpH3 | TransportMode::XhttpH2 | TransportMode::XhttpH1
            ) {
                bail!(
                    "uplink {parent_name}: fallbacks[{idx}] (transport=owf) only supports owf_mode `xhttp_h3`, `xhttp_h2`, or `xhttp_h1`, got {mode}"
                );
            }
            if is_cleartext && mode == TransportMode::XhttpH3 {
                bail!(
                    "uplink {parent_name}: fallbacks[{idx}] owf_mode=xhttp_h3 requires an https:// `owf_url`"
                );
            }
            #[cfg(not(feature = "h3"))]
            if mode == TransportMode::XhttpH3 {
                bail!(
                    "uplink {parent_name}: fallbacks[{idx}] owf_mode={mode} requires the `h3` feature"
                );
            }
            if !outline_wire::owf::is_valid_cookie_name(&owf_cookie_name) {
                bail!(
                    "uplink {parent_name}: fallbacks[{idx}] invalid `owf_cookie_name` {owf_cookie_name:?}: must be a non-empty RFC 6265 token"
                );
            }
            if owf_cookie_name == outline_wire::owf::RESERVED_ROOT_AUTH_COOKIE_NAME {
                bail!(
                    "uplink {parent_name}: fallbacks[{idx}] `owf_cookie_name` must not equal reserved root auth cookie {:?}",
                    outline_wire::owf::RESERVED_ROOT_AUTH_COOKIE_NAME
                );
            }
            let raw_secret = section.owf_secret.as_deref().ok_or_else(|| {
                anyhow!(
                    "uplink {parent_name}: fallbacks[{idx}] (transport=owf) requires `owf_secret`"
                )
            })?;
            let secret = parse_owf_secret(raw_secret, || {
                format!("uplink {parent_name}: fallbacks[{idx}] invalid owf_secret")
            })?;
            owf_mode = Some(mode);
            tcp_mode = Some(TransportMode::default());
            udp_mode = Some(TransportMode::default());
            (String::new(), None, Some(secret))
        },
    };

    // Field nulling for fields that don't apply to the chosen transport,
    // mirroring the post-validation shape `UplinkConfig` carries.
    match transport {
        UplinkTransport::Ss => {
            vless_ws_url = None;
            vless_xhttp_url = None;
            owf_url = None;
        },
        UplinkTransport::Vless => {
            tcp_ws_url = None;
            tcp_xhttp_url = None;
            udp_ws_url = None;
            udp_xhttp_url = None;
            owf_url = None;
        },
        UplinkTransport::Owf => {
            tcp_ws_url = None;
            tcp_xhttp_url = None;
            udp_ws_url = None;
            udp_xhttp_url = None;
            vless_ws_url = None;
            vless_xhttp_url = None;
        },
    }

    Ok(FallbackTransport {
        transport,
        tcp_ws_url,
        tcp_xhttp_url,
        tcp_mode: tcp_mode.unwrap_or_default(),
        udp_ws_url,
        udp_xhttp_url,
        udp_mode: udp_mode.unwrap_or_default(),
        vless_ws_url,
        vless_xhttp_url,
        vless_mode: vless_mode.unwrap_or_default(),
        ss_ws_url: section.ss_ws_url.clone(),
        ss_xhttp_url: section.ss_xhttp_url.clone(),
        ss_mode: section.ss_mode,
        vless_id: final_vless_id,
        owf_secret: final_owf_secret,
        owf_url,
        owf_mode: owf_mode.unwrap_or(TransportMode::XhttpH3),
        owf_cookie_name,
        cipher,
        password: final_password,
        fwmark,
        dscp,
        disable_udp_gso,
        ipv6_first,
        ipv4_only,
        fingerprint_profile,
    })
}
