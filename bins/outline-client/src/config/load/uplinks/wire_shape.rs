use anyhow::{Context, Result, anyhow, bail};
use url::Url;

use outline_transport::TransportMode;
use outline_uplink::{OwfShareLink, SsShareLink, UplinkTransport, VlessShareLink};
use shadowsocks_crypto::CipherKind;

fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

pub(super) fn validate_owf_dial_url(url: &Url, context: &str) -> Result<()> {
    if !matches!(url.scheme(), "http" | "https") {
        bail!("{context}: `owf_url` scheme must be http or https, got {:?}", url.scheme());
    }
    if url.scheme() == "http" && !is_loopback_host(url) {
        bail!(
            "{context}: plaintext `owf_url` (http:// / security=none) is allowed only for loopback hosts; \
             OWF frames carry no transport encryption, use https:// (security=tls)"
        );
    }
    if !url.username().is_empty() || url.password().is_some() {
        bail!("{context}: `owf_url` must not contain userinfo");
    }
    if url.host_str().is_none_or(str::is_empty) {
        bail!("{context}: `owf_url` is missing a host");
    }
    if url.port() == Some(0) {
        bail!("{context}: `owf_url` port must be in 1..=65535");
    }
    if url.fragment().is_some() {
        bail!("{context}: `owf_url` must not contain a #fragment");
    }
    let raw_bytes = url.as_str().as_bytes();
    if raw_bytes.iter().any(|&b| b <= 0x20 || b == 0x7f) {
        bail!("{context}: `owf_url` must not contain whitespace or control characters");
    }
    let mut i = 0;
    while i < raw_bytes.len() {
        if raw_bytes[i] == b'%' {
            if i + 2 >= raw_bytes.len()
                || !raw_bytes[i + 1].is_ascii_hexdigit()
                || !raw_bytes[i + 2].is_ascii_hexdigit()
            {
                bail!("{context}: `owf_url` contains malformed percent-encoding");
            }
            let hex = std::str::from_utf8(&raw_bytes[i + 1..i + 3]).expect("ascii hex");
            let decoded = u8::from_str_radix(hex, 16).expect("valid hex");
            if decoded <= 0x20 || decoded == 0x7f {
                bail!(
                    "{context}: `owf_url` must not contain percent-encoded whitespace or control characters"
                );
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    if url.path().trim_end_matches('/').is_empty() {
        bail!("{context}: `owf_url` must have a non-empty normalized path (e.g. /api/v1/sync)");
    }
    let raw_path = url.path();
    let raw_path_lower = raw_path.to_ascii_lowercase();
    if raw_path.contains('{')
        || raw_path.contains('}')
        || raw_path_lower.contains("%7b")
        || raw_path_lower.contains("%7d")
    {
        bail!("{context}: `owf_url` path must not contain braces (`{{`/`}}`)");
    }
    for seg in raw_path.split('/') {
        let lower = seg.to_ascii_lowercase();
        if matches!(seg, "." | "..")
            || matches!(lower.as_str(), "%2e" | "%2e%2e" | ".%2e" | "%2e.")
            || lower.contains("%2f")
            || lower.contains("%5c")
        {
            bail!(
                "{context}: `owf_url` path must not contain dot-segments or encoded path separators ({seg:?})"
            );
        }
    }
    let mut seen_fp = false;
    for (k, v) in url.query_pairs() {
        if k.eq_ignore_ascii_case("pad") || k.eq_ignore_ascii_case("padding") {
            bail!(
                "{context}: OWF `owf_url` does not allow ?{k}= query parameter; OWF padding is always enabled"
            );
        }
        if !k.eq_ignore_ascii_case("fp") {
            bail!("{context}: unsupported OWF query parameter ?{k}=; only ?fp= is allowed");
        }
        if seen_fp {
            bail!("{context}: duplicate ?fp= query parameter in `owf_url`");
        }
        seen_fp = true;
        let trimmed = v.trim();
        if trimmed.is_empty() {
            bail!(
                "{context}: `owf_url` ?fp= must not be empty; expected chrome, firefox, or safari"
            );
        }
        let lower = trimmed.to_ascii_lowercase();
        if !matches!(lower.as_str(), "chrome" | "firefox" | "safari") {
            bail!("{context}: unsupported OWF ?fp={v:?}; expected chrome, firefox, or safari");
        }
    }
    Ok(())
}

pub(super) struct PrimaryWireInput<'a> {
    pub(super) name: &'a str,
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
    pub(super) vless_id: Option<String>,
    /// SS cipher / password as configured explicitly (CLI / TOML). An
    /// `ss://` share link populates these from its userinfo instead — the
    /// two are mutually exclusive. Threaded through here (like `vless_id`)
    /// so `resolve_primary_credentials` sees the link-derived values.
    pub(super) cipher: Option<CipherKind>,
    pub(super) password: Option<String>,
    pub(super) link: Option<String>,
}

pub(super) struct PrimaryWireShape {
    pub(super) link_name: Option<String>,
    pub(super) transport: UplinkTransport,
    pub(super) tcp_ws_url: Option<Url>,
    pub(super) tcp_xhttp_url: Option<Url>,
    pub(super) tcp_mode: TransportMode,
    pub(super) udp_ws_url: Option<Url>,
    pub(super) udp_xhttp_url: Option<Url>,
    pub(super) udp_mode: TransportMode,
    pub(super) vless_ws_url: Option<Url>,
    pub(super) vless_xhttp_url: Option<Url>,
    pub(super) vless_mode: TransportMode,
    pub(super) ss_ws_url: Option<Url>,
    pub(super) ss_xhttp_url: Option<Url>,
    pub(super) ss_mode: Option<TransportMode>,
    pub(super) owf_url: Option<Url>,
    pub(super) owf_mode: TransportMode,
    pub(super) owf_secret: Option<String>,
    pub(super) owf_cookie_name: String,
    pub(super) vless_id: Option<String>,
    /// SS credentials, resolved from either the explicit fields or an
    /// `ss://` share link. Consumed by `resolve_primary_credentials`.
    pub(super) cipher: Option<CipherKind>,
    pub(super) password: Option<String>,
}

/// Which explicit fields the caller carries. A share link makes them
/// redundant, so a set flag aborts the load with a uniform message instead of
/// silently letting one source win over the other.
///
/// `method` / `password` are deliberately checked only against an `ss://`
/// link: an `ss://` URI carries the credentials itself, while a `vless://`
/// uplink may legitimately keep them for its SS fallbacks to inherit.
pub(super) struct LinkConflictFields {
    pub(super) tcp_ws_url: bool,
    pub(super) tcp_xhttp_url: bool,
    pub(super) tcp_mode: bool,
    pub(super) udp_ws_url: bool,
    pub(super) udp_xhttp_url: bool,
    pub(super) udp_mode: bool,
    pub(super) vless_ws_url: bool,
    pub(super) vless_xhttp_url: bool,
    pub(super) vless_mode: bool,
    pub(super) ss_ws_url: bool,
    pub(super) ss_xhttp_url: bool,
    pub(super) ss_mode: bool,
    pub(super) owf_url: bool,
    pub(super) owf_mode: bool,
    pub(super) owf_secret: bool,
    pub(super) owf_cookie_name: bool,
    pub(super) vless_id: bool,
    pub(super) method: bool,
    pub(super) password: bool,
}

/// Wire fields a share-link URI expands into.
pub(super) struct LinkExpansion {
    pub(super) link_name: Option<String>,
    pub(super) transport: UplinkTransport,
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
    pub(super) vless_id: Option<String>,
    pub(super) cipher: Option<CipherKind>,
    pub(super) password: Option<String>,
}

fn reject_conflicting_fields(
    context: &str,
    scheme_label: &str,
    checks: &[(bool, &str)],
) -> Result<()> {
    for &(set, field) in checks {
        if set {
            bail!(
                "{context}: `{field}` is mutually exclusive with {scheme_label} `link`; remove one"
            );
        }
    }
    Ok(())
}

/// Expand an `owf://` / `vless://` / `ss://` share link into wire fields.
///
/// Shared by the primary wire (`[[outline.uplinks]] link`) and the fallback
/// pre-pass (`[[outline.uplinks.fallbacks]] link`) so both surfaces agree on
/// which transport a link implies, which explicit fields it conflicts with and
/// how that conflict reads. `context` prefixes every error — `uplink edge-1`
/// or `uplink edge-1: fallbacks[2]`.
pub(super) fn expand_share_link(
    context: &str,
    link: &str,
    declared: Option<UplinkTransport>,
    conflicts: LinkConflictFields,
) -> Result<LinkExpansion> {
    let trimmed = link.trim();
    if trimmed
        .get(..6)
        .is_some_and(|head| head.eq_ignore_ascii_case("owf://"))
    {
        let parsed = OwfShareLink::parse(trimmed)
            .with_context(|| format!("{context}: invalid owf share link"))?;
        reject_conflicting_fields(
            context,
            "an `owf://`",
            &[
                (conflicts.owf_url, "owf_url"),
                (conflicts.owf_mode, "owf_mode"),
                (conflicts.owf_secret, "owf_secret"),
                (conflicts.owf_cookie_name, "owf_cookie_name"),
                (conflicts.vless_id, "vless_id"),
                (conflicts.vless_ws_url, "vless_ws_url"),
                (conflicts.vless_xhttp_url, "vless_xhttp_url"),
                (conflicts.vless_mode, "vless_mode"),
                (conflicts.ss_ws_url, "ss_ws_url"),
                (conflicts.ss_xhttp_url, "ss_xhttp_url"),
                (conflicts.ss_mode, "ss_mode"),
                (conflicts.tcp_ws_url, "tcp_ws_url"),
                (conflicts.tcp_xhttp_url, "tcp_xhttp_url"),
                (conflicts.tcp_mode, "tcp_mode"),
                (conflicts.udp_ws_url, "udp_ws_url"),
                (conflicts.udp_xhttp_url, "udp_xhttp_url"),
                (conflicts.udp_mode, "udp_mode"),
            ],
        )?;
        match declared {
            None | Some(UplinkTransport::Owf) => {},
            Some(other) => bail!(
                "{context}: an `owf://` `link` only applies to transport=owf, but transport={other} was set"
            ),
        }
        // Without `h3` compiled in, an `owf://` link with no explicit `?alpn=`
        // starts at the top of the available ladder (`xhttp_h2`), whereas an
        // explicit `?alpn=h3` still triggers the normal `requires the h3 feature` gate.
        #[cfg(not(feature = "h3"))]
        let owf_mode = if !parsed.explicit_alpn && parsed.mode == TransportMode::XhttpH3 {
            TransportMode::XhttpH2
        } else {
            parsed.mode
        };
        #[cfg(feature = "h3")]
        let owf_mode = parsed.mode;
        Ok(LinkExpansion {
            link_name: parsed.name,
            transport: UplinkTransport::Owf,
            vless_ws_url: None,
            vless_xhttp_url: None,
            vless_mode: None,
            ss_ws_url: None,
            ss_xhttp_url: None,
            ss_mode: None,
            owf_url: Some(parsed.owf_url),
            owf_mode: Some(owf_mode),
            owf_secret: Some(parsed.secret),
            owf_cookie_name: Some(parsed.cookie_name),
            vless_id: None,
            cipher: None,
            password: None,
        })
    } else if trimmed
        .get(..5)
        .is_some_and(|head| head.eq_ignore_ascii_case("ss://"))
    {
        let parsed = SsShareLink::parse(trimmed)
            .with_context(|| format!("{context}: invalid ss share link"))?;
        // An `ss://` link carries a combined-path carrier *and* the
        // credentials, so it conflicts with every explicit wire field.
        reject_conflicting_fields(
            context,
            "an `ss://`",
            &[
                (conflicts.vless_id, "vless_id"),
                (conflicts.vless_ws_url, "vless_ws_url"),
                (conflicts.vless_xhttp_url, "vless_xhttp_url"),
                (conflicts.vless_mode, "vless_mode"),
                (conflicts.ss_ws_url, "ss_ws_url"),
                (conflicts.ss_xhttp_url, "ss_xhttp_url"),
                (conflicts.ss_mode, "ss_mode"),
                (conflicts.owf_url, "owf_url"),
                (conflicts.owf_mode, "owf_mode"),
                (conflicts.owf_secret, "owf_secret"),
                (conflicts.owf_cookie_name, "owf_cookie_name"),
                (conflicts.method, "method"),
                (conflicts.password, "password"),
                (conflicts.tcp_ws_url, "tcp_ws_url"),
                (conflicts.tcp_xhttp_url, "tcp_xhttp_url"),
                (conflicts.tcp_mode, "tcp_mode"),
                (conflicts.udp_ws_url, "udp_ws_url"),
                (conflicts.udp_xhttp_url, "udp_xhttp_url"),
                (conflicts.udp_mode, "udp_mode"),
            ],
        )?;
        match declared {
            None | Some(UplinkTransport::Ss) => {},
            Some(other) => bail!(
                "{context}: an `ss://` `link` only applies to transport=ss, but transport={other} was set"
            ),
        }
        Ok(LinkExpansion {
            link_name: parsed.name,
            transport: UplinkTransport::Ss,
            vless_ws_url: None,
            vless_xhttp_url: None,
            vless_mode: None,
            ss_ws_url: parsed.ss_ws_url,
            ss_xhttp_url: parsed.ss_xhttp_url,
            ss_mode: Some(parsed.mode),
            owf_url: None,
            owf_mode: None,
            owf_secret: None,
            owf_cookie_name: None,
            vless_id: None,
            cipher: Some(parsed.cipher),
            password: Some(parsed.password),
        })
    } else {
        let parsed = VlessShareLink::parse(trimmed)
            .with_context(|| format!("{context}: invalid vless share link"))?;
        reject_conflicting_fields(
            context,
            "a",
            &[
                (conflicts.vless_id, "vless_id"),
                (conflicts.vless_ws_url, "vless_ws_url"),
                (conflicts.vless_xhttp_url, "vless_xhttp_url"),
                (conflicts.vless_mode, "vless_mode"),
                (conflicts.ss_ws_url, "ss_ws_url"),
                (conflicts.ss_xhttp_url, "ss_xhttp_url"),
                (conflicts.ss_mode, "ss_mode"),
                (conflicts.owf_url, "owf_url"),
                (conflicts.owf_mode, "owf_mode"),
                (conflicts.owf_secret, "owf_secret"),
                (conflicts.owf_cookie_name, "owf_cookie_name"),
                (conflicts.tcp_ws_url, "tcp_ws_url"),
                (conflicts.tcp_xhttp_url, "tcp_xhttp_url"),
                (conflicts.tcp_mode, "tcp_mode"),
                (conflicts.udp_ws_url, "udp_ws_url"),
                (conflicts.udp_xhttp_url, "udp_xhttp_url"),
                (conflicts.udp_mode, "udp_mode"),
            ],
        )?;
        match declared {
            None | Some(UplinkTransport::Vless) => {},
            Some(other) => bail!(
                "{context}: a `vless://` `link` only applies to transport=vless, but transport={other} was set"
            ),
        }
        Ok(LinkExpansion {
            link_name: parsed.name,
            transport: UplinkTransport::Vless,
            vless_ws_url: parsed.vless_ws_url,
            vless_xhttp_url: parsed.vless_xhttp_url,
            vless_mode: Some(parsed.mode),
            ss_ws_url: None,
            ss_xhttp_url: None,
            ss_mode: None,
            owf_url: None,
            owf_mode: None,
            owf_secret: None,
            owf_cookie_name: None,
            vless_id: Some(parsed.uuid),
            cipher: None,
            password: None,
        })
    }
}

pub(super) fn resolve_primary_wire_shape(input: PrimaryWireInput<'_>) -> Result<PrimaryWireShape> {
    let PrimaryWireInput {
        name,
        transport,
        tcp_ws_url,
        tcp_xhttp_url,
        tcp_mode,
        udp_ws_url,
        udp_xhttp_url,
        udp_mode,
        mut vless_ws_url,
        mut vless_xhttp_url,
        mut vless_mode,
        mut ss_ws_url,
        mut ss_xhttp_url,
        mut ss_mode,
        mut owf_url,
        mut owf_mode,
        mut owf_secret,
        mut owf_cookie_name,
        mut vless_id,
        mut cipher,
        mut password,
        link,
    } = input;

    // `link = "owf://..."` / `"vless://..."` / `"ss://..."` populates the
    // matching transport fields from a single share-link URI. We do this
    // before the transport-default fold so a bare `link` entry implies its
    // transport (`owf`, `vless`, or `ss`) without the user saying so twice.
    let mut link_name = None;
    let transport = if let Some(raw_link) = link.as_deref() {
        let expansion = expand_share_link(
            &format!("uplink {name}"),
            raw_link,
            transport,
            LinkConflictFields {
                tcp_ws_url: tcp_ws_url.is_some(),
                tcp_xhttp_url: tcp_xhttp_url.is_some(),
                tcp_mode: tcp_mode.is_some(),
                udp_ws_url: udp_ws_url.is_some(),
                udp_xhttp_url: udp_xhttp_url.is_some(),
                udp_mode: udp_mode.is_some(),
                vless_ws_url: vless_ws_url.is_some(),
                vless_xhttp_url: vless_xhttp_url.is_some(),
                vless_mode: vless_mode.is_some(),
                ss_ws_url: ss_ws_url.is_some(),
                ss_xhttp_url: ss_xhttp_url.is_some(),
                ss_mode: ss_mode.is_some(),
                owf_url: owf_url.is_some(),
                owf_mode: owf_mode.is_some(),
                owf_secret: owf_secret.is_some(),
                owf_cookie_name: owf_cookie_name.is_some(),
                vless_id: vless_id.is_some(),
                method: cipher.is_some(),
                password: password.is_some(),
            },
        )?;
        link_name = expansion.link_name;
        vless_ws_url = expansion.vless_ws_url;
        vless_xhttp_url = expansion.vless_xhttp_url;
        vless_mode = expansion.vless_mode;
        ss_ws_url = expansion.ss_ws_url;
        ss_xhttp_url = expansion.ss_xhttp_url;
        ss_mode = expansion.ss_mode;
        owf_url = expansion.owf_url;
        owf_mode = expansion.owf_mode;
        owf_secret = expansion.owf_secret;
        owf_cookie_name = expansion.owf_cookie_name;
        vless_id = expansion.vless_id;
        if expansion.cipher.is_some() {
            cipher = expansion.cipher;
        }
        if expansion.password.is_some() {
            password = expansion.password;
        }
        expansion.transport
    } else {
        transport.unwrap_or_default()
    };

    // Combined-path SS: `ss_xhttp_url` / `ss_ws_url` carry BOTH legs on one
    // URL, with `ss_mode` as the single carrier mode. Validate the shape here
    // (mutual exclusion + carrier consistency) before the per-transport gate;
    // a combined uplink then short-circuits the split SS branch below.
    let combined_ss =
        matches!(transport, UplinkTransport::Ss) && (ss_xhttp_url.is_some() || ss_ws_url.is_some());
    if combined_ss {
        if ss_xhttp_url.is_some() && ss_ws_url.is_some() {
            bail!(
                "uplink {name}: `ss_xhttp_url` and `ss_ws_url` are mutually exclusive — pick one combined carrier"
            );
        }
        if tcp_ws_url.is_some()
            || tcp_xhttp_url.is_some()
            || udp_ws_url.is_some()
            || udp_xhttp_url.is_some()
        {
            bail!(
                "uplink {name}: combined `ss_xhttp_url`/`ss_ws_url` is mutually exclusive with the split `tcp_*`/`udp_*` URL fields — remove the split URLs"
            );
        }
        let m = ss_mode.ok_or_else(|| {
            anyhow!("uplink {name}: combined `ss_xhttp_url`/`ss_ws_url` requires `ss_mode`")
        })?;
        #[cfg(not(feature = "h3"))]
        if matches!(m, TransportMode::XhttpH3 | TransportMode::WsH3) {
            bail!(
                "uplink {name}: ss_mode={m} requires the `h3` feature; \
                 rebuild with `--features h3` or pick a non-h3 mode"
            );
        }
        if ss_xhttp_url.is_some() && !m.is_xhttp() {
            bail!(
                "uplink {name}: `ss_xhttp_url` requires an XHTTP `ss_mode` (xhttp_h1/h2/h3), got {m}"
            );
        }
        if ss_ws_url.is_some() && m.is_xhttp() {
            bail!("uplink {name}: `ss_ws_url` requires a WS `ss_mode` (ws_h1/h2/h3), got {m}");
        }
    } else if ss_mode.is_some() || ss_xhttp_url.is_some() || ss_ws_url.is_some() {
        bail!(
            "uplink {name}: `ss_xhttp_url` / `ss_ws_url` / `ss_mode` are combined-path SS fields — valid only for transport=ss, and `ss_mode` requires one of the ss URLs"
        );
    }

    if transport != UplinkTransport::Owf
        && (owf_url.is_some()
            || owf_mode.is_some()
            || owf_secret.is_some()
            || owf_cookie_name.is_some())
    {
        bail!(
            "uplink {name}: `owf_url`/`owf_mode`/`owf_secret`/`owf_cookie_name` are only valid for transport=owf"
        );
    }

    // Per-transport field gating: each transport owns a disjoint subset of
    // the WS/socket fields. Cross-population is rejected at parse time so
    // misconfiguration surfaces as a clear error rather than a confusing
    // dial failure later.
    let (
        tcp_ws_url,
        tcp_xhttp_url,
        tcp_mode,
        udp_ws_url,
        udp_xhttp_url,
        udp_mode,
        vless_ws_url,
        vless_xhttp_url,
        vless_mode,
    ) = match transport {
        UplinkTransport::Ss if combined_ss => {
            // Validated above: exactly one `ss_*_url`, `ss_mode` set + carrier
            // consistent, split fields empty. Both legs ride `ss_mode`; the
            // split URL fields stay None and the combined URLs pass through to
            // `PrimaryWireShape` (read back via `combined_ss_url`).
            let m = ss_mode.expect("combined_ss implies ss_mode (validated above)");
            (None, None, m, None, None, m, None, None, TransportMode::default())
        },
        UplinkTransport::Ss => {
            if vless_ws_url.is_some() || vless_xhttp_url.is_some() || vless_mode.is_some() {
                bail!(
                    "uplink {name}: `vless_ws_url`/`vless_xhttp_url`/`vless_mode` are only valid for transport=vless"
                );
            }
            let mode = tcp_mode.unwrap_or_default();
            let udp_mode = udp_mode.unwrap_or_default();
            // `xhttp_h3` / `ws_h3` need the QUIC + h3 stack behind the
            // optional `h3` feature on this binary (slim builds omit it).
            // Both the TCP and UDP carriers are checked.
            #[cfg(not(feature = "h3"))]
            for m in [mode, udp_mode] {
                if matches!(m, TransportMode::XhttpH3 | TransportMode::WsH3) {
                    bail!(
                        "uplink {name}: mode={m} requires the `h3` feature; \
                         rebuild with `--features h3` (the default profile already enables it) \
                         or pick a non-h3 mode"
                    );
                }
            }
            // Carrier ↔ URL cross-check: an XHTTP mode dials `*_xhttp_url`,
            // a WS mode dials `*_ws_url`. TCP requires the matching URL;
            // reject the other so a misconfig surfaces here, not at dial time.
            let (tcp_ws_url, tcp_xhttp_url) = if mode.is_xhttp() {
                if tcp_ws_url.is_some() {
                    bail!(
                        "uplink {name}: transport=ss with mode={mode} dials `tcp_xhttp_url`; remove `tcp_ws_url`"
                    );
                }
                let xhttp = tcp_xhttp_url.ok_or_else(|| {
                    anyhow!("uplink {name}: transport=ss with mode={mode} requires `tcp_xhttp_url`")
                })?;
                (None, Some(xhttp))
            } else {
                if tcp_xhttp_url.is_some() {
                    bail!(
                        "uplink {name}: transport=ss with mode={mode} dials `tcp_ws_url`; remove `tcp_xhttp_url`"
                    );
                }
                let ws = tcp_ws_url.ok_or_else(|| {
                    anyhow!("uplink {name}: transport=ss with mode={mode} requires `tcp_ws_url`")
                })?;
                (Some(ws), None)
            };
            // UDP is optional for SS (a TCP-only uplink leaves both unset),
            // so we only reject the wrong-URL-for-mode pairing — we do not
            // require a UDP URL.
            let (udp_ws_url, udp_xhttp_url) = if udp_mode.is_xhttp() {
                if udp_ws_url.is_some() {
                    bail!(
                        "uplink {name}: transport=ss with udp_mode={udp_mode} dials `udp_xhttp_url`; remove `udp_ws_url`"
                    );
                }
                (None, udp_xhttp_url)
            } else {
                if udp_xhttp_url.is_some() {
                    bail!(
                        "uplink {name}: transport=ss with udp_mode={udp_mode} dials `udp_ws_url`; remove `udp_xhttp_url`"
                    );
                }
                (udp_ws_url, None)
            };
            (
                tcp_ws_url,
                tcp_xhttp_url,
                mode,
                udp_ws_url,
                udp_xhttp_url,
                udp_mode,
                None,
                None,
                TransportMode::default(),
            )
        },
        UplinkTransport::Vless => {
            if tcp_ws_url.is_some()
                || tcp_xhttp_url.is_some()
                || tcp_mode.is_some()
                || udp_ws_url.is_some()
                || udp_xhttp_url.is_some()
                || udp_mode.is_some()
            {
                bail!(
                    "uplink {name}: `tcp_ws_url`/`tcp_xhttp_url`/`tcp_mode`/`udp_ws_url`/`udp_xhttp_url`/`udp_mode` are not valid for transport=vless; use `vless_ws_url`/`vless_xhttp_url`/`vless_mode` instead (the VLESS server exposes a single path for both TCP and UDP)"
                );
            }
            let mode = vless_mode.unwrap_or_default();
            // `xhttp_h3` and `ws_h3` both need the QUIC + h3 stack that lives
            // behind the optional `h3` feature on this binary.
            #[cfg(not(feature = "h3"))]
            if matches!(mode, TransportMode::XhttpH3 | TransportMode::WsH3) {
                bail!(
                    "uplink {name}: mode={mode} requires the `h3` feature; \
                     rebuild with `--features h3` (the default profile already enables it) \
                     or pick a non-h3 mode"
                );
            }
            // Cross-check: the URL field carrying the dial target must match
            // the chosen mode. Forgetting either is a common mistake; surface
            // it as a clear error rather than a confusing dial-time failure.
            let needs_xhttp_url = matches!(
                mode,
                TransportMode::XhttpH1 | TransportMode::XhttpH2 | TransportMode::XhttpH3
            );
            let needs_ws_url = !needs_xhttp_url;
            if needs_ws_url && vless_ws_url.is_none() {
                bail!("uplink {name}: transport=vless with mode={mode} requires `vless_ws_url`");
            }
            if needs_xhttp_url && vless_xhttp_url.is_none() {
                bail!("uplink {name}: transport=vless with mode={mode} requires `vless_xhttp_url`");
            }
            (
                None,
                None,
                TransportMode::default(),
                None,
                None,
                TransportMode::default(),
                vless_ws_url,
                vless_xhttp_url,
                mode,
            )
        },
        UplinkTransport::Owf => {
            if tcp_ws_url.is_some()
                || tcp_xhttp_url.is_some()
                || tcp_mode.is_some()
                || udp_ws_url.is_some()
                || udp_xhttp_url.is_some()
                || udp_mode.is_some()
                || vless_ws_url.is_some()
                || vless_xhttp_url.is_some()
                || vless_mode.is_some()
            {
                bail!(
                    "uplink {name}: `tcp_*`/`udp_*`/`vless_*` fields are not valid for transport=owf; use `owf_url`/`owf_mode`/`owf_secret`"
                );
            }
            let Some(ref u) = owf_url else {
                bail!("uplink {name}: transport=owf requires `owf_url`");
            };
            validate_owf_dial_url(u, &format!("uplink {name}"))?;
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
                    "uplink {name}: transport=owf only supports owf_mode `xhttp_h3`, `xhttp_h2`, or `xhttp_h1`, got {mode}"
                );
            }
            if is_cleartext && mode == TransportMode::XhttpH3 {
                bail!("uplink {name}: owf_mode=xhttp_h3 requires an https:// `owf_url`");
            }
            #[cfg(not(feature = "h3"))]
            if mode == TransportMode::XhttpH3 {
                bail!(
                    "uplink {name}: owf_mode={mode} requires the `h3` feature; \
                     rebuild with `--features h3` (the default profile already enables it) \
                     or pick `xhttp_h2`"
                );
            }
            owf_mode = Some(mode);
            (
                None,
                None,
                TransportMode::default(),
                None,
                None,
                TransportMode::default(),
                None,
                None,
                TransportMode::default(),
            )
        },
    };

    let owf_mode = owf_mode.unwrap_or(TransportMode::XhttpH3);
    let owf_cookie_name =
        owf_cookie_name.unwrap_or_else(|| outline_wire::owf::DEFAULT_COOKIE_NAME.to_owned());
    if transport == UplinkTransport::Owf {
        if !outline_wire::owf::is_valid_cookie_name(&owf_cookie_name) {
            bail!(
                "uplink {name}: invalid `owf_cookie_name` {owf_cookie_name:?}: must be a non-empty RFC 6265 token"
            );
        }
        if owf_cookie_name == outline_wire::owf::RESERVED_ROOT_AUTH_COOKIE_NAME {
            bail!(
                "uplink {name}: `owf_cookie_name` must not equal reserved root auth cookie {:?}",
                outline_wire::owf::RESERVED_ROOT_AUTH_COOKIE_NAME
            );
        }
    }

    Ok(PrimaryWireShape {
        link_name,
        transport,
        tcp_ws_url,
        tcp_xhttp_url,
        tcp_mode,
        udp_ws_url,
        udp_xhttp_url,
        udp_mode,
        vless_ws_url,
        vless_xhttp_url,
        vless_mode,
        ss_ws_url,
        ss_xhttp_url,
        ss_mode,
        owf_url,
        owf_mode,
        owf_secret,
        owf_cookie_name,
        vless_id,
        cipher,
        password,
    })
}
