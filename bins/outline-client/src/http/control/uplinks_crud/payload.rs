//! Wire types for the `/control/uplinks` CRUD endpoints and the
//! `UplinkPayload ↔ toml_edit::Table ↔ UplinkSection` conversions
//! shared by the create/update handlers.

use serde::{Deserialize, Serialize};
use toml_edit::{ArrayOfTables, Item, Table, Value};

use crate::config::UplinkSection;
use crate::http::control::config_edit::render_table_with_arrays;
// Re-exported (not just imported): `list.rs` and the uplinks tests reach this
// through `super::payload::table_to_json`, matching the original `pub(super)
// fn` visibility now that the implementation lives in `config_edit`.
pub(super) use crate::http::control::config_edit::table_to_json;

/// JSON payload accepted by the CRUD endpoints. Intentionally mirrors
/// `UplinkSection` so users can round-trip config fields. Field semantics
/// match the TOML config (see `config::schema::UplinkSection`).
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UplinkPayload {
    pub(crate) name: Option<String>,
    pub(crate) transport: Option<String>,
    pub(crate) tcp_ws_url: Option<String>,
    pub(crate) tcp_xhttp_url: Option<String>,
    pub(crate) tcp_mode: Option<String>,
    pub(crate) udp_ws_url: Option<String>,
    pub(crate) udp_xhttp_url: Option<String>,
    pub(crate) udp_mode: Option<String>,
    pub(crate) vless_ws_url: Option<String>,
    pub(crate) vless_xhttp_url: Option<String>,
    pub(crate) vless_mode: Option<String>,
    /// `transport = "ss"` combined-path mode: one URL for both legs (server
    /// splits by a hidden session-id / token bit). `ss_xhttp_url` = XHTTP,
    /// `ss_ws_url` = WS; `ss_mode` is the single carrier mode.
    pub(crate) ss_ws_url: Option<String>,
    pub(crate) ss_xhttp_url: Option<String>,
    pub(crate) ss_mode: Option<String>,
    pub(crate) owf_url: Option<String>,
    pub(crate) owf_mode: Option<String>,
    pub(crate) owf_secret: Option<String>,
    pub(crate) owf_cookie_name: Option<String>,
    /// Share-link URI (`owf://…`, `vless://…`, or `ss://…`); expanded into the
    /// matching transport's fields at load time (`owf_*` for OWF, `vless_*` for
    /// VLESS, combined-path `ss_*` + `method`/`password` for SS). Mutually
    /// exclusive with the matching transport's explicit fields. The `share_link`
    /// alias keeps API ergonomics close to other VPN tooling where the field is
    /// commonly named that way.
    #[serde(alias = "share_link")]
    pub(crate) link: Option<String>,
    pub(crate) method: Option<String>,
    pub(crate) password: Option<String>,
    pub(crate) weight: Option<f64>,
    pub(crate) fwmark: Option<u32>,
    #[serde(
        default,
        deserialize_with = "crate::http::control::config_edit::deserialize_optional_nullable_u8"
    )]
    pub(crate) dscp: Option<Option<u8>>,
    pub(crate) disable_udp_gso: Option<bool>,
    pub(crate) ipv6_first: Option<bool>,
    pub(crate) ipv4_only: Option<bool>,
    pub(crate) vless_id: Option<String>,
    pub(crate) fingerprint_profile: Option<String>,
    pub(crate) shuffle_wires: Option<bool>,
    pub(crate) shuffle_timer: Option<String>,
    pub(crate) carrier_downgrade: Option<bool>,
    pub(crate) padding: Option<bool>,
    pub(crate) allow_exit: Option<bool>,
    /// Per-uplink fallback transports — the wire-shape list rendered as
    /// `[[outline.uplinks.fallbacks]]` in the TOML config. When set in a
    /// PATCH request, the payload **replaces** the entire fallbacks array
    /// (no per-entry merging — fallback identity is positional, so a partial
    /// merge would be ambiguous). To remove all fallbacks, send an empty
    /// array `[]`. Field stays `Option<...>` so omitting it from a PATCH
    /// leaves the existing fallbacks untouched.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) fallbacks: Option<Vec<FallbackPayload>>,
}

/// JSON wire shape for one fallback wire — same fields as the TOML
/// `[[outline.uplinks.fallbacks]]` block (no `name` / `weight` / `group`;
/// those belong to the parent uplink). Mirrors
/// `crate::config::schema::FallbackSection`. Validation happens through
/// the same `UplinkSection → ResolvedUplinkInput::try_into` pipeline as
/// the TOML loader, so error messages stay consistent across the two
/// surfaces.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FallbackPayload {
    /// `ss` / `vless` / `owf`. Optional when `link` is set — the URI scheme
    /// picks the transport, mirroring `[[outline.uplinks.fallbacks]]` in the TOML.
    pub(crate) transport: Option<String>,
    /// Share-link URI for this wire (`owf://…` / `vless://…` / `ss://…`). Same
    /// semantics as `UplinkPayload::link`, applied to a single fallback wire.
    #[serde(alias = "share_link")]
    pub(crate) link: Option<String>,
    pub(crate) tcp_ws_url: Option<String>,
    pub(crate) tcp_xhttp_url: Option<String>,
    pub(crate) tcp_mode: Option<String>,
    pub(crate) udp_ws_url: Option<String>,
    pub(crate) udp_xhttp_url: Option<String>,
    pub(crate) udp_mode: Option<String>,
    pub(crate) vless_ws_url: Option<String>,
    pub(crate) vless_xhttp_url: Option<String>,
    pub(crate) vless_mode: Option<String>,
    pub(crate) ss_ws_url: Option<String>,
    pub(crate) ss_xhttp_url: Option<String>,
    pub(crate) ss_mode: Option<String>,
    pub(crate) owf_url: Option<String>,
    pub(crate) owf_mode: Option<String>,
    pub(crate) owf_secret: Option<String>,
    pub(crate) owf_cookie_name: Option<String>,
    pub(crate) method: Option<String>,
    pub(crate) password: Option<String>,
    pub(crate) fwmark: Option<u32>,
    pub(crate) dscp: Option<u8>,
    pub(crate) disable_udp_gso: Option<bool>,
    pub(crate) ipv6_first: Option<bool>,
    pub(crate) ipv4_only: Option<bool>,
    pub(crate) vless_id: Option<String>,
    pub(crate) fingerprint_profile: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(super) struct CreateBody {
    pub(super) group: String,
    pub(super) uplink: UplinkPayload,
}

#[derive(Debug, Deserialize)]
pub(super) struct UpdateBody {
    pub(super) group: String,
    pub(super) name: String,
    pub(super) patch: UplinkPayload,
}

#[derive(Debug, Deserialize)]
pub(super) struct DeleteBody {
    pub(super) group: String,
    pub(super) name: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct ReorderBody {
    pub(super) group: String,
    pub(super) name: String,
    /// Target position of `name` among its group's uplinks (0-based, in
    /// declaration order). Out-of-range is rejected. Uplink order is
    /// cosmetic — active-uplink selection is by `weight`/RTT, not position —
    /// so this only rewrites the on-disk/display order within the group.
    pub(super) to: usize,
}

#[derive(Debug, Serialize)]
pub(super) struct MutationResponse {
    pub(super) group: String,
    pub(super) name: String,
    pub(super) action: &'static str,
    /// Whether clients should call `/control/apply` to activate this
    /// staged config-file change without restarting the process.
    pub(super) apply_required: bool,
    /// Back-compat activation hint for control states that cannot hot-apply.
    pub(super) restart_required: bool,
}

impl MutationResponse {
    pub(super) fn staged(
        group: String,
        name: String,
        action: &'static str,
        hot_apply_available: bool,
    ) -> Self {
        Self {
            group,
            name,
            action,
            apply_required: hot_apply_available,
            restart_required: !hot_apply_available,
        }
    }
}

#[derive(Debug, Serialize)]
pub(super) struct UplinkListEntry {
    pub(super) group: String,
    pub(super) name: String,
    pub(super) index: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) config: Option<serde_json::Value>,
}

#[derive(Debug, Serialize)]
pub(super) struct UplinkListResponse {
    pub(super) uplinks: Vec<UplinkListEntry>,
}

pub(super) fn payload_to_table(payload: &UplinkPayload) -> Table {
    let mut tbl = Table::new();
    fn set_str(tbl: &mut Table, key: &str, value: Option<&str>) {
        if let Some(v) = value {
            tbl.insert(key, Item::Value(Value::from(v)));
        }
    }
    set_str(&mut tbl, "name", payload.name.as_deref());
    set_str(&mut tbl, "transport", payload.transport.as_deref());
    set_str(&mut tbl, "tcp_ws_url", payload.tcp_ws_url.as_deref());
    set_str(&mut tbl, "tcp_xhttp_url", payload.tcp_xhttp_url.as_deref());
    set_str(&mut tbl, "tcp_mode", payload.tcp_mode.as_deref());
    set_str(&mut tbl, "udp_ws_url", payload.udp_ws_url.as_deref());
    set_str(&mut tbl, "udp_xhttp_url", payload.udp_xhttp_url.as_deref());
    set_str(&mut tbl, "udp_mode", payload.udp_mode.as_deref());
    set_str(&mut tbl, "vless_ws_url", payload.vless_ws_url.as_deref());
    set_str(&mut tbl, "vless_xhttp_url", payload.vless_xhttp_url.as_deref());
    set_str(&mut tbl, "vless_mode", payload.vless_mode.as_deref());
    set_str(&mut tbl, "ss_ws_url", payload.ss_ws_url.as_deref());
    set_str(&mut tbl, "ss_xhttp_url", payload.ss_xhttp_url.as_deref());
    set_str(&mut tbl, "ss_mode", payload.ss_mode.as_deref());
    set_str(&mut tbl, "owf_url", payload.owf_url.as_deref());
    set_str(&mut tbl, "owf_mode", payload.owf_mode.as_deref());
    set_str(&mut tbl, "owf_secret", payload.owf_secret.as_deref());
    set_str(&mut tbl, "owf_cookie_name", payload.owf_cookie_name.as_deref());
    set_str(&mut tbl, "link", payload.link.as_deref());
    set_str(&mut tbl, "method", payload.method.as_deref());
    set_str(&mut tbl, "password", payload.password.as_deref());
    if let Some(w) = payload.weight {
        tbl.insert("weight", Item::Value(Value::from(w)));
    }
    if let Some(fw) = payload.fwmark {
        tbl.insert("fwmark", Item::Value(Value::from(fw as i64)));
    }
    if let Some(Some(d)) = payload.dscp {
        tbl.insert("dscp", Item::Value(Value::from(i64::from(d))));
    }
    if let Some(v) = payload.disable_udp_gso {
        tbl.insert("disable_udp_gso", Item::Value(Value::from(v)));
    }
    if let Some(v) = payload.ipv6_first {
        tbl.insert("ipv6_first", Item::Value(Value::from(v)));
    }
    if let Some(v) = payload.ipv4_only {
        tbl.insert("ipv4_only", Item::Value(Value::from(v)));
    }
    set_str(&mut tbl, "vless_id", payload.vless_id.as_deref());
    set_str(&mut tbl, "fingerprint_profile", payload.fingerprint_profile.as_deref());
    if let Some(v) = payload.shuffle_wires {
        tbl.insert("shuffle_wires", Item::Value(Value::from(v)));
    }
    if let Some(v) = payload.shuffle_timer.as_deref()
        && !v.trim().is_empty()
    {
        tbl.insert("shuffle_timer", Item::Value(Value::from(v.trim())));
    }
    if let Some(v) = payload.carrier_downgrade {
        tbl.insert("carrier_downgrade", Item::Value(Value::from(v)));
    }
    if let Some(v) = payload.padding {
        tbl.insert("padding", Item::Value(Value::from(v)));
    }
    if let Some(v) = payload.allow_exit {
        tbl.insert("allow_exit", Item::Value(Value::from(v)));
    }
    if let Some(fallbacks) = payload.fallbacks.as_ref() {
        tbl.insert("fallbacks", Item::ArrayOfTables(fallbacks_to_array(fallbacks)));
    }
    tbl
}

const REDACTED_SENTINEL: &str = "[REDACTED]";

fn unredact_secret(incoming: &str, existing: Option<&str>) -> String {
    if incoming == REDACTED_SENTINEL
        && let Some(old) = existing
    {
        return old.to_string();
    }
    incoming.to_string()
}

fn unredact_link_or_url(incoming: &str, existing: Option<&str>) -> String {
    if !incoming.contains(REDACTED_SENTINEL) {
        return incoming.to_string();
    }
    let Some(old) = existing else {
        return incoming.to_string();
    };
    if incoming == redact_link_or_url(old) {
        return old.to_string();
    }
    if let Some((in_scheme, in_rest)) = incoming.split_once("://")
        && let Some((in_user, in_after_at)) = in_rest.split_once('@')
        && in_user == REDACTED_SENTINEL
        && let Some((old_scheme, old_rest)) = old.split_once("://")
        && in_scheme.eq_ignore_ascii_case(old_scheme)
        && let Some((old_user, _)) = old_rest.split_once('@')
    {
        return format!("{in_scheme}://{old_user}@{in_after_at}");
    }
    incoming.to_string()
}

fn extract_owf_secret_from_link(link: &str) -> Option<String> {
    let trimmed = link.trim();
    if let Some((scheme, rest)) = trimmed.split_once("://")
        && scheme.eq_ignore_ascii_case("owf")
        && let Some((userinfo, _)) = rest.split_once('@')
        && !userinfo.is_empty()
        && userinfo != REDACTED_SENTINEL
    {
        return Some(userinfo.to_string());
    }
    None
}

fn owf_url_matches_link(owf_url: &str, link: &str) -> bool {
    let Ok(link_url) = url::Url::parse(link.trim()) else {
        return false;
    };
    if !link_url.scheme().eq_ignore_ascii_case("owf") {
        return false;
    }
    let Ok(explicit_url) = url::Url::parse(owf_url.trim()) else {
        return false;
    };
    link_url.host_str() == explicit_url.host_str()
        && link_url.port().unwrap_or(443) == explicit_url.port_or_known_default().unwrap_or(443)
        && link_url.path() == explicit_url.path()
}

fn fallback_candidate_urls(fb: &FallbackPayload) -> [(&'static str, Option<&str>); 9] {
    [
        ("owf_url", fb.owf_url.as_deref()),
        ("vless_xhttp_url", fb.vless_xhttp_url.as_deref()),
        ("vless_ws_url", fb.vless_ws_url.as_deref()),
        ("ss_xhttp_url", fb.ss_xhttp_url.as_deref()),
        ("ss_ws_url", fb.ss_ws_url.as_deref()),
        ("tcp_xhttp_url", fb.tcp_xhttp_url.as_deref()),
        ("tcp_ws_url", fb.tcp_ws_url.as_deref()),
        ("udp_xhttp_url", fb.udp_xhttp_url.as_deref()),
        ("udp_ws_url", fb.udp_ws_url.as_deref()),
    ]
}

fn fallback_urls_match(fb: &FallbackPayload, t: &Table, require_mode_match: bool) -> bool {
    let mut any_url = false;
    for (field, maybe_url) in fallback_candidate_urls(fb) {
        if let Some(in_url) = maybe_url {
            any_url = true;
            let Some(old_url) = t.get(field).and_then(Item::as_str) else {
                return false;
            };
            if unredact_link_or_url(in_url, Some(old_url)) != old_url {
                return false;
            }
        }
    }
    if !any_url {
        return false;
    }
    if require_mode_match {
        for (mode_key, in_mode) in [
            ("owf_mode", fb.owf_mode.as_deref()),
            ("tcp_mode", fb.tcp_mode.as_deref()),
            ("udp_mode", fb.udp_mode.as_deref()),
            ("vless_mode", fb.vless_mode.as_deref()),
            ("ss_mode", fb.ss_mode.as_deref()),
        ] {
            if let Some(m) = in_mode
                && t.get(mode_key).and_then(Item::as_str) != Some(m)
            {
                return false;
            }
        }
    }
    true
}

fn match_existing_fallbacks<'a>(
    existing: Option<&'a ArrayOfTables>,
    fallbacks: &[FallbackPayload],
) -> Vec<Option<&'a Table>> {
    let Some(arr) = existing else {
        return vec![None; fallbacks.len()];
    };
    let mut used = vec![false; arr.len()];
    let mut matched: Vec<Option<&'a Table>> = vec![None; fallbacks.len()];

    let pick_index = |used: &mut [bool], preferred_idx: usize, pred: &dyn Fn(&Table) -> bool| {
        if preferred_idx < arr.len()
            && !used[preferred_idx]
            && arr.get(preferred_idx).is_some_and(pred)
        {
            used[preferred_idx] = true;
            return arr.get(preferred_idx);
        }
        for (j, tbl) in arr.iter().enumerate() {
            if !used[j] && pred(tbl) {
                used[j] = true;
                return Some(tbl);
            }
        }
        None
    };

    for (idx, fb) in fallbacks.iter().enumerate() {
        if let Some(fb_link) = fb.link.as_deref() {
            if let Some(tbl) = pick_index(&mut used, idx, &|t| {
                t.get("link")
                    .and_then(Item::as_str)
                    .is_some_and(|old_link| redact_link_or_url(old_link) == fb_link)
            }) {
                matched[idx] = Some(tbl);
                continue;
            }
            if fb_link.contains(REDACTED_SENTINEL) {
                // Switching from explicit `owf_url` -> `link` with [REDACTED].
                if let Some(tbl) = pick_index(&mut used, idx, &|t| {
                    t.get("owf_url")
                        .and_then(Item::as_str)
                        .is_some_and(|old_url| owf_url_matches_link(old_url, fb_link))
                }) {
                    matched[idx] = Some(tbl);
                }
            }
        } else {
            if let Some(tbl) = pick_index(&mut used, idx, &|t| fallback_urls_match(fb, t, true)) {
                matched[idx] = Some(tbl);
                continue;
            }
            if let Some(tbl) = pick_index(&mut used, idx, &|t| fallback_urls_match(fb, t, false)) {
                matched[idx] = Some(tbl);
                continue;
            }
            // Switching from `link` -> explicit `owf_url` with [REDACTED].
            if let Some(in_owf_url) = fb.owf_url.as_deref()
                && let Some(tbl) = pick_index(&mut used, idx, &|t| {
                    t.get("link")
                        .and_then(Item::as_str)
                        .is_some_and(|old_link| owf_url_matches_link(in_owf_url, old_link))
                })
            {
                matched[idx] = Some(tbl);
            }
        }
    }
    matched
}

/// Build the `[[outline.uplinks.fallbacks]]` array-of-tables that lives
/// under the parent uplink. Each entry mirrors the TOML schema for
/// `FallbackSection`. Empty fields are omitted so the rendered TOML
/// stays minimal and the schema deserializer applies its defaults.
fn fallbacks_to_array(fallbacks: &[FallbackPayload]) -> ArrayOfTables {
    fallbacks_to_array_with_existing(fallbacks, None)
}

fn fallbacks_to_array_with_existing(
    fallbacks: &[FallbackPayload],
    existing: Option<&ArrayOfTables>,
) -> ArrayOfTables {
    let mut arr = ArrayOfTables::new();
    let matched = match_existing_fallbacks(existing, fallbacks);
    for (idx, fb) in fallbacks.iter().enumerate() {
        let old_tbl = matched[idx];
        let old_str = |key: &str| old_tbl.and_then(|t| t.get(key)).and_then(Item::as_str);
        let mut sub = Table::new();
        fn set_str(tbl: &mut Table, key: &str, value: Option<&str>) {
            if let Some(v) = value {
                tbl.insert(key, Item::Value(Value::from(v)));
            }
        }
        let set_url = |tbl: &mut Table, key: &str, value: Option<&str>| {
            if let Some(v) = value {
                let fallback_link_from_owf = if key == "link" && old_str("link").is_none() {
                    old_str("owf_secret")
                        .map(|sec| format!("owf://{sec}@"))
                        .and_then(|prefix| {
                            v.trim().split_once("://").and_then(|(scheme, rest)| {
                                if scheme.eq_ignore_ascii_case("owf") {
                                    rest.split_once('@')
                                        .map(|(_, after_at)| format!("{prefix}{after_at}"))
                                } else {
                                    None
                                }
                            })
                        })
                } else {
                    None
                };
                let resolved = if let Some(alt) = fallback_link_from_owf.as_deref()
                    && v.contains(REDACTED_SENTINEL)
                {
                    alt.to_string()
                } else {
                    unredact_link_or_url(v, old_str(key))
                };
                tbl.insert(key, Item::Value(Value::from(resolved)));
            }
        };
        let set_secret = |tbl: &mut Table, key: &str, value: Option<&str>| {
            if let Some(v) = value {
                let from_link = if key == "owf_secret" && old_str("owf_secret").is_none() {
                    old_str("link").and_then(extract_owf_secret_from_link)
                } else {
                    None
                };
                let old_effective = old_str(key).or(from_link.as_deref());
                let resolved = unredact_secret(v, old_effective);
                tbl.insert(key, Item::Value(Value::from(resolved)));
            }
        };
        set_str(&mut sub, "transport", fb.transport.as_deref());
        set_url(&mut sub, "link", fb.link.as_deref());
        set_url(&mut sub, "tcp_ws_url", fb.tcp_ws_url.as_deref());
        set_url(&mut sub, "tcp_xhttp_url", fb.tcp_xhttp_url.as_deref());
        set_str(&mut sub, "tcp_mode", fb.tcp_mode.as_deref());
        set_url(&mut sub, "udp_ws_url", fb.udp_ws_url.as_deref());
        set_url(&mut sub, "udp_xhttp_url", fb.udp_xhttp_url.as_deref());
        set_str(&mut sub, "udp_mode", fb.udp_mode.as_deref());
        set_url(&mut sub, "vless_ws_url", fb.vless_ws_url.as_deref());
        set_url(&mut sub, "vless_xhttp_url", fb.vless_xhttp_url.as_deref());
        set_str(&mut sub, "vless_mode", fb.vless_mode.as_deref());
        set_url(&mut sub, "ss_ws_url", fb.ss_ws_url.as_deref());
        set_url(&mut sub, "ss_xhttp_url", fb.ss_xhttp_url.as_deref());
        set_str(&mut sub, "ss_mode", fb.ss_mode.as_deref());
        set_url(&mut sub, "owf_url", fb.owf_url.as_deref());
        set_str(&mut sub, "owf_mode", fb.owf_mode.as_deref());
        set_secret(&mut sub, "owf_secret", fb.owf_secret.as_deref());
        set_str(&mut sub, "owf_cookie_name", fb.owf_cookie_name.as_deref());
        set_str(&mut sub, "method", fb.method.as_deref());
        set_secret(&mut sub, "password", fb.password.as_deref());
        if let Some(fw) = fb.fwmark {
            sub.insert("fwmark", Item::Value(Value::from(fw as i64)));
        }
        if let Some(d) = fb.dscp {
            sub.insert("dscp", Item::Value(Value::from(i64::from(d))));
        }
        if let Some(v) = fb.disable_udp_gso {
            sub.insert("disable_udp_gso", Item::Value(Value::from(v)));
        }
        if let Some(v) = fb.ipv6_first {
            sub.insert("ipv6_first", Item::Value(Value::from(v)));
        }
        if let Some(v) = fb.ipv4_only {
            sub.insert("ipv4_only", Item::Value(Value::from(v)));
        }
        set_secret(&mut sub, "vless_id", fb.vless_id.as_deref());
        set_str(&mut sub, "fingerprint_profile", fb.fingerprint_profile.as_deref());
        arr.push(sub);
    }
    arr
}

pub(super) fn merge_patch_into_table(tbl: &mut Table, patch: &UplinkPayload) {
    fn set_str(tbl: &mut Table, key: &str, value: Option<&str>) {
        if let Some(v) = value {
            tbl.insert(key, Item::Value(Value::from(v)));
        }
    }
    fn set_url(tbl: &mut Table, key: &str, value: Option<&str>, old: Option<&str>) {
        if let Some(v) = value {
            let resolved = unredact_link_or_url(v, old);
            tbl.insert(key, Item::Value(Value::from(resolved)));
        }
    }
    fn set_secret(tbl: &mut Table, key: &str, value: Option<&str>, old: Option<&str>) {
        if let Some(v) = value {
            let resolved = unredact_secret(v, old);
            tbl.insert(key, Item::Value(Value::from(resolved)));
        }
    }

    let old_link = tbl.get("link").and_then(Item::as_str).map(str::to_owned);
    let old_owf_secret = tbl.get("owf_secret").and_then(Item::as_str).map(str::to_owned);
    let old_password = tbl.get("password").and_then(Item::as_str).map(str::to_owned);
    let old_vless_id = tbl.get("vless_id").and_then(Item::as_str).map(str::to_owned);
    let old_fallbacks = tbl.get("fallbacks").and_then(Item::as_array_of_tables).cloned();

    // Clear mutually exclusive wire keys when switching between `link` mode and
    // explicit `transport` mode (or changing explicit transport families).
    if let Some(raw_link) = patch.link.as_deref() {
        for key in [
            "transport",
            "tcp_ws_url",
            "tcp_xhttp_url",
            "tcp_mode",
            "udp_ws_url",
            "udp_xhttp_url",
            "udp_mode",
            "vless_ws_url",
            "vless_xhttp_url",
            "vless_mode",
            "vless_id",
            "ss_ws_url",
            "ss_xhttp_url",
            "ss_mode",
            "owf_url",
            "owf_mode",
            "owf_secret",
            "owf_cookie_name",
        ] {
            tbl.remove(key);
        }
        if raw_link
            .trim()
            .get(..5)
            .is_some_and(|head| head.eq_ignore_ascii_case("ss://"))
        {
            tbl.remove("method");
            tbl.remove("password");
        }
        if raw_link
            .trim()
            .get(..6)
            .is_some_and(|head| head.eq_ignore_ascii_case("owf://"))
            && patch.padding.is_none()
        {
            tbl.remove("padding");
        }
    } else if let Some(tr) = patch.transport.as_deref() {
        tbl.remove("link");
        let stale_keys: &[&str] = match tr {
            "owf" => &[
                "tcp_ws_url",
                "tcp_xhttp_url",
                "tcp_mode",
                "udp_ws_url",
                "udp_xhttp_url",
                "udp_mode",
                "vless_ws_url",
                "vless_xhttp_url",
                "vless_mode",
                "vless_id",
                "ss_ws_url",
                "ss_xhttp_url",
                "ss_mode",
            ],
            "vless" => &[
                "tcp_ws_url",
                "tcp_xhttp_url",
                "tcp_mode",
                "udp_ws_url",
                "udp_xhttp_url",
                "udp_mode",
                "ss_ws_url",
                "ss_xhttp_url",
                "ss_mode",
                "owf_url",
                "owf_mode",
                "owf_secret",
                "owf_cookie_name",
            ],
            "ss" => &[
                "vless_ws_url",
                "vless_xhttp_url",
                "vless_mode",
                "vless_id",
                "owf_url",
                "owf_mode",
                "owf_secret",
                "owf_cookie_name",
            ],
            _ => &[],
        };
        for &key in stale_keys {
            tbl.remove(key);
        }
        if tr == "owf" && patch.padding.is_none() {
            tbl.remove("padding");
        }
    }

    // `name` is deliberately *not* merged: the identity key lives in the URL
    // body, so a patch cannot rename an uplink. This keeps the write-locked
    // find → mutate path stable.
    if patch.link.is_none()
        && let Some(v) = patch.transport.as_deref()
    {
        set_str(tbl, "transport", Some(v));
    }
    if let Some(v) = patch.tcp_ws_url.as_deref() {
        let old = tbl.get("tcp_ws_url").and_then(Item::as_str).map(str::to_owned);
        set_url(tbl, "tcp_ws_url", Some(v), old.as_deref());
    }
    if let Some(v) = patch.tcp_xhttp_url.as_deref() {
        let old = tbl.get("tcp_xhttp_url").and_then(Item::as_str).map(str::to_owned);
        set_url(tbl, "tcp_xhttp_url", Some(v), old.as_deref());
    }
    if let Some(v) = patch.tcp_mode.as_deref() {
        set_str(tbl, "tcp_mode", Some(v));
    }
    if let Some(v) = patch.udp_ws_url.as_deref() {
        let old = tbl.get("udp_ws_url").and_then(Item::as_str).map(str::to_owned);
        set_url(tbl, "udp_ws_url", Some(v), old.as_deref());
    }
    if let Some(v) = patch.udp_xhttp_url.as_deref() {
        let old = tbl.get("udp_xhttp_url").and_then(Item::as_str).map(str::to_owned);
        set_url(tbl, "udp_xhttp_url", Some(v), old.as_deref());
    }
    if let Some(v) = patch.udp_mode.as_deref() {
        set_str(tbl, "udp_mode", Some(v));
    }
    if let Some(v) = patch.vless_ws_url.as_deref() {
        let old = tbl.get("vless_ws_url").and_then(Item::as_str).map(str::to_owned);
        set_url(tbl, "vless_ws_url", Some(v), old.as_deref());
    }
    if let Some(v) = patch.vless_xhttp_url.as_deref() {
        let old = tbl.get("vless_xhttp_url").and_then(Item::as_str).map(str::to_owned);
        set_url(tbl, "vless_xhttp_url", Some(v), old.as_deref());
    }
    if let Some(v) = patch.vless_mode.as_deref() {
        set_str(tbl, "vless_mode", Some(v));
    }
    if let Some(v) = patch.ss_ws_url.as_deref() {
        let old = tbl.get("ss_ws_url").and_then(Item::as_str).map(str::to_owned);
        set_url(tbl, "ss_ws_url", Some(v), old.as_deref());
    }
    if let Some(v) = patch.ss_xhttp_url.as_deref() {
        let old = tbl.get("ss_xhttp_url").and_then(Item::as_str).map(str::to_owned);
        set_url(tbl, "ss_xhttp_url", Some(v), old.as_deref());
    }
    if let Some(v) = patch.ss_mode.as_deref() {
        set_str(tbl, "ss_mode", Some(v));
    }
    if let Some(v) = patch.owf_url.as_deref() {
        let old = tbl.get("owf_url").and_then(Item::as_str).map(str::to_owned);
        set_url(tbl, "owf_url", Some(v), old.as_deref());
    }
    if let Some(v) = patch.owf_mode.as_deref() {
        set_str(tbl, "owf_mode", Some(v));
    }
    if let Some(v) = patch.owf_secret.as_deref() {
        let from_old_link = old_link.as_deref().and_then(extract_owf_secret_from_link);
        let eff_old = old_owf_secret.as_deref().or(from_old_link.as_deref());
        set_secret(tbl, "owf_secret", Some(v), eff_old);
    }
    if let Some(v) = patch.owf_cookie_name.as_deref() {
        set_str(tbl, "owf_cookie_name", Some(v));
    }
    if let Some(v) = patch.link.as_deref() {
        if old_link.is_none()
            && v.contains(REDACTED_SENTINEL)
            && let Some(sec) = old_owf_secret.as_deref()
            && let Some((scheme, rest)) = v.trim().split_once("://")
            && scheme.eq_ignore_ascii_case("owf")
            && let Some((_, after_at)) = rest.split_once('@')
        {
            tbl.insert("link", Item::Value(Value::from(format!("owf://{sec}@{after_at}"))));
        } else {
            set_url(tbl, "link", Some(v), old_link.as_deref());
        }
    }
    if let Some(v) = patch.method.as_deref() {
        set_str(tbl, "method", Some(v));
    }
    if let Some(v) = patch.password.as_deref() {
        set_secret(tbl, "password", Some(v), old_password.as_deref());
    }
    if let Some(w) = patch.weight {
        tbl.insert("weight", Item::Value(Value::from(w)));
    }
    if let Some(fw) = patch.fwmark {
        tbl.insert("fwmark", Item::Value(Value::from(fw as i64)));
    }
    match patch.dscp {
        Some(Some(d)) => {
            tbl.insert("dscp", Item::Value(Value::from(i64::from(d))));
        },
        Some(None) => {
            tbl.remove("dscp");
        },
        None => {},
    }
    if let Some(v) = patch.disable_udp_gso {
        tbl.insert("disable_udp_gso", Item::Value(Value::from(v)));
    }
    if let Some(v) = patch.ipv6_first {
        tbl.insert("ipv6_first", Item::Value(Value::from(v)));
    }
    if let Some(v) = patch.ipv4_only {
        tbl.insert("ipv4_only", Item::Value(Value::from(v)));
    }
    if let Some(v) = patch.vless_id.as_deref() {
        set_secret(tbl, "vless_id", Some(v), old_vless_id.as_deref());
    }
    if let Some(v) = patch.fingerprint_profile.as_deref() {
        set_str(tbl, "fingerprint_profile", Some(v));
    }
    if let Some(v) = patch.shuffle_wires {
        tbl.insert("shuffle_wires", Item::Value(Value::from(v)));
    }
    if let Some(v) = patch.shuffle_timer.as_deref() {
        if v.trim().is_empty() {
            tbl.remove("shuffle_timer");
        } else {
            tbl.insert("shuffle_timer", Item::Value(Value::from(v.trim())));
        }
    }
    if let Some(v) = patch.carrier_downgrade {
        tbl.insert("carrier_downgrade", Item::Value(Value::from(v)));
    }
    if let Some(v) = patch.padding {
        tbl.insert("padding", Item::Value(Value::from(v)));
    }
    if let Some(v) = patch.allow_exit {
        tbl.insert("allow_exit", Item::Value(Value::from(v)));
    }
    if let Some(fallbacks) = patch.fallbacks.as_ref() {
        // PATCH semantics: a present `fallbacks` field replaces the whole
        // list. Empty array clears all fallbacks. Omitted (`None`) leaves
        // the existing list untouched. See doc comment on
        // `UplinkPayload::fallbacks` for the rationale.
        if fallbacks.is_empty() {
            tbl.remove("fallbacks");
        } else {
            tbl.insert(
                "fallbacks",
                Item::ArrayOfTables(fallbacks_to_array_with_existing(
                    fallbacks,
                    old_fallbacks.as_ref(),
                )),
            );
        }
    }
}

/// Convert the JSON payload to an `UplinkSection` for validation. We go via
/// TOML text so the serde shapes (e.g. `CipherKind`, `ServerAddr`) get
/// parsed through their existing `Deserialize` impls.
pub(super) fn payload_to_section(
    payload: &UplinkPayload,
    fallback_group: Option<&str>,
) -> Result<UplinkSection, String> {
    let mut tbl = payload_to_table(payload);
    if !tbl.contains_key("group")
        && let Some(g) = fallback_group
    {
        tbl.insert("group", Item::Value(Value::from(g)));
    }
    table_to_section(&tbl)
}

pub(super) fn table_to_section(tbl: &Table) -> Result<UplinkSection, String> {
    // See `table_to_json` for why we render through a synthetic document
    // rather than `tbl.to_string()` directly.
    let text = render_table_with_arrays(tbl);
    toml::from_str::<UplinkSection>(&text).map_err(|e| e.to_string())
}

pub(super) fn redact_link_or_url(s: &str) -> String {
    let s = s.trim();
    if let Some((schema, rest)) = s.split_once("://") {
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, suffix) = rest.split_at(authority_end);
        if let Some((_userinfo, host)) = authority.split_once('@') {
            format!("{schema}://[REDACTED]@{host}{suffix}")
        } else if matches!(schema.to_ascii_lowercase().as_str(), "ss" | "owf") {
            format!("{schema}://[REDACTED]")
        } else {
            s.to_string()
        }
    } else {
        "[REDACTED]".to_string()
    }
}

/// Redact sensitive secrets (passwords, UUIDs, OWF secrets, private keys, link credentials)
/// in an uplink's JSON representation so `GET /control/uplinks` does not leak them.
pub(crate) fn redact_uplink_config_json(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, val) in map.iter_mut() {
                match key.as_str() {
                    "password" | "vless_id" | "owf_secret" | "uuid" | "key" | "private_key" => {
                        *val = serde_json::Value::String("[REDACTED]".to_string());
                    },
                    "link" | "share_link" => {
                        if let Some(s) = val.as_str() {
                            *val = serde_json::Value::String(redact_link_or_url(s));
                        }
                    },
                    "tcp_ws_url" | "tcp_xhttp_url" | "udp_ws_url" | "udp_xhttp_url"
                    | "vless_ws_url" | "vless_xhttp_url" | "ss_ws_url" | "ss_xhttp_url"
                    | "owf_url" => {
                        if let Some(s) = val.as_str()
                            && s.contains('@')
                        {
                            *val = serde_json::Value::String(redact_link_or_url(s));
                        }
                    },
                    _ => {
                        redact_uplink_config_json(val);
                    },
                }
            }
        },
        serde_json::Value::Array(arr) => {
            for item in arr.iter_mut() {
                redact_uplink_config_json(item);
            }
        },
        _ => {},
    }
}
