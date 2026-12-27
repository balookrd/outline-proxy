//! Browser request headers of the XHTTP carrier, per request kind and HTTP version.
//!
//! A carrier request is one of two things a page really makes: `xhttp`'s
//! downlink GET is a `fetch()` GET, its uplink POST a `fetch()` POST. Chrome and
//! Firefox send a different header set, order and values for each kind, and a
//! different one again on HTTP/1.1 than on h2. [`browser_headers`] lays out the
//! profile browser's headers for the request the carrier actually makes, with
//! the carrier's own protocol headers (`Host`, `Content-Length`) at the position
//! the browser puts them; the carrier's custom headers (`X-Outline-*`,
//! `X-Xhttp-Fin`) are appended by the caller afterwards, the way a page's
//! custom headers trail the browser's own.
//!
//! Measured against Chrome 156 and Firefox 159 (2026-10-30) and Safari 27.0.1
//! (2026-10-31) on macOS, same-origin requests (page served by the same server):
//!
//! * Chromium (Chrome, Edge), Firefox and Safari follow their measured tables
//!   exactly, h1 and h2 separately. Safari's fetch GET and POST differ in
//!   order, so it has a table per request kind.
//! * **HTTP/3** (Chrome 156, Firefox 159 measured): Chromium sends exactly the
//!   h2 headers, so it uses the h2 table. Firefox's fetch is the h2 set minus
//!   `te: trailers` plus `alt-used: <authority>` right before `sec-fetch-dest`.
//! * No profile ([`crate::fingerprint_profile::Strategy::None`]): no browser
//!   headers at all, only the protocol headers the request needs.
//!
//! Deliberate gaps against the browsers:
//! * xhttp's POST body is binary, so there is no `Content-Type`. This is
//!   measured, not a gap: a `fetch()` POST with a binary body sends none in
//!   Chrome, Firefox and Safari on h1, h2 and h3 alike
//!   (`text/plain;charset=UTF-8` appears only for a string body).
//! * `Referer` is the site root (`<origin>/`): the carrier has no page path.
//! * HTTP/1.1 header case is the browser's ([`h1_wire_name`]): `xhttp_h1`
//!   hands hyper a per-name case map through the patched hyper API
//!   (`crate::hyper_vendored`).

use std::borrow::Cow;

use http::{HeaderMap, HeaderName, HeaderValue, header};

use crate::fingerprint_profile::{Profile, TlsFingerprint};

/// What the carrier request is, in browser terms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RequestKind {
    /// `fetch(url)` — xhttp's downlink GET.
    FetchGet,
    /// `fetch(url, { method: 'POST', body })` — xhttp's uplink / stream-one POST.
    FetchPost,
}

/// HTTP version the request goes out on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HttpVersion {
    H1,
    H2,
    /// Chromium and Safari use their h2 tables; Firefox's fetch has its own
    /// (see the module docs).
    #[cfg_attr(not(feature = "h3"), allow(dead_code))]
    H3,
}

/// Carrier-owned header values that sit at a browser position. Each is
/// emitted only where the request's table has a slot for it.
#[derive(Clone, Debug, Default)]
pub(crate) struct CarrierSlots {
    /// `Host` — HTTP/1.1 only (h2 / h3 carry `:authority`).
    pub(crate) host: Option<HeaderValue>,
    /// `Content-Length` of a POST with a known body size. On h2 / h3 it is
    /// emitted only when a browser profile is set, at the browser's
    /// position; otherwise hyper appends its own on h2, as before.
    pub(crate) content_length: Option<HeaderValue>,
    /// `Cookie` header (for OWF authentication; omitted when `None`).
    pub(crate) cookie: Option<HeaderValue>,
}

/// One header of a request table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Field {
    Host,
    Connection,
    ContentLength,
    Cookie,
    SecChUa,
    SecChUaMobile,
    SecChUaPlatform,
    UserAgent,
    Accept,
    Origin,
    Referer,
    SecFetchSite,
    SecFetchMode,
    SecFetchDest,
    AcceptEncoding,
    AcceptLanguage,
    Priority,
    Te,
    AltUsed,
}

use Field as F;

// ── Chromium (Chrome 156; Edge shares the Chromium network stack) ────────────
//
// Fetch tables cover GET and POST: `Content-Length` and `Origin` are emitted
// for a POST only (and `Content-Type`, which Chrome puts between `sec-ch-ua`
// and `sec-ch-ua-mobile`, is never sent — see the module docs).

const CHROMIUM_FETCH_H1: &[Field] = &[
    F::Host,
    F::Connection,
    F::ContentLength,
    F::SecChUaPlatform,
    F::UserAgent,
    F::SecChUa,
    F::SecChUaMobile,
    F::Accept,
    F::Origin,
    F::SecFetchSite,
    F::SecFetchMode,
    F::SecFetchDest,
    F::Referer,
    F::AcceptEncoding,
    F::AcceptLanguage,
    F::Cookie,
];

const CHROMIUM_FETCH_H2: &[Field] = &[
    F::ContentLength,
    F::SecChUaPlatform,
    F::UserAgent,
    F::SecChUa,
    F::SecChUaMobile,
    F::Accept,
    F::Origin,
    F::SecFetchSite,
    F::SecFetchMode,
    F::SecFetchDest,
    F::Referer,
    F::AcceptEncoding,
    F::AcceptLanguage,
    F::Cookie,
    F::Priority,
];

// ── Firefox 162 ───────────────────────────────────────────────────────────────
//
// Firefox 162 dropped the default `Priority: u=4` header on `fetch()` requests
// (measured on H1 and H2 in drift run 2026-12-15).

const FIREFOX_FETCH_H1: &[Field] = &[
    F::Host,
    F::UserAgent,
    F::Accept,
    F::AcceptLanguage,
    F::AcceptEncoding,
    F::Referer,
    F::ContentLength,
    F::Origin,
    F::Connection,
    F::Cookie,
    F::SecFetchDest,
    F::SecFetchMode,
    F::SecFetchSite,
];

const FIREFOX_FETCH_H2: &[Field] = &[
    F::UserAgent,
    F::Accept,
    F::AcceptLanguage,
    F::AcceptEncoding,
    F::Referer,
    F::ContentLength,
    F::Origin,
    F::Cookie,
    F::SecFetchDest,
    F::SecFetchMode,
    F::SecFetchSite,
    F::Te,
];

/// Firefox 162 over h3: the h2 set without `te`, plus `alt-used` (the
/// authority the connection was reached through) before `sec-fetch-dest`.
const FIREFOX_FETCH_H3: &[Field] = &[
    F::UserAgent,
    F::Accept,
    F::AcceptLanguage,
    F::AcceptEncoding,
    F::Referer,
    F::ContentLength,
    F::Origin,
    F::Cookie,
    F::AltUsed,
    F::SecFetchDest,
    F::SecFetchMode,
    F::SecFetchSite,
];

// ── Safari 27.0.1 (2026-10-31) ────────────────────────────────────────────────
//
// GET and POST differ in order, hence a table per fetch kind.

const SAFARI_FETCH_GET_H1: &[Field] = &[
    F::Host,
    F::SecFetchDest,
    F::UserAgent,
    F::Accept,
    F::Referer,
    F::SecFetchSite,
    F::SecFetchMode,
    F::AcceptLanguage,
    F::Priority,
    F::AcceptEncoding,
    F::Cookie,
    F::Connection,
];

const SAFARI_FETCH_POST_H1: &[Field] = &[
    F::Host,
    F::Accept,
    F::Origin,
    F::SecFetchSite,
    F::SecFetchMode,
    F::UserAgent,
    F::Referer,
    F::SecFetchDest,
    F::ContentLength,
    F::AcceptLanguage,
    F::Priority,
    F::AcceptEncoding,
    F::Cookie,
    F::Connection,
];

const SAFARI_FETCH_GET_H2: &[Field] = &[
    F::SecFetchDest,
    F::UserAgent,
    F::Accept,
    F::Referer,
    F::SecFetchSite,
    F::SecFetchMode,
    F::AcceptLanguage,
    F::Priority,
    F::AcceptEncoding,
    F::Cookie,
];

const SAFARI_FETCH_POST_H2: &[Field] = &[
    F::Accept,
    F::Origin,
    F::SecFetchSite,
    F::SecFetchMode,
    F::UserAgent,
    F::Referer,
    F::SecFetchDest,
    F::ContentLength,
    F::AcceptLanguage,
    F::Priority,
    F::AcceptEncoding,
    F::Cookie,
];

// ── No profile: protocol headers only ─────────────────────────────────────────

const BARE_FETCH_H1: &[Field] = &[F::Host, F::ContentLength, F::Cookie];
const BARE_FETCH_H2: &[Field] = &[F::Cookie];

fn table(
    family: Option<TlsFingerprint>,
    kind: RequestKind,
    version: HttpVersion,
) -> &'static [Field] {
    let h1 = version == HttpVersion::H1;
    match (family, h1) {
        (Some(TlsFingerprint::Chromium), true) => CHROMIUM_FETCH_H1,
        (Some(TlsFingerprint::Chromium), false) => CHROMIUM_FETCH_H2,
        (Some(TlsFingerprint::Firefox), true) => FIREFOX_FETCH_H1,
        (Some(TlsFingerprint::Firefox), false) if version == HttpVersion::H3 => FIREFOX_FETCH_H3,
        (Some(TlsFingerprint::Firefox), false) => FIREFOX_FETCH_H2,
        (Some(TlsFingerprint::Safari), true) => match kind {
            RequestKind::FetchPost => SAFARI_FETCH_POST_H1,
            RequestKind::FetchGet => SAFARI_FETCH_GET_H1,
        },
        (Some(TlsFingerprint::Safari), false) => match kind {
            RequestKind::FetchPost => SAFARI_FETCH_POST_H2,
            RequestKind::FetchGet => SAFARI_FETCH_GET_H2,
        },
        (None, true) => BARE_FETCH_H1,
        (None, false) => BARE_FETCH_H2,
    }
}

/// `scheme://authority` of the site the request claims to come from
/// (same-origin: the carrier's own server). `authority` is `host[:port]`
/// without the scheme's default port, as a browser writes it.
pub(crate) fn web_origin(secure: bool, authority: &str) -> String {
    let scheme = if secure { "https" } else { "http" };
    format!("{scheme}://{authority}")
}

/// Append to `headers` the request headers `profile`'s browser sends for a
/// `kind` request over `version`, in its order, with the carrier's `slots`
/// at the browser's positions. `origin` is [`web_origin`] of the request's
/// own authority (`Origin` / `Referer`). `profile = None` emits only the
/// protocol headers the request needs (no browser identity at all).
///
/// `hyper`/`h2`/`h3` encode regular headers in `HeaderMap` insertion order,
/// so this is the order on the wire; call it on an empty map and append the
/// carrier's custom headers afterwards.
pub(crate) fn browser_headers(
    profile: Option<&Profile>,
    kind: RequestKind,
    version: HttpVersion,
    origin: &str,
    slots: &CarrierSlots,
    headers: &mut HeaderMap,
) {
    let family = profile.map(|p| p.tls);
    for field in table(family, kind, version) {
        if let Some((name, value)) = field_value(*field, profile, kind, origin, slots) {
            headers.insert(name, value);
        }
    }
}

fn field_value(
    field: Field,
    profile: Option<&Profile>,
    kind: RequestKind,
    origin: &str,
    slots: &CarrierSlots,
) -> Option<(HeaderName, HeaderValue)> {
    let family = profile.map(|p| p.tls);
    let st = HeaderValue::from_static;
    let pair = |name: HeaderName, value: HeaderValue| Some((name, value));
    match field {
        F::Host => pair(header::HOST, slots.host.clone()?),
        F::Connection => pair(header::CONNECTION, st("keep-alive")),
        F::ContentLength => {
            if kind != RequestKind::FetchPost {
                return None;
            }
            pair(header::CONTENT_LENGTH, slots.content_length.clone()?)
        },
        F::Cookie => pair(header::COOKIE, slots.cookie.clone()?),
        F::SecChUa => pair(HeaderName::from_static("sec-ch-ua"), st(profile?.sec_ch_ua?)),
        F::SecChUaMobile => {
            pair(HeaderName::from_static("sec-ch-ua-mobile"), st(profile?.sec_ch_ua_mobile?))
        },
        F::SecChUaPlatform => {
            pair(HeaderName::from_static("sec-ch-ua-platform"), st(profile?.sec_ch_ua_platform?))
        },
        F::UserAgent => pair(header::USER_AGENT, st(profile?.user_agent)),
        F::Accept => pair(header::ACCEPT, st("*/*")),
        F::Origin => {
            if kind == RequestKind::FetchGet {
                return None;
            }
            pair(header::ORIGIN, HeaderValue::try_from(origin).ok()?)
        },
        F::Referer => pair(header::REFERER, HeaderValue::try_from(format!("{origin}/")).ok()?),
        F::SecFetchSite => pair(HeaderName::from_static("sec-fetch-site"), st("same-origin")),
        F::SecFetchMode => pair(HeaderName::from_static("sec-fetch-mode"), st("cors")),
        F::SecFetchDest => pair(HeaderName::from_static("sec-fetch-dest"), st("empty")),
        F::AcceptEncoding => pair(header::ACCEPT_ENCODING, st(profile?.accept_encoding)),
        F::AcceptLanguage => pair(header::ACCEPT_LANGUAGE, st(profile?.accept_language)),
        F::Priority => {
            let value = match family? {
                TlsFingerprint::Chromium => "u=1, i",
                TlsFingerprint::Firefox => "u=4",
                TlsFingerprint::Safari => "u=3, i",
            };
            pair(HeaderName::from_static("priority"), st(value))
        },
        F::Te => pair(header::TE, st("trailers")),
        F::AltUsed => {
            let authority = origin.split_once("://").map_or(origin, |(_, rest)| rest);
            pair(HeaderName::from_static("alt-used"), HeaderValue::try_from(authority).ok()?)
        },
    }
}

/// Whether an HTTP/1.1 request of this profile should be written in the
/// browser's header case. Every profile: yes. No profile keeps the
/// historical case (lowercase, apart from the names the HTTP stack spells
/// itself).
pub(crate) fn h1_browser_case(profile: Option<&Profile>) -> bool {
    profile.is_some()
}

/// The name of `name` as `profile`'s browser writes it on HTTP/1.1 — for
/// `xhttp_h1`'s hyper case map (`crate::hyper_vendored`).
///
/// * Chromium: client hints (`sec-ch-ua*`) lowercase, every other name in
///   its canonical case (`User-Agent`, `Sec-WebSocket-Key`, `X-Outline-Resume`).
/// * Firefox, Safari: canonical case throughout.
/// * No profile: the historical lowercase spelling.
pub(crate) fn h1_wire_name<'a>(name: &'a HeaderName, profile: Option<&Profile>) -> Cow<'a, str> {
    let lower = name.as_str();
    if !h1_browser_case(profile) {
        return match lower {
            "host" => Cow::Borrowed("Host"),
            "connection" => Cow::Borrowed("Connection"),
            "origin" => Cow::Borrowed("Origin"),
            _ => Cow::Borrowed(lower),
        };
    }
    if profile.map(|p| p.tls) == Some(TlsFingerprint::Chromium) && lower.starts_with("sec-ch-ua") {
        return Cow::Borrowed(lower);
    }
    Cow::Owned(canonical_case(lower))
}

/// `user-agent` → `User-Agent`; the `websocket` segment of a `sec-websocket-*`
/// name is `WebSocket`, as every browser spells it.
fn canonical_case(lower: &str) -> String {
    let websocket = lower.starts_with("sec-websocket-");
    let mut out = String::with_capacity(lower.len());
    for (i, segment) in lower.split('-').enumerate() {
        if i > 0 {
            out.push('-');
        }
        if websocket && i == 1 {
            out.push_str("WebSocket");
            continue;
        }
        let mut chars = segment.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            out.push_str(chars.as_str());
        }
    }
    out
}

#[cfg(test)]
#[path = "tests/request_headers.rs"]
mod tests;
