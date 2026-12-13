use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::{BufMut, Bytes, BytesMut};
use http::HeaderMap;
use http::header::COOKIE;
use subtle::ConstantTimeEq as _;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::frames::FRAME_PAD;
use super::{
    ACCEPT_MARKER_MAX_LEN, ACCEPT_MARKER_MIN_LEN, ACCEPT_TAG_LEN, COOKIE_MAX_SKEW_SECS,
    OwfEncodeError,
};

/// Maximum number of candidate OWF cookies inspected per HTTP request.
pub const MAX_COOKIE_CANDIDATES: usize = 4;
const MAX_COOKIE_CRUMBS: usize = 16;
const COOKIE_TOKEN_B64_LEN: usize = 38;

const COOKIE_KEY_CONTEXT: &str = "owf v1 user cookie key";
const COOKIE_MAC_DOMAIN: &[u8] = b"owf-cookie-v1";
const ACCEPT_TAG_DOMAIN: &[u8] = b"owf-accept-v1";
const COOKIE_TOKEN_RAW_LEN: usize = 8 + 4 + 16;

/// Cookie name reserved by `outline-server` root HTTP auth rate-limiting.
/// Must match `ROOT_HTTP_AUTH_COOKIE_NAME` in `outline-server`.
pub const RESERVED_ROOT_AUTH_COOKIE_NAME: &str = "auth_attempts";

/// Returns `true` when `name` is a non-empty RFC 6265 cookie-name token.
pub fn is_valid_cookie_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_graphic()
                && !matches!(
                    b,
                    b'(' | b')'
                        | b'<'
                        | b'>'
                        | b'@'
                        | b','
                        | b';'
                        | b':'
                        | b'\\'
                        | b'"'
                        | b'/'
                        | b'['
                        | b']'
                        | b'?'
                        | b'='
                        | b'{'
                        | b'}'
                )
        })
}

/// Errors returned when parsing an [`OwfSecret`] from base64url.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum OwfKeyError {
    #[error("invalid base64url encoding: {0}")]
    InvalidBase64(#[from] base64::DecodeError),
    #[error("invalid secret length: expected 32 bytes, got {actual}")]
    InvalidLength { actual: usize },
}

/// 32-byte per-user OWF secret stored in configuration and share links.
#[derive(Clone, Eq)]
pub struct OwfSecret([u8; 32]);

impl PartialEq for OwfSecret {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl Zeroize for OwfSecret {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for OwfSecret {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for OwfSecret {}

impl fmt::Debug for OwfSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OwfSecret([REDACTED])")
    }
}

impl OwfSecret {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn from_base64url(s: &str) -> Result<Self, OwfKeyError> {
        let mut decoded = URL_SAFE_NO_PAD.decode(s.trim())?;
        let actual = decoded.len();
        let bytes: [u8; 32] = match decoded.as_slice().try_into() {
            Ok(bytes) => {
                decoded.zeroize();
                bytes
            },
            Err(_) => {
                decoded.zeroize();
                return Err(OwfKeyError::InvalidLength { actual });
            },
        };
        Ok(Self(bytes))
    }

    pub fn to_base64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }
}

/// Derived 32-byte key used to authenticate OWF cookies and `accept_tag`s.
#[derive(Clone, Eq)]
pub struct OwfAuthKey([u8; 32]);

impl PartialEq for OwfAuthKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl Zeroize for OwfAuthKey {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for OwfAuthKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for OwfAuthKey {}

impl fmt::Debug for OwfAuthKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OwfAuthKey([REDACTED])")
    }
}

impl OwfAuthKey {
    pub fn derive(secret: &OwfSecret) -> Self {
        Self(blake3::derive_key(COOKIE_KEY_CONTEXT, secret.as_bytes()))
    }

    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Normalizes an HTTP `:authority` / `Host` header value for cookie binding.
pub fn normalize_authority(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if let Some(after_open) = trimmed.strip_prefix('[')
        && let Some((inner, rest)) = after_open.split_once(']')
        && let Ok(ip) = inner.parse::<std::net::Ipv6Addr>()
    {
        if rest.is_empty() {
            return format!("[{ip}]");
        }
        if let Some(port) = rest.strip_prefix(':')
            && !port.is_empty()
            && port.bytes().all(|b| b.is_ascii_digit())
        {
            if port == "443" || port == "80" {
                return format!("[{ip}]");
            }
            return format!("[{ip}]:{port}");
        }
        return trimmed;
    }
    if let Ok(ip) = trimmed.parse::<std::net::Ipv6Addr>() {
        return format!("[{ip}]");
    }
    let trimmed_no_dot = trimmed.trim_end_matches('.');
    if let Some((host, port)) = trimmed_no_dot.rsplit_once(':')
        && !host.contains(':')
        && (port.is_empty() || port.bytes().all(|b| b.is_ascii_digit()))
    {
        let clean_host = host.trim_end_matches('.');
        if port.is_empty() || port == "443" || port == "80" {
            return clean_host.to_owned();
        }
        return format!("{clean_host}:{port}");
    }
    trimmed_no_dot.to_owned()
}

fn compute_cookie_mac(
    auth_key: &OwfAuthKey,
    nonce: &[u8; 8],
    ts_sec: u32,
    norm_authority: &str,
    base_path: &str,
) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new_keyed(auth_key.as_bytes());
    hasher.update(COOKIE_MAC_DOMAIN);
    hasher.update(nonce);
    hasher.update(&ts_sec.to_be_bytes());
    let auth_len = u16::try_from(norm_authority.len()).unwrap_or(u16::MAX);
    hasher.update(&auth_len.to_be_bytes());
    hasher.update(norm_authority.as_bytes());
    let path_len = u16::try_from(base_path.len()).unwrap_or(u16::MAX);
    hasher.update(&path_len.to_be_bytes());
    hasher.update(base_path.as_bytes());
    let hash = hasher.finalize();
    let mut mac = [0u8; 16];
    mac.copy_from_slice(&hash.as_bytes()[..16]);
    mac
}

/// Encodes a 28-byte cookie payload into a 38-character `URL_SAFE_NO_PAD` token.
pub fn encode_cookie_token(
    auth_key: &OwfAuthKey,
    nonce: [u8; 8],
    ts_sec: u32,
    authority: &str,
    base_path: &str,
) -> String {
    let norm_authority = normalize_authority(authority);
    let mac = compute_cookie_mac(auth_key, &nonce, ts_sec, &norm_authority, base_path);
    let mut raw = [0u8; COOKIE_TOKEN_RAW_LEN];
    raw[..8].copy_from_slice(&nonce);
    raw[8..12].copy_from_slice(&ts_sec.to_be_bytes());
    raw[12..28].copy_from_slice(&mac);
    URL_SAFE_NO_PAD.encode(raw)
}

#[inline]
fn ct_eq_16(a: &[u8; 16], b: &[u8]) -> bool {
    b.len() == 16 && bool::from(a.ct_eq(b))
}

#[inline]
fn trim_ascii_ws(mut s: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = s.split_first() {
        if first.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = s.split_last() {
        if last.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    s
}

#[derive(Clone, Copy)]
struct CookieCandidate {
    nonce: [u8; 8],
    ts_sec: u32,
    mac: [u8; 16],
}

/// Verifies all `Cookie` headers (handling H2/H3 cookie crumbs) against `users`.
///
/// Returns `(user_index, cookie_nonce)` for the first matching user.
pub fn verify_cookie_headers<'a, I>(
    headers: &HeaderMap,
    cookie_name: &str,
    authority: &str,
    base_path: &str,
    now_unix_sec: u64,
    users: I,
) -> Option<(usize, [u8; 8])>
where
    I: IntoIterator<Item = &'a OwfAuthKey>,
{
    let now_i64 = i64::try_from(now_unix_sec).ok()?;
    let cookie_name_bytes = cookie_name.as_bytes();
    let mut candidates = [CookieCandidate {
        nonce: [0u8; 8],
        ts_sec: 0,
        mac: [0u8; 16],
    }; MAX_COOKIE_CANDIDATES];
    let mut cand_len = 0usize;
    let mut sid_crumbs = 0usize;

    'headers: for value in headers.get_all(COOKIE) {
        for crumb in value.as_bytes().split(|&b| b == b';') {
            if cand_len >= MAX_COOKIE_CANDIDATES {
                break 'headers;
            }
            let crumb = trim_ascii_ws(crumb);
            let Some(eq_pos) = crumb.iter().position(|&b| b == b'=') else {
                continue;
            };
            let name = trim_ascii_ws(&crumb[..eq_pos]);
            if name != cookie_name_bytes {
                continue;
            }
            sid_crumbs += 1;
            if sid_crumbs > MAX_COOKIE_CRUMBS {
                break 'headers;
            }
            let mut token = trim_ascii_ws(&crumb[eq_pos + 1..]);
            if token.len() >= 2 && token.starts_with(b"\"") && token.ends_with(b"\"") {
                token = &token[1..token.len() - 1];
            }
            if token.len() != COOKIE_TOKEN_B64_LEN {
                continue;
            }
            let mut decoded = [0u8; COOKIE_TOKEN_RAW_LEN];
            let Ok(n) = URL_SAFE_NO_PAD.decode_slice(token, &mut decoded) else {
                continue;
            };
            if n != COOKIE_TOKEN_RAW_LEN {
                continue;
            }
            let mut nonce = [0u8; 8];
            nonce.copy_from_slice(&decoded[..8]);
            let ts_sec = u32::from_be_bytes([decoded[8], decoded[9], decoded[10], decoded[11]]);
            if (now_i64 - i64::from(ts_sec)).abs() > COOKIE_MAX_SKEW_SECS {
                continue;
            }
            let mut mac = [0u8; 16];
            mac.copy_from_slice(&decoded[12..28]);
            candidates[cand_len] = CookieCandidate { nonce, ts_sec, mac };
            cand_len += 1;
        }
    }

    if cand_len == 0 {
        return None;
    }

    let norm_authority = normalize_authority(authority);
    let mut matched: Option<(usize, [u8; 8])> = None;
    for (idx, key) in users.into_iter().enumerate() {
        for cand in &candidates[..cand_len] {
            let expected =
                compute_cookie_mac(key, &cand.nonce, cand.ts_sec, &norm_authority, base_path);
            if ct_eq_16(&expected, &cand.mac) && matched.is_none() {
                matched = Some((idx, cand.nonce));
            }
        }
    }
    matched
}

/// Computes the 16-byte `accept_tag` bound to `cookie_nonce`.
pub fn compute_accept_tag(auth_key: &OwfAuthKey, cookie_nonce: &[u8; 8]) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new_keyed(auth_key.as_bytes());
    hasher.update(ACCEPT_TAG_DOMAIN);
    hasher.update(cookie_nonce);
    let hash = hasher.finalize();
    let mut tag = [0u8; ACCEPT_TAG_LEN];
    tag.copy_from_slice(&hash.as_bytes()[..ACCEPT_TAG_LEN]);
    tag
}

/// Builds the leading `PAD` accept-marker frame (`[0x01, 16 + extra_pad.len(), tag, extra_pad...]`).
pub fn build_accept_marker_frame(
    auth_key: &OwfAuthKey,
    cookie_nonce: &[u8; 8],
    extra_pad: &[u8],
) -> Result<Bytes, OwfEncodeError> {
    if extra_pad.len() > ACCEPT_MARKER_MAX_LEN - ACCEPT_TAG_LEN {
        return Err(OwfEncodeError::AcceptMarkerPadTooLong(extra_pad.len()));
    }
    let tag = compute_accept_tag(auth_key, cookie_nonce);
    let body_len = ACCEPT_TAG_LEN + extra_pad.len();
    let mut out = BytesMut::with_capacity(2 + body_len);
    out.put_u8(FRAME_PAD);
    out.put_u8(body_len as u8);
    out.put_slice(&tag);
    out.put_slice(extra_pad);
    Ok(out.freeze())
}

/// Streaming check result for [`verify_accept_marker_prefix`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptMarkerCheck {
    NeedMore,
    Verified { consumed: usize },
    Rejected,
}

/// Validates the leading `PAD` accept-marker prefix without waiting past 65 bytes.
pub fn verify_accept_marker_prefix(buf: &[u8], expected_tag: &[u8; 16]) -> AcceptMarkerCheck {
    if buf.is_empty() {
        return AcceptMarkerCheck::NeedMore;
    }
    if buf[0] != FRAME_PAD {
        return AcceptMarkerCheck::Rejected;
    }
    if buf.len() < 2 {
        return AcceptMarkerCheck::NeedMore;
    }
    let body_len = usize::from(buf[1]);
    if !(ACCEPT_MARKER_MIN_LEN..=ACCEPT_MARKER_MAX_LEN).contains(&body_len) {
        return AcceptMarkerCheck::Rejected;
    }
    let total_len = 2 + body_len;
    if buf.len() < total_len {
        return AcceptMarkerCheck::NeedMore;
    }
    if ct_eq_16(expected_tag, &buf[2..2 + ACCEPT_TAG_LEN]) {
        AcceptMarkerCheck::Verified { consumed: total_len }
    } else {
        AcceptMarkerCheck::Rejected
    }
}
