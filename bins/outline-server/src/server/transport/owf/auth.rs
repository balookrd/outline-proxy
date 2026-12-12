//! OWF cookie authentication, user pool records, and accept-marker helpers.

use std::{
    fmt,
    net::IpAddr,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use axum::http::{HeaderMap, HeaderValue, Uri, header};
use bytes::Bytes;
use outline_net::IpAliasTable;
use outline_wire::owf::{
    ACCEPT_MARKER_MAX_LEN, ACCEPT_TAG_LEN, OwfAuthKey, OwfSecret, build_accept_marker_frame,
    verify_cookie_headers,
};
use rand::{Rng, RngExt};

use crate::config::UserEntry;

/// Runtime OWF user credential derived from a `[[users]]` entry with `owf_secret`.
#[derive(Clone)]
pub(in crate::server) struct OwfUser {
    pub(in crate::server) id: Arc<str>,
    pub(in crate::server) auth_key: OwfAuthKey,
    pub(in crate::server) fwmark: Option<u32>,
    pub(in crate::server) ip_aliases: Option<Arc<IpAliasTable>>,
}

impl fmt::Debug for OwfUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwfUser")
            .field("id", &self.id)
            .field("auth_key", &self.auth_key)
            .field("fwmark", &self.fwmark)
            .finish()
    }
}

impl OwfUser {
    pub(in crate::server) fn from_entry(entry: &UserEntry) -> anyhow::Result<Option<Self>> {
        let Some(raw_secret) = entry.owf_secret.as_deref() else {
            return Ok(None);
        };
        let secret = OwfSecret::from_base64url(raw_secret)
            .map_err(|e| anyhow::anyhow!("user {}: invalid owf_secret: {e}", entry.id))?;
        let auth_key = OwfAuthKey::derive(&secret);
        let ip_aliases = entry
            .build_ip_aliases()
            .map_err(|e| anyhow::anyhow!("user {}: {e}", entry.id))?;
        Ok(Some(Self {
            id: Arc::from(entry.id.as_str()),
            auth_key,
            fwmark: entry.fwmark,
            ip_aliases,
        }))
    }

    pub(in crate::server) fn log_label_for_peer(&self, peer_ip: IpAddr) -> String {
        self.ip_aliases
            .as_deref()
            .and_then(|table| table.resolve(peer_ip))
            .map(|s| s.to_string())
            .unwrap_or_else(|| self.id.to_string())
    }
}

/// Per-path OWF route state stored in [`RouteRegistry`].
pub(in crate::server) struct OwfRoute {
    pub(in crate::server) cookie_name: String,
    pub(in crate::server) users: Arc<[OwfUser]>,
    pub(in crate::server) auth_keys: Arc<[OwfAuthKey]>,
}

/// Extracts `:authority` (H2/H3) or `Host` (fallback) for cookie binding.
pub(super) fn extract_authority<'a>(uri: &'a Uri, headers: &'a HeaderMap) -> Option<&'a str> {
    uri.authority()
        .map(|a| a.as_str())
        .or_else(|| headers.get(header::HOST).and_then(|v| v.to_str().ok()))
}

/// Verifies `Cookie` headers against `route.users` for `(authority, base_path)`.
pub(super) fn verify_request_cookie<'a>(
    headers: &HeaderMap,
    route: &'a OwfRoute,
    authority: &str,
    base_path: &str,
) -> Option<(&'a OwfUser, [u8; 8])> {
    let now_unix_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (idx, nonce) = verify_cookie_headers(
        headers,
        &route.cookie_name,
        authority,
        base_path,
        now_unix_sec,
        route.auth_keys.iter(),
    )?;
    route.users.get(idx).map(|u| (u, nonce))
}

/// Builds the synchronous `PAD` accept marker (`16..=63 B` body) bound to `cookie_nonce`.
pub(super) fn build_random_accept_marker(auth_key: &OwfAuthKey, cookie_nonce: &[u8; 8]) -> Bytes {
    const MAX_EXTRA_PAD: usize = ACCEPT_MARKER_MAX_LEN - ACCEPT_TAG_LEN;
    let mut rng = rand::rng();
    let extra_len = rng.random_range(0..=MAX_EXTRA_PAD);
    let mut extra_pad = [0u8; MAX_EXTRA_PAD];
    rng.fill_bytes(&mut extra_pad[..extra_len]);
    build_accept_marker_frame(auth_key, cookie_nonce, &extra_pad[..extra_len])
        .expect("extra_pad bounded by MAX_EXTRA_PAD")
}

/// Stamps OWF `200 OK` masquerade headers (`server: Caddy`, `content-type: application/octet-stream`).
pub(super) fn apply_owf_response_headers(headers: &mut HeaderMap) {
    headers.insert(header::SERVER, HeaderValue::from_static("Caddy"));
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
}
