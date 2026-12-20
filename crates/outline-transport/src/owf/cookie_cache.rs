//! Bounded LRU cache for OWF authentication `Cookie` headers.
//!
//! Rotating the cookie token only once per [`COOKIE_ROTATE_BUCKET_SECS`] (120 s)
//! bucket keeps the `Cookie` `HeaderValue` byte-identical across all streams
//! within that window so HPACK/QPACK dynamic tables compress it, while bounding
//! memory to 64 entries.

use std::num::NonZeroUsize;
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use http::HeaderValue;
use lru::LruCache;
use outline_wire::owf::{
    COOKIE_ROTATE_BUCKET_SECS, OwfAuthKey, compute_accept_tag, encode_cookie_token,
    normalize_authority,
};
use parking_lot::Mutex;
use rand::RngExt;

const COOKIE_CACHE_CAPACITY: usize = 64;

/// Distinguishes carrier families sharing numeric `carrier_id` sequences in [`OwfCookieCache`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OwfCookieCarrierKind {
    H2,
    H3,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CookieCacheKey {
    auth_key_tag: [u8; 8],
    authority: String,
    base_path: String,
    cookie_name: String,
    carrier_family: OwfCookieCarrierKind,
    carrier_id: u64,
    ts_bucket_120s: u64,
}

/// Generates a fresh, uncached `(Cookie HeaderValue, cookie_nonce)` for the current timestamp.
///
/// Used for HTTP/1.1 (`packet-up`) and cleartext (`security=none`) connections where
/// sharing a `cookie_nonce` across streams is undesirable.
pub fn fresh_cookie_header(
    auth_key: &OwfAuthKey,
    authority: &str,
    base_path: &str,
    cookie_name: &str,
) -> Result<(HeaderValue, [u8; 8])> {
    let now_unix_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before UNIX_EPOCH")?
        .as_secs();
    let norm_authority = normalize_authority(authority);
    let mut nonce = [0u8; 8];
    rand::rng().fill(&mut nonce);
    let bucket_ts_sec = (now_unix_sec / COOKIE_ROTATE_BUCKET_SECS) * COOKIE_ROTATE_BUCKET_SECS;
    let ts_sec = u32::try_from(bucket_ts_sec)
        .context("current unix timestamp exceeds u32 OWF cookie range")?;
    let token = encode_cookie_token(auth_key, nonce, ts_sec, &norm_authority, base_path);
    let header = HeaderValue::from_str(&format!("{cookie_name}={token}"))
        .context("encoded OWF cookie is not a valid HeaderValue")?;
    Ok((header, nonce))
}

#[derive(Clone, Debug)]
struct CachedCookie {
    header: HeaderValue,
    nonce: [u8; 8],
}

/// Thread-safe bounded LRU cache mapping `(authority, base_path, cookie_name, ts_bucket_120s)`
/// (scoped by a keyed digest of `auth_key`) to `(HeaderValue, cookie_nonce)`.
#[derive(Clone)]
pub struct OwfCookieCache {
    inner: Arc<Mutex<LruCache<CookieCacheKey, CachedCookie>>>,
}

impl Default for OwfCookieCache {
    fn default() -> Self {
        Self::new()
    }
}

impl OwfCookieCache {
    /// Creates an empty [`OwfCookieCache`] with a 64-entry LRU bound.
    pub fn new() -> Self {
        let cap = NonZeroUsize::new(COOKIE_CACHE_CAPACITY).expect("non-zero cache capacity");
        Self {
            inner: Arc::new(Mutex::new(LruCache::new(cap))),
        }
    }

    /// Number of entries currently stored in the cache.
    pub fn len(&self) -> usize {
        self.inner.lock().len()
    }

    /// Returns `true` when the cache holds no entries.
    pub fn is_empty(&self) -> bool {
        self.inner.lock().is_empty()
    }

    /// Returns the cached `(Cookie HeaderValue, cookie_nonce)` for the current
    /// 120-second bucket, or generates and caches a fresh one.
    pub fn get_or_insert(
        &self,
        auth_key: &OwfAuthKey,
        authority: &str,
        base_path: &str,
        cookie_name: &str,
    ) -> Result<(HeaderValue, [u8; 8])> {
        self.get_or_insert_for_carrier(auth_key, authority, base_path, cookie_name, 0)
    }

    /// Returns the cached `(Cookie HeaderValue, cookie_nonce)` scoped to a specific
    /// pooled `carrier_id` for the current 120-second bucket.
    pub fn get_or_insert_for_carrier(
        &self,
        auth_key: &OwfAuthKey,
        authority: &str,
        base_path: &str,
        cookie_name: &str,
        carrier_id: u64,
    ) -> Result<(HeaderValue, [u8; 8])> {
        let now_unix_sec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("system clock is before UNIX_EPOCH")?
            .as_secs();
        self.get_or_insert_with_now_for_carrier_kind(
            auth_key,
            authority,
            base_path,
            cookie_name,
            OwfCookieCarrierKind::H3,
            carrier_id,
            now_unix_sec,
        )
    }

    /// Returns a cached `(Cookie HeaderValue, cookie_nonce)` scoped to `(carrier_family, carrier_id)`.
    pub fn get_or_insert_for_carrier_kind(
        &self,
        auth_key: &OwfAuthKey,
        authority: &str,
        base_path: &str,
        cookie_name: &str,
        carrier_family: OwfCookieCarrierKind,
        carrier_id: u64,
    ) -> Result<(HeaderValue, [u8; 8])> {
        let now_unix_sec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("system clock is before UNIX_EPOCH")?
            .as_secs();
        self.get_or_insert_with_now_for_carrier_kind(
            auth_key,
            authority,
            base_path,
            cookie_name,
            carrier_family,
            carrier_id,
            now_unix_sec,
        )
    }

    /// Deterministic variant of [`Self::get_or_insert`] accepting an explicit
    /// `now_unix_sec` timestamp.
    pub fn get_or_insert_with_now(
        &self,
        auth_key: &OwfAuthKey,
        authority: &str,
        base_path: &str,
        cookie_name: &str,
        now_unix_sec: u64,
    ) -> Result<(HeaderValue, [u8; 8])> {
        self.get_or_insert_with_now_for_carrier_kind(
            auth_key,
            authority,
            base_path,
            cookie_name,
            OwfCookieCarrierKind::H3,
            0,
            now_unix_sec,
        )
    }

    /// Deterministic variant of [`Self::get_or_insert_for_carrier`] accepting an explicit
    /// `now_unix_sec` timestamp.
    pub fn get_or_insert_with_now_for_carrier(
        &self,
        auth_key: &OwfAuthKey,
        authority: &str,
        base_path: &str,
        cookie_name: &str,
        carrier_id: u64,
        now_unix_sec: u64,
    ) -> Result<(HeaderValue, [u8; 8])> {
        self.get_or_insert_with_now_for_carrier_kind(
            auth_key,
            authority,
            base_path,
            cookie_name,
            OwfCookieCarrierKind::H3,
            carrier_id,
            now_unix_sec,
        )
    }

    /// Deterministic variant of [`Self::get_or_insert_for_carrier_kind`] accepting an explicit
    /// `now_unix_sec` timestamp.
    #[allow(clippy::too_many_arguments)]
    pub fn get_or_insert_with_now_for_carrier_kind(
        &self,
        auth_key: &OwfAuthKey,
        authority: &str,
        base_path: &str,
        cookie_name: &str,
        carrier_family: OwfCookieCarrierKind,
        carrier_id: u64,
        now_unix_sec: u64,
    ) -> Result<(HeaderValue, [u8; 8])> {
        let norm_authority = normalize_authority(authority);
        let ts_bucket_120s = now_unix_sec / COOKIE_ROTATE_BUCKET_SECS;
        let tag = compute_accept_tag(auth_key, &[0u8; 8]);
        let mut auth_key_tag = [0u8; 8];
        auth_key_tag.copy_from_slice(&tag[..8]);

        let key = CookieCacheKey {
            auth_key_tag,
            authority: norm_authority,
            base_path: base_path.to_owned(),
            cookie_name: cookie_name.to_owned(),
            carrier_family,
            carrier_id,
            ts_bucket_120s,
        };

        {
            let mut guard = self.inner.lock();
            if let Some(entry) = guard.get(&key) {
                return Ok((entry.header.clone(), entry.nonce));
            }
        }

        let mut nonce = [0u8; 8];
        rand::rng().fill(&mut nonce);
        let bucket_ts_sec = (now_unix_sec / COOKIE_ROTATE_BUCKET_SECS) * COOKIE_ROTATE_BUCKET_SECS;
        let ts_sec = u32::try_from(bucket_ts_sec)
            .context("current unix timestamp exceeds u32 OWF cookie range")?;
        let token = encode_cookie_token(auth_key, nonce, ts_sec, &key.authority, &key.base_path);
        let header = HeaderValue::from_str(&format!("{cookie_name}={token}"))
            .context("encoded OWF cookie is not a valid HeaderValue")?;

        let mut guard = self.inner.lock();
        if let Some(entry) = guard.get(&key) {
            return Ok((entry.header.clone(), entry.nonce));
        }
        guard.put(key, CachedCookie { header: header.clone(), nonce });
        Ok((header, nonce))
    }

    /// Clear every cached OWF cookie entry.
    pub fn clear(&self) {
        self.inner.lock().clear();
    }
}

/// Process-wide OWF cookie cache shared across dials.
pub fn global_cookie_cache() -> &'static OwfCookieCache {
    static CACHE: OnceLock<OwfCookieCache> = OnceLock::new();
    CACHE.get_or_init(OwfCookieCache::new)
}
