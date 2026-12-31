use std::path::PathBuf;
use std::sync::RwLock;

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};

/// Generates a random UUID v4 string.
fn generate_id() -> String {
    let mut bytes: [u8; 16] = rand::random();
    bytes[6] = (bytes[6] & 0x0f) | 0x40; // Version 4
    bytes[8] = (bytes[8] & 0x3f) | 0x80; // Variant RFC 4122
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

/// Returns the current Unix timestamp in fractional seconds.
fn current_timestamp() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

/// Helper to decode percent-encoded strings (URL fragments, query values).
fn percent_decode(input: &str) -> String {
    let mut bytes = Vec::new();
    let mut chars = input.bytes();
    while let Some(b) = chars.next() {
        if b == b'%' {
            let h1 = chars.next();
            let h2 = chars.next();
            if let (Some(c1), Some(c2)) = (h1, h2) {
                if let Ok(hex_str) = std::str::from_utf8(&[c1, c2])
                    && let Ok(byte) = u8::from_str_radix(hex_str, 16)
                {
                    bytes.push(byte);
                    continue;
                }
                bytes.push(b'%');
                bytes.push(c1);
                bytes.push(c2);
            } else {
                bytes.push(b'%');
                if let Some(c1) = h1 {
                    bytes.push(c1);
                }
            }
        } else {
            bytes.push(b);
        }
    }
    String::from_utf8_lossy(&bytes).to_string()
}

/// Decodes base64 string handling both standard and URL-safe variants, with or without padding.
pub fn decode_base64_flexible(input: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};

    let cleaned = input.trim();
    if let Ok(bytes) = STANDARD.decode(cleaned) {
        return Ok(bytes);
    }
    if let Ok(bytes) = URL_SAFE.decode(cleaned) {
        return Ok(bytes);
    }
    if let Ok(bytes) = STANDARD_NO_PAD.decode(cleaned) {
        return Ok(bytes);
    }
    if let Ok(bytes) = URL_SAFE_NO_PAD.decode(cleaned) {
        return Ok(bytes);
    }
    bail!("failed to base64-decode string")
}

/// Represents a single server profile or subscription.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ServerProfile {
    pub id: String,
    pub name: String,
    pub transport: String, // "owf" | "vless" | "ss" | "subscription"
    #[serde(default)]
    pub link: String,
    #[serde(default)]
    pub padding_enabled: bool,
    #[serde(default)]
    pub tcp_only: bool,
    #[serde(default)]
    pub raw_toml_override: String,
    #[serde(default)]
    pub config_url: String,
    #[serde(default)]
    pub cached_toml: String,
    #[serde(default)]
    pub updated_at: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_interval_hours: Option<u32>,
}

impl Default for ServerProfile {
    fn default() -> Self {
        Self {
            id: generate_id(),
            name: "New Profile".to_string(),
            transport: "vless".to_string(),
            link: String::new(),
            padding_enabled: false,
            tcp_only: false,
            raw_toml_override: String::new(),
            config_url: String::new(),
            cached_toml: String::new(),
            updated_at: current_timestamp(),
            update_interval_hours: None,
        }
    }
}

pub const DEFAULT_SUBSCRIPTION_UPDATE_INTERVAL_HOURS: u32 = 12;

impl ServerProfile {
    /// Returns true if this profile is backed by an HTTP(S) subscription.
    pub fn is_subscription(&self) -> bool {
        !self.config_url.trim().is_empty()
    }

    /// Returns the effective subscription refresh interval in hours.
    pub fn effective_update_interval_hours(&self) -> u32 {
        self.update_interval_hours
            .filter(|&h| h > 0)
            .unwrap_or(DEFAULT_SUBSCRIPTION_UPDATE_INTERVAL_HOURS)
    }

    /// Returns true if this subscription needs a refresh (empty cache, legacy `type=ws`, or expired interval).
    pub fn needs_auto_refresh(&self, now_secs: f64) -> bool {
        if !self.is_subscription() {
            return false;
        }
        if self.cached_toml.trim().is_empty() {
            return true;
        }
        if contains_removed_ws_fallback(&self.cached_toml) {
            return true;
        }
        let interval_secs = f64::from(self.effective_update_interval_hours()) * 3600.0;
        now_secs - self.updated_at >= interval_secs
    }

    /// Derives a display name for the profile.
    pub fn display_name(&self) -> String {
        let trimmed = self.name.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
        if self.is_subscription() {
            return "Subscription".to_string();
        }
        if let Some(host) = self.server_host() {
            return host;
        }
        format!("{} server", self.transport.to_uppercase())
    }

    /// Extracts the target server host if available.
    pub fn server_host(&self) -> Option<String> {
        if !self.link.is_empty()
            && let Some(host) = Self::extract_host(&self.link)
        {
            return Some(host);
        }
        if !self.cached_toml.is_empty() {
            for line in self.cached_toml.lines() {
                let trimmed = line.trim();
                if (trimmed.starts_with("link =")
                    || trimmed.starts_with("link=")
                    || trimmed.starts_with("owf_url =")
                    || trimmed.starts_with("owf_url="))
                    && let Some(val) = extract_toml_kv_value(trimmed)
                    && let Some(host) = Self::extract_host(val)
                {
                    return Some(host);
                }
            }
        }
        if !self.config_url.is_empty()
            && let Ok(url) = url::Url::parse(&self.config_url)
            && let Some(host) = url.host_str()
        {
            return Some(host.to_string());
        }
        None
    }

    /// Extracts host from a link or config line.
    pub fn extract_host(link_or_url: &str) -> Option<String> {
        let trimmed = link_or_url.trim().trim_matches('"').trim_matches('\'');
        if let Ok(url) = url::Url::parse(trimmed)
            && let Some(host) = url.host_str()
        {
            return Some(host.to_string());
        }
        if let Some(at_idx) = trimmed.rfind('@') {
            let after_at = &trimmed[at_idx + 1..];
            let host_port = after_at.split(&['?', '#', '/'][..]).next()?;
            let host = host_port.split(':').next()?;
            if !host.is_empty() {
                return Some(host.to_string());
            }
        }
        None
    }

    /// Parses a share link (`owf://...`, `vless://...`, `ss://...`, `outline://...`, `https://...`)
    /// into a `ServerProfile`.
    pub fn from_link(raw_link: &str) -> Result<Self> {
        let mut trimmed = raw_link.trim().to_string();
        if trimmed.is_empty() {
            bail!("link cannot be empty");
        }

        // Handle outline:// protocol wrappers
        if let Some(rest) = strip_prefix_ascii_ci(&trimmed, "outline://") {
            let rest_trimmed = rest.trim();
            if has_supported_tunnel_scheme(rest_trimmed) {
                trimmed = normalize_scheme_prefix(rest_trimmed);
            } else if let Ok(bytes) = decode_base64_flexible(rest_trimmed) {
                if let Ok(decoded) = std::str::from_utf8(&bytes) {
                    let decoded_trimmed = decoded.trim();
                    if has_supported_tunnel_scheme(decoded_trimmed) {
                        trimmed = normalize_scheme_prefix(decoded_trimmed);
                    } else {
                        trimmed = rest_trimmed.to_string();
                    }
                } else {
                    trimmed = rest_trimmed.to_string();
                }
            } else {
                trimmed = rest_trimmed.to_string();
            }
        } else {
            trimmed = normalize_scheme_prefix(&trimmed);
        }

        // Subscriptions (HTTPS only)
        if trimmed.starts_with("http://") {
            bail!("plaintext http:// subscription URLs are not allowed, use https://");
        }
        if trimmed.starts_with("https://") {
            return Ok(Self {
                id: generate_id(),
                name: "Subscription".to_string(),
                transport: "subscription".to_string(),
                link: String::new(),
                padding_enabled: false,
                tcp_only: false,
                raw_toml_override: String::new(),
                config_url: trimmed,
                cached_toml: String::new(),
                updated_at: current_timestamp(),
                update_interval_hours: None,
            });
        }

        let (transport, padding_enabled) = if trimmed.starts_with("owf://") {
            validate_owf_share_link(&trimmed)?;
            ("owf".to_string(), true)
        } else if let Some(rest) = trimmed.strip_prefix("vless://") {
            if rest.is_empty() {
                bail!("vless:// link cannot be empty");
            }
            validate_xhttp_share_link(&trimmed, "vless")?;
            ("vless".to_string(), false)
        } else if let Some(rest) = trimmed.strip_prefix("ss://") {
            if rest.is_empty() {
                bail!("ss:// link cannot be empty");
            }
            validate_xhttp_share_link(&trimmed, "ss")?;
            ("ss".to_string(), false)
        } else {
            bail!(
                "unsupported link scheme, expected owf://, vless://, ss://, outline:// or http(s)://"
            );
        };

        // Extract fragment name e.g. #MyServer
        let name = if let Some(hash_idx) = trimmed.find('#') {
            let fragment = &trimmed[hash_idx + 1..];
            let decoded = percent_decode(fragment).replace(['\r', '\n'], " ").trim().to_string();
            if !decoded.is_empty() {
                decoded
            } else {
                Self::extract_host(&trimmed)
                    .unwrap_or_else(|| format!("{} server", transport.to_uppercase()))
            }
        } else {
            Self::extract_host(&trimmed)
                .unwrap_or_else(|| format!("{} server", transport.to_uppercase()))
        };

        Ok(Self {
            id: generate_id(),
            name,
            transport,
            link: trimmed,
            padding_enabled,
            tcp_only: false,
            raw_toml_override: String::new(),
            config_url: String::new(),
            cached_toml: String::new(),
            updated_at: current_timestamp(),
            update_interval_hours: None,
        })
    }
}

fn strip_prefix_ascii_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn has_supported_tunnel_scheme(s: &str) -> bool {
    strip_prefix_ascii_ci(s, "owf://").is_some()
        || strip_prefix_ascii_ci(s, "vless://").is_some()
        || strip_prefix_ascii_ci(s, "ss://").is_some()
}

fn validate_xhttp_share_link(link: &str, scheme: &str) -> Result<()> {
    let parsed = url::Url::parse(link).with_context(|| format!("invalid {scheme} share link"))?;
    let types = parsed
        .query_pairs()
        .filter(|(key, _)| key == "type")
        .map(|(_, value)| value)
        .collect::<Vec<_>>();
    if types.len() != 1 || !types[0].eq_ignore_ascii_case("xhttp") {
        bail!("{scheme} share link must include exactly one type=xhttp parameter");
    }
    Ok(())
}

fn normalize_scheme_prefix(s: &str) -> String {
    for scheme in ["owf://", "vless://", "ss://", "https://", "http://"] {
        if let Some(rest) = strip_prefix_ascii_ci(s, scheme) {
            return format!("{scheme}{rest}");
        }
    }
    s.to_string()
}

fn extract_toml_kv_value(line: &str) -> Option<&str> {
    let (_, rhs) = line.split_once('=')?;
    Some(rhs.trim().trim_matches('"').trim_matches('\''))
}

fn is_valid_owf_secret(secret: &str) -> bool {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    if secret.len() != 43
        || !secret
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return false;
    }
    URL_SAFE_NO_PAD.decode(secret).is_ok_and(|bytes| bytes.len() == 32)
}

fn is_valid_cookie_name(name: &str) -> bool {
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

fn validate_raw_owf_path(raw: &str) -> Result<()> {
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() || b.is_ascii_control() || b == b'?' || b == b'#' {
            bail!("owf:// share link path contains forbidden characters");
        }
        if b == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                bail!("invalid percent-encoding in owf:// path");
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).expect("ascii hex");
            let decoded = u8::from_str_radix(hex, 16).expect("valid hex");
            if decoded.is_ascii_whitespace() || decoded.is_ascii_control() {
                bail!("owf:// share link path contains percent-encoded whitespace or control");
            }
            i += 3;
            continue;
        }
        i += 1;
    }
    for segment in raw.split('/') {
        let decoded = percent_decode(segment);
        if decoded == "." || decoded == ".." || decoded.contains('/') || decoded.contains('\\') {
            bail!("owf:// share link path must not contain dot segments or encoded separators");
        }
    }
    Ok(())
}

fn normalize_base_path(raw: &str) -> String {
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        String::new()
    } else if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    }
}

fn parse_host_param(raw: &str) -> Result<(&str, Option<u16>)> {
    if let Some(after_open) = raw.strip_prefix('[') {
        let Some((inner, rest)) = after_open.split_once(']') else {
            bail!("invalid bracketed host parameter {raw:?}");
        };
        if rest.is_empty() {
            return Ok((inner, None));
        }
        let Some(port_str) = rest.strip_prefix(':') else {
            bail!("invalid host parameter {raw:?}");
        };
        let port: u16 = port_str.parse().context("invalid port in owf host parameter")?;
        return Ok((inner, Some(port)));
    }
    if raw.parse::<std::net::IpAddr>().is_ok() {
        return Ok((raw, None));
    }
    if let Some((host, port_str)) = raw.rsplit_once(':')
        && !host.contains(':')
    {
        let port: u16 = port_str.parse().context("invalid port in owf host parameter")?;
        return Ok((host, Some(port)));
    }
    Ok((raw, None))
}

fn hosts_match(a: &str, b: &str) -> bool {
    if let (Ok(ip_a), Ok(ip_b)) = (a.parse::<std::net::IpAddr>(), b.parse::<std::net::IpAddr>()) {
        return ip_a == ip_b;
    }
    a.eq_ignore_ascii_case(b)
}

fn validate_owf_share_link(link: &str) -> Result<()> {
    let base = link.split('#').next().unwrap_or(link);
    if let Some(after_scheme) = strip_prefix_ascii_ci(base, "owf://") {
        let before_q = after_scheme.split('?').next().unwrap_or("");
        if let Some(slash_idx) = before_q.find('/') {
            validate_raw_owf_path(&before_q[slash_idx..])?;
        }
    }
    let parsed = url::Url::parse(base).context("invalid owf:// share link URL")?;
    if parsed.scheme() != "owf" {
        bail!("owf:// share link must use owf scheme");
    }
    if parsed.password().is_some() {
        bail!("owf:// share link must not contain a password");
    }
    let secret = percent_decode(parsed.username());
    if !is_valid_owf_secret(&secret) {
        bail!("owf:// share link requires a valid 43-char base64url 32-byte secret");
    }
    let host = parsed.host_str().unwrap_or("");
    if host.is_empty() {
        bail!("owf:// share link is missing host");
    }
    let port = parsed
        .port()
        .filter(|&p| p > 0)
        .ok_or_else(|| anyhow!("owf:// share link is missing valid :port"))?;
    let bare_host = host.trim_matches(['[', ']']);

    let mut seen_params = std::collections::HashSet::new();
    let mut query_path: Option<String> = None;
    let mut security_none = false;
    let mut alpn_value: Option<String> = None;
    for (k, v) in parsed.query_pairs() {
        let key = k.to_ascii_lowercase();
        if !seen_params.insert(key.clone()) {
            bail!("owf:// share link contains duplicate query parameter `{k}`");
        }
        match key.as_str() {
            "pad" | "padding" => {
                bail!("owf:// share link does not support pad or padding parameters")
            },
            "sni" => {
                if !v.is_empty() {
                    if v.contains('[') || v.contains(']') || v.parse::<std::net::IpAddr>().is_ok() {
                        bail!("owf:// share link sni={v} must be a hostname, not an IP literal");
                    }
                    if !hosts_match(&v, bare_host) {
                        bail!("owf:// share link sni={v} differs from authority host {host}");
                    }
                }
            },
            "host" => {
                if !v.is_empty() {
                    let (param_host, param_port) = parse_host_param(&v)?;
                    if !hosts_match(param_host, bare_host) || param_port.is_some_and(|p| p != port)
                    {
                        bail!("owf:// share link host={v} differs from authority {host}:{port}");
                    }
                }
            },
            "cookie" => {
                if !is_valid_cookie_name(&v) || v == "auth_attempts" {
                    bail!("owf:// share link has invalid or reserved cookie name {v:?}");
                }
            },
            "fp" => {
                if !v.is_empty()
                    && !matches!(v.to_ascii_lowercase().as_str(), "chrome" | "firefox" | "safari")
                {
                    bail!("unsupported OWF fp={v:?}");
                }
            },
            "security" => {
                let sec = v.to_ascii_lowercase();
                if !sec.is_empty() && !matches!(sec.as_str(), "tls" | "none") {
                    bail!("unsupported OWF security={v:?}");
                }
                security_none = sec == "none";
            },
            "alpn" => {
                alpn_value = Some(v.to_ascii_lowercase());
            },
            "path" => {
                query_path = Some(v.into_owned());
            },
            other => bail!("unsupported OWF query parameter `{other}`"),
        }
    }
    if let Some(alpn) = alpn_value {
        let tokens: Vec<&str> = alpn.split(',').map(str::trim).collect();
        if tokens.is_empty() || tokens.iter().any(|t| t.is_empty()) {
            bail!("owf:// share link alpn must not contain empty tokens");
        }
        for token in tokens {
            match token {
                "h3" if security_none => {
                    bail!("owf:// share link alpn=h3 cannot be combined with security=none")
                },
                "h3" | "h2" | "h1" | "http/1.1" => {},
                other => bail!("unsupported OWF alpn={other:?}"),
            }
        }
    }

    validate_raw_owf_path(parsed.path())?;
    let from_url = normalize_base_path(parsed.path());
    let base_path = match (from_url.is_empty(), query_path.as_deref()) {
        (false, Some(q)) => {
            validate_raw_owf_path(q)?;
            let from_query = normalize_base_path(q);
            if from_query != from_url {
                bail!("owf:// share link specifies conflicting path and ?path=");
            }
            from_url
        },
        (false, None) => from_url,
        (true, Some(q)) => {
            validate_raw_owf_path(q)?;
            normalize_base_path(q)
        },
        (true, None) => String::new(),
    };
    if base_path.is_empty() {
        bail!("owf:// share link must specify a non-empty path");
    }
    Ok(())
}

/// Application settings for Outline Proxy Windows.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
    #[serde(default = "default_proxy_mode")]
    pub proxy_mode: String, // "socks5" | "tun"
    #[serde(default)]
    pub tcp_only: bool,
    #[serde(default = "default_socks_port")]
    pub socks_port: u16,
    #[serde(default)]
    pub autostart: bool,
    #[serde(default)]
    pub start_minimized: bool,
    #[serde(default)]
    pub reconnect_after_update: bool,
}

fn default_proxy_mode() -> String {
    "socks5".to_string()
}

fn default_socks_port() -> u16 {
    1080
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            proxy_mode: default_proxy_mode(),
            tcp_only: false,
            socks_port: default_socks_port(),
            autostart: false,
            start_minimized: false,
            reconnect_after_update: false,
        }
    }
}

/// Serializable state for persistent profile storage.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ProfileStoreData {
    pub profiles: Vec<ServerProfile>,
    pub selected_id: Option<String>,
    #[serde(default)]
    pub settings: AppSettings,
    #[serde(default)]
    pub last_update_check: Option<u64>,
}

/// Thread-safe persistent profile store.
pub struct ProfileStore {
    storage_path: PathBuf,
    data: RwLock<ProfileStoreData>,
}

impl ProfileStore {
    /// Returns the standard path to `profiles.json`:
    /// `%APPDATA%\OutlineProxy\profiles.json` on Windows,
    /// `$HOME/.config/OutlineProxy/profiles.json` on other platforms.
    pub fn default_storage_path() -> PathBuf {
        #[cfg(windows)]
        {
            if let Some(appdata) = std::env::var_os("APPDATA") {
                return PathBuf::from(appdata).join("OutlineProxy").join("profiles.json");
            }
        }

        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join(".config")
                .join("OutlineProxy")
                .join("profiles.json");
        }

        PathBuf::from("OutlineProxy").join("profiles.json")
    }

    /// Loads or initializes the profile store at the default path.
    pub fn load() -> Result<Self> {
        Self::open(Self::default_storage_path())
    }

    /// Opens or initializes the profile store at a specific file path.
    pub fn open(storage_path: PathBuf) -> Result<Self> {
        let data = if storage_path.exists() {
            let raw_content = std::fs::read_to_string(&storage_path).with_context(|| {
                format!("failed to read profiles from {}", storage_path.display())
            })?;
            let content = raw_content.strip_prefix('\u{feff}').unwrap_or(&raw_content);
            if content.trim().is_empty() {
                ProfileStoreData::default()
            } else {
                serde_json::from_str::<ProfileStoreData>(content).with_context(|| {
                    format!("failed to parse JSON from {}", storage_path.display())
                })?
            }
        } else {
            ProfileStoreData::default()
        };

        Ok(Self { storage_path, data: RwLock::new(data) })
    }

    /// Creates an empty profile store with default settings at a specific file path without reading from disk.
    pub fn empty(storage_path: PathBuf) -> Self {
        Self {
            storage_path,
            data: RwLock::new(ProfileStoreData::default()),
        }
    }

    /// Saves the current profiles and selection to disk.
    pub fn save(&self) -> Result<()> {
        let data_clone = {
            let lock = self.data.read().map_err(|_| anyhow!("lock poisoned"))?;
            lock.clone()
        };

        if let Some(parent) = self.storage_path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create directory {}", parent.display()))?;
        }

        let json = serde_json::to_string_pretty(&data_clone)
            .context("failed to serialize profiles data")?;
        std::fs::write(&self.storage_path, json).with_context(|| {
            format!("failed to write profiles to {}", self.storage_path.display())
        })?;
        Ok(())
    }

    /// Returns a list of all profiles.
    pub fn profiles(&self) -> Vec<ServerProfile> {
        let lock = self.data.read().unwrap();
        lock.profiles.clone()
    }

    /// Returns the currently active profile.
    pub fn active_profile(&self) -> Option<ServerProfile> {
        let lock = self.data.read().unwrap();
        if let Some(ref selected_id) = lock.selected_id
            && let Some(profile) = lock.profiles.iter().find(|p| p.id == *selected_id)
        {
            return Some(profile.clone());
        }
        lock.profiles.first().cloned()
    }

    /// Returns the ID of the currently active profile.
    pub fn active_profile_id(&self) -> Option<String> {
        let lock = self.data.read().unwrap();
        lock.selected_id
            .clone()
            .or_else(|| lock.profiles.first().map(|p| p.id.clone()))
    }

    /// Sets the active profile by ID and persists to disk.
    pub fn select_profile(&self, id: &str) -> Result<()> {
        {
            let mut lock = self.data.write().map_err(|_| anyhow!("lock poisoned"))?;
            if !lock.profiles.iter().any(|p| p.id == id) {
                bail!("profile with id '{id}' not found");
            }
            lock.selected_id = Some(id.to_string());
        }
        self.save()
    }

    /// Adds a new profile to the store and persists.
    pub fn add_profile(&self, profile: ServerProfile) -> Result<()> {
        {
            let mut lock = self.data.write().map_err(|_| anyhow!("lock poisoned"))?;
            if lock.selected_id.is_none() {
                lock.selected_id = Some(profile.id.clone());
            }
            lock.profiles.push(profile);
        }
        self.save()
    }

    /// Renames a profile by ID and persists to disk.
    pub fn rename_profile(&self, id: &str, new_name: &str) -> Result<ServerProfile> {
        let trimmed = new_name.trim();
        if trimmed.is_empty() {
            bail!("profile name cannot be empty");
        }
        let updated = {
            let mut lock = self.data.write().map_err(|_| anyhow!("lock poisoned"))?;
            if let Some(profile) = lock.profiles.iter_mut().find(|p| p.id == id) {
                profile.name = trimmed.to_string();
                profile.clone()
            } else {
                bail!("profile with id '{id}' not found for rename");
            }
        };
        self.save()?;
        Ok(updated)
    }

    /// Updates an existing profile by matching `id` and persists.
    pub fn update_profile(&self, profile: ServerProfile) -> Result<()> {
        {
            let mut lock = self.data.write().map_err(|_| anyhow!("lock poisoned"))?;
            if let Some(idx) = lock.profiles.iter().position(|p| p.id == profile.id) {
                lock.profiles[idx] = profile;
            } else {
                bail!("profile with id '{}' not found for update", profile.id);
            }
        }
        self.save()
    }

    /// Removes a profile by ID and persists.
    pub fn remove_profile(&self, id: &str) -> Result<()> {
        {
            let mut lock = self.data.write().map_err(|_| anyhow!("lock poisoned"))?;
            lock.profiles.retain(|p| p.id != id);
            if lock.selected_id.as_deref() == Some(id) {
                lock.selected_id = lock.profiles.first().map(|p| p.id.clone());
            }
        }
        self.save()
    }

    /// Ensures a subscription profile has up-to-date cached TOML before it is handed to
    /// `outline-client`. Empty caches, legacy `type=ws` caches, and expired subscriptions
    /// (per `profile-update-interval`) are refreshed on demand; if a non-empty cache
    /// already exists and the network refresh fails, it falls back to the cached config.
    pub async fn ensure_subscription_cached(
        &self,
        profile: &ServerProfile,
    ) -> Result<ServerProfile> {
        if !profile.is_subscription() || !profile.raw_toml_override.trim().is_empty() {
            return Ok(profile.clone());
        }
        let has_cache = !profile.cached_toml.trim().is_empty();
        if profile.needs_auto_refresh(current_timestamp()) {
            match SubscriptionFetcher::update_subscription(self, &profile.id).await {
                Ok(updated) => return Ok(updated),
                Err(e) if has_cache => {
                    tracing::warn!(
                        "Failed to refresh subscription '{}', falling back to cache: {e:#}",
                        profile.name
                    );
                    return Ok(profile.clone());
                },
                Err(e) => return Err(e),
            }
        }
        Ok(profile.clone())
    }

    /// Returns the current application settings.
    pub fn settings(&self) -> AppSettings {
        let lock = self.data.read().unwrap();
        lock.settings.clone()
    }

    /// Updates the application settings and persists to disk.
    pub fn update_settings(&self, settings: AppSettings) -> Result<()> {
        {
            let mut lock = self.data.write().map_err(|_| anyhow!("lock poisoned"))?;
            lock.settings = settings;
        }
        self.save()
    }

    /// Returns the Unix timestamp (seconds) of the last successful update check.
    pub fn last_update_check(&self) -> Option<u64> {
        let lock = self.data.read().unwrap();
        lock.last_update_check
    }

    /// Records the Unix timestamp (seconds) of the last successful update check and persists to disk.
    pub fn set_last_update_check(&self, timestamp_secs: u64) -> Result<()> {
        {
            let mut lock = self.data.write().map_err(|_| anyhow!("lock poisoned"))?;
            lock.last_update_check = Some(timestamp_secs);
        }
        self.save()
    }
}

/// Returns true if the body looks like an `outline-client` TOML configuration.
fn looks_like_toml_config(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return false;
    }
    const SECTION_HEADERS: &[&str] =
        &["[tun]", "[socks5]", "[outline]", "[[outline.uplinks]]", "[[uplinks]]"];
    trimmed
        .lines()
        .map(str::trim)
        .any(|line| SECTION_HEADERS.contains(&line))
}

fn is_html_or_xml_response(trimmed: &str) -> bool {
    let lower = trimmed.to_ascii_lowercase();
    lower.contains("<!doctype html") || lower.contains("<html") || lower.starts_with("<?xml")
}

fn extract_share_links(text: &str) -> Result<Option<Vec<ServerProfile>>> {
    let mut profiles = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !has_supported_tunnel_scheme(line) {
            return Ok(None);
        }
        let profile = ServerProfile::from_link(line)?;
        profiles.push(profile);
    }
    if profiles.is_empty() {
        Ok(None)
    } else {
        Ok(Some(profiles))
    }
}

fn build_toml_from_links(profiles: &[ServerProfile]) -> String {
    use std::collections::HashSet;

    let mut lines = vec![
        "[tun]".to_string(),
        "name = \"OutlineProxy\"".to_string(),
        "path = \"wintun\"".to_string(),
        "mtu = 1280".to_string(),
        "sniff_quic = true".to_string(),
        String::new(),
        "[tun.tcp]".to_string(),
        "sniffing = true".to_string(),
        String::new(),
        "[[uplink_group]]".to_string(),
        "name = \"default\"".to_string(),
        "mode = \"active_passive\"".to_string(),
        "routing_scope = \"global\"".to_string(),
        "tun_wire_dial = true".to_string(),
        String::new(),
    ];

    let mut used_names = HashSet::new();
    for (idx, profile) in profiles.iter().enumerate() {
        let trimmed_name = profile.name.trim();
        let base_name = if trimmed_name.is_empty() {
            format!("uplink-{}", idx + 1)
        } else {
            trimmed_name.to_string()
        };
        let mut candidate = base_name.clone();
        let mut suffix = 2usize;
        while !used_names.insert(candidate.clone()) {
            candidate = format!("{base_name}-{suffix}");
            suffix += 1;
        }

        lines.push("[[outline.uplinks]]".to_string());
        lines.push(format!("name = \"{}\"", crate::config_generator::escape_toml(&candidate)));
        lines.push("group = \"default\"".to_string());
        lines.push(format!("transport = \"{}\"", profile.transport));
        lines.push(format!("link = \"{}\"", crate::config_generator::escape_toml(&profile.link)));
        lines.push(String::new());
    }

    lines.join("\n")
}

pub const MAX_SUBSCRIPTION_BYTES: usize = 512 * 1024;

/// Parses the `profile-update-interval` HTTP response header (positive integer hours).
pub fn parse_update_interval_hours(header_value: Option<&str>) -> Option<u32> {
    let raw = header_value?.trim();
    if raw.is_empty() {
        return None;
    }
    raw.parse::<u32>().ok().filter(|&h| h > 0)
}

fn contains_ws_query_param(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    for needle in ["?type=ws", "&type=ws"] {
        let mut offset = 0;
        while let Some(pos) = lower[offset..].find(needle) {
            let end = offset + pos + needle.len();
            if end == bytes.len()
                || matches!(bytes[end], b'&' | b'#' | b'"' | b'\'' | b' ' | b'\t' | b'\r' | b'\n')
            {
                return true;
            }
            offset += pos + needle.len();
        }
    }
    false
}

fn is_ws_transport_line(line: &str) -> bool {
    let trimmed = line.trim();
    let Some(rest) = trimmed.strip_prefix("transport") else {
        return false;
    };
    let rest = rest.trim_start();
    let Some(rest) = rest.strip_prefix('=') else {
        return false;
    };
    let val = rest.split('#').next().unwrap_or("").trim();
    val.eq_ignore_ascii_case("\"ws\"") || val.eq_ignore_ascii_case("'ws'")
}

/// Returns true if the TOML snippet references the removed WebSocket (`type=ws` or `transport = "ws"`) carrier.
pub fn contains_removed_ws_fallback(toml: &str) -> bool {
    contains_ws_query_param(toml) || toml.lines().any(is_ws_transport_line)
}

/// Strips `[[outline.uplinks.fallbacks]]` blocks referencing the removed WebSocket (`type=ws`) carrier.
pub fn strip_removed_ws_fallbacks(toml: &str) -> String {
    if !contains_removed_ws_fallback(toml) {
        return toml.to_string();
    }

    fn flush_fallback<'a>(block: Option<Vec<&'a str>>, out: &mut Vec<&'a str>) {
        if let Some(lines) = block {
            let joined = lines.join("\n");
            if !contains_removed_ws_fallback(&joined) {
                out.extend(lines);
            }
        }
    }

    let mut output: Vec<&str> = Vec::new();
    let mut current_fallback: Option<Vec<&str>> = None;

    for line in toml.lines() {
        let trimmed = line.trim();
        let is_fallback_header = trimmed == "[[outline.uplinks.fallbacks]]"
            || trimmed.starts_with("[[outline.uplinks.fallbacks]] ")
            || trimmed.starts_with("[[outline.uplinks.fallbacks]]#");

        if is_fallback_header {
            flush_fallback(current_fallback.take(), &mut output);
            current_fallback = Some(vec![line]);
            continue;
        }

        if let Some(ref mut block) = current_fallback {
            if trimmed.starts_with('[') {
                flush_fallback(current_fallback.take(), &mut output);
                output.push(line);
            } else {
                block.push(line);
            }
        } else {
            output.push(line);
        }
    }

    flush_fallback(current_fallback.take(), &mut output);
    let mut result = output.join("\n");
    if toml.ends_with('\n') && !result.is_empty() {
        result.push('\n');
    }
    result
}

/// Normalizes a subscription response body (TOML or plain/base64 `.txt` list of share links)
/// into an `outline-client` TOML configuration, rejecting HTML/XML error pages and malformed links.
pub fn normalize_subscription_payload(raw: &str) -> Result<String> {
    if raw.len() > MAX_SUBSCRIPTION_BYTES {
        bail!("subscription payload exceeds {} KiB limit", MAX_SUBSCRIPTION_BYTES / 1024);
    }
    let content = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let trimmed = content.trim();
    if trimmed.is_empty() {
        bail!("subscription response is empty");
    }
    if is_html_or_xml_response(trimmed) {
        bail!("subscription response contains HTML/XML instead of configuration");
    }
    if looks_like_toml_config(trimmed) {
        return Ok(strip_removed_ws_fallbacks(content));
    }
    if let Some(profiles) = extract_share_links(trimmed)? {
        return Ok(build_toml_from_links(&profiles));
    }

    let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    if let Ok(decoded_bytes) = decode_base64_flexible(&compact)
        && let Ok(decoded) = std::str::from_utf8(&decoded_bytes)
    {
        let decoded_content = decoded.strip_prefix('\u{feff}').unwrap_or(decoded);
        let decoded_trimmed = decoded_content.trim();
        if !decoded_trimmed.is_empty() && !is_html_or_xml_response(decoded_trimmed) {
            if looks_like_toml_config(decoded_trimmed) {
                return Ok(strip_removed_ws_fallbacks(decoded_content));
            }
            if let Some(profiles) = extract_share_links(decoded_trimmed)? {
                return Ok(build_toml_from_links(&profiles));
            }
        }
    }

    bail!(
        "unsupported subscription format: expected TOML config or list of owf://, vless://, ss:// links"
    )
}

/// Helper for fetching subscriptions from remote servers.
pub struct SubscriptionFetcher;

impl SubscriptionFetcher {
    /// Fetches and normalizes the content of an HTTP(S) subscription.
    ///
    /// Accepts ready TOML configs as well as plain-text or base64-encoded `.txt` lists
    /// of `owf://`, `vless://`, and `ss://` share links. Rejects HTML/XML error pages.
    pub async fn fetch_subscription_content(url: &str) -> Result<String> {
        let (content, _) = Self::fetch_subscription_with_meta(url).await?;
        Ok(content)
    }

    /// Fetches and normalizes a subscription along with the server-provided `profile-update-interval`.
    pub async fn fetch_subscription_with_meta(url: &str) -> Result<(String, Option<u32>)> {
        let trimmed_url = url.trim();
        if strip_prefix_ascii_ci(trimmed_url, "https://").is_none() {
            bail!("subscription URL must use https://");
        }

        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .context("failed to build HTTP client")?;

        let mut response = client
            .get(trimmed_url)
            .header("User-Agent", "OutlineProxy-Windows/1.0")
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .context("HTTP subscription request failed")?;

        if !response.status().is_success() {
            bail!("subscription HTTP request failed with status: {}", response.status());
        }

        let update_interval_hours = parse_update_interval_hours(
            response
                .headers()
                .get("profile-update-interval")
                .and_then(|v| v.to_str().ok()),
        );

        if response
            .content_length()
            .is_some_and(|len| len > MAX_SUBSCRIPTION_BYTES as u64)
        {
            bail!("subscription payload exceeds {} KiB limit", MAX_SUBSCRIPTION_BYTES / 1024);
        }

        let mut raw_bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(reqwest::Error::without_url)
            .context("failed to read response body chunk")?
        {
            if raw_bytes.len().saturating_add(chunk.len()) > MAX_SUBSCRIPTION_BYTES {
                bail!("subscription payload exceeds {} KiB limit", MAX_SUBSCRIPTION_BYTES / 1024);
            }
            raw_bytes.extend_from_slice(&chunk);
        }

        let body =
            std::str::from_utf8(&raw_bytes).context("subscription response is not valid UTF-8")?;

        Ok((normalize_subscription_payload(body)?, update_interval_hours))
    }

    /// Updates the specified subscription profile in the store with freshly downloaded content.
    pub async fn update_subscription(
        store: &ProfileStore,
        profile_id: &str,
    ) -> Result<ServerProfile> {
        let mut profile = {
            let profiles = store.profiles();
            profiles
                .into_iter()
                .find(|p| p.id == profile_id)
                .ok_or_else(|| anyhow!("subscription profile '{}' not found", profile_id))?
        };

        if !profile.is_subscription() {
            bail!("profile '{}' is not a subscription", profile_id);
        }

        let (content, update_interval_hours) =
            Self::fetch_subscription_with_meta(&profile.config_url).await?;
        profile.cached_toml = content;
        profile.updated_at = current_timestamp();
        profile.update_interval_hours = update_interval_hours;
        store.update_profile(profile.clone())?;
        Ok(profile)
    }
}
