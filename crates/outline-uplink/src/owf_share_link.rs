//! Parser and canonical URI generator for OWF share-link URIs
//! (`owf://<base64url(owf_secret)>@HOST:PORT/BASE_PATH?sni=HOST&fp=chrome#NAME`).

use std::collections::HashSet;
use std::net::IpAddr;

use anyhow::{Context, Result, anyhow, bail};
use outline_transport::TransportMode;
use outline_wire::owf::{
    DEFAULT_COOKIE_NAME, OwfSecret, RESERVED_ROOT_AUTH_COOKIE_NAME, is_valid_cookie_name,
};
use url::Url;

use crate::share_link::{QueryParams, percent_decode};

const OWF_SCHEME: &str = "owf";

/// Parsed OWF share-link URI, ready to be projected onto an uplink or fallback
/// config (`owf_url`, `owf_secret`, `owf_mode`, `owf_cookie_name`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwfShareLink {
    /// URL-decoded `#NAME` fragment, if present and non-empty.
    pub name: Option<String>,
    /// Canonical 43-char URL-safe unpadded base64 secret.
    pub secret: String,
    /// Validated 32-byte OWF secret.
    pub parsed_secret: OwfSecret,
    /// Initial ladder rung (`XhttpH3` by default; `XhttpH2` / `XhttpH1` if `?alpn=` selects it).
    pub mode: TransportMode,
    /// True when `?alpn=` was explicitly provided in the URI (drives `--no-default-features` h3 gating).
    pub explicit_alpn: bool,
    /// Composed dial URL (`https://host:port/base_path` or `http://...` when `security=none`,
    /// carrying `?fp=<browser>` when `fp` was specified).
    pub owf_url: Url,
    /// Validated cookie name (`"sid"` by default).
    pub cookie_name: String,
    /// Optional browser family pin (`"chrome"`, `"firefox"`, or `"safari"`).
    pub fp: Option<String>,
}

impl OwfShareLink {
    /// Parse an `owf://...` share-link URI.
    pub fn parse(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        let prefix = format!("{OWF_SCHEME}://");
        if !trimmed
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(&prefix))
        {
            bail!("owf share link must start with `owf://`");
        }
        // Validate the raw path before `Url::parse` normalizes away `/../` or `/./`.
        let after_scheme = &trimmed[prefix.len()..];
        let before_qf = after_scheme.split(['?', '#']).next().unwrap_or("");
        if let Some(slash_idx) = before_qf.find('/') {
            validate_raw_path(&before_qf[slash_idx..])?;
        }

        let url = Url::parse(trimmed).context("invalid owf share link URL")?;
        if url.scheme() != OWF_SCHEME {
            bail!("owf share link must use the `owf` scheme");
        }

        let secret_raw = url.username();
        if secret_raw.is_empty() {
            bail!("owf share link is missing the base64url secret userinfo");
        }
        if url.password().is_some() {
            bail!("owf share link must not contain a password component in userinfo");
        }
        let secret_decoded =
            percent_decode(secret_raw).context("invalid percent-encoding in owf secret")?;
        let parsed_secret = OwfSecret::from_base64url(&secret_decoded)
            .map_err(|e| anyhow!("invalid owf_secret in share link: {e}"))?;
        let secret = parsed_secret.to_base64url();

        let host = url
            .host_str()
            .ok_or_else(|| anyhow!("owf share link is missing host"))?
            .to_owned();
        let port = url.port().ok_or_else(|| anyhow!("owf share link is missing :port"))?;
        if port == 0 {
            bail!("owf share link port must not be zero");
        }

        let name = url
            .fragment()
            .map(percent_decode)
            .transpose()
            .context("invalid percent-encoding in owf link fragment")?
            .filter(|s| !s.is_empty());

        let params = QueryParams::from_url(&url);
        let mut seen_keys = HashSet::new();
        for (raw_key, _) in params.pairs() {
            let lower = raw_key.to_ascii_lowercase();
            if lower == "pad" || lower == "padding" {
                bail!(
                    "owf share link does not support ?pad= or ?padding= (padding is always enabled)"
                );
            }
            if !matches!(
                lower.as_str(),
                "sni" | "host" | "path" | "security" | "alpn" | "fp" | "cookie"
            ) {
                bail!("unsupported owf share link query parameter `{raw_key}`");
            }
            if !seen_keys.insert(lower) {
                bail!("duplicate owf share link query parameter `{raw_key}`");
            }
        }

        let bare_host = host.trim_matches(['[', ']']);
        if let Some(v) = params.first("sni")
            && !v.is_empty()
        {
            if v.contains('[') || v.contains(']') || v.parse::<IpAddr>().is_ok() {
                bail!("owf link sni={v} must be a hostname, not an IP literal or bracketed host");
            }
            if !hosts_match(v, bare_host) {
                bail!(
                    "owf link sni={v} differs from authority host {host}; \
                     the transport stack reuses the URL host for both SNI and HTTP Host"
                );
            }
        }
        if let Some(v) = params.first("host")
            && !v.is_empty()
        {
            let (param_host, param_port) = parse_host_param(v)?;
            if !hosts_match(param_host, bare_host) || param_port.is_some_and(|p| p != port) {
                bail!(
                    "owf link host={v} differs from authority {host}:{port}; \
                     the transport stack reuses the URL host for both SNI and HTTP Host"
                );
            }
        }

        let base_path = resolve_base_path(url.path(), params.first("path"))?;

        let scheme = match params.first("security").map(|s| s.to_ascii_lowercase()).as_deref() {
            None | Some("") | Some("tls") => "https",
            Some("none") => {
                let is_loopback = bare_host.trim_end_matches('.').eq_ignore_ascii_case("localhost")
                    || bare_host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback());
                if !is_loopback {
                    bail!(
                        "owf link security=none is only permitted for loopback hosts \
                         (got {bare_host})"
                    );
                }
                "http"
            },
            Some(other) => {
                bail!("owf link security={other} is not supported (expected `tls` or `none`)")
            },
        };

        let default_mode = if scheme == "http" {
            TransportMode::XhttpH2
        } else {
            TransportMode::XhttpH3
        };
        let (mode, explicit_alpn) = match params.first("alpn").map(|s| s.to_ascii_lowercase()) {
            None => (default_mode, false),
            Some(raw) => {
                let tokens: Vec<&str> = raw.split(',').map(str::trim).collect();
                if tokens.is_empty() || tokens.iter().any(|t| t.is_empty()) {
                    bail!("owf link alpn parameter must not contain empty tokens");
                }
                let mut first_mode = None;
                for token in tokens {
                    let m = match token {
                        "h3" => {
                            if scheme == "http" {
                                bail!(
                                    "owf link alpn=h3 requires TLS (cannot be combined with security=none)"
                                );
                            }
                            TransportMode::XhttpH3
                        },
                        "h2" => TransportMode::XhttpH2,
                        "h1" | "http/1.1" => TransportMode::XhttpH1,
                        other => {
                            bail!(
                                "owf link alpn={other} is not supported (expected h3, h2, or h1)"
                            );
                        },
                    };
                    if first_mode.is_none() {
                        first_mode = Some(m);
                    }
                }
                (first_mode.expect("non-empty tokens"), true)
            },
        };

        let cookie_name = params.first("cookie").unwrap_or(DEFAULT_COOKIE_NAME).to_owned();
        if !is_valid_cookie_name(&cookie_name) {
            bail!("invalid OWF cookie name {cookie_name:?}: must be a non-empty RFC 6265 token");
        }
        if cookie_name == RESERVED_ROOT_AUTH_COOKIE_NAME {
            bail!(
                "OWF cookie name must not equal reserved root auth cookie {RESERVED_ROOT_AUTH_COOKIE_NAME:?}"
            );
        }

        let fp = params
            .first("fp")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|raw| {
                let lower = raw.to_ascii_lowercase();
                match lower.as_str() {
                    "chrome" | "firefox" | "safari" => Ok(lower),
                    _ => bail!("unsupported OWF fp={raw:?}; expected chrome, firefox, or safari"),
                }
            })
            .transpose()?;

        let owf_url = Url::parse(&format!("{scheme}://{host}:{port}{base_path}"))
            .context("failed to compose owf dial URL from share link")?;
        if owf_url.path().trim_end_matches('/').is_empty() {
            bail!("owf share link must have a non-empty normalized base path (e.g. /api/v1/sync)");
        }
        let mut owf_url = owf_url;
        if let Some(ref browser) = fp {
            owf_url.query_pairs_mut().append_pair("fp", browser);
        }

        Ok(Self {
            name,
            secret,
            parsed_secret,
            mode,
            explicit_alpn,
            owf_url,
            cookie_name,
            fp,
        })
    }

    /// Format this share link back into a canonical `owf://...` URI.
    pub fn to_uri(&self) -> String {
        let scheme = self.owf_url.scheme();
        let host = self.owf_url.host_str().unwrap_or_default();
        let port =
            self.owf_url
                .port_or_known_default()
                .unwrap_or(if scheme == "http" { 80 } else { 443 });
        let base_path = self.owf_url.path();

        let mut uri =
            Url::parse(&format!("{OWF_SCHEME}://{}@{host}:{port}{base_path}", self.secret))
                .expect("composed owf URI must be valid");

        let default_mode = if scheme == "http" {
            TransportMode::XhttpH2
        } else {
            TransportMode::XhttpH3
        };
        let bare_host = host.trim_matches(['[', ']']);
        {
            let mut pairs = uri.query_pairs_mut();
            if scheme == "http" {
                pairs.append_pair("security", "none");
            } else if !bare_host.is_empty() && bare_host.parse::<IpAddr>().is_err() {
                pairs.append_pair("sni", bare_host);
            }
            if self.explicit_alpn || self.mode != default_mode {
                let alpn = match self.mode {
                    TransportMode::XhttpH3 => Some("h3"),
                    TransportMode::XhttpH2 => Some("h2"),
                    TransportMode::XhttpH1 => Some("h1"),
                };
                if let Some(token) = alpn {
                    pairs.append_pair("alpn", token);
                }
            }
            if let Some(ref browser) = self.fp {
                pairs.append_pair("fp", browser);
            }
            if self.cookie_name != DEFAULT_COOKIE_NAME {
                pairs.append_pair("cookie", &self.cookie_name);
            }
        }
        if uri.query().is_some_and(str::is_empty) {
            uri.set_query(None);
        }
        if let Some(ref name) = self.name {
            let escaped = name
                .replace('%', "%25")
                .replace('#', "%23")
                .replace('\t', "%09")
                .replace('\n', "%0A")
                .replace('\r', "%0D");
            uri.set_fragment(Some(&escaped));
        }

        uri.into()
    }
}

fn hosts_match(a: &str, b: &str) -> bool {
    if let (Ok(ip_a), Ok(ip_b)) = (a.parse::<IpAddr>(), b.parse::<IpAddr>()) {
        return ip_a == ip_b;
    }
    a.eq_ignore_ascii_case(b)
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
    if raw.parse::<IpAddr>().is_ok() {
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

fn validate_raw_path(raw: &str) -> Result<()> {
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() || b.is_ascii_control() {
            bail!("owf share link base path must not contain whitespace or control characters");
        }
        if b == b'?' || b == b'#' {
            bail!("owf share link base path must not contain unencoded '?' or '#'");
        }
        if b == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                bail!("invalid percent-encoding in owf path: {raw}");
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).expect("ascii hex");
            let decoded = u8::from_str_radix(hex, 16).expect("valid hex");
            if decoded.is_ascii_whitespace() || decoded.is_ascii_control() {
                bail!(
                    "owf share link base path must not contain percent-encoded whitespace or control characters"
                );
            }
            i += 3;
            continue;
        }
        i += 1;
    }
    for segment in raw.split('/') {
        let decoded = percent_decode(segment)?;
        if decoded == "." || decoded == ".." {
            bail!("owf share link base path must not contain dot segments ('.' or '..')");
        }
        if decoded.contains('/') || decoded.contains('\\') {
            bail!("owf share link base path must not contain encoded path separators");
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

fn resolve_base_path(url_path: &str, query_path: Option<&str>) -> Result<String> {
    validate_raw_path(url_path)?;
    let from_url = normalize_base_path(url_path);
    let base_path = match (from_url.is_empty(), query_path) {
        (false, Some(q)) => {
            validate_raw_path(q)?;
            let from_query = normalize_base_path(q);
            if from_query != from_url {
                bail!(
                    "owf share link specifies both path {from_url:?} and ?path={q:?} with different values"
                );
            }
            from_url
        },
        (false, None) => from_url,
        (true, Some(q)) => {
            validate_raw_path(q)?;
            normalize_base_path(q)
        },
        (true, None) => String::new(),
    };
    if base_path.is_empty() {
        bail!("owf share link must have a non-empty base path (e.g. /api/v1/sync)");
    }
    Ok(base_path)
}
