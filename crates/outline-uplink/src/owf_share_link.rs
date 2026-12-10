//! Parser and canonical URI generator for OWF share-link URIs
//! (`owf://<base64url(owf_secret)>@HOST:PORT/BASE_PATH?sni=HOST&fp=chrome#NAME`).

use std::net::IpAddr;

use anyhow::{Context, Result, anyhow, bail};
use outline_transport::TransportMode;
use outline_wire::owf::{
    DEFAULT_COOKIE_NAME, OwfSecret, RESERVED_ROOT_AUTH_COOKIE_NAME, is_valid_cookie_name,
};
use url::Url;

use crate::share_link::{QueryParams, first_alpn_token, percent_decode};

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
        let secret_decoded = percent_decode(secret_raw)
            .with_context(|| format!("invalid percent-encoding in owf secret: {secret_raw}"))?;
        let parsed_secret = OwfSecret::from_base64url(&secret_decoded)
            .map_err(|e| anyhow!("invalid owf_secret in share link: {e}"))?;
        let secret = parsed_secret.to_base64url();

        let host = url
            .host_str()
            .ok_or_else(|| anyhow!("owf share link is missing host"))?
            .to_owned();
        let port = url.port().ok_or_else(|| anyhow!("owf share link is missing :port"))?;

        let name = url
            .fragment()
            .map(percent_decode)
            .transpose()
            .context("invalid percent-encoding in owf link fragment")?
            .filter(|s| !s.is_empty());

        let params = QueryParams::from_url(&url);

        if params.first("pad").is_some() || params.first("padding").is_some() {
            bail!("owf share link does not support ?pad= or ?padding= (padding is always enabled)");
        }

        let bare_host = host.trim_matches(['[', ']']);
        for (key, value) in [("sni", params.first("sni")), ("host", params.first("host"))] {
            if let Some(v) = value
                && !v.is_empty()
                && !v.trim_matches(['[', ']']).eq_ignore_ascii_case(bare_host)
            {
                bail!(
                    "owf link {key}={v} differs from authority host {host}; \
                     the transport stack reuses the URL host for both SNI and HTTP Host"
                );
            }
        }

        let decoded_url_path = percent_decode(url.path())
            .with_context(|| format!("invalid percent-encoding in owf path: {}", url.path()))?;
        let base_path = resolve_base_path(&decoded_url_path, params.first("path"))?;

        let scheme = match params.first("security").map(|s| s.to_ascii_lowercase()).as_deref() {
            None | Some("") | Some("tls") => "https",
            Some("none") => "http",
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
            Some(raw) => match first_alpn_token(Some(raw.as_str())) {
                Some("h3") => {
                    if scheme == "http" {
                        bail!(
                            "owf link alpn=h3 requires TLS (cannot be combined with security=none)"
                        );
                    }
                    (TransportMode::XhttpH3, true)
                },
                Some("h2") => (TransportMode::XhttpH2, true),
                Some("h1") | Some("http/1.1") => (TransportMode::XhttpH1, true),
                Some(other) => {
                    bail!("owf link alpn={other} is not supported (expected h3, h2, or h1)")
                },
                None => bail!("owf link alpn parameter must not be empty"),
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

        let mut owf_url = Url::parse(&format!("{scheme}://{host}:{port}"))
            .context("failed to compose owf dial URL from share link")?;
        owf_url.set_path(&base_path);
        if owf_url.path().trim_end_matches('/').is_empty() {
            bail!("owf share link must have a non-empty normalized base path (e.g. /api/v1/sync)");
        }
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
                    _ => None,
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
            let escaped = name.replace('%', "%25").replace('#', "%23");
            uri.set_fragment(Some(&escaped));
        }

        uri.into()
    }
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
    let from_url = normalize_base_path(url_path);
    let base_path = match (from_url.is_empty(), query_path) {
        (false, Some(q)) => {
            let from_query = normalize_base_path(q);
            if from_query != from_url {
                bail!(
                    "owf share link specifies both path {from_url:?} and ?path={q:?} with different values"
                );
            }
            from_url
        },
        (false, None) => from_url,
        (true, Some(q)) => normalize_base_path(q),
        (true, None) => String::new(),
    };
    if base_path.is_empty() {
        bail!("owf share link must have a non-empty base path (e.g. /api/v1/sync)");
    }
    if base_path.chars().any(|c| c.is_whitespace() || c.is_control()) {
        bail!("owf share link base path must not contain whitespace or control characters");
    }
    Ok(base_path)
}
