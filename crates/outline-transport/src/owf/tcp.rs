//! Client-side OWF TCP transport over HTTP/3, HTTP/2, and HTTP/1.1.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow};
use http::{HeaderMap, HeaderValue};
use socks5_proto::TargetAddr;
use url::Url;

pub use super::codec_io::{OwfTcpReader, OwfTcpWriter};
use super::cookie_cache::OwfCookieCache;
#[cfg(test)]
pub(super) use super::error::{OwfTerminalCause, OwfTerminalState};
use super::h2_dialer::connect_owf_h2_or_fallback;
use super::h3_dialer::connect_owf_h3_or_fallback;
use crate::OwfConfigRejected;
use crate::config::TransportMode;
use crate::dial_plan::DialNetworkOptions;
use crate::dns_cache::DnsCache;
use crate::request_headers::{CarrierSlots, HttpVersion, RequestKind, browser_headers};
use crate::resumption::SessionId;
use crate::xhttp::authority_for;
use crate::xhttp_mode_cache::{self, ModeNamespace};
use outline_wire::owf::{OwfAuthKey, OwfDeviceId};

/// Maximum time to wait for `OPEN_OK` after sending `OPEN` (+ initial `DATA`).
pub const OPEN_OK_TIMEOUT: Duration = Duration::from_secs(14);

/// Maximum random per-write `PAD` frame body length (always enabled).
pub(in crate::owf) const OWF_PAD_MAX: usize = 256;
pub(in crate::owf) const MAX_H1_POST_PAYLOAD: usize = 240 * 1024;

/// Origin of an OWF dial (`Traffic` honours the per-host downgrade cache;
/// `Probe` bypasses the cache to test the requested carrier directly).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DialSource {
    #[default]
    Traffic,
    Probe,
}

impl DialSource {
    pub(super) const fn as_metric_source(self) -> &'static str {
        match self {
            Self::Traffic => "traffic",
            Self::Probe => "probe",
        }
    }
}

/// Dial parameters for [`connect_owf_tcp`].
#[derive(Clone)]
pub struct OwfDialOptions<'a> {
    pub cache: &'a DnsCache,
    pub url: &'a Url,
    pub mode: TransportMode,
    pub source: DialSource,
    pub network: DialNetworkOptions,
    pub target: TargetAddr,
    pub auth_key: &'a OwfAuthKey,
    pub cookie_name: &'a str,
    pub cookie_cache: Option<&'a OwfCookieCache>,
    pub resume_capable: bool,
    pub home_affinity: Option<SessionId>,
    pub device_id: Option<OwfDeviceId>,
    pub resume: Option<(SessionId, u64)>,
    pub on_session_id: Option<Arc<dyn Fn(SessionId) + Send + Sync>>,
}

#[cfg(feature = "h3")]
pub(super) struct OwfH3ClientDatagram {
    pub(super) connection: quinn::Connection,
    pub(super) quarter_stream_id: u64,
    pub(super) registration: outline_wire::h3_datagram::DatagramRegistration,
}

/// Result of opening an OWF TCP stream over HTTP/3 or HTTP/2.
pub struct ConnectedOwfTcp {
    pub writer: OwfTcpWriter,
    pub reader: OwfTcpReader,
    /// Set when an `XhttpH3` dial fell back to `XhttpH2`.
    pub downgraded_from: Option<TransportMode>,
    /// `true` when `downgraded_from` was caused by an L4 UDP blackhole on H3
    /// while the TCP fallback succeeded.
    pub downgraded_by_udp_block: bool,
    /// Live carrier loss probe for the underlying QUIC or TCP socket.
    pub loss_probe: Option<crate::CarrierLossProbe>,
    /// RFC 9297 H3 `DATAGRAM` route (only populated for UDP streams on H3 carriers with datagrams).
    #[cfg(feature = "h3")]
    pub(in crate::owf) h3_datagram: Option<OwfH3ClientDatagram>,
}

pub async fn connect_owf_tcp(options: OwfDialOptions<'_>) -> Result<ConnectedOwfTcp> {
    connect_owf_with_kind(options, false).await
}

/// Connects an OWF UDP stream (supporting RFC 9297 H3 `DATAGRAM` on H3 and `0x06 UDP` on H2/H1).
pub(super) async fn connect_owf_udp_stream(options: OwfDialOptions<'_>) -> Result<ConnectedOwfTcp> {
    connect_owf_with_kind(options, true).await
}

/// Resolves an optional `?fp=<browser>` query parameter on an OWF dial URL to
/// a host-OS [`crate::fingerprint_profile::Profile`] without logging warnings.
///
/// Used by read-only observers such as `/control/topology` snapshots so the
/// surfaced profile matches what [`connect_owf_tcp`] actually puts on the wire.
/// Returns `None` when `?fp=` is absent, empty, unknown, or unavailable on the
/// current OS.
pub fn resolve_owf_url_fp_pin_silent(
    url: &Url,
) -> Option<&'static crate::fingerprint_profile::Profile> {
    let (_, raw) = url.query_pairs().find(|(k, _)| k.eq_ignore_ascii_case("fp"))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let wanted = trimmed.to_ascii_lowercase();
    if !matches!(wanted.as_str(), "chrome" | "firefox" | "safari") {
        return None;
    }
    crate::fingerprint_profile::resolve_pin(&wanted).ok()
}

pub(in crate::owf) fn resolve_owf_url_fp_pin(
    url: &Url,
) -> Result<Option<&'static crate::fingerprint_profile::Profile>> {
    let Some((_, raw)) = url.query_pairs().find(|(k, _)| k.eq_ignore_ascii_case("fp")) else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let wanted = trimmed.to_ascii_lowercase();
    if !matches!(wanted.as_str(), "chrome" | "firefox" | "safari") {
        return Err(anyhow!(OwfConfigRejected)
            .context(format!("unsupported OWF fp={raw:?}; expected chrome, firefox, or safari")));
    }
    match crate::fingerprint_profile::resolve_pin(&wanted) {
        Ok(profile) => Ok(Some(profile)),
        Err(err) => {
            tracing::warn!(
                fp = %wanted,
                error = %err,
                "OWF ?fp= browser pin is unavailable on this OS; falling back to default fingerprint strategy"
            );
            Ok(None)
        },
    }
}

pub(super) fn is_plaintext_loopback_allowed(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(domain)) => {
            let trimmed = domain.trim_end_matches('.');
            trimmed.eq_ignore_ascii_case("localhost")
        },
        None => false,
    }
}

async fn connect_owf_with_kind(
    options: OwfDialOptions<'_>,
    is_udp: bool,
) -> Result<ConnectedOwfTcp> {
    let url = options.url;
    let fp_pin = resolve_owf_url_fp_pin(url)?;
    let dial_fut = crate::fingerprint_profile::with_dial_profile(
        url,
        Box::pin(async move {
            let cookie_name = if options.cookie_name.is_empty() {
                outline_wire::owf::DEFAULT_COOKIE_NAME
            } else {
                options.cookie_name
            };
            let requested_mode = options.mode;
            if !matches!(options.url.scheme(), "https" | "wss")
                && !is_plaintext_loopback_allowed(options.url)
            {
                return Err(anyhow!(OwfConfigRejected)
                    .context("plaintext OWF is only permitted for loopback hosts"));
            }
            if requested_mode == TransportMode::XhttpH3
                && !matches!(options.url.scheme(), "https" | "wss")
            {
                return Err(anyhow!(OwfConfigRejected).context("owf/h3 requires an https URL"));
            }
            let effective_mode = match options.source {
                DialSource::Probe => requested_mode,
                DialSource::Traffic => {
                    xhttp_mode_cache::effective_mode_for_mark(
                        ModeNamespace::Owf,
                        options.url,
                        options.network.socket_mark(),
                        requested_mode,
                    )
                    .await
                },
            };
            let (mut connected, actual_mode) = match effective_mode {
                TransportMode::XhttpH3 => {
                    connect_owf_h3_or_fallback(options, cookie_name, is_udp).await?
                },
                TransportMode::XhttpH2 => {
                    connect_owf_h2_or_fallback(options, cookie_name, false, is_udp).await?
                },
                TransportMode::XhttpH1 => {
                    let c =
                        super::h1::connect_owf_h1_with_kind(&options, cookie_name, is_udp).await?;
                    if options.source == DialSource::Traffic {
                        xhttp_mode_cache::record_success_for_mark(
                            ModeNamespace::Owf,
                            options.url,
                            options.network.socket_mark(),
                            TransportMode::XhttpH1,
                        )
                        .await;
                    }
                    (c, TransportMode::XhttpH1)
                },
            };
            connected.downgraded_from = (actual_mode != requested_mode).then_some(requested_mode);
            Ok(connected)
        }),
    );
    if let Some(pin) = fp_pin {
        crate::fingerprint_profile::with_pinned_profile(Some(pin), dial_fut).await
    } else {
        dial_fut.await
    }
}

pub(super) struct ParsedUrl {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) use_tls: bool,
    pub(super) authority: String,
    pub(super) base_path: String,
    pub(super) full_uri: String,
    pub(super) web_origin: String,
}

pub(in crate::owf) fn parse_owf_url(url: &Url) -> Result<ParsedUrl> {
    let host = url
        .host_str()
        .ok_or_else(|| anyhow!(OwfConfigRejected).context(format!("owf url missing host: {url}")))?
        .to_owned();
    let port = url.port_or_known_default().ok_or_else(|| {
        anyhow!(OwfConfigRejected)
            .context(format!("owf url missing port and no scheme default: {url}"))
    })?;
    let base_path = url.path().trim_end_matches('/').to_owned();
    if base_path.is_empty() {
        return Err(anyhow!(OwfConfigRejected)
            .context(format!("owf url path must be a non-empty base (e.g. /xh): {url}")));
    }
    let use_tls = matches!(url.scheme(), "https" | "wss");
    let scheme = if use_tls { "https" } else { "http" };
    let authority = authority_for(use_tls, &host, port);
    let full_uri = format!("{scheme}://{authority}{base_path}");
    let web_origin = format!("{scheme}://{authority}");
    Ok(ParsedUrl {
        host,
        port,
        use_tls,
        authority,
        base_path,
        full_uri,
        web_origin,
    })
}

pub(in crate::owf) fn build_owf_post_headers(
    profile: Option<&'static crate::fingerprint_profile::Profile>,
    version: HttpVersion,
    origin: &str,
    cookie_header: HeaderValue,
) -> HeaderMap {
    let slots = CarrierSlots {
        cookie: Some(cookie_header),
        ..Default::default()
    };
    let mut headers = HeaderMap::new();
    browser_headers(profile, RequestKind::FetchPost, version, origin, &slots, &mut headers);
    headers
}
