use std::path::Path;

use anyhow::{Context, Result, bail};
use tokio::fs;

use super::args::Args;
use super::compat::normalize_outline_section;
use super::schema::{ConfigFile, ControlSection, PaddingSection};
use super::types::{AppConfig, ControlConfig, MetricsConfig, PaddingConfig};

mod auth;
mod balancing;
mod groups;
mod h2;
mod probe;
mod quic;
mod routing;
mod tcp_timeouts;
#[cfg(feature = "tun")]
mod tun;
mod uplinks;

#[cfg(feature = "control")]
pub(crate) use groups::load_balancing_config_from_group;
#[cfg(feature = "control")]
pub(crate) use routing::load_routing_config;
#[cfg(feature = "control")]
pub(crate) use uplinks::validate_uplink_section;

#[cfg(test)]
pub(crate) use balancing::load_balancing_config;

#[cfg(test)]
mod tests;

const DIRECT_TARGET: &str = "direct";
const DROP_TARGET: &str = "drop";
const DEFAULT_GROUP: &str = "default";

/// Strategy used when neither the config, `--fingerprint-profile` nor
/// `OUTLINE_FINGERPRINT_PROFILE` names one. Every TLS dial sends a browser
/// ClientHello whatever the strategy, so with no profile the request behind
/// it would carry no `User-Agent` at all — a Chromium handshake followed by a
/// request no browser sends, visible to whatever terminates TLS (a CDN, a
/// reverse proxy). `process_stable` keeps every layer on one browser identity
/// for the whole process. The transport crate's own default stays `None`;
/// this one applies to configs loaded by the client.
const DEFAULT_FINGERPRINT_PROFILE: outline_transport::FingerprintProfileStrategy =
    outline_transport::FingerprintProfileStrategy::ProcessStable;

pub async fn load_config(path: &Path, args: &Args) -> Result<AppConfig> {
    let raw = if path.exists() {
        Some(
            fs::read_to_string(path)
                .await
                .with_context(|| format!("failed to read {}", path.display()))?,
        )
    } else {
        None
    };
    load_config_from_raw(raw.as_deref(), path, args).await
}

/// [`load_config`] over config text the caller already holds: `raw` is the
/// TOML that is (or is about to be) at `path`, `None` when there is no file.
/// `path` only anchors relative references (rule files, the control token
/// file) and names the file in errors. The control API runs this on an edited
/// config before writing it, so it never puts on disk a file the next start
/// would refuse.
pub(crate) async fn load_config_from_raw(
    raw: Option<&str>,
    path: &Path,
    args: &Args,
) -> Result<AppConfig> {
    let file = match raw {
        Some(raw) => Some(
            toml::from_str::<ConfigFile>(raw)
                .with_context(|| format!("failed to parse {}", path.display()))?,
        ),
        None => None,
    };

    let socks5 = file.as_ref().and_then(|f| f.socks5.as_ref());
    let outline = file.as_ref().and_then(normalize_outline_section);
    let metrics_section = file.as_ref().and_then(|f| f.metrics.as_ref());
    let control_section = file.as_ref().and_then(|f| f.control.as_ref());
    #[cfg(feature = "tun")]
    let tun_section = file.as_ref().and_then(|f| f.tun.as_ref());
    let h2_section = file.as_ref().and_then(|f| f.h2.as_ref());
    let udp_recv_buf_bytes = file.as_ref().and_then(|f| f.udp_recv_buf_bytes);
    let udp_send_buf_bytes = file.as_ref().and_then(|f| f.udp_send_buf_bytes);
    let prefer_public_ipv6_src = file.as_ref().and_then(|f| f.prefer_public_ipv6_src);

    let listen = args.listen.or_else(|| socks5.and_then(|s| s.listen));
    let socks5_auth = auth::load_socks5_auth_config(socks5, args)?;

    let config_dir = path.parent().unwrap_or_else(|| Path::new("."));

    let groups = groups::load_groups(outline.as_ref(), file.as_ref(), args)?;
    let group_names: Vec<&str> = groups.iter().map(|g| g.name.as_str()).collect();
    let routing = routing::load_routing_config(
        file.as_ref().and_then(|f| f.route.as_deref()),
        &group_names,
        config_dir,
    )?;

    let metrics = args
        .metrics_listen
        .or_else(|| metrics_section.and_then(|section| section.listen))
        .map(|listen| MetricsConfig { listen });
    #[cfg(not(feature = "metrics"))]
    if metrics.is_some() {
        bail!(
            "metrics listener requested (via [metrics] or --metrics-listen) but this build has \
             the `metrics` feature disabled; rebuild with --features metrics"
        );
    }
    let control = load_control_config(control_section, args, config_dir, path).await?;
    #[cfg(not(feature = "control"))]
    if control.is_some() {
        bail!(
            "control listener requested (via [control], --control-listen, or CONTROL_LISTEN) \
             but this build has the `control` feature disabled; rebuild with --features control"
        );
    }
    #[cfg(feature = "tun")]
    let tun = tun::load_tun_config(tun_section, args, config_dir)?;
    #[cfg(all(feature = "tun", target_os = "macos"))]
    let tun = tun.map(|mut cfg| {
        if cfg.dns_proxy.is_none() {
            cfg.dns_proxy = Some(tun::default_macos_dns_proxy_config(&groups));
        }
        cfg
    });
    let h2 = h2::load_h2_config(h2_section);
    let quic = quic::load_quic_config(file.as_ref().and_then(|f| f.quic.as_ref()));
    let tcp_timeouts =
        tcp_timeouts::load_tcp_timeouts(file.as_ref().and_then(|f| f.tcp_timeouts.as_ref()));

    // `[dial] timeout_secs`. Rejected rather than clamped at zero:
    // a zero budget fails every dial instantly, and silently substituting the
    // floor would hide a typo behind a tunnel that "just works differently".
    let dial_timeout = match file
        .as_ref()
        .and_then(|f| f.dial.as_ref())
        .and_then(|d| d.timeout_secs)
    {
        Some(0) => bail!("[dial] timeout_secs must be greater than zero"),
        Some(secs) => Some(std::time::Duration::from_secs(secs)),
        None => None,
    };

    #[cfg(feature = "tun")]
    if listen.is_none() && tun.is_none() {
        bail!("no ingress configured: set --listen / [socks5].listen and/or configure [tun]");
    }
    #[cfg(not(feature = "tun"))]
    if listen.is_none() {
        bail!("no ingress configured: set --listen / [socks5].listen");
    }

    if let Some(dscp) = args.dscp {
        outline_net::validate_dscp(dscp).context("invalid CLI --dscp / OUTLINE_DSCP")?;
    }
    let direct_fwmark = file.as_ref().and_then(|f| f.direct_fwmark);
    let direct_dscp = file.as_ref().and_then(|f| f.direct_dscp);
    if let Some(dscp) = direct_dscp {
        outline_net::validate_dscp(dscp).context("invalid `direct_dscp`")?;
    }
    let direct_ipv6_prefix_interface =
        file.as_ref().and_then(|f| f.direct_ipv6_prefix_interface.clone());
    // Absent everywhere → `DEFAULT_FINGERPRINT_PROFILE`. The top-level
    // `fingerprint_profile` key overrides it (`"off"` restores the bare wire);
    // serde already turns the string aliases ("stable", "random", "off", …)
    // into the right enum variant.
    // CLI / env (`--fingerprint-profile` / `OUTLINE_FINGERPRINT_PROFILE`)
    // wins over the TOML key, mirroring how `--listen` / `--metrics-listen`
    // shadow their `[socks5]` / `[metrics]` siblings. Per-uplink
    // overrides are independent and still apply on top of whichever
    // process-wide value lands here.
    let fingerprint_profile = args
        .fingerprint_profile
        .or_else(|| file.as_ref().and_then(|f| f.fingerprint_profile))
        .unwrap_or(DEFAULT_FINGERPRINT_PROFILE);
    // Resolved here, not in bootstrap, so a typo or a foreign-OS profile
    // fails the config load with the list of selectable names.
    let fingerprint_profile_pin = file
        .as_ref()
        .and_then(|f| f.fingerprint_profile_pin.as_deref())
        .map(outline_transport::resolve_fingerprint_profile_pin)
        .transpose()
        .context("invalid fingerprint_profile_pin")?;

    // State file path priority: CLI flag > config key > default (config
    // path with extension replaced by ".state.toml"). Relative paths in
    // the config file are resolved against the config directory (not CWD);
    // `..` components are rejected to keep the path predictable.
    let state_path = if let Some(p) = args.state_path.clone() {
        Some(p)
    } else if let Some(p) = file.as_ref().and_then(|f| f.state_path.clone()) {
        Some(routing::resolve_config_path(&p, config_dir).context("invalid [state_path]")?)
    } else {
        Some(path.with_extension("state.toml"))
    };

    // Default = disabled, which keeps WS / XHTTP wire shape byte-identical.
    // Config-synchronised with the server's `[padding]`; no CLI override
    // (it must match the server, so it lives in the config file only).
    let padding = resolve_padding(file.as_ref().and_then(|f| f.padding.as_ref()));

    Ok(AppConfig {
        listen,
        socks5_auth,
        groups,
        routing,
        metrics,
        control,
        #[cfg(feature = "tun")]
        tun,
        h2,
        quic,
        udp_recv_buf_bytes,
        udp_send_buf_bytes,
        prefer_public_ipv6_src,
        direct_fwmark,
        direct_dscp,
        direct_ipv6_prefix_interface,
        state_path,
        tcp_timeouts,
        dial_timeout,
        fingerprint_profile,
        fingerprint_profile_pin,
        padding,
    })
}

/// Resolve `[padding]` into runtime config. Absent → disabled (wire
/// unchanged). A `max_bytes` below `min_bytes`, or a `cover_jitter_max_ms`
/// below the min, is clamped up so the ranges stay well-formed (mirrors the
/// server's `PaddingConfig::from_section`).
fn resolve_padding(section: Option<&PaddingSection>) -> PaddingConfig {
    let d = PaddingConfig::default();
    let Some(s) = section else { return d };
    let min_bytes = s.min_bytes.unwrap_or(d.min_bytes);
    let max_bytes = s.max_bytes.unwrap_or(d.max_bytes).max(min_bytes);
    let cover_jitter_min_ms = s.cover_jitter_min_ms.unwrap_or(d.cover_jitter_min_ms);
    let cover_jitter_max_ms = s
        .cover_jitter_max_ms
        .unwrap_or(d.cover_jitter_max_ms)
        .max(cover_jitter_min_ms);
    let cover_backoff_percent = s.cover_backoff_percent.unwrap_or(d.cover_backoff_percent).max(100);
    PaddingConfig {
        enabled: s.enabled.unwrap_or(d.enabled),
        min_bytes,
        max_bytes,
        cover: s.cover.unwrap_or(d.cover),
        cover_jitter_min_ms,
        cover_jitter_max_ms,
        cover_window_secs: s.cover_window_secs.unwrap_or(d.cover_window_secs),
        cover_max_frames: s.cover_max_frames.unwrap_or(d.cover_max_frames),
        cover_backoff_percent,
        react_to_throttle: s.react_to_throttle.unwrap_or(d.react_to_throttle),
    }
}
async fn load_control_config(
    section: Option<&ControlSection>,
    args: &Args,
    config_dir: &Path,
    config_path: &Path,
) -> Result<Option<ControlConfig>> {
    let listen = args.control_listen.or_else(|| section.and_then(|s| s.listen));
    let cli_token = args.control_token.clone().filter(|t| !t.is_empty());
    let inline_token = section.and_then(|s| s.token.clone()).filter(|t| !t.is_empty());
    let file_token = match section.and_then(|s| s.token_file.as_ref()) {
        Some(path) => {
            let resolved = routing::resolve_config_path(path, config_dir)
                .context("invalid [control].token_file")?;
            let raw = fs::read_to_string(&resolved).await.with_context(|| {
                format!("failed to read control token from {}", resolved.display())
            })?;
            let trimmed = raw.trim().to_owned();
            if trimmed.is_empty() {
                bail!("control token file {} is empty", resolved.display());
            }
            Some(trimmed)
        },
        None => None,
    };
    let token = cli_token.or(inline_token).or(file_token);

    match (listen, token) {
        (None, None) => Ok(None),
        (Some(listen), Some(token)) => Ok(Some(ControlConfig {
            listen,
            token,
            config_path: if config_path.exists() {
                Some(config_path.to_path_buf())
            } else {
                None
            },
        })),
        (Some(_), None) => bail!(
            "control listener configured but no token set: provide [control].token, \
             [control].token_file, --control-token, or CONTROL_TOKEN"
        ),
        (None, Some(_)) => bail!(
            "control token set but no listener: provide [control].listen, \
             --control-listen, or CONTROL_LISTEN"
        ),
    }
}
