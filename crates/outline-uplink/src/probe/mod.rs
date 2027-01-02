//! Uplink probe orchestration.  This module decides which sub-probes to run
//! for a given uplink+probe config and records the attribution metrics around
//! each attempt.  Protocol-specific probe logic lives in the sibling
//! submodules (`ws`, `http`, `tcp_tunnel`, `dns`) and the shared Shadowsocks
//! TCP setup lives in `transport`.

mod carrier;
pub(crate) mod dns;
pub(crate) mod endpoint;
pub(crate) mod http;
mod metrics;
mod tcp_tunnel;
pub(crate) mod tls;
pub(crate) mod transport;

#[cfg(test)]
pub(crate) mod tests;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Result;
use tokio::sync::Semaphore;
use tokio::time::Instant;
use tracing::warn;

use outline_transport::DnsCache;

use crate::config::{ProbeConfig, SsPathKind, TransportMode, UplinkConfig, UplinkTransport};

use self::carrier::run_carrier_probe;
use self::dns::{Phase, PhaseMark, run_dns_probe};
use self::http::run_http_probe;
use self::metrics::run_stage;
use self::tcp_tunnel::run_tcp_tunnel_probe;
use self::tls::run_tls_probe;
use super::manager::probe::outcome::ProbeOutcome;
use super::manager::probe::warm_tcp::WarmTcpProbeSlot;
use super::manager::probe::warm_udp::WarmUdpProbeSlot;

#[cfg(test)]
pub(crate) use self::http::build_http_probe_request;

pub(crate) fn is_expected_standby_probe_failure(error: &anyhow::Error) -> bool {
    crate::error_classify::is_expected_standby_probe_failure(error)
}

fn is_non_carrier_owf_probe_error(err: &anyhow::Error) -> bool {
    outline_transport::is_owf_config_rejected(err)
        || outline_transport::is_owf_h1_flow_cap_reached(err)
        || outline_transport::is_owf_upstream_reset(err)
        || outline_transport::is_owf_server_reset(err)
        || outline_transport::is_target_connect_rejected(err)
}

fn resolve_plane_carrier_ok(
    carrier_probe_ran: bool,
    carrier_ok: bool,
    transport_ok: bool,
    app_err: Option<&anyhow::Error>,
) -> bool {
    if carrier_probe_ran {
        return carrier_ok;
    }
    if let Some(err) = app_err
        && !outline_transport::is_owf_carrier_failure(err)
        && is_non_carrier_owf_probe_error(err)
    {
        return true;
    }
    transport_ok
}

fn owf_probe_carrier_ok(
    app_ok: Option<bool>,
    dial_confirmed: bool,
    app_err: Option<&anyhow::Error>,
) -> bool {
    if app_ok == Some(true) {
        return true;
    }
    if let Some(err) = app_err {
        // A carrier failure observed after the dial returned still means the
        // outer carrier broke mid-probe: the dial-success flag must not mask
        // it, or H3→H2 mode downgrade never triggers.
        if outline_transport::is_owf_carrier_failure(err) {
            return false;
        }
        if is_non_carrier_owf_probe_error(err) {
            return true;
        }
    }
    dial_confirmed
}

/// Outcome of a single transport plane's (TCP or UDP) probe cycle.
///
/// Splits the two signals the old single `bool` conflated:
///
/// * `carrier_ok` — the *outer* carrier handshake to our own uplink server
///   (WS/TLS upgrade or QUIC handshake) came up. This is what the
///   `H3 → H2 → H1` mode-downgrade cascade keys on, because a downgrade only
///   changes the outer carrier between us and the uplink server. Sourced from
///   the connectivity-only WS sub-probe (or a live warm pipe proving the same
///   handshake still works).
/// * `transport_ok` — the *inner* data path all the way to a real product edge
///   (TLS handshake / HTTP exchange / DNS round-trip through the tunnel)
///   succeeded. This is the site-reachability signal that drives health and
///   wire-failover. A slow or dead exit leg fails this while `carrier_ok`
///   stays true — and must NOT trip the carrier downgrade, since dropping the
///   outer carrier to a lower HTTP version cannot fix a problem that lives
///   past the uplink server.
///
/// When no dedicated carrier (WS) sub-probe runs — `[probe.ws] enabled = false`
/// with no warm pipe — there is no independent carrier signal, so `carrier_ok`
/// mirrors `transport_ok` to preserve the legacy "any probe failure caps the
/// carrier" behaviour.
struct PlaneProbe {
    transport_ok: bool,
    carrier_ok: bool,
    /// UDP only: false when the uplink has no UDP dial URL (probe not
    /// applicable). Always true for the TCP plane.
    applicable: bool,
    /// UDP only: actual DNS sub-probe result (`None` when it did not run).
    dns_probe_ok: Option<bool>,
    latency: Option<Duration>,
    downgraded_from: Option<TransportMode>,
}

/// Split diagnostic view separating DNS resolution, opening a new TCP stream,
/// and outer OWF carrier confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitHealthReport {
    pub dns_ok: bool,
    pub tcp_stream_ok: bool,
    pub owf_carrier_ok: bool,
}

impl SplitHealthReport {
    pub fn from_probe_outcome(dns_ok: bool, outcome: &ProbeOutcome) -> Self {
        let udp_carrier_ok = !outcome.udp_applicable || outcome.udp_carrier_ok;
        Self {
            dns_ok,
            tcp_stream_ok: outcome.tcp_ok,
            owf_carrier_ok: outcome.tcp_carrier_ok && udp_carrier_ok,
        }
    }

    pub fn needs_carrier_reset(&self) -> bool {
        self.dns_ok && !self.owf_carrier_ok
    }

    pub fn diagnosis_label(&self) -> &'static str {
        if !self.dns_ok {
            "dns_failed"
        } else if !self.owf_carrier_ok {
            "owf_carrier_stalled"
        } else if !self.tcp_stream_ok {
            "tcp_stream_failed"
        } else {
            "healthy"
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn probe_uplink(
    cache: &Arc<DnsCache>,
    group: &str,
    uplink: &UplinkConfig,
    probe: &ProbeConfig,
    dial_limit: Arc<Semaphore>,
    effective_tcp_mode: crate::config::TransportMode,
    effective_udp_mode: crate::config::TransportMode,
    warm_tcp_slot: Option<WarmTcpProbeSlot>,
    warm_udp_slot: Option<WarmUdpProbeSlot>,
) -> Result<ProbeOutcome> {
    // Run the two planes concurrently. They share nothing but the read-mostly
    // DNS cache and the dial-limit semaphore, and running them in parallel is
    // load-bearing now that each plane owns per-stage timeouts internally: a
    // TCP app-stage that stalls for the full `probe.timeout` no longer delays
    // — let alone masks — the UDP plane. A timeout or error inside one plane
    // resolves that plane to `*_ok = false`; it never turns into a whole-probe
    // `Err`, so a stalled TCP-TLS handshake can no longer knock the healthy
    // UDP/QUIC carrier down with it.
    // Box::pin keeps the combined debug-build future off the tokio worker stack
    // (unoptimized state machines for TCP + UDP probes together exceed 2 MiB).
    let (tcp, udp) = tokio::join!(
        Box::pin(run_tcp_probe(
            cache,
            group,
            uplink,
            probe,
            Arc::clone(&dial_limit),
            effective_tcp_mode,
            warm_tcp_slot,
        )),
        Box::pin(run_udp_probe(
            cache,
            group,
            uplink,
            probe,
            dial_limit,
            effective_udp_mode,
            warm_udp_slot,
        )),
    );

    Ok(ProbeOutcome {
        tcp_ok: tcp.transport_ok,
        tcp_carrier_ok: tcp.carrier_ok,
        udp_ok: udp.transport_ok,
        udp_carrier_ok: udp.carrier_ok,
        udp_applicable: udp.applicable,
        dns_probe_ok: udp.dns_probe_ok,
        tcp_latency: tcp.latency,
        udp_latency: udp.latency,
        tcp_downgraded_from: tcp.downgraded_from,
        udp_downgraded_from: udp.downgraded_from,
    })
}

async fn run_tcp_probe(
    cache: &DnsCache,
    group: &str,
    uplink: &UplinkConfig,
    probe: &ProbeConfig,
    dial_limit: Arc<Semaphore>,
    effective_tcp_mode: crate::config::TransportMode,
    warm_tcp_slot: Option<WarmTcpProbeSlot>,
) -> PlaneProbe {
    let started = Instant::now();
    let mut downgraded_from: Option<TransportMode> = None;
    // The WS sub-probe verifies that the TCP+TLS+WebSocket-upgrade
    // (or QUIC handshake) pipeline can still be established. When a
    // warm-TCP slot already holds a pipe at the same effective carrier
    // mode, *that pipe is itself proof the same pipeline succeeded on
    // the previous cycle and is still alive* (the keepalive loop and/or
    // the next HTTP sub-probe will exercise it). Re-dialling a fresh WS
    // handshake here is redundant and pays the very cost the warm slot
    // exists to avoid. Skip it; the HTTP sub-probe below still validates
    // the data path through the warm pipe.
    let ws_warm_elided = probe.ws.enabled
        && matches!(
            uplink.transport,
            UplinkTransport::Vless | UplinkTransport::Ss | UplinkTransport::Owf
        )
        && warm_tcp_slot
            .as_ref()
            .zip(probe.http.as_ref())
            .is_some_and(|(slot, http_cfg)| {
                use crate::manager::probe::warm_tcp::peek_matches;
                http_cfg.urls.iter().any(|u| {
                    u.host_str().is_some_and(|http_host| {
                        let http_port = u.port_or_known_default().unwrap_or(80);
                        peek_matches(slot, effective_tcp_mode, http_host, http_port)
                    })
                })
            });
    // ── Carrier-liveness stage ──────────────────────────────────────────
    // Establish whether the outer carrier to *our* uplink server is up. This
    // is the only signal allowed to drive the H3→H2→H1 mode-downgrade: the
    // cascade rewrites the outer carrier, so a failure of the far exit leg
    // (measured by the app stage below) must not reach it. A live warm pipe
    // counts as proof the same handshake still works this cycle.
    let has_app_probe = probe.tls.is_some() || probe.http.is_some() || probe.tcp.is_some();
    let mut forced_transport_ok: Option<bool> = None;
    let (mut carrier_ok, mut carrier_probe_ran) = if ws_warm_elided {
        (true, true)
    } else if probe.ws.enabled
        && matches!(uplink.transport, UplinkTransport::Vless | UplinkTransport::Ss)
    {
        match uplink.tcp_dial_url() {
            None => {
                warn!(uplink = %uplink.name, "tcp probe: uplink missing dial URL");
                return PlaneProbe {
                    transport_ok: false,
                    carrier_ok: false,
                    applicable: true,
                    dns_probe_ok: None,
                    latency: Some(started.elapsed()),
                    downgraded_from,
                };
            },
            Some(url) => {
                let carrier_attempt = run_carrier_probe(
                    cache,
                    group,
                    &uplink.name,
                    "tcp",
                    url,
                    effective_tcp_mode,
                    uplink.dial_network(),
                    uplink.combined_ss_kind(SsPathKind::Tcp),
                    Arc::clone(&dial_limit),
                    probe.timeout,
                );
                match run_stage(group, &uplink.name, "tcp", "ws", probe.timeout, carrier_attempt)
                    .await
                {
                    Ok(marker) => {
                        downgraded_from = downgraded_from.or(marker);
                        (true, true)
                    },
                    Err(_) => (false, true),
                }
            },
        }
    } else if probe.ws.enabled && uplink.transport == UplinkTransport::Owf && !has_app_probe {
        let owf_attempt =
            run_owf_carrier_probe(cache, uplink, effective_tcp_mode, Arc::clone(&dial_limit));
        match run_stage(group, &uplink.name, "tcp", "ws", probe.timeout, owf_attempt).await {
            Ok(marker) => {
                downgraded_from = downgraded_from.or(marker);
                (true, true)
            },
            Err(err) if outline_transport::is_owf_h1_flow_cap_reached(&err) => {
                forced_transport_ok = Some(true);
                (true, true)
            },
            Err(err) if outline_transport::is_owf_config_rejected(&err) => {
                forced_transport_ok = Some(false);
                (true, true)
            },
            Err(_) => (false, true),
        }
    } else {
        // No dedicated carrier probe this cycle — fold the decision into the
        // app stage below (or extract it from the OWF app probe's dial step).
        (true, false)
    };

    // ── App / data-path stage ───────────────────────────────────────────
    let owf_carrier_flag =
        (probe.ws.enabled && uplink.transport == UplinkTransport::Owf && has_app_probe)
            .then(|| Arc::new(AtomicBool::new(false)));
    let stage_downgraded = Arc::new(std::sync::Mutex::new(None));
    let mut app_err: Option<anyhow::Error> = None;
    let app_ok: Option<bool> = if !carrier_ok {
        Some(false)
    } else if let Some(tls_probe) = &probe.tls {
        let target_spec = tls_probe.next_target();
        let attempt = run_stage(
            group,
            &uplink.name,
            "tcp",
            "tls",
            probe.timeout,
            run_tls_probe(
                cache,
                group,
                uplink,
                target_spec,
                Arc::clone(&dial_limit),
                effective_tcp_mode,
                owf_carrier_flag.clone(),
                Some(Arc::clone(&stage_downgraded)),
            ),
        );
        match attempt.await {
            Ok((ok, marker)) => {
                downgraded_from = downgraded_from.or(marker);
                Some(ok)
            },
            Err(err) => {
                downgraded_from = downgraded_from.or_else(|| *stage_downgraded.lock().unwrap());
                app_err = Some(err);
                Some(false)
            },
        }
    } else if let Some(http_probe) = &probe.http {
        let url = http_probe.next_url();
        let attempt = run_stage(
            group,
            &uplink.name,
            "tcp",
            "http",
            probe.timeout,
            run_http_probe(
                cache,
                group,
                uplink,
                url,
                Arc::clone(&dial_limit),
                effective_tcp_mode,
                probe.timeout,
                warm_tcp_slot.as_ref(),
                owf_carrier_flag.clone(),
                Some(Arc::clone(&stage_downgraded)),
            ),
        );
        match attempt.await {
            Ok((ok, marker)) => {
                downgraded_from = downgraded_from.or(marker);
                Some(ok)
            },
            Err(err) => {
                downgraded_from = downgraded_from.or_else(|| *stage_downgraded.lock().unwrap());
                app_err = Some(err);
                Some(false)
            },
        }
    } else if let Some(tcp_probe) = &probe.tcp {
        let attempt = run_stage(
            group,
            &uplink.name,
            "tcp",
            "tcp",
            probe.timeout,
            run_tcp_tunnel_probe(
                cache,
                group,
                uplink,
                tcp_probe,
                Arc::clone(&dial_limit),
                effective_tcp_mode,
                owf_carrier_flag.clone(),
                Some(Arc::clone(&stage_downgraded)),
            ),
        );
        match attempt.await {
            Ok((ok, marker)) => {
                downgraded_from = downgraded_from.or(marker);
                Some(ok)
            },
            Err(err) => {
                downgraded_from = downgraded_from.or_else(|| *stage_downgraded.lock().unwrap());
                app_err = Some(err);
                Some(false)
            },
        }
    } else {
        // Only a WS carrier probe (or nothing) configured: no separate data
        // path to validate — the plane's health is the carrier's health.
        None
    };

    if let Some(flag) = owf_carrier_flag.as_ref() {
        carrier_probe_ran = true;
        carrier_ok = owf_probe_carrier_ok(app_ok, flag.load(Ordering::Acquire), app_err.as_ref());
        if forced_transport_ok.is_none()
            && (effective_tcp_mode == TransportMode::XhttpH1 || flag.load(Ordering::Acquire))
            && app_err
                .as_ref()
                .is_some_and(outline_transport::is_owf_h1_flow_cap_reached)
        {
            forced_transport_ok = Some(true);
        }
    }

    let any_probe_ran = carrier_probe_ran || app_ok.is_some();
    let latency = any_probe_ran.then(|| started.elapsed());
    let transport_ok = forced_transport_ok.unwrap_or_else(|| app_ok.unwrap_or(carrier_ok));
    let carrier_ok =
        resolve_plane_carrier_ok(carrier_probe_ran, carrier_ok, transport_ok, app_err.as_ref());

    PlaneProbe {
        transport_ok,
        carrier_ok,
        applicable: true,
        dns_probe_ok: None,
        latency,
        downgraded_from,
    }
}

async fn run_udp_probe(
    cache: &Arc<DnsCache>,
    group: &str,
    uplink: &UplinkConfig,
    probe: &ProbeConfig,
    dial_limit: Arc<Semaphore>,
    effective_udp_mode: crate::config::TransportMode,
    warm_udp_slot: Option<WarmUdpProbeSlot>,
) -> PlaneProbe {
    if !uplink.supports_udp() {
        return PlaneProbe {
            transport_ok: false,
            carrier_ok: false,
            applicable: false,
            dns_probe_ok: None,
            latency: None,
            downgraded_from: None,
        };
    }

    let started = Instant::now();
    let mut downgraded_from: Option<TransportMode> = None;
    // Symmetric to the TCP-side WS-elide: when a warm UDP slot already
    // holds a transport at the same effective carrier mode, that pipe is
    // itself proof the UDP-side WS handshake (or QUIC handshake) still
    // works. Re-dialling a fresh handshake here is redundant and pays
    // exactly the cost the warm slot exists to avoid — it dominates
    // the measured UDP probe latency for VLESS uplinks once the DNS
    // sub-probe path is cheap (e.g. local dnsmasq cache on the server).
    let ws_warm_elided = probe.ws.enabled
        && matches!(
            uplink.transport,
            UplinkTransport::Vless | UplinkTransport::Ss | UplinkTransport::Owf
        )
        && warm_udp_slot.as_ref().is_some_and(|slot| {
            use crate::manager::probe::warm_udp::peek_matches;
            peek_matches(slot, effective_udp_mode)
        });
    // ── Carrier-liveness stage (UDP/QUIC handshake to our uplink server) ──
    let mut forced_transport_ok: Option<bool> = None;
    let (mut carrier_ok, mut carrier_probe_ran) = if ws_warm_elided {
        (true, true)
    } else if probe.ws.enabled
        && matches!(uplink.transport, UplinkTransport::Vless | UplinkTransport::Ss)
    {
        match uplink.udp_dial_url() {
            None => {
                warn!(uplink = %uplink.name, "udp probe: uplink missing dial URL");
                return PlaneProbe {
                    transport_ok: false,
                    carrier_ok: false,
                    applicable: true,
                    dns_probe_ok: None,
                    latency: Some(started.elapsed()),
                    downgraded_from,
                };
            },
            Some(url) => {
                let carrier_attempt = run_carrier_probe(
                    cache,
                    group,
                    &uplink.name,
                    "udp",
                    url,
                    effective_udp_mode,
                    uplink.dial_network(),
                    uplink.combined_ss_kind(SsPathKind::Udp),
                    Arc::clone(&dial_limit),
                    probe.timeout,
                );
                match run_stage(group, &uplink.name, "udp", "ws", probe.timeout, carrier_attempt)
                    .await
                {
                    Ok(marker) => {
                        downgraded_from = downgraded_from.or(marker);
                        (true, true)
                    },
                    Err(_) => (false, true),
                }
            },
        }
    } else if probe.ws.enabled && uplink.transport == UplinkTransport::Owf && probe.dns.is_none() {
        let owf_attempt =
            run_owf_carrier_probe(cache, uplink, effective_udp_mode, Arc::clone(&dial_limit));
        match run_stage(group, &uplink.name, "udp", "ws", probe.timeout, owf_attempt).await {
            Ok(marker) => {
                downgraded_from = downgraded_from.or(marker);
                (true, true)
            },
            Err(err) if outline_transport::is_owf_h1_flow_cap_reached(&err) => {
                forced_transport_ok = Some(true);
                (true, true)
            },
            Err(err) if outline_transport::is_owf_config_rejected(&err) => {
                forced_transport_ok = Some(false);
                (true, true)
            },
            Err(_) => (false, true),
        }
    } else {
        (true, false)
    };

    // ── App / data-path stage (DNS round-trip through the tunnel) ────────
    let owf_carrier_flag =
        (probe.ws.enabled && uplink.transport == UplinkTransport::Owf && probe.dns.is_some())
            .then(|| Arc::new(AtomicBool::new(false)));
    let owf_downgraded = std::sync::Mutex::new(None);
    let mut app_err: Option<anyhow::Error> = None;
    let mut dns_probe_ok: Option<bool> = None;
    let app_ok: Option<bool> = if !carrier_ok {
        Some(false)
    } else if let Some(dns_probe) = &probe.dns {
        let phase = PhaseMark::new();
        let attempt = run_stage(
            group,
            &uplink.name,
            "udp",
            "dns",
            probe.timeout,
            run_dns_probe(
                cache,
                group,
                uplink,
                dns_probe,
                Arc::clone(&dial_limit),
                effective_udp_mode,
                warm_udp_slot.as_ref(),
                // Split between a warm transport that may be dead and the
                // fresh redial (see `run_dns_probe`).
                probe.timeout,
                &phase,
                owf_carrier_flag.clone(),
                Some(&owf_downgraded),
            ),
        );
        match attempt.await {
            Ok((ok, marker)) => {
                downgraded_from = downgraded_from.or(marker);
                dns_probe_ok = Some(ok);
                Some(ok)
            },
            Err(err) => {
                if phase.get() == Phase::Read
                    && !outline_transport::is_owf_carrier_failure(&err)
                    && !outline_transport::is_owf_h1_flow_cap_reached(&err)
                    && !outline_transport::is_owf_config_rejected(&err)
                {
                    dns_probe_ok = Some(false);
                }
                app_err = Some(err);
                Some(false)
            },
        }
    } else {
        None
    };
    if let Some(marker) = *owf_downgraded.lock().unwrap() {
        downgraded_from = downgraded_from.or(Some(marker));
    }

    if let Some(flag) = owf_carrier_flag.as_ref() {
        carrier_probe_ran = true;
        carrier_ok = owf_probe_carrier_ok(app_ok, flag.load(Ordering::Acquire), app_err.as_ref());
        if forced_transport_ok.is_none()
            && (effective_udp_mode == TransportMode::XhttpH1 || flag.load(Ordering::Acquire))
            && app_err
                .as_ref()
                .is_some_and(outline_transport::is_owf_h1_flow_cap_reached)
        {
            forced_transport_ok = Some(true);
        }
    }

    let any_probe_ran = carrier_probe_ran || app_ok.is_some();
    let latency = any_probe_ran.then(|| started.elapsed());
    let transport_ok = forced_transport_ok.unwrap_or_else(|| app_ok.unwrap_or(carrier_ok));
    let carrier_ok =
        resolve_plane_carrier_ok(carrier_probe_ran, carrier_ok, transport_ok, app_err.as_ref());

    PlaneProbe {
        transport_ok,
        carrier_ok,
        applicable: true,
        dns_probe_ok,
        latency,
        downgraded_from,
    }
}

/// Carrier-only probe for `UplinkTransport::Owf` when `[probe.ws]` is enabled
/// and no inner app probe (`http`/`tcp`/`tls`) is configured: dials `connect_owf_tcp`
/// to verify TLS/QUIC + Cookie auth + `200 OK` + valid `accept_tag`, without
/// sending `OPEN` to an exit target.
async fn run_owf_carrier_probe(
    cache: &DnsCache,
    uplink: &UplinkConfig,
    effective_tcp_mode: TransportMode,
    dial_limit: Arc<Semaphore>,
) -> Result<Option<TransportMode>> {
    use anyhow::anyhow;
    use outline_transport::owf::{
        DialSource, OwfDialOptions, connect_owf_tcp, global_cookie_cache,
    };
    use outline_wire::owf::OwfAuthKey;

    let _permit = dial_limit.acquire_owned().await.expect("probe dial semaphore closed");
    let owf_url = uplink
        .owf_url
        .as_ref()
        .ok_or_else(|| anyhow!("uplink {} missing owf_url", uplink.name))?;
    let secret = uplink
        .owf_secret
        .as_ref()
        .ok_or_else(|| anyhow!("uplink {} missing owf_secret", uplink.name))?;
    let auth_key = OwfAuthKey::derive(secret);
    let target = crate::config::TargetAddr::Domain("owf-probe.invalid".to_string(), 443);
    let mut connected = crate::dial::dial_in_uplink_scope(
        uplink,
        Box::pin(connect_owf_tcp(OwfDialOptions {
            cache,
            url: owf_url,
            mode: effective_tcp_mode,
            source: DialSource::Probe,
            network: uplink.dial_network(),
            target,
            auth_key: &auth_key,
            cookie_name: &uplink.owf_cookie_name,
            cookie_cache: Some(global_cookie_cache()),
            resume_capable: false,
            home_affinity: None,
            device_id: None,
            resume: None,
            on_session_id: None,
        })),
    )
    .await?;
    let downgraded_from = connected.downgraded_from;
    // Cancel before any OPEN is sent: this probe only verifies the
    // carrier/auth marker and must not connect an exit target on the server.
    // A `Reset(Abort)` frames the teardown as client_reset instead of the
    // server's pre-OPEN `silent_eof` (which is counted as an abnormal close),
    // and the writer drops OPEN, so no upstream connect is flushed.
    let _ = connected.writer.cancel_local_close().await;
    drop(connected);
    Ok(downgraded_from)
}
