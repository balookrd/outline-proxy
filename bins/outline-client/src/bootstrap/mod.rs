#[cfg(unix)]
use std::os::fd::RawFd;
use std::sync::Arc;

use anyhow::{Context, Result};
#[cfg(feature = "socks5")]
use tokio::net::TcpListener;
use tokio::sync::watch;
#[cfg(any(feature = "control", feature = "metrics"))]
use tokio::task::JoinHandle;
use tracing::{info, warn};

use crate::config::{AppConfig, Args};
#[cfg(feature = "control")]
use crate::http::control::{ApplyHandle, spawn_control_server};
#[cfg(feature = "metrics")]
use crate::http::metrics::spawn_metrics_server;
#[cfg(feature = "socks5")]
use crate::proxy::ProxyConfig;
use outline_uplink::{UplinkRegistry, log_registry_summary};

#[cfg(feature = "socks5")]
mod listener;
mod state_store;
#[cfg(test)]
mod tests;

/// True when at least one dial scope (an uplink or one of its fallbacks)
/// resolves to `ProcessStable`: its own override, else the global strategy.
fn any_process_stable(
    global: outline_transport::FingerprintProfileStrategy,
    overrides: impl IntoIterator<Item = Option<outline_transport::FingerprintProfileStrategy>>,
) -> bool {
    use outline_transport::FingerprintProfileStrategy as Fp;
    overrides
        .into_iter()
        .any(|o| o.unwrap_or(global) == Fp::ProcessStable)
}

#[cfg(unix)]
pub type TunFd = RawFd;
#[cfg(not(unix))]
pub type TunFd = ();

pub async fn run_with_config(config: AppConfig, args: Args, tun_fd: Option<TunFd>) -> Result<()> {
    // `tun_fd` is only read by the ingresses that can act on it (TUN itself,
    // and SOCKS5's Android-fd guard further down); silence the
    // unused-parameter warning when neither is compiled in.
    #[cfg(not(any(feature = "tun", feature = "socks5")))]
    let _ = tun_fd;

    // A preopened TUN fd was handed in (Android) but nothing will spawn TUN
    // for it — either `[tun]` is absent from the config, or this build has
    // no TUN support at all. SOCKS5 is unconditionally suppressed whenever
    // `tun_fd` is set (see the accept_result split below), so this
    // combination starts no ingress at all and would otherwise just block
    // with zero diagnostics.
    #[cfg(feature = "tun")]
    let tun_fd_has_config = config.tun.is_some();
    #[cfg(not(feature = "tun"))]
    let tun_fd_has_config = false;
    if tun_fd.is_some() && !tun_fd_has_config {
        warn!(
            "a TUN fd was supplied but [tun] is missing from the config — no ingress will start (TUN inactive, SOCKS5 gated off)"
        );
    }

    let state_store = state_store::init(config.state_path.clone()).await;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut sigterm =
                signal(SignalKind::terminate()).expect("SIGTERM handler registration failed");
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {},
                _ = sigterm.recv() => {},
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        warn!("shutdown signal received, draining active connections");
        let _ = shutdown_tx.send(true);
    });

    // Shared DNS cache used by every transport resolve path. Built here
    // (not stored in AppConfig) so the runtime paths receive the same
    // Arc<DnsCache> without a two-phase init on the declarative config.
    let dns_cache = Arc::new(outline_transport::DnsCache::with_capacity(
        outline_transport::DEFAULT_DNS_CACHE_TTL,
        outline_transport::DEFAULT_DNS_CACHE_CAPACITY,
    ));

    // Wire the per-host `ws_mode_cache` TTL to the configured
    // `mode_downgrade_secs` (legacy alias `h3_downgrade_secs`). The cache
    // is keyed by `host:port` and shared across all uplink groups, so we
    // pick the maximum across groups: if any group asks for a more
    // conservative window, the global cache must hold at least as long.
    if let Some(max_ttl) = config
        .groups
        .iter()
        .map(|g| g.load_balancing.mode_downgrade_duration)
        .max()
    {
        outline_transport::init_downgrade_ttl(max_ttl);
    }

    // Wire liveness-weighted carrier-family selection (the WS / XHTTP
    // H3→H2→H1 start-rank choice) from the per-group `health_weighted_selection`
    // / `health_weight_floor` knobs plus the shared `failure_penalty` curve.
    // The cache is global per `host:port`, so aggregate across groups: enable
    // if any group asks for it, and take the most forgiving (largest) floor /
    // half-life / penalty scale so the shared cache is at least as lenient as
    // the most lenient group expects. Default-on per group, so this is the
    // normal path; all-disabled leaves the legacy binary-cap behaviour.
    let weighted_enabled = config
        .groups
        .iter()
        .any(|g| g.load_balancing.health_weighted_selection);
    if weighted_enabled {
        let floor = config
            .groups
            .iter()
            .filter(|g| g.load_balancing.health_weighted_selection)
            .map(|g| g.load_balancing.health_weight_floor)
            .fold(0.0_f64, f64::max);
        let halflife = config
            .groups
            .iter()
            .map(|g| g.load_balancing.failure_penalty_halflife)
            .max()
            .unwrap_or(std::time::Duration::from_secs(60));
        let scale = config
            .groups
            .iter()
            .map(|g| g.load_balancing.failure_penalty)
            .max()
            .unwrap_or(std::time::Duration::from_millis(500));
        outline_transport::init_health_weighting(true, floor, halflife, scale);
    }

    // Wire the browser fingerprint profile strategy: the config's
    // `fingerprint_profile`, or `process_stable` when it sets none.
    outline_transport::init_fingerprint_profile_strategy(config.fingerprint_profile);
    if let Some(profile) = config.fingerprint_profile_pin {
        outline_transport::init_fingerprint_profile_pin(profile);
        let overrides = config.groups.iter().flat_map(|g| &g.uplinks).flat_map(|u| {
            std::iter::once(u.fingerprint_profile)
                .chain(u.fallbacks.iter().map(|f| f.fingerprint_profile))
        });
        if any_process_stable(config.fingerprint_profile, overrides) {
            tracing::info!(profile = profile.name, "fingerprint profile pinned for process_stable");
        } else {
            tracing::warn!(
                profile = profile.name,
                "fingerprint_profile_pin is set but no uplink uses process_stable; the pin has no effect"
            );
        }
    }

    // Wire the carrier-padding parameters + global default (anti TLS-in-TLS
    // record-size correlation). The scheme params are built from the range
    // regardless of `enabled`, and `enabled` is passed as the default on/off —
    // a per-uplink `padding = true/false` override (resolved per dial in
    // `dial_in_uplink_scope`) supersedes it. Default off, so this is a no-op
    // unless the `[padding]` block or an uplink opts in. The server must enable
    // it on the matching path too — the gate is config-synchronised, not
    // on-wire.
    outline_transport::init_carrier_padding(
        outline_transport::CarrierPadding {
            scheme: config.padding.scheme_params(),
            cover: config.padding.cover,
            cover_jitter_min_ms: config.padding.cover_jitter_min_ms,
            cover_jitter_max_ms: config.padding.cover_jitter_max_ms,
            cover_window_secs: config.padding.cover_window_secs,
            cover_max_frames: config.padding.cover_max_frames,
            cover_backoff_percent: config.padding.cover_backoff_percent,
        },
        config.padding.enabled,
    );
    // Whether the client acts on a server downstream-throttle signal. Default
    // off; independent of padding params (the signal still rides a cover frame,
    // so the carrier must also have padding on for one to ever arrive).
    outline_transport::init_react_to_throttle(config.padding.react_to_throttle);

    // Hold a clone so `/control/apply` can rebuild the registry against
    // the same on-disk persistence layer.
    #[cfg(feature = "control")]
    let state_store_for_apply = state_store.clone();
    let registry =
        UplinkRegistry::new_with_state(config.groups.clone(), state_store, dns_cache.clone())
            .await?;
    registry.initialize_strict_active_selection().await;
    registry.spawn_probe_loops();
    registry.spawn_warm_standby_loops();
    registry.spawn_cert_check_loops();
    registry.spawn_standby_keepalive_loops();
    registry.spawn_warm_probe_keepalive_loops();
    registry.spawn_sticky_prune_loops();
    registry.spawn_shuffle_timer_loops();
    registry.spawn_loss_sampler_loops();
    registry.spawn_reselect_timer_loops();
    // Process-wide sweeper; it lives until `UplinkRegistry::shutdown`, so the
    // join handle is deliberately dropped (dropping it does not cancel it).
    drop(registry.spawn_shared_connection_gc_loop());

    // Publish the registry so an embedder (Android) can read the active carrier
    // without a metrics/control HTTP surface. Cleared before this function
    // returns; a hard embedder stop that aborts the task clears it separately.
    crate::status::set_active_registry(registry.clone());

    // Compile the policy routing table (if user declared [[route]]) and
    // spawn per-rule file watchers for hot-reload. The watchers live behind
    // a shared `Mutex<Option<RouteWatchersGuard>>` slot rather than a plain
    // guard variable: `ApplyHandle` holds a clone of the same `Arc`, so
    // `/control/apply` can replace the guard in place — stopping the old
    // watchers and starting new ones on the freshly-swapped table — without
    // this function being involved in a routing reload.
    let route_watchers = Arc::new(tokio::sync::Mutex::new(
        // Seeded below when routing is configured.
        None::<outline_routing::RouteWatchersGuard>,
    ));
    let shared_routing = if let Some(routing_cfg) = config.routing.clone() {
        let table = outline_routing::RoutingTable::compile(&routing_cfg)
            .await
            .context("failed to compile routing table")?;
        let shared = outline_routing::SharedRoutingTable::new(table);
        *route_watchers.lock().await =
            Some(outline_routing::spawn_route_watchers(shared.load_full()));
        Some(shared)
    } else {
        None
    };
    // Keep the watcher slot alive for the whole process; ApplyHandle holds a
    // clone and swaps its contents on each routing apply.
    let _route_watchers_holder = Arc::clone(&route_watchers);

    // TUN dispatches through the policy routing table, falling back to the
    // default group when no [[route]] is configured.
    #[cfg(feature = "tun")]
    {
        let ipsec_bypass = config.tun.as_ref().map(|t| t.ipsec_bypass).unwrap_or(false);
        // Bypass relies on the direct path's SO_MARK escape from the TUN
        // routing loop. Without `direct_fwmark` on Linux, the local UDP
        // socket opened for IKE/4500 will fall back into the TUN device
        // (assuming TUN catches the default route) and loop forever.
        // Warn loudly rather than silently misbehave.
        #[cfg(target_os = "linux")]
        if ipsec_bypass && config.direct_fwmark.is_none() && config.direct_dscp.is_none() {
            tracing::warn!(
                "tun.ipsec_bypass = true with no direct_fwmark or direct_dscp: direct UDP for \
                 IKE/IPsec (UDP/500, UDP/4500) will reuse the default route. If TUN is the default \
                 route, packets will loop back into TUN. Set direct_fwmark (with `ip rule fwmark \
                 X lookup Y`) or direct_dscp (with matching DSCP policy routing) to escape the loop."
            );
        }
        // `bypass_when_down` direct sockets rely on the same SO_MARK / DSCP escape
        // from the TUN routing loop as ipsec_bypass / `via = "direct"` rules.
        #[cfg(target_os = "linux")]
        if config.tun.is_some()
            && config.direct_fwmark.is_none()
            && config.direct_dscp.is_none()
            && let Some(group) = config.groups.iter().find(|g| g.load_balancing.bypass_when_down)
        {
            tracing::warn!(
                group = %group.name,
                "bypass_when_down = true with no direct_fwmark or direct_dscp: bypassed traffic \
                 will reuse the default route. If TUN is the default route, packets will loop \
                 back into TUN. Set direct_fwmark (with `ip rule fwmark X lookup Y`) or \
                 direct_dscp (with matching DSCP policy routing) to escape the loop."
            );
        }
        let tun_routing = outline_tun::TunRouting::new(
            registry.clone(),
            shared_routing.clone(),
            config.direct_fwmark,
            config.direct_dscp,
            ipsec_bypass,
        );
        if let Some(tun) = config.tun.clone() {
            #[cfg(unix)]
            outline_tun::spawn_tun_loop(tun, tun_routing, dns_cache.clone(), tun_fd)
                .await
                .context("failed to start TUN loop")?;
            #[cfg(windows)]
            {
                let _ = tun_fd;
                outline_tun::spawn_tun_loop(tun, tun_routing, dns_cache.clone(), None)
                    .await
                    .context("failed to start TUN loop")?;
            }
            #[cfg(not(any(unix, windows)))]
            {
                let _ = (tun, tun_routing, tun_fd);
                return Err(anyhow::anyhow!("TUN is not supported on this platform"));
            }
        }
    }

    #[cfg(feature = "tun")]
    let tun_enabled = config.tun.is_some();
    #[cfg(not(feature = "tun"))]
    let tun_enabled = false;
    info!(
        socks5_listen = ?config.listen,
        groups = registry.groups().len(),
        total_uplinks = registry.total_uplinks(),
        tun_enabled,
        "proxy started"
    );
    #[cfg(feature = "socks5")]
    listener::warn_about_tcp_probe_target(&config);
    log_registry_summary(&registry);
    // Collect handles for the embedded HTTP listeners so we can await their
    // graceful drain after the SOCKS accept loop returns. Each listener
    // observes `shutdown_rx` internally and bounds its drain window.
    #[cfg(any(feature = "control", feature = "metrics"))]
    let mut http_servers: Vec<JoinHandle<()>> = Vec::new();

    #[cfg(feature = "metrics")]
    if let Some(metrics) = config.metrics.clone() {
        http_servers.push(spawn_metrics_server(metrics, registry.clone(), shutdown_rx.clone()));
    }
    #[cfg(feature = "control")]
    if let Some(control) = config.control.clone() {
        let apply = control.config_path.clone().map(|path| {
            Arc::new(ApplyHandle {
                config_path: path,
                args: args.clone(),
                dns_cache: Arc::clone(&dns_cache),
                state_store: state_store_for_apply.clone(),
                registry: registry.clone(),
                shared_routing: shared_routing.clone(),
                route_watchers: Arc::clone(&route_watchers),
                lock: tokio::sync::Mutex::new(()),
            })
        });
        http_servers.push(spawn_control_server(
            control,
            registry.clone(),
            apply,
            shutdown_rx.clone(),
        ));
    }
    #[cfg(not(feature = "control"))]
    let _ = args; // suppress unused-when-feature-disabled warning

    // fd mode (Android): TUN carries all traffic, so the SOCKS5 server is
    // not needed. Never bring up the listener when a preopened fd is
    // active, even if `[socks5] listen` is set — and warn, so the config
    // conflict isn't silent.
    #[cfg(feature = "socks5")]
    let accept_result = {
        let listener = if tun_fd.is_some() {
            if config.listen.is_some() {
                warn!(
                    "[socks5] listen is set but a preopened TUN fd is active — ignoring the SOCKS5 listener"
                );
            }
            None
        } else if let Some(listen) = config.listen {
            Some(
                TcpListener::bind(listen)
                    .await
                    .with_context(|| format!("failed to bind {}", listen))?,
            )
        } else {
            None
        };
        // Build the thin proxy-layer config slice from the fully-resolved
        // AppConfig. Each accepted connection clones only this Arc — not the
        // full AppConfig — so there is no unnecessary coupling to
        // uplink/tun/metrics fields.
        let proxy_config = Arc::new(ProxyConfig {
            socks5_auth: config.socks5_auth.clone(),
            dns_cache: dns_cache.clone(),
            router: shared_routing.clone().map(|t| t as Arc<dyn crate::proxy::Router>),
            direct_fwmark: config.direct_fwmark,
            direct_dscp: config.direct_dscp,
            tcp_timeouts: config.tcp_timeouts,
        });
        if let Some(listener) = listener {
            listener::run_accept_loop(listener, proxy_config, registry, shutdown_rx.clone()).await
        } else {
            // TUN-only mode: no TCP listener; block until shutdown signal.
            let mut rx = shutdown_rx.clone();
            let _ = rx.wait_for(|&v| v).await;
            Ok(())
        }
    };

    // Without SOCKS5 (Android): ingress only through TUN — block until shutdown.
    // `registry` and `dns_cache` already have unconditional uses earlier in
    // this function (the startup `info!` log, `log_registry_summary`, and the
    // registry construction call); only `shared_routing` needs the discard
    // here to stay live when `tun` and `control` are both off too.
    #[cfg(not(feature = "socks5"))]
    let accept_result = {
        let _ = &shared_routing;
        let mut rx = shutdown_rx.clone();
        let _ = rx.wait_for(|&v| v).await;
        Ok::<(), anyhow::Error>(())
    };

    // Wait for the embedded HTTP listeners to finish their own drain. Each
    // listener already bounds drain via its internal timeout, so just await
    // the JoinHandles — they return promptly once the watch flips.
    #[cfg(any(feature = "control", feature = "metrics"))]
    for handle in http_servers {
        if let Err(error) = handle.await {
            warn!(error = %error, "HTTP listener join failed");
        }
    }

    // The registry is going out of scope; drop the published handle so a later
    // `active_carriers()` reports "not running" rather than a dead registry.
    crate::status::clear_active_registry();

    accept_result
}
