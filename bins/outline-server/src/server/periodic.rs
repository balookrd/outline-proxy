//! Background maintenance tasks: NAT eviction, IPv6 refresh, DNS sweep.

use std::{future::Future, panic::AssertUnwindSafe, sync::Arc};

use futures_util::FutureExt;
use tokio::time::Duration;
use tracing::{debug, error};

use crate::{clock, config::Config, metrics::Metrics};

use super::{
    constants::{
        DNS_CACHE_STALE_GRACE_SECS, DNS_CACHE_SWEEP_INTERVAL_SECS, NAT_EVICTION_INTERVAL_SECS,
        ORPHAN_SWEEP_INTERVAL_SECS, XHTTP_EVICTION_INTERVAL_SECS,
    },
    services::Built,
    shutdown::{ShutdownSender, ShutdownSignal},
};

pub(super) fn spawn_maintenance(
    built: &Built,
    config: &Config,
    shutdown: ShutdownSignal,
    shutdown_sender: Arc<ShutdownSender>,
) {
    // Wall-clock cache: one Relaxed store per second instead of a syscall on every hot-path read.
    {
        let mut sd = shutdown.clone();
        spawn_supervised(
            "wall_clock_tick",
            Arc::clone(&built.services.tcp_server.metrics),
            Arc::clone(&shutdown_sender),
            async move {
                let mut interval = tokio::time::interval(Duration::from_secs(1));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        biased;
                        _ = sd.cancelled() => break,
                        _ = interval.tick() => clock::tick(),
                    }
                }
            },
        );
    }

    // NAT entry eviction + replay-filter sweep.
    {
        let nat_table = Arc::clone(&built.services.udp_server.nat_table);
        let replay = Arc::clone(&built.services.udp_server.replay_store);
        let salt_replay = Arc::clone(&built.services.tcp_server.salt_replay_store);
        let metrics = Arc::clone(&built.services.udp_server.metrics);
        let mut sd = shutdown.clone();
        spawn_supervised(
            "nat_eviction",
            Arc::clone(&built.services.udp_server.metrics),
            Arc::clone(&shutdown_sender),
            async move {
                let mut interval =
                    tokio::time::interval(Duration::from_secs(NAT_EVICTION_INTERVAL_SECS));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                interval.tick().await;
                loop {
                    tokio::select! {
                        biased;
                        _ = sd.cancelled() => break,
                        _ = interval.tick() => {
                            nat_table.evict_idle(&metrics);
                            let purged = replay.evict_idle();
                            if purged > 0 {
                                debug!(purged, "swept idle udp replay-filter sessions");
                            }
                            let salt_purged = salt_replay.evict_idle();
                            if salt_purged > 0 {
                                debug!(salt_purged, "swept idle tcp handshake replay salts");
                            }
                        }
                    }
                }
            },
        );
    }

    // Outbound IPv6 interface re-enumeration (interface mode only).
    if let Some(outbound) = built.services.tcp_server.outbound_ipv6.clone()
        && outbound.is_refreshable()
    {
        let period = Duration::from_secs(config.outbound_ipv6_refresh_secs);
        let mut sd = shutdown.clone();
        spawn_supervised(
            "ipv6_refresh",
            Arc::clone(&built.services.tcp_server.metrics),
            Arc::clone(&shutdown_sender),
            async move {
                let mut interval = tokio::time::interval(period);
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                interval.tick().await; // skip the immediate tick; initial state came from bind()
                loop {
                    tokio::select! {
                        biased;
                        _ = sd.cancelled() => break,
                        _ = interval.tick() => outbound.refresh(),
                    }
                }
            },
        );
    }

    // Cross-transport orphan-registry sweep. Cheap when the registry is
    // disabled (early-return inside `sweep_expired`).
    {
        let registry = Arc::clone(&built.services.orphan_registry);
        let mut sd = shutdown.clone();
        spawn_supervised(
            "orphan_sweep",
            Arc::clone(&built.services.tcp_server.metrics),
            Arc::clone(&shutdown_sender),
            async move {
                let mut interval =
                    tokio::time::interval(Duration::from_secs(ORPHAN_SWEEP_INTERVAL_SECS));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                interval.tick().await;
                loop {
                    tokio::select! {
                        biased;
                        _ = sd.cancelled() => break,
                        _ = interval.tick() => {
                            let purged = registry.sweep_expired();
                            if purged > 0 {
                                debug!(purged, "swept expired orphan-registry entries");
                            }
                        }
                    }
                }
            },
        );
    }

    // XHTTP registry janitor: evicts sessions that have been idle past
    // `session_idle_eviction()` (180 s, defined inside the xhttp module).
    // Without this loop a session created by the GET handler whose
    // relay never started (client dropped before the first POST) sits
    // in the registry for the whole process lifetime.
    {
        let registry = Arc::clone(&built.services.xhttp_registry);
        let owf_h1_registry = Arc::clone(&built.services.owf_h1_registry);
        let mut sd = shutdown.clone();
        spawn_supervised(
            "xhttp_registry_eviction",
            Arc::clone(&built.services.tcp_server.metrics),
            Arc::clone(&shutdown_sender),
            async move {
                let mut interval =
                    tokio::time::interval(Duration::from_secs(XHTTP_EVICTION_INTERVAL_SECS));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                interval.tick().await;
                loop {
                    tokio::select! {
                        biased;
                        _ = sd.cancelled() => break,
                        _ = interval.tick() => {
                            registry.evict_idle();
                            owf_h1_registry.evict_idle();
                        }
                    }
                }
            },
        );
    }

    // DNS cache stale-grace sweep.
    {
        let dns_cache = Arc::clone(&built.services.tcp_server.dns_cache);
        let mut sd = shutdown.clone();
        spawn_supervised(
            "dns_cache_sweep",
            Arc::clone(&built.services.tcp_server.metrics),
            shutdown_sender,
            async move {
                let mut interval =
                    tokio::time::interval(Duration::from_secs(DNS_CACHE_SWEEP_INTERVAL_SECS));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                interval.tick().await;
                loop {
                    tokio::select! {
                        biased;
                        _ = sd.cancelled() => break,
                        _ = interval.tick() => {
                            let purged = dns_cache
                                .sweep_expired(Duration::from_secs(DNS_CACHE_STALE_GRACE_SECS));
                            if purged > 0 {
                                debug!(purged, "swept expired dns cache entries");
                            }
                        }
                    }
                }
            },
        );
    }
}

/// Spawns a maintenance task whose panic is caught, logged, counted, and
/// converted into a graceful shutdown. Dropping the `JoinHandle` is intentional:
/// supervision happens inside the wrapper, not via `.await` on the handle.
///
/// Interaction with `[profile.release] panic = "abort"` (deliberate): under
/// abort a panic terminates the process immediately, *before* `catch_unwind`
/// can run. So in release a maintenance-task panic aborts the process — itself
/// a hard "stop on panic" that relies on the service manager (systemd) to
/// restart — and neither the graceful-shutdown path nor the
/// `outline_ss_maintenance_task_panics_total` metric is reached. The
/// catch-and-graceful-shutdown path (plus that metric) is exercised under
/// `panic = "unwind"`, i.e. debug and test builds. This is intentional:
/// aborting is an acceptable stop-the-world for a proxy, and the wrapper still
/// yields clean shutdown + diagnostics wherever unwinding is enabled. Do not
/// "fix" this by switching the release profile to unwind without weighing the
/// workspace-wide binary-size / unwind-table cost against the benefit.
fn spawn_supervised<F>(
    task: &'static str,
    metrics: Arc<Metrics>,
    shutdown_sender: Arc<ShutdownSender>,
    fut: F,
) where
    F: Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        if let Err(panic) = AssertUnwindSafe(fut).catch_unwind().await {
            let msg = panic_message(&panic);
            error!(task, panic = %msg, "maintenance task panicked; triggering shutdown");
            metrics.record_maintenance_task_panic(task);
            shutdown_sender.send();
        }
    });
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&'static str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "<non-string panic payload>".to_owned()
    }
}
