//! [`UplinkManager`] runtime container: per-uplink statuses, active-uplink
//! selection, sticky routes, standby pools, probe-wakeup signal, and the
//! shutdown channel that feeds every background loop owned by this manager.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use parking_lot::Mutex as SyncMutex;
use tokio::sync::{Notify, RwLock, Semaphore, watch};
use tokio::time::Instant;

use crate::config::{LoadBalancingConfig, ProbeConfig};
use crate::routing_key::RoutingKey;
use crate::state::StateStore;
use crate::types::{ActiveUplinksSnapshot, Uplink};

use super::probe::warm_tcp::WarmTcpProbeSlot;
use super::probe::warm_udp::WarmUdpProbeSlot;
use super::standby_pool::StandbyPool;
use super::status::UplinkStatus;
use super::sticky::StickyRoute;

#[derive(Clone)]
pub struct UplinkManager {
    pub(crate) inner: Arc<UplinkManagerInner>,
}

impl std::fmt::Debug for UplinkManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UplinkManager")
            .field("group", &self.inner.group_name)
            .field("uplinks", &self.inner.uplinks.len())
            .finish()
    }
}

/// Combined active-uplink selection state.  All three indices are written
/// together on selection events and read together in snapshots, so a single
/// lock is cheaper than three.
#[derive(Clone, Default)]
pub(crate) struct ActiveUplinks {
    /// Global active index (used in `strict_global_active` and `single_exit` modes).
    pub(crate) global: Option<usize>,
    pub(crate) global_reason: Option<String>,
    /// Per-transport TCP active index (used in `strict_per_uplink` mode).
    pub(crate) tcp: Option<usize>,
    pub(crate) tcp_reason: Option<String>,
    /// Per-transport UDP active index (used in `strict_per_uplink` mode).
    pub(crate) udp: Option<usize>,
    pub(crate) udp_reason: Option<String>,
}

/// Pinned exit home `SessionId` and a monotonic generation counter incremented
/// on every manual switch / reselect clear so late in-flight dials from an
/// earlier exit epoch cannot resurrect a stale home shard.
#[derive(Clone, Copy, Default)]
pub(super) struct PinnedHomeState {
    pub(super) id: Option<outline_transport::SessionId>,
    pub(super) epoch: u64,
}

pub(crate) struct UplinkManagerInner {
    /// Name of the group this manager represents. Surfaced as the `group`
    /// Prometheus label on every uplink-scoped metric emitted from within.
    pub(crate) group_name: String,
    /// When this manager was built. Read only by the liveness-evidence check:
    /// a status stamp cannot be "stale" before there has been time to take
    /// one, so the freshness rule stays off until the process has been up for
    /// a full window. Without it a fresh start looks exactly like a wedged
    /// daemon — `healthy` can already read true through the fallback-bootstrap
    /// path while no probe has completed yet.
    pub(crate) created_at: Instant,
    pub(crate) uplinks: Vec<Uplink>,
    pub(crate) probe: ProbeConfig,
    pub(crate) load_balancing: LoadBalancingConfig,
    /// Per-uplink status guarded by an individual sync lock. Length is fixed
    /// at construction and matches `uplinks`, so indices are stable and no
    /// outer lock is needed. Using per-element locks lets a probe/reporting
    /// mutation touch only the affected index in O(1) instead of cloning the
    /// entire Vec. Critical sections are short and never cross `.await`.
    pub(crate) statuses: Box<[SyncMutex<UplinkStatus>]>,
    /// Live loss probes per uplink. Kept out of `statuses` because it owns
    /// `OwnedFd`s, which are not `Clone`, while `UplinkStatus` is cloned for
    /// every snapshot. Length matches `uplinks`/`statuses`, so indices line up.
    pub(crate) carrier_loss: Vec<SyncMutex<crate::loss::CarrierLossRegistry>>,
    /// Per-uplink slot caching one open VLESS UDP transport for the DNS
    /// probe. The probe takes the transport out, send/recv through it,
    /// puts it back on success. Cleared when a UDP `mode_downgrade`
    /// extension makes the cached carrier stale, or on first error.
    /// Empty for non-VLESS uplinks (the slot is never populated for SS).
    pub(crate) probe_warm_udp: Box<[WarmUdpProbeSlot]>,
    /// Per-uplink slot caching one open VLESS TCP probe pipe (writer + reader)
    /// so the HTTP probe can reuse it across cycles via HTTP keep-alive.
    /// Same lifecycle rules as `probe_warm_udp`. Empty for non-VLESS uplinks.
    pub(crate) probe_warm_tcp: Box<[WarmTcpProbeSlot]>,
    pub(crate) active_uplinks: RwLock<ActiveUplinks>,
    pub(crate) sticky_routes: RwLock<HashMap<RoutingKey, StickyRoute>>,
    pub(crate) standby_pools: Vec<StandbyPool>,
    pub(crate) probe_execution_limit: Arc<Semaphore>,
    pub(crate) probe_dial_limit: Arc<Semaphore>,
    /// Notified when a runtime failure sets a fresh cooldown, so the probe
    /// loop wakes up immediately instead of waiting for the next interval.
    pub(crate) probe_wakeup: Arc<Notify>,
    /// Optional persistent state store.  When `Some`, active-uplink changes
    /// are flushed to disk so they survive process restarts.
    pub(crate) state_store: Option<Arc<StateStore>>,
    /// Shared DNS cache used by all transport resolve paths (probe, standby,
    /// reconnect). Owned at app scope by `AppConfig::dns_cache` and cloned
    /// into every manager at construction time.
    pub(crate) dns_cache: Arc<outline_transport::DnsCache>,
    /// Signals background loops (probe, warm-standby, keepalive) to stop.
    /// Call `shutdown_tx.send(true)` or use `UplinkManager::shutdown()`.
    pub(crate) shutdown_tx: watch::Sender<bool>,
    /// Publishes a fresh [`ActiveUplinksSnapshot`] every time
    /// `set_active_uplink_index_for_transport` mutates `active_uplinks`.
    /// SOCKS5 strict-abort watcher and UDP downlink reconciler subscribe
    /// through `UplinkManager::subscribe_active_uplinks()`.
    pub(crate) active_uplinks_tx: watch::Sender<ActiveUplinksSnapshot>,
    /// Per-uplink administrative enable flag (operator on/off via
    /// `/control/uplink_enabled`). Length matches `uplinks`. A `false` entry
    /// takes the uplink out of every automatic path: the probe loop skips it,
    /// candidate selection / failover exclude it, and warm-standby refill
    /// stops. Lock-free `AtomicBool` so the hot selection path reads it
    /// without taking the per-uplink status lock.
    ///
    /// Persisted: every toggle is flushed to the state store's
    /// `disabled_uplinks` set (by uplink name), and construction seeds the
    /// flags from it — a disabled uplink stays parked across a restart.
    pub(crate) admin_enabled: Box<[AtomicBool]>,
    /// Last server-issued `SessionId` encoding the current home server's
    /// `ShardId` in a `shared_resume` cluster group, plus a generation counter.
    pub(super) pinned_home_id: SyncMutex<PinnedHomeState>,
    /// `true` after an automatic `SwitchIntent::Failover` in a `shared_resume`
    /// group (or always in `single_exit` mode) so brand-new sessions send
    /// `x-outline-home-affinity`.
    pub(super) home_affinity_active: AtomicBool,
    /// Short-lived cache of endpoints that recently failed at L4 with
    /// [`outline_transport::EndpointUnreachable`]. Shared across consecutive
    /// `dial_over_wires` calls so a burst of flows does not repeatedly probe
    /// every wire pointing at the same dead `host:port`.
    pub(crate) dead_endpoints: SyncMutex<HashMap<super::wire_dial::WireEndpointKey, Instant>>,
    pub(crate) owf_device_id: Option<outline_wire::owf::OwfDeviceId>,
    /// Per-manager split-health log deduplication (previously a process-global
    /// static keyed only by uplink name, which leaked across hot reloads and
    /// collided between groups with the same uplink names).
    pub(crate) split_health_emit: SyncMutex<super::probe::outcome::SplitHealthEmitCache>,
    /// Per-manager OWF carrier reset rate gates, keyed by `host:port`.
    /// Bound to the manager lifetime so `/control/apply` hot-swaps start fresh
    /// instead of inheriting old reset windows from a previous configuration.
    pub(crate) owf_reset_gates:
        SyncMutex<HashMap<String, outline_transport::owf::CarrierResetGate>>,
}

impl UplinkManager {
    /// Record a server-issued `SessionId` from a freshly established carrier.
    ///
    /// Legacy entrypoint for external/direct callers without uplink/epoch
    /// context; delegates to [`Self::record_issued_session_id_for_uplink`].
    pub fn record_issued_session_id(&self, id: Option<outline_transport::SessionId>) {
        if !self.inner.load_balancing.shared_resume {
            return;
        }
        if let Some(sid) = id {
            let mut guard = self.inner.pinned_home_id.lock();
            guard.id = Some(sid);
        }
    }

    /// Record a server-issued `SessionId` from a dial to `uplink_index` that
    /// sent `sent_home_affinity` during `sent_epoch`.
    ///
    /// - In `single_exit` mode:
    ///   - Stale dials whose `sent_epoch` predates the latest `clear_home_affinity`
    ///     are ignored so they cannot reinstate an old exit host.
    ///   - When `pinned_home_id` is still empty (`None`) and the dial sent no
    ///     `x-outline-home-affinity` (`None`), only uplinks eligible to seed the
    ///     exit shard (`uplink_can_seed_exit_affinity`) may populate it; once
    ///     seeded, warm-standby pools of other exit hosts are cleared so no
    ///     un-affined standby carriers remain.
    ///   - Dials that sent `Some(affinity)` always refresh `pinned_home_id`: if
    ///     the pinned home stayed alive over mesh the server echoed its shard,
    ///     and if the pinned home died the edge fell back locally and echoed its
    ///     own shard, re-pinning future sessions to the new live exit node.
    pub fn record_issued_session_id_for_uplink(
        &self,
        uplink_index: usize,
        sent_home_affinity: Option<outline_transport::SessionId>,
        sent_epoch: u64,
        id: Option<outline_transport::SessionId>,
    ) {
        if !self.inner.load_balancing.shared_resume {
            return;
        }
        let Some(sid) = id else {
            return;
        };
        if !self.single_exit_uplink() {
            let mut guard = self.inner.pinned_home_id.lock();
            if guard.epoch == sent_epoch {
                guard.id = Some(sid);
            }
            return;
        }

        let newly_seeded = {
            let mut guard = self.inner.pinned_home_id.lock();
            if guard.epoch != sent_epoch {
                return;
            }
            match (guard.id, sent_home_affinity) {
                (None, None) => {
                    if !self.uplink_can_seed_exit_affinity(uplink_index) {
                        return;
                    }
                    guard.id = Some(sid);
                    true
                },
                (Some(_), None) => false,
                (Some(_), Some(_)) => {
                    guard.id = Some(sid);
                    false
                },
                // A dial that started with an older home_affinity and finished
                // after `clear_home_affinity` wiped `guard.id` must not resurrect it.
                (None, Some(_)) => false,
            }
        };

        if newly_seeded {
            self.spawn_clear_foreign_standby_for(uplink_index);
        }
    }

    /// Return the current exit affinity generation counter.
    pub fn current_home_affinity_epoch(&self) -> u64 {
        self.inner.pinned_home_id.lock().epoch
    }

    /// Return both the template `SessionId` (if exit affinity is active) and
    /// the current exit generation counter atomically under one lock.
    pub fn current_home_affinity_with_epoch(&self) -> (Option<outline_transport::SessionId>, u64) {
        let guard = self.inner.pinned_home_id.lock();
        let active = self.inner.load_balancing.shared_resume
            && self.inner.home_affinity_active.load(Ordering::Acquire);
        (if active { guard.id } else { None }, guard.epoch)
    }

    /// Return the template `SessionId` to send in `x-outline-home-affinity` on
    /// brand-new sessions, if exit affinity is currently active.
    pub fn current_home_affinity(&self) -> Option<outline_transport::SessionId> {
        if !self.inner.load_balancing.shared_resume
            || !self.inner.home_affinity_active.load(Ordering::Acquire)
        {
            return None;
        }
        self.inner.pinned_home_id.lock().id
    }

    /// Clear pinned home exit affinity (invoked on manual or scheduled switch).
    /// In `single_exit` mode `home_affinity_active` stays `true` so the next
    /// dial to the newly selected exit host re-seeds `pinned_home_id`.
    pub fn clear_home_affinity(&self) {
        self.inner
            .home_affinity_active
            .store(self.single_exit_uplink(), Ordering::Release);
        let mut guard = self.inner.pinned_home_id.lock();
        guard.id = None;
        guard.epoch = guard.epoch.wrapping_add(1);
    }

    /// Returns `true` when `uplink_index` shares the primary host of the
    /// currently selected `global` exit uplink.
    pub(crate) fn uplink_shares_exit_host(&self, uplink_index: usize) -> bool {
        let Some(active_idx) = self.inner.active_uplinks_tx.borrow().global else {
            return false;
        };
        if active_idx == uplink_index {
            return true;
        }
        let active_host = self
            .inner
            .uplinks
            .get(active_idx)
            .and_then(|u| Self::uplink_primary_host(u, crate::types::TransportKind::Tcp));
        let cand_host = self
            .inner
            .uplinks
            .get(uplink_index)
            .and_then(|u| Self::uplink_primary_host(u, crate::types::TransportKind::Tcp));
        match (active_host, cand_host) {
            (Some(ah), Some(ch)) => ah.eq_ignore_ascii_case(ch),
            _ => false,
        }
    }

    /// Returns `true` when `uplink_index` is allowed to seed an empty
    /// `pinned_home_id` on a dial that carried no `x-outline-home-affinity`.
    ///
    /// Prefers uplinks targeting the selected exit host; falls back to any
    /// uplink only when every `admin_enabled` uplink on the selected exit host
    /// has already been marked unhealthy or put in cooldown.
    pub(crate) fn uplink_can_seed_exit_affinity(&self, uplink_index: usize) -> bool {
        let Some(active_idx) = self.inner.active_uplinks_tx.borrow().global else {
            return true;
        };
        if self.uplink_shares_exit_host(uplink_index) {
            return true;
        }
        let active_host = self
            .inner
            .uplinks
            .get(active_idx)
            .and_then(|u| Self::uplink_primary_host(u, crate::types::TransportKind::Tcp));
        let now = Instant::now();
        let any_exit_alive = self.inner.uplinks.iter().enumerate().any(|(idx, u)| {
            if !self.inner.admin_enabled(idx) {
                return false;
            }
            let same_host = if idx == active_idx {
                true
            } else {
                let h = Self::uplink_primary_host(u, crate::types::TransportKind::Tcp);
                active_host.is_some_and(|ah| h.is_some_and(|ch| ah.eq_ignore_ascii_case(ch)))
            };
            if !same_host {
                return false;
            }
            self.inner.with_status(idx, |status| {
                let tcp_healthy = status.tcp.healthy != Some(false);
                let tcp_cooled = status.tcp.cooldown_until.is_some_and(|until| until > now);
                tcp_healthy && !tcp_cooled
            })
        });
        if any_exit_alive {
            return false;
        }
        // Even when the selected exit host is down, a non-exit uplink must not
        // seed `pinned_home_id` while any `allow_exit = true` uplink is alive.
        if self.inner.uplinks.get(uplink_index).is_some_and(|u| !u.allow_exit) {
            let any_preferred_exit_alive = self.inner.uplinks.iter().enumerate().any(|(idx, u)| {
                u.allow_exit
                    && self.inner.admin_enabled(idx)
                    && self.inner.with_status(idx, |status| {
                        let tcp_healthy = status.tcp.healthy != Some(false);
                        let tcp_cooled = status.tcp.cooldown_until.is_some_and(|until| until > now);
                        tcp_healthy && !tcp_cooled
                    })
            });
            if any_preferred_exit_alive {
                return false;
            }
        }
        true
    }

    fn spawn_clear_foreign_standby_for(&self, seed_index: usize) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let seed_host = self
            .inner
            .uplinks
            .get(seed_index)
            .and_then(|u| Self::uplink_primary_host(u, crate::types::TransportKind::Tcp))
            .map(str::to_owned);
        let manager = self.clone();
        handle.spawn(async move {
            for idx in 0..manager.inner.standby_pools.len() {
                if idx == seed_index {
                    continue;
                }
                let same_host = seed_host.as_deref().is_some_and(|sh| {
                    manager
                        .inner
                        .uplinks
                        .get(idx)
                        .and_then(|u| {
                            Self::uplink_primary_host(u, crate::types::TransportKind::Tcp)
                        })
                        .is_some_and(|ch| ch.eq_ignore_ascii_case(sh))
                });
                if !same_host {
                    manager.clear_standby(idx, crate::types::TransportKind::Tcp).await;
                    manager.clear_standby(idx, crate::types::TransportKind::Udp).await;
                }
            }
        });
    }

    pub(crate) async fn clear_all_standby_pools(&self) {
        for idx in 0..self.inner.standby_pools.len() {
            self.clear_standby(idx, crate::types::TransportKind::Tcp).await;
            self.clear_standby(idx, crate::types::TransportKind::Udp).await;
        }
    }
}

impl UplinkManagerInner {
    /// Mutate a single uplink status under its own lock. Non-async: the
    /// critical section must not cross `.await`.
    pub(crate) fn with_status_mut<R>(
        &self,
        index: usize,
        f: impl FnOnce(&mut UplinkStatus) -> R,
    ) -> R {
        let mut guard = self.statuses[index].lock();
        f(&mut guard)
    }

    /// Read a single uplink status under its own lock **without cloning it**.
    /// Non-async: the critical section must not cross `.await` (mirrors
    /// [`Self::with_status_mut`]). Prefer this over [`Self::read_status`] on hot
    /// paths that only read a field or two — `UplinkStatus` owns several `Vec`s
    /// and a `String`, so cloning it just to read a flag or timestamp is waste.
    pub(crate) fn with_status<R>(&self, index: usize, f: impl FnOnce(&UplinkStatus) -> R) -> R {
        let guard = self.statuses[index].lock();
        f(&guard)
    }

    /// Read-only snapshot of a single uplink status.
    pub(crate) fn read_status(&self, index: usize) -> UplinkStatus {
        self.statuses[index].lock().clone()
    }

    /// Per-uplink warm-UDP-probe slot. Returned by reference so callers can
    /// `Arc::clone` the inner handle into a spawned probe task.
    pub(crate) fn warm_udp_probe_slot(&self, index: usize) -> &WarmUdpProbeSlot {
        &self.probe_warm_udp[index]
    }

    /// Per-uplink warm-TCP-probe slot.
    pub(crate) fn warm_tcp_probe_slot(&self, index: usize) -> &WarmTcpProbeSlot {
        &self.probe_warm_tcp[index]
    }

    /// Clone every uplink status into a flat Vec for multi-index iteration.
    /// Each element is cloned under its own lock, so the resulting Vec is
    /// eventually-consistent across indices (any single index is coherent).
    pub(crate) fn snapshot_statuses(&self) -> Vec<UplinkStatus> {
        self.statuses.iter().map(|m| m.lock().clone()).collect()
    }

    /// Whether the uplink at `index` is administratively enabled (operator
    /// on/off). `true` for every uplink unless an operator turned it off via
    /// `/control/uplink_enabled`. Lock-free read for the hot selection path.
    pub(crate) fn admin_enabled(&self, index: usize) -> bool {
        self.admin_enabled
            .get(index)
            .is_none_or(|flag| flag.load(Ordering::Relaxed))
    }

    /// Set the administrative enable flag for the uplink at `index`. Returns the
    /// previous value. Out-of-range indices are a no-op returning `true`.
    pub(crate) fn set_admin_enabled(&self, index: usize, enabled: bool) -> bool {
        self.admin_enabled
            .get(index)
            .map(|flag| flag.swap(enabled, Ordering::Relaxed))
            .unwrap_or(true)
    }
}
