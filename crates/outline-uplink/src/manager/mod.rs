pub(crate) mod active_wire;
pub(crate) mod candidates;
mod carrier_descent;
pub(crate) mod carrier_descent_state;
mod cert_check;
mod failures;
mod loss_sampler;
pub(crate) mod mode_downgrade;
pub(crate) mod probe;
mod reporting;
pub(crate) mod reselect;
mod snapshot;
pub(crate) mod standby;
pub(crate) mod standby_pool;
pub(crate) mod state;
pub(crate) mod status;
pub(crate) mod sticky;
pub(crate) mod sync_order;
#[cfg(any(test, feature = "test-helpers"))]
#[path = "tests/test_helpers.rs"]
mod test_helpers;
mod wire_dial;

pub use reporting::deduplicate_attempted_uplink_names;
pub(crate) use reporting::log_uplink_summary_named;
pub use reselect::ReselectOutcome;
pub use wire_dial::WireAttempt;

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Result, bail};
use tokio::sync::{Notify, RwLock, Semaphore, watch};

use crate::config::{LoadBalancingConfig, ProbeConfig, UplinkConfig};

use self::standby_pool::StandbyPool;
use self::state::{ActiveUplinks, UplinkManagerInner};
use self::status::UplinkStatus;
use super::state::StateStore;
use super::types::{ActiveUplinksSnapshot, TransportKind, Uplink, UplinkManager};

impl UplinkManager {
    pub async fn initialize_strict_active_selection(&self) {
        if !self.has_global_active_slot() && !self.strict_per_uplink_active_uplink() {
            return;
        }

        // Under `reselect_sync` the slot decision — not the state store — owns
        // the choice: a restored active is precisely the mid-day leg a restart
        // must not resurrect, since it may be a failover leftover this node's
        // twin never followed (see `manager/sync_order.rs`). Probing is
        // unconditional here, unlike the path below: there is no restored
        // selection to skip it for, and a slot decision needs health to be
        // known before it can pick. Records one
        // `outline_ws_uplink_reselect_total{outcome}` sample at startup, which
        // is how "which leg did this node boot onto" stays visible.
        if self.inner.load_balancing.reselect_sync {
            if self.inner.probe.enabled() {
                self.probe_all().await;
            }
            self.reselect_active_uplink("startup_sync", true).await;
            return;
        }

        if self.single_exit_uplink() {
            let needs_initial_probe = {
                let active = self.inner.active_uplinks.read().await;
                active.global.is_none()
                    || active.global_reason.as_deref() == Some("initial single_exit selection")
            };
            if self.inner.probe.enabled() && needs_initial_probe {
                self.probe_all().await;
                self.reselect_single_exit_after_probe().await;
            }
            return;
        }

        // Prime initial health before any client traffic arrives so the first
        // strict active-uplink choice is deterministic and probe-driven rather
        // than depending on which session wins the startup race.
        //
        // Skip the blocking probe when a persisted active-uplink selection was
        // restored from the state store — the selection is already deterministic
        // and the background probe loop (spawn_probe_loops) will validate it
        // shortly after startup.  Blocking here in that case only delays the
        // point at which the listener starts accepting traffic.
        if self.inner.probe.enabled() {
            let already_selected = if self.strict_global_active_uplink() {
                self.global_active_uplink_index().await.is_some()
            } else {
                self.active_uplink_index_for_transport(TransportKind::Tcp)
                    .await
                    .is_some()
                    || self
                        .active_uplink_index_for_transport(TransportKind::Udp)
                        .await
                        .is_some()
            };
            if !already_selected {
                self.probe_all().await;
            }
        }

        if self.strict_global_active_uplink() {
            if self.global_active_uplink_index().await.is_none() {
                let _ = self
                    .strict_transport_candidates(TransportKind::Tcp, None, None, true)
                    .await;
            }
            return;
        }

        if self
            .active_uplink_index_for_transport(TransportKind::Tcp)
            .await
            .is_none()
        {
            let _ = self
                .strict_transport_candidates(TransportKind::Tcp, None, None, true)
                .await;
        }
        if self
            .active_uplink_index_for_transport(TransportKind::Udp)
            .await
            .is_none()
        {
            let _ = self
                .strict_transport_candidates(TransportKind::Udp, None, None, true)
                .await;
        }
    }

    /// Probe-driven failover for strict (global / per-uplink) active selection,
    /// plus exit-slot failover for `single_exit` groups.
    pub(crate) async fn reselect_strict_active_after_probe(&self) {
        if self.single_exit_uplink() {
            self.reselect_single_exit_after_probe().await;
            return;
        }
        if self.strict_global_active_uplink() {
            // Global gates on TCP and folds UDP into the same decision, so a
            // single re-selection pass covers both legs.
            let _ = self
                .strict_transport_candidates(TransportKind::Tcp, None, None, true)
                .await;
        } else if self.strict_per_uplink_active_uplink() {
            let _ = self
                .strict_transport_candidates(TransportKind::Tcp, None, None, true)
                .await;
            let _ = self
                .strict_transport_candidates(TransportKind::Udp, None, None, true)
                .await;
        }
    }

    pub fn new(
        group_name: impl Into<String>,
        uplinks: Vec<UplinkConfig>,
        probe: ProbeConfig,
        load_balancing: LoadBalancingConfig,
        dns_cache: Arc<outline_transport::DnsCache>,
    ) -> Result<Self> {
        Self::new_with_state(
            group_name,
            uplinks,
            probe,
            load_balancing,
            dns_cache,
            None,
            None,
            None,
            None,
            Vec::new(),
        )
    }

    /// Like [`Self::new`] but also accepts a [`StateStore`] for persistence and
    /// optional initial active-uplink names + a set of administratively disabled
    /// uplink names to restore from a previous run. Names that no longer match
    /// any configured uplink are silently ignored.
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_state(
        group_name: impl Into<String>,
        uplinks: Vec<UplinkConfig>,
        probe: ProbeConfig,
        load_balancing: LoadBalancingConfig,
        dns_cache: Arc<outline_transport::DnsCache>,
        state_store: Option<Arc<StateStore>>,
        initial_global_active: Option<String>,
        initial_tcp_active: Option<String>,
        initial_udp_active: Option<String>,
        initial_disabled: Vec<String>,
    ) -> Result<Self> {
        if uplinks.is_empty() {
            bail!("at least one uplink must be configured");
        }

        let count = uplinks.len();
        let probe_max_concurrent = probe.max_concurrent;
        let probe_max_dials = probe.max_dials;
        let uplinks: Vec<Uplink> = uplinks.into_iter().map(Uplink::new).collect();
        let (shutdown_tx, _) = watch::channel(false);
        // Resolve persisted names to indices.  Unknown names are ignored so
        // that removing an uplink from config doesn't block startup.
        let find = |name: Option<String>| -> Option<usize> {
            name.and_then(|n| uplinks.iter().position(|u| u.name == n))
        };
        let single_exit = load_balancing.single_exit_enabled();
        let is_admin_enabled = |u: &Uplink| !initial_disabled.iter().any(|n| n == &u.name);
        let has_enabled_exit = uplinks.iter().any(|u| is_admin_enabled(u) && u.allow_exit);
        let restored_global = find(initial_global_active)
            .filter(|&idx| !single_exit || uplinks[idx].allow_exit || !has_enabled_exit);
        let initial_global = restored_global.or_else(|| {
            if !single_exit {
                return None;
            }
            let pick_best = |require_allow_exit: bool| {
                uplinks
                    .iter()
                    .enumerate()
                    .filter(|(_, u)| is_admin_enabled(u) && (!require_allow_exit || u.allow_exit))
                    .max_by(|(i_a, a), (i_b, b)| {
                        a.weight
                            .partial_cmp(&b.weight)
                            .unwrap_or(std::cmp::Ordering::Equal)
                            .then_with(|| i_b.cmp(i_a))
                    })
                    .map(|(i, _)| i)
            };
            pick_best(true).or_else(|| pick_best(false))
        });
        let initial_global_reason = if restored_global.is_some() {
            Some("restored from state".to_string())
        } else if initial_global.is_some() {
            Some("initial single_exit selection".to_string())
        } else {
            None
        };
        let initial_tcp = find(initial_tcp_active);
        let initial_udp = find(initial_udp_active);
        let (active_uplinks_tx, _) = watch::channel(ActiveUplinksSnapshot {
            global: initial_global,
            tcp: initial_tcp,
            udp: initial_udp,
            // Restored-from-state selection, not a switch: nothing is stranded
            // by it, so the intent is only ever read after a real repoint.
            intent: crate::types::SwitchIntent::default(),
        });
        let active_uplinks = RwLock::new(ActiveUplinks {
            global: initial_global,
            global_reason: initial_global_reason,
            tcp: initial_tcp,
            tcp_reason: initial_tcp.map(|_| "restored from state".to_string()),
            udp: initial_udp,
            udp_reason: initial_udp.map(|_| "restored from state".to_string()),
        });
        let group_name: String = group_name.into();
        // Seed the sync active-uplink snapshot consulted by
        // `UpstreamTransportGuard::Drop` so the very first connection close —
        // including any closes that occur while the probe loop is still
        // warming up — gets classified against the persisted active uplink
        // (or `unknown` when no persisted state exists). Without this seed,
        // every close before the first `set_active_uplink_index_for_transport`
        // call would land in the `unknown` bucket.
        if let Some(idx) = initial_global {
            outline_metrics::set_global_active_uplink(
                &group_name,
                Some(uplinks[idx].name.as_str()),
            );
        }
        if let Some(idx) = initial_tcp {
            outline_metrics::set_per_uplink_active_uplink(
                &group_name,
                "tcp",
                Some(uplinks[idx].name.as_str()),
            );
        }
        if let Some(idx) = initial_udp {
            outline_metrics::set_per_uplink_active_uplink(
                &group_name,
                "udp",
                Some(uplinks[idx].name.as_str()),
            );
        }
        // Seed the operator on/off flags from persisted state: an uplink whose
        // name is in `initial_disabled` comes up administratively disabled.
        // Computed here, before `uplinks` moves into the struct below.
        let admin_enabled: Box<[std::sync::atomic::AtomicBool]> = uplinks
            .iter()
            .map(|u| {
                std::sync::atomic::AtomicBool::new(!initial_disabled.iter().any(|n| n == &u.name))
            })
            .collect();
        Ok(Self {
            inner: Arc::new(UplinkManagerInner {
                group_name,
                created_at: tokio::time::Instant::now(),
                uplinks,
                probe,
                load_balancing,
                statuses: (0..count)
                    .map(|_| parking_lot::Mutex::new(UplinkStatus::default()))
                    .collect::<Vec<_>>()
                    .into_boxed_slice(),
                // Always starts empty, including on a `/control/apply`
                // hot-swap: carriers already dialed under the *previous*
                // manager hold a probe registered in *that* manager's
                // registry, not this fresh one, and nothing re-registers
                // them here. Those carriers contribute no loss signal until
                // they are naturally redialed (session end, wire flip,
                // standby refill) and the new dial registers against this
                // registry — self-healing within one dial cycle, not a
                // leak, but worth knowing when a ratio looks freshly reset
                // right after an apply.
                carrier_loss: (0..count)
                    .map(|_| parking_lot::Mutex::new(crate::loss::CarrierLossRegistry::default()))
                    .collect(),
                probe_warm_udp: (0..count)
                    .map(|_| self::probe::warm_udp::new_slot())
                    .collect::<Vec<_>>()
                    .into_boxed_slice(),
                probe_warm_tcp: (0..count)
                    .map(|_| self::probe::warm_tcp::new_slot())
                    .collect::<Vec<_>>()
                    .into_boxed_slice(),
                active_uplinks,
                sticky_routes: RwLock::new(HashMap::new()),
                standby_pools: (0..count).map(|_| StandbyPool::new()).collect(),
                probe_execution_limit: Arc::new(Semaphore::new(probe_max_concurrent)),
                probe_dial_limit: Arc::new(Semaphore::new(probe_max_dials)),
                probe_wakeup: Arc::new(Notify::new()),
                state_store,
                dns_cache,
                shutdown_tx,
                active_uplinks_tx,
                admin_enabled,
                pinned_home_id: parking_lot::Mutex::new(self::state::PinnedHomeState::default()),
                home_affinity_active: std::sync::atomic::AtomicBool::new(single_exit),
                split_health_emit: parking_lot::Mutex::new(
                    self::probe::outcome::SplitHealthEmitCache::default(),
                ),
                owf_reset_gates: parking_lot::Mutex::new(HashMap::new()),
                dead_endpoints: parking_lot::Mutex::new(HashMap::new()),
                owf_device_id: None,
            }),
        })
    }

    /// Attaches an optional persistent OWF client `device_id` to this group's traffic dials.
    pub fn with_owf_device_id(
        mut self,
        owf_device_id: Option<outline_wire::owf::OwfDeviceId>,
    ) -> Self {
        Arc::get_mut(&mut self.inner)
            .expect("UplinkManager::with_owf_device_id called while Arc is shared")
            .owf_device_id = owf_device_id;
        self
    }

    /// Name of the group this manager represents. Used as the `group`
    /// Prometheus label at metric emission sites.
    pub fn group_name(&self) -> &str {
        &self.inner.group_name
    }

    /// Transport family (`"ss"` / `"vless"`) of wire `wire_index` on the uplink
    /// at `index`, or `None` if the uplink index is out of range.
    ///
    /// Wire 0 is the primary and carries the uplink's own family; every other
    /// wire is a fallback that declares its own, and a chain routinely mixes
    /// them (a VLESS primary with `ss://` fallbacks is the shape the access-key
    /// generator emits). Reading the family off the parent would therefore
    /// mislabel every fallback wire, so this resolves it per wire — the same
    /// way the snapshot's wire chain does. Out-of-range wires fall back to the
    /// parent's family, mirroring `effective_*_mode_for_wire`.
    ///
    /// The family is an axis independent of the wire's carrier mode
    /// (`ws_*` / `xhttp_*`): either family can ride either carrier, so callers
    /// naming the active carrier need both.
    pub fn wire_transport(&self, index: usize, wire_index: u8) -> Option<String> {
        let uplink = self.inner.uplinks.get(index)?;
        if wire_index == 0 {
            return Some(uplink.transport.to_string());
        }
        let transport = match uplink.fallbacks.get((wire_index - 1) as usize) {
            Some(fallback) => fallback.transport,
            None => uplink.transport,
        };
        Some(transport.to_string())
    }

    /// Whether this group shares one resume id across its uplinks
    /// (`shared_resume`, set when the uplinks are edges of one server-side mesh
    /// `[cluster]`). A group-shared resume id is what makes a session presentable
    /// to a different edge — i.e. cross-node-capable. Used to label the resume
    /// `scope` (`group` vs `uplink`) at metric emission sites.
    pub fn shared_resume(&self) -> bool {
        self.inner.load_balancing.shared_resume
    }

    /// Signal all background loops spawned by this manager to stop.
    /// Called by the owner (registry or application) on config reload or shutdown.
    pub fn shutdown(&self) {
        let _ = self.inner.shutdown_tx.send(true);
        for slot in &self.inner.probe_warm_tcp {
            probe::warm_tcp::clear(slot);
        }
        for slot in &self.inner.probe_warm_udp {
            probe::warm_udp::clear(slot);
        }
    }

    pub(crate) fn shutdown_rx(&self) -> watch::Receiver<bool> {
        self.inner.shutdown_tx.subscribe()
    }

    /// Subscribe to active-uplink selection changes. The initial value of the
    /// returned receiver is the current snapshot. Used by SOCKS5 strict-abort
    /// watcher and UDP downlink reconciler to react immediately to switches
    /// instead of polling an async lock on every hot-path operation.
    pub fn subscribe_active_uplinks(&self) -> watch::Receiver<ActiveUplinksSnapshot> {
        self.inner.active_uplinks_tx.subscribe()
    }

    /// Current snapshot of the active-uplink selection without subscribing.
    /// Cheap (one `borrow()` on the `watch::Sender`'s shared value).
    pub fn active_uplinks_snapshot(&self) -> ActiveUplinksSnapshot {
        *self.inner.active_uplinks_tx.borrow()
    }

    /// Shared DNS cache used by every transport resolve path belonging to
    /// this manager (probe, standby refills, on-demand TCP/UDP connects).
    pub fn dns_cache(&self) -> &outline_transport::DnsCache {
        &self.inner.dns_cache
    }

    /// `Arc` handle to the same DNS cache. Needed by transports that hold
    /// the cache for the lifetime of a session (e.g. `VlessUdpSessionMux`).
    pub fn dns_cache_arc(&self) -> &Arc<outline_transport::DnsCache> {
        &self.inner.dns_cache
    }

    pub fn uplinks(&self) -> &[Uplink] {
        &self.inner.uplinks
    }

    /// Expose this group's load-balancing config so the dispatch layer can
    /// honour per-group timeouts / keepalives without reaching into private
    /// internals.
    pub fn load_balancing(&self) -> &LoadBalancingConfig {
        &self.inner.load_balancing
    }

    /// Expose this group's probe config (used by startup warnings that need
    /// to inspect configured probe targets).
    pub fn probe_config(&self) -> &ProbeConfig {
        &self.inner.probe
    }
}
