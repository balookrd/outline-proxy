use std::time::Duration;

use tokio::time::{Instant, sleep};

use crate::config::{LoadBalancingMode, RoutingScope};
use outline_transport::collections::maybe_shrink_hash_map;

use super::super::routing_key::RoutingKey;
use super::super::selection::score_latency;
use super::super::types::{TransportKind, UplinkManager};
use super::candidates::CandidateState;

#[cfg(test)]
#[path = "tests/sticky.rs"]
mod tests;

#[derive(Clone, Debug)]
pub(crate) struct StickyRoute {
    pub(crate) uplink_index: usize,
    pub(crate) expires_at: Instant,
}

/// Lower bound for the background sticky-route prune cadence. Keeps the sweep
/// bounded when `sticky_ttl` is very small (or zero, which disables per-flow
/// expiry entirely but can still leave pinned entries around).
const STICKY_PRUNE_MIN_INTERVAL: Duration = Duration::from_secs(5);

/// Hard cap on non-pinned per-flow sticky-route entries.
///
/// Pinned entries (the global active uplink and per-transport active uplinks in
/// strict ActivePassive mode) are always stored regardless of this limit because
/// there are at most `2 * num_uplinks` of them and they are critical for
/// correctness.  Per-flow entries, however, grow one-per-unique-target and can
/// reach millions under traffic from large NAT pools or many distinct clients.
///
/// When the cap is hit, new per-flow entries are silently dropped: the flow
/// falls through to a fresh latency-ordered selection instead of a sticky one.
/// This degrades stickiness for the marginal flows but preserves memory safety.
const MAX_STICKY_ROUTES: usize = 100_000;

impl UplinkManager {
    pub(crate) async fn preferred_sticky_index(
        &self,
        routing_key: &RoutingKey,
        transport: TransportKind,
        candidates: &[CandidateState],
    ) -> Option<usize> {
        let pinned = self.strict_pinned_route_key(routing_key);
        if !pinned && self.inner.load_balancing.sticky_ttl.is_zero() {
            return None;
        }
        let now = Instant::now();
        let sticky_index = {
            let sticky = self.inner.sticky_routes.read().await;
            sticky
                .get(routing_key)
                .filter(|route| pinned || route.expires_at > now)
                .map(|route| route.uplink_index)
        }?;

        let sticky = candidates.iter().find(|candidate| candidate.index == sticky_index)?;
        if !sticky.healthy {
            self.refresh_sticky_route(routing_key, candidates[0].index).await;
            return Some(candidates[0].index);
        }

        if self.inner.load_balancing.mode == LoadBalancingMode::ActivePassive
            || self.single_exit_uplink()
        {
            self.refresh_sticky_route(routing_key, sticky.index).await;
            return Some(sticky.index);
        }

        let fastest = candidates
            .iter()
            .find(|candidate| candidate.healthy)
            .unwrap_or(sticky);
        let now = Instant::now();
        // Always use penalty-aware scoring for the hysteresis check, regardless of routing
        // scope. This prevents a recently-failed uplink from immediately winning back the
        // sticky route when only its cooldown has expired but the failure penalty is still
        // elevated. Without this, Global scope (which ignores penalty in selection_score)
        // would cause oscillation: primary fails → switch to backup → cooldown expires →
        // primary wins back on base latency alone before the penalty has decayed.
        let sticky_score = score_latency(
            &sticky.status,
            self.inner.uplinks[sticky.index].weight,
            transport,
            now,
            &self.inner.load_balancing,
        );
        let fastest_score = score_latency(
            &fastest.status,
            self.inner.uplinks[fastest.index].weight,
            transport,
            now,
            &self.inner.load_balancing,
        );

        let should_switch = match (sticky_score, fastest_score) {
            (Some(sticky_score), Some(fastest_score)) => {
                sticky.index != fastest.index
                    && sticky_score > fastest_score + self.inner.load_balancing.hysteresis
            },
            _ => false,
        };

        if should_switch {
            self.refresh_sticky_route(routing_key, fastest.index).await;
            Some(fastest.index)
        } else {
            self.refresh_sticky_route(routing_key, sticky.index).await;
            Some(sticky.index)
        }
    }

    /// Write the sticky decision back only when it changes something: a
    /// different uplink, a vanished entry, or a TTL already decayed past half.
    ///
    /// `preferred_sticky_index` runs on every dial and `sticky_routes` is a
    /// single group-wide `RwLock`, so re-stamping an identical entry would
    /// funnel the whole group's dispatch through the write lock for nothing.
    /// Refreshing from half the TTL onward keeps a hot flow's pin well ahead of
    /// the prune sweep while leaving the common case on the read path. Pinned
    /// (strict active-uplink) entries carry a year-long expiry, so they always
    /// take the early return.
    async fn refresh_sticky_route(&self, routing_key: &RoutingKey, uplink_index: usize) {
        let refresh_from = Instant::now() + self.inner.load_balancing.sticky_ttl / 2;
        {
            let sticky = self.inner.sticky_routes.read().await;
            if let Some(route) = sticky.get(routing_key)
                && route.uplink_index == uplink_index
                && route.expires_at > refresh_from
            {
                return;
            }
        }
        self.store_sticky_route(routing_key, uplink_index).await;
    }

    pub(crate) async fn store_sticky_route(&self, routing_key: &RoutingKey, uplink_index: usize) {
        let pinned = self.strict_pinned_route_key(routing_key);
        if !pinned && self.inner.load_balancing.sticky_ttl.is_zero() {
            return;
        }
        let mut sticky = self.inner.sticky_routes.write().await;
        // Enforce the per-flow cap: drop new non-pinned entries when full.
        // Already-present keys are always updated (they don't add to the count).
        if !pinned && sticky.len() >= MAX_STICKY_ROUTES && !sticky.contains_key(routing_key) {
            return;
        }
        sticky.insert(
            routing_key.clone(),
            StickyRoute {
                uplink_index,
                expires_at: if pinned {
                    Instant::now() + Duration::from_secs(365 * 24 * 60 * 60)
                } else {
                    Instant::now() + self.inner.load_balancing.sticky_ttl
                },
            },
        );
    }

    /// Spawns a background loop that evicts expired per-flow sticky routes at
    /// roughly `sticky_ttl / 2` (clamped to `STICKY_PRUNE_MIN_INTERVAL`). The
    /// sweep used to run inline on every connect, taking the sticky-routes
    /// write lock on every TCP/UDP dispatch; moving it off the hot path keeps
    /// the lock uncontended under load.
    pub fn spawn_sticky_prune_loop(&self) {
        let interval = (self.inner.load_balancing.sticky_ttl / 2).max(STICKY_PRUNE_MIN_INTERVAL);
        let manager = self.clone();
        let mut shutdown = self.shutdown_rx();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown.changed() => break,
                    _ = sleep(interval) => {}
                }
                manager.prune_sticky_routes().await;
            }
        });
    }

    pub(crate) async fn prune_sticky_routes(&self) {
        let now = Instant::now();
        let mut sticky = self.inner.sticky_routes.write().await;
        sticky.retain(|key, route| {
            if self.strict_pinned_route_key(key) {
                return true;
            }
            route.expires_at > now
        });
        maybe_shrink_hash_map(&mut sticky);
    }

    fn strict_pinned_route_key(&self, key: &RoutingKey) -> bool {
        match self.inner.load_balancing.routing_scope {
            RoutingScope::Global => {
                self.strict_global_active_uplink() && *key == RoutingKey::Global
            },
            RoutingScope::PerUplink => {
                self.strict_per_uplink_active_uplink()
                    && matches!(key, RoutingKey::TransportGlobal(_))
            },
            // Per-client entries expire on `sticky_ttl` like per-flow ones:
            // an idle client releases its slot (and counts against
            // MAX_STICKY_ROUTES), while an active one keeps refreshing it.
            RoutingScope::PerFlow | RoutingScope::PerClient => false,
        }
    }
}
