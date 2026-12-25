use std::cmp::Ordering;
use std::time::Duration;

use anyhow::{Result, bail};
use tokio::time::Instant;

use crate::config::{LoadBalancingMode, RoutingScope, TransportMode, UplinkTransport};
use socks5_proto::TargetAddr;

use super::super::routing_key::{routing_key, strict_route_key};
use super::super::selection::{
    carrier_degraded_since, cooldown_active, cooldown_remaining, score_latency, selection_health,
    selection_score, strict_gate_transport, supports_transport_for_scope,
};
use super::super::types::{TransportKind, Uplink, UplinkCandidate, UplinkManager};
use super::status::SelectionView;

#[cfg(test)]
#[path = "tests/candidates.rs"]
mod tests;

#[derive(Clone)]
pub(crate) struct CandidateState {
    pub(crate) index: usize,
    pub(crate) uplink: Uplink,
    pub(crate) healthy: bool,
    pub(crate) score: Option<Duration>,
    /// Scoring projection of the uplink's status, copied out from under the
    /// status lock. Deliberately NOT the whole `UplinkStatus`: selection never
    /// reads `last_error` or the per-wire `Vec`s, and cloning them per candidate
    /// per connection allocated on the hot path for nothing.
    pub(crate) status: SelectionView,
    pub(crate) h1_mode: bool,
    pub(crate) h1_saturated: bool,
    pub(crate) h1_backing_off: bool,
}

impl CandidateState {
    /// Class used to order candidates: non-H1 first, then clean H1, then H1
    /// that is saturated or in cap-backoff. Lexicographic `(mode, saturated,
    /// backoff)` keeps the ordering total and stable.
    pub(crate) fn h1_class(&self) -> (bool, bool, bool) {
        (self.h1_mode, self.h1_saturated, self.h1_backing_off)
    }
}

fn higher_weight_first(left_weight: f64, right_weight: f64) -> Ordering {
    right_weight.partial_cmp(&left_weight).unwrap_or(Ordering::Equal)
}

fn healthy_first(value: bool) -> u8 {
    if value { 1 } else { 0 }
}

fn transport_reason_label(transport: TransportKind) -> &'static str {
    match transport {
        TransportKind::Tcp => "TCP",
        TransportKind::Udp => "UDP",
    }
}

fn transport_failover_detail(
    status: &SelectionView,
    transport: TransportKind,
    now: Instant,
    include_probe_health: bool,
) -> Option<String> {
    let label = transport_reason_label(transport);
    if include_probe_health && status.of(transport).healthy == Some(false) {
        Some(format!("{label} probe marked active unhealthy"))
    } else if cooldown_active(status, transport, now) {
        Some(format!("{label} runtime cooldown active"))
    } else {
        None
    }
}

/// Re-orders an already-ordered candidate list so that all candidates of the
/// transport kind appearing first are tried before any of the next transport
/// kind, preserving the relative ordering inside each group.
///
/// Why: callers (chunk-0 failover, UDP dial loop, initial TCP selection)
/// iterate the list with a shared `tried_indexes` set and only move to the
/// next element when the current one fails. Without grouping, an unhealthy
/// VLESS endpoint and a Shadowsocks endpoint may be interleaved by health/
/// weight/score, and a chunk-0 stall on the first VLESS would jump straight
/// to Shadowsocks even though a second VLESS endpoint is still untried.
/// Grouping lets the operator's transport-level fallback (vless → ss/ws)
/// fall out of the configured set automatically: exhaust the active
/// transport before switching to the next.
fn group_candidates_by_transport(candidates: Vec<UplinkCandidate>) -> Vec<UplinkCandidate> {
    let mut groups: Vec<(UplinkTransport, Vec<UplinkCandidate>)> = Vec::new();
    for candidate in candidates {
        let transport = candidate.uplink.transport;
        if let Some(group) = groups.iter_mut().find(|(kind, _)| *kind == transport) {
            group.1.push(candidate);
        } else {
            groups.push((transport, vec![candidate]));
        }
    }
    groups.into_iter().flat_map(|(_, list)| list).collect()
}

impl UplinkManager {
    pub async fn tcp_candidates(&self, target: &TargetAddr) -> Vec<UplinkCandidate> {
        self.tcp_candidates_for(target, None).await
    }

    /// Client-aware variant of [`Self::tcp_candidates`]. `client` identifies the
    /// ingress client (source IP by default) and is only consulted under
    /// `routing_scope = "per_client"`; every other scope ignores it, so callers
    /// that cannot attribute a flow to a client may pass `None` safely.
    pub async fn tcp_candidates_for(
        &self,
        target: &TargetAddr,
        client: Option<&str>,
    ) -> Vec<UplinkCandidate> {
        let candidates = if self.strict_active_uplink_for(TransportKind::Tcp) {
            self.strict_transport_candidates(TransportKind::Tcp, Some(target), None, true)
                .await
        } else {
            self.ordered_candidates(TransportKind::Tcp, Some(target), client)
                .await
        };
        group_candidates_by_transport(candidates)
    }

    pub async fn udp_candidates(&self, target: Option<&TargetAddr>) -> Vec<UplinkCandidate> {
        self.udp_candidates_for(target, None).await
    }

    /// Client-aware variant of [`Self::udp_candidates`]; see
    /// [`Self::tcp_candidates_for`] for how `client` is interpreted.
    pub async fn udp_candidates_for(
        &self,
        target: Option<&TargetAddr>,
        client: Option<&str>,
    ) -> Vec<UplinkCandidate> {
        let candidates = if self.strict_active_uplink_for(TransportKind::Udp) {
            self.strict_transport_candidates(TransportKind::Udp, target, None, true)
                .await
        } else {
            self.ordered_candidates(TransportKind::Udp, target, client).await
        };
        group_candidates_by_transport(candidates)
    }

    /// Picks a target uplink and wire for offloading a long-lived H1 flow to
    /// a non-H1 carrier. Returns `None` in strict modes, when no candidate
    /// has a non-H1 effective mode for the wire its redial would use, or when
    /// a cross-uplink move is requested without `shared_resume`.
    ///
    /// Read-only with respect to sticky routes: it builds the same class-ordered
    /// candidates as `ordered_candidates` without consulting or writing sticky
    /// state, so a target pick cannot pre-seed a route for a future flow.
    pub async fn pick_h1_offload_target(
        &self,
        transport: TransportKind,
        current_index: usize,
        _target: Option<&TargetAddr>,
        _client: Option<&str>,
    ) -> Option<(usize, u8)> {
        if self.strict_active_uplink_for(transport) {
            return None;
        }
        let candidates = self.ordered_candidate_states(transport, Instant::now());
        let tun_wire_dial = self.inner.load_balancing.tun_wire_dial;
        let shared_resume = self.shared_resume();
        let mut best: Option<(u8, usize, u8)> = None;
        for candidate in candidates {
            if candidate.index != current_index && !shared_resume {
                continue;
            }
            if self.is_transport_unhealthy_or_in_cooldown(candidate.index, transport) {
                continue;
            }
            if candidate.index >= self.inner.uplinks.len() {
                continue;
            }
            let wire = if tun_wire_dial {
                self.active_wire(candidate.index, transport)
            } else {
                0
            };
            let mode = match transport {
                TransportKind::Tcp => self.effective_tcp_mode_for_wire_now(candidate.index, wire),
                TransportKind::Udp => self.effective_udp_mode_for_wire_now(candidate.index, wire),
            };
            if mode == TransportMode::XhttpH1 {
                continue;
            }
            let rank = match mode {
                TransportMode::XhttpH3 => 0u8,
                TransportMode::XhttpH2 => 1u8,
                _ => 2u8,
            };
            if best.is_none_or(|(best_rank, _, _)| rank < best_rank) {
                best = Some((rank, candidate.index, wire));
            }
        }
        best.map(|(_, index, wire)| (index, wire))
    }

    async fn failover_candidates_for_transport(
        &self,
        transport: TransportKind,
        target: Option<&TargetAddr>,
        failed_active_index: usize,
        client: Option<&str>,
    ) -> Vec<UplinkCandidate> {
        let candidates = if self.strict_active_uplink_for(transport) {
            self.strict_transport_candidates(transport, target, Some(failed_active_index), false)
                .await
        } else {
            self.ordered_candidates(transport, target, client).await
        };
        group_candidates_by_transport(candidates)
    }

    pub async fn tcp_failover_candidates(
        &self,
        target: &TargetAddr,
        failed_active_index: usize,
    ) -> Vec<UplinkCandidate> {
        self.tcp_failover_candidates_for(target, failed_active_index, None)
            .await
    }

    /// Client-aware variant of [`Self::tcp_failover_candidates`].
    pub async fn tcp_failover_candidates_for(
        &self,
        target: &TargetAddr,
        failed_active_index: usize,
        client: Option<&str>,
    ) -> Vec<UplinkCandidate> {
        self.failover_candidates_for_transport(
            TransportKind::Tcp,
            Some(target),
            failed_active_index,
            client,
        )
        .await
    }

    /// Client-aware failover candidates for UDP runtime recovery.
    pub async fn udp_failover_candidates_for(
        &self,
        target: Option<&TargetAddr>,
        failed_active_index: usize,
        client: Option<&str>,
    ) -> Vec<UplinkCandidate> {
        self.failover_candidates_for_transport(
            TransportKind::Udp,
            target,
            failed_active_index,
            client,
        )
        .await
    }

    /// Returns `true` when `index` is currently marked unhealthy or cooling down
    /// for `transport`. Used by per-association reconciliation to avoid snapping
    /// a rescued flow back onto a primary uplink whose failure has not yet been
    /// reflected in the global active slot.
    pub fn is_transport_unhealthy_or_in_cooldown(
        &self,
        index: usize,
        transport: TransportKind,
    ) -> bool {
        if index >= self.inner.statuses.len() {
            return false;
        }
        let status = self.inner.read_status(index);
        let entry = match transport {
            TransportKind::Tcp => &status.tcp,
            TransportKind::Udp => &status.udp,
        };
        let now = Instant::now();
        entry.healthy == Some(false) || entry.cooldown_until.is_some_and(|until| until > now)
    }

    pub fn strict_global_active_uplink(&self) -> bool {
        self.inner.load_balancing.mode == LoadBalancingMode::ActivePassive
            && self.inner.load_balancing.routing_scope == RoutingScope::Global
    }

    pub fn single_exit_uplink(&self) -> bool {
        self.inner.load_balancing.single_exit_enabled()
    }

    /// Returns `true` when `active_uplinks.global` holds a process-wide target
    /// uplink (`active_passive + global` OR `active_active + single_exit`).
    pub(crate) fn has_global_active_slot(&self) -> bool {
        self.strict_global_active_uplink() || self.single_exit_uplink()
    }

    pub fn strict_per_uplink_active_uplink(&self) -> bool {
        self.inner.load_balancing.mode == LoadBalancingMode::ActivePassive
            && self.inner.load_balancing.routing_scope == RoutingScope::PerUplink
    }

    pub fn strict_active_uplink_for(&self, _transport: TransportKind) -> bool {
        self.strict_global_active_uplink() || self.strict_per_uplink_active_uplink()
    }

    pub async fn confirm_selected_uplink(
        &self,
        transport: TransportKind,
        target: Option<&TargetAddr>,
        uplink_index: usize,
    ) {
        self.confirm_selected_uplink_for(transport, target, None, uplink_index)
            .await;
    }

    /// Client-aware variant of [`Self::confirm_selected_uplink`]. `client` must
    /// match the value passed to the corresponding `*_candidates_for` call so
    /// the sticky route is stored under the key it will later be looked up by;
    /// only consulted under `routing_scope = "per_client"`.
    pub async fn confirm_selected_uplink_for(
        &self,
        transport: TransportKind,
        target: Option<&TargetAddr>,
        client: Option<&str>,
        uplink_index: usize,
    ) {
        let routing_key =
            routing_key(transport, target, client, self.inner.load_balancing.routing_scope);
        // In strict global mode with probe enabled, the global active uplink is
        // owned by (a) the operator via manual switch and (b) the probe loop —
        // not by per-session connect outcomes. Letting every successful connect
        // write `active_uplinks` here lets in-flight sessions that started
        // before a manual switch silently revert it: the session selected the
        // old active, succeeds (handshake passes even when the data path is
        // broken), and overwrites the operator's choice. Same rationale as
        // [`confirm_runtime_failover_uplink`] — only update sticky routes.
        let owns_active = if self.single_exit_uplink() {
            self.global_active_uplink_index().await.is_none()
        } else {
            !(self.strict_global_active_uplink() && self.inner.probe.enabled())
        };
        if owns_active {
            self.set_active_uplink_index_for_transport(
                transport,
                uplink_index,
                "successful selection",
                crate::types::SwitchIntent::Failover,
            )
            .await;
        }
        self.store_sticky_route(&routing_key, uplink_index).await;
        // A successful *dial* only proves the transport handshake completed —
        // NOT that the data path delivers. A degraded server accepts the WS
        // upgrade and then closes the data path (`Close 1013`), so confirming a
        // selection must NOT clear `consecutive_runtime_failures`: doing so let
        // a handshake-alive / data-dead uplink reset the data-plane death
        // streak on every new flow, so the runtime-failure escalation never
        // reached the threshold and the strict-global active slot stuck forever
        // on a server that cannot carry data. The streak is cleared only by
        // proven delivery (`report_active_traffic` on the downlink) or by a
        // probe success once traffic stops failing. Same rationale as the
        // bare-dial gate in `record_wire_outcome`.
        //
        // The chunk-0 streak is still reset here: it rides a wider decay window
        // and a fresh end-to-end selection is a reasonable point to clear it.
        self.inner.with_status_mut(uplink_index, |status| match transport {
            TransportKind::Tcp => {
                status.tcp.chunk0_consecutive_failures = 0;
            },
            TransportKind::Udp => {},
        });
    }

    pub async fn confirm_runtime_failover_uplink(
        &self,
        transport: TransportKind,
        target: Option<&TargetAddr>,
        uplink_index: usize,
    ) {
        self.confirm_runtime_failover_uplink_for(transport, target, None, uplink_index)
            .await;
    }

    /// Client-aware variant of [`Self::confirm_runtime_failover_uplink`]; see
    /// [`Self::confirm_selected_uplink_for`] for how `client` is interpreted.
    pub async fn confirm_runtime_failover_uplink_for(
        &self,
        transport: TransportKind,
        target: Option<&TargetAddr>,
        client: Option<&str>,
        uplink_index: usize,
    ) {
        // In strict global mode with probes enabled, the probe is the
        // authoritative source of process-wide active-uplink health. A single
        // successful runtime failover should rescue only the current session,
        // not immediately repoint the global active uplink for all new
        // sessions. Otherwise transient chunk-0 stalls or mid-session transport
        // resets under load still cause visible global flapping even though the
        // probe continues to report the original uplink as healthy.
        if self.single_exit_uplink()
            || (self.strict_global_active_uplink() && self.inner.probe.enabled())
        {
            return;
        }

        self.confirm_selected_uplink_for(transport, target, client, uplink_index)
            .await;
    }

    pub async fn global_active_uplink_index(&self) -> Option<usize> {
        if !self.has_global_active_slot() {
            return None;
        }
        self.inner.active_uplinks.read().await.global
    }

    /// Non-side-effecting health check used by the dispatch layer to decide
    /// whether to route a connection here or to fall back to another target.
    ///
    /// Returns true when at least one transport-capable uplink in this group
    /// is currently healthy (probe-confirmed or, when probes are disabled,
    /// not in cooldown). Unlike [`Self::tcp_candidates`] / [`Self::udp_candidates`], this
    /// method does not touch sticky routes or active-uplink state.
    pub async fn has_any_healthy(&self, transport: TransportKind) -> bool {
        let now = Instant::now();
        let scope = self.inner.load_balancing.routing_scope;
        self.inner
            .uplinks
            .iter()
            .enumerate()
            .filter(|(index, _)| self.inner.admin_enabled(*index))
            .filter(|(_, u)| supports_transport_for_scope(u, transport, scope))
            .any(|(index, _)| {
                self.inner.with_status(index, |status| {
                    selection_health(
                        status,
                        &self.inner.uplinks[index],
                        transport,
                        now,
                        scope,
                        &self.inner.load_balancing,
                    )
                })
            })
    }

    /// Whether every transport-capable uplink in this group is *confirmed*
    /// down on `transport` — i.e. each one's health verdict is an explicit
    /// `Some(false)`.
    ///
    /// This is the status counterpart to [`Self::has_any_healthy`], and the two
    /// deliberately disagree on the unproven case. Routing has to be
    /// conservative: an uplink whose health is still `None` (freshly started,
    /// no probe cycle finished and no traffic yet) is not a target it may send
    /// a connection to, so `has_any_healthy` reports false. A user-facing
    /// status must not turn that same "not proven yet" into "no link" — the
    /// tunnel has simply not been exercised. So this reports true only for a
    /// *proven* outage, leaving the startup window and any momentary
    /// uncertainty to read as connecting rather than down.
    pub async fn link_confirmed_down(&self, transport: TransportKind) -> bool {
        let scope = self.inner.load_balancing.routing_scope;
        let mut considered = 0usize;
        let all_down = self
            .inner
            .uplinks
            .iter()
            .enumerate()
            .filter(|(index, _)| self.inner.admin_enabled(*index))
            .filter(|(_, u)| supports_transport_for_scope(u, transport, scope))
            .inspect(|_| considered += 1)
            .all(|(index, _)| {
                self.inner
                    .with_status(index, |status| status.of(transport).healthy == Some(false))
            });
        // No usable uplink at all is a configuration outage, not a link one;
        // report it as down so the UI does not claim a working tunnel.
        considered > 0 && all_down
    }

    /// Last measured latency of the uplink currently carrying `transport`.
    ///
    /// This is the round-trip the manager already records, exposed for a
    /// user-facing status: "connected" is a binary that cannot tell a fibre link
    /// from a 2G one, where a handshake takes seconds and the tunnel technically
    /// works while nothing usable gets through. Reads the strict active uplink,
    /// falling back to the global active — the same resolution order the carrier
    /// readout uses.
    ///
    /// Prefers the RTT EWMA over the probe's own sample, because the two have
    /// different coverage: `latency` is written by the probe loop alone, so a
    /// deployment with no `[probe]` section (the generated Android profile) has
    /// none at all, while `rtt_ewma` also takes every real dial through
    /// `report_connection_latency`. Reading only the probe field left the phone
    /// status with no latency to show and its "connected but slow" verdict
    /// permanently unreachable.
    ///
    /// Which slot that EWMA lives in, and when a slot stops counting as a
    /// measurement, are [`UplinkStatus::active_wire_latency`]'s business: the
    /// number must describe the wire this readout names, and must expire
    /// rather than outlive the dial that produced it.
    pub async fn active_latency(&self, transport: TransportKind) -> Option<Duration> {
        let index = match self.active_uplink_index_for_transport(transport).await {
            Some(index) => index,
            None => self.global_active_uplink_index().await?,
        };
        let halflife = self.inner.load_balancing.rtt_ewma_halflife;
        let now = Instant::now();
        self.inner
            .with_status(index, |status| status.active_wire_latency(transport, halflife, now))
    }

    /// Like [`Self::has_any_healthy`], but additionally demands *fresh
    /// evidence that this process is still doing the work* — a healthy uplink
    /// whose status was updated within `window`.
    ///
    /// `healthy` is sticky: it is written by the probe loop and by the
    /// dispatch path, and nothing ages it out. A daemon whose probe loop has
    /// died (or whose runtime is wedged in a way that still services the TUN
    /// read loop) therefore keeps reporting the last verdict it ever reached,
    /// forever. Callers that answer an external liveness question — the local
    /// ICMP echo reply is the one that matters, since a router's ping-check
    /// steers real traffic on it — need the stronger claim: *someone updated
    /// this recently*.
    ///
    /// Evidence is either real traffic (`last_active`) or a completed probe
    /// cycle (`last_checked`, stamped when a cycle finishes, so a cycle that
    /// starts and hangs never counts). Uplinks with no probes configured have
    /// no probe stamp to offer, which is why the caller must skip this gate
    /// entirely when probing is off — see
    /// [`crate::config::ProbeConfig::enabled`].
    pub async fn has_recent_liveness_evidence(
        &self,
        transport: TransportKind,
        window: Duration,
    ) -> bool {
        let now = Instant::now();
        // Startup grace: a stamp cannot be stale before there has been time
        // to take one. `selection_health` can already report healthy through
        // the fallback-bootstrap path while the first probe cycle is still in
        // flight, so without this a freshly restarted daemon is indistinguish-
        // able from a wedged one and goes silent for its first window —
        // observed on relay-c, which withheld two echo replies right after a
        // restart.
        if now.saturating_duration_since(self.inner.created_at) < window {
            return true;
        }
        let scope = self.inner.load_balancing.routing_scope;
        let fresh = |stamp: Option<Instant>| {
            stamp.is_some_and(|t| now.saturating_duration_since(t) <= window)
        };
        self.inner
            .uplinks
            .iter()
            .enumerate()
            .filter(|(index, _)| self.inner.admin_enabled(*index))
            .filter(|(_, u)| supports_transport_for_scope(u, transport, scope))
            .any(|(index, _)| {
                self.inner.with_status(index, |status| {
                    if !selection_health(
                        status,
                        &self.inner.uplinks[index],
                        transport,
                        now,
                        scope,
                        &self.inner.load_balancing,
                    ) {
                        return false;
                    }
                    fresh(status.of(transport).last_active) || fresh(status.last_checked)
                })
            })
    }

    pub async fn active_uplink_index_for_transport(
        &self,
        transport: TransportKind,
    ) -> Option<usize> {
        if self.has_global_active_slot() {
            return self.inner.active_uplinks.read().await.global;
        }
        if self.strict_per_uplink_active_uplink() {
            let active = self.inner.active_uplinks.read().await;
            return match transport {
                TransportKind::Tcp => active.tcp,
                TransportKind::Udp => active.udp,
            };
        }
        None
    }

    fn primary_order(&self, left: &CandidateState, right: &CandidateState) -> Ordering {
        healthy_first(left.healthy)
            .cmp(&healthy_first(right.healthy))
            .reverse()
            .then_with(|| {
                higher_weight_first(
                    self.inner.uplinks[left.index].weight,
                    self.inner.uplinks[right.index].weight,
                )
            })
            .then_with(|| {
                left.score
                    .unwrap_or(Duration::MAX)
                    .cmp(&right.score.unwrap_or(Duration::MAX))
            })
            .then_with(|| left.index.cmp(&right.index))
    }

    // Initial strict-mode selection (no previous active): weight before score
    // so that the configured priority signal dominates before any EWMA data.
    // Same shape as `primary_order` — kept as a separate function for clarity
    // at call sites that explicitly mark the cold-start case.
    fn initial_strict_order(&self, left: &CandidateState, right: &CandidateState) -> Ordering {
        healthy_first(left.healthy)
            .cmp(&healthy_first(right.healthy))
            .reverse()
            .then_with(|| {
                higher_weight_first(
                    self.inner.uplinks[left.index].weight,
                    self.inner.uplinks[right.index].weight,
                )
            })
            .then_with(|| {
                left.score
                    .unwrap_or(Duration::MAX)
                    .cmp(&right.score.unwrap_or(Duration::MAX))
            })
            .then_with(|| left.index.cmp(&right.index))
    }

    // Re-sort after a failed active uplink: prefer candidates whose cooldown
    // expires soonest, then honour configured priority (`weight`), then break
    // remaining ties with penalty-aware latency score.
    //
    // `weight` is treated as a hard priority — a deliberately downranked
    // backup must not win failover by virtue of a faster probe RTT alone.
    // Without this, `score = (EWMA + penalty) / weight` could let a
    // low-weight, low-EWMA uplink outrank a higher-weight one with similar
    // health, defeating the operator's intent.
    pub(super) fn uplink_primary_host(
        uplink: &crate::config::UplinkConfig,
        transport: TransportKind,
    ) -> Option<&str> {
        let primary_url = match transport {
            TransportKind::Tcp => uplink.tcp_dial_url().or_else(|| uplink.udp_dial_url()),
            TransportKind::Udp => uplink.udp_dial_url().or_else(|| uplink.tcp_dial_url()),
        };
        primary_url.and_then(|u| u.host_str())
    }

    fn failover_order(
        &self,
        left: &CandidateState,
        right: &CandidateState,
        gate_transport: TransportKind,
        failed_host: Option<&str>,
        now: Instant,
    ) -> Ordering {
        let left_remaining = cooldown_remaining(&left.status, gate_transport, now);
        let right_remaining = cooldown_remaining(&right.status, gate_transport, now);
        let left_score = score_latency(
            &left.status,
            self.inner.uplinks[left.index].weight,
            gate_transport,
            now,
            &self.inner.load_balancing,
        );
        let right_score = score_latency(
            &right.status,
            self.inner.uplinks[right.index].weight,
            gate_transport,
            now,
            &self.inner.load_balancing,
        );
        let left_same_host = failed_host.is_some_and(|h| {
            Self::uplink_primary_host(&self.inner.uplinks[left.index], gate_transport)
                .is_some_and(|lh| lh.eq_ignore_ascii_case(h))
        });
        let right_same_host = failed_host.is_some_and(|h| {
            Self::uplink_primary_host(&self.inner.uplinks[right.index], gate_transport)
                .is_some_and(|rh| rh.eq_ignore_ascii_case(h))
        });
        healthy_first(left.healthy)
            .cmp(&healthy_first(right.healthy))
            .reverse()
            .then_with(|| left_remaining.cmp(&right_remaining))
            .then_with(|| {
                higher_weight_first(
                    self.inner.uplinks[left.index].weight,
                    self.inner.uplinks[right.index].weight,
                )
            })
            .then_with(|| left_same_host.cmp(&right_same_host).reverse())
            .then_with(|| {
                left_score
                    .unwrap_or(Duration::MAX)
                    .cmp(&right_score.unwrap_or(Duration::MAX))
            })
            .then_with(|| left.index.cmp(&right.index))
    }

    /// Carrier-quality failover target: position (in `candidates`, which the
    /// caller has already sorted by `primary_order`) of the best candidate to
    /// take the strict active slot away from a **probe-healthy but
    /// continuously carrier-degraded** active uplink.
    ///
    /// `Some` only when every one of these holds:
    /// * the feature is on (`carrier_degraded_failover` in the group config);
    /// * the active uplink's gate transport has been running below its
    ///   configured carrier under one unbroken descent window for at least
    ///   the threshold — an isolated flap (a single window that expires on
    ///   its own) can never qualify;
    /// * some other candidate is probe-healthy, NOT carrier-degraded right
    ///   now, of equal-or-higher weight (operator priority still stands),
    ///   and has `probe.min_failures` consecutive probe successes — the same
    ///   stability bar `auto_failback` uses before trusting a candidate.
    ///
    /// Without this, an uplink whose TCP fallback keeps the probes green
    /// holds the leg forever while every flow on it rides TCP-over-TCP, and
    /// a sibling with a working QUIC carrier is never preferred.
    fn carrier_degraded_switch_target(
        &self,
        candidates: &[CandidateState],
        active_index: usize,
        gate_transport: TransportKind,
        now: Instant,
    ) -> Option<usize> {
        let threshold = self.inner.load_balancing.carrier_degraded_failover?;
        let active = candidates.iter().find(|c| c.index == active_index)?;
        let degraded_since = carrier_degraded_since(&active.status, gate_transport, now)?;
        if now.duration_since(degraded_since) < threshold {
            return None;
        }
        let active_weight = self.inner.uplinks[active_index].weight;
        let min_streak = self.inner.probe.min_failures as u32;
        candidates.iter().position(|c| {
            c.index != active_index
                && c.healthy
                && self.inner.uplinks[c.index].weight >= active_weight
                && carrier_degraded_since(&c.status, gate_transport, now).is_none()
                && c.status.of(gate_transport).consecutive_successes >= min_streak
        })
    }

    /// Loss-driven strict-mode failover target: position (in `candidates`,
    /// already sorted by `primary_order`) of the best candidate to take the
    /// strict active slot away from a **probe-healthy but continuously
    /// loss-degraded** active uplink.
    ///
    /// `Some` only when every one of these holds:
    /// * the feature is on — `load_balancing.loss_failover_ratio > 0.0` AND
    ///   `load_balancing.loss_failover_duration` is set; both knobs default
    ///   to their off value and are checked independently, exactly like
    ///   [`Self::carrier_degraded_switch_target`]'s threshold;
    /// * the active uplink's gate transport has had its active-wire loss
    ///   ratio continuously above `loss_failover_ratio` for at least
    ///   `loss_failover_duration` — `PerTransportStatus::loss_elevated_since`,
    ///   maintained every sampling tick by
    ///   `UplinkManager::sample_carrier_loss_once`, is the continuous-episode
    ///   anchor; an isolated flap that a later clean tick clears can never
    ///   qualify;
    /// * some other candidate is `c.healthy` (probe-confirmed, or — in
    ///   `Global` scope — bootstrap-admitted via `fallback_bootstrap_allowed`;
    ///   see the caveat below), of equal-or-higher weight (operator priority
    ///   still stands), has `probe.min_failures` consecutive probe
    ///   successes, and is itself at or below the threshold **on a fresh
    ///   reading** ([`crate::manager::status::TransportSelectionView::loss_ratio_fresh`],
    ///   the same [`crate::manager::status::PerTransportStatus::loss_is_fresh`]
    ///   test [`Self::loss_elevated_since`]'s update above uses for the
    ///   active). A candidate with **no** loss verdict at all counts as
    ///   clean: absence means "not measured", never "no loss" and never
    ///   "measured lossy" — refusing to switch to an unmeasured candidate
    ///   would strand the gateway on the lossy path for no reason. A
    ///   candidate that *does* have a verdict but it has gone stale — a
    ///   warm-standby wire pinged too lightly, too rarely to ever clear
    ///   `loss_sample_min_packets` and re-confirm the number, so it neither
    ///   ages out to "unmeasured" nor keeps being re-measured — is **not**
    ///   treated as clean even when the frozen ratio itself reads low: a
    ///   reading nobody has reconfirmed is not proof the candidate is
    ///   currently clean, only proof it *once* was. This is the mirror of
    ///   what freshness already means for the active side: there, a stale
    ///   ratio must not count as still-elevated evidence; here, it must not
    ///   count as still-clean evidence. Both readings say "trust only
    ///   confirmed information", just applied to opposite outcomes.
    ///
    /// The `consecutive_successes >= min_streak` clause is load-bearing, not
    /// cosmetic — it is what `carrier_degraded_switch_target` already
    /// requires at [`Self::carrier_degraded_switch_target`]. Without it,
    /// `c.healthy` alone is not proof of a *live* candidate: in `Global`
    /// scope, `selection_health` also admits an uplink via
    /// `fallback_bootstrap_allowed` when probe has marked it unhealthy (or
    /// never rendered a verdict) and it has never recorded a successful
    /// dial — probe failures set no cooldown, so nothing else excludes it.
    /// A dead standby in that state has no loss verdict either (unmeasured
    /// reads as clean), so without the streak gate this check would hand it
    /// the leg, the very next dispatch's `should_keep` would reject it and
    /// fail back to the lossy primary, and the next tick would re-trigger —
    /// a switch every connection on a group that was previously just stuck
    /// on a working-but-lossy path.
    ///
    /// This is the mechanism that makes a lossy pinned active actually be
    /// *left* — `loss_latency_penalty_k` only ranks it lower, and in
    /// `active_passive` with `auto_failback = false` (the default, and the
    /// fleet's shape) `score` is never consulted by
    /// `strict_transport_candidates` at all: a healthy-per-probe active
    /// keeps the leg regardless of how badly its data path is losing
    /// packets. Without this, the 2026-08-02 incident — six and a half
    /// hours pinned to a lossy leg with a steady, unremarkable RTT — repeats
    /// no matter what coefficient the operator sets.
    ///
    /// A lossy uplink is never *removed* from candidacy by this check: with
    /// no clean sibling this returns `None` and the active — still carrying
    /// traffic — stays. Never switches to a candidate that is itself over
    /// the threshold: moving from one lossy path to another is churn, not
    /// recovery.
    fn loss_failover_switch_target(
        &self,
        candidates: &[CandidateState],
        active_index: usize,
        gate_transport: TransportKind,
        now: Instant,
    ) -> Option<usize> {
        let ratio_threshold = self.inner.load_balancing.loss_failover_ratio;
        if ratio_threshold <= 0.0 {
            return None;
        }
        let duration_threshold = self.inner.load_balancing.loss_failover_duration?;
        let active = candidates.iter().find(|c| c.index == active_index)?;
        let elevated_since = active.status.of(gate_transport).loss_elevated_since?;
        if now.saturating_duration_since(elevated_since) < duration_threshold {
            return None;
        }
        let active_weight = self.inner.uplinks[active_index].weight;
        let min_streak = self.inner.probe.min_failures as u32;
        candidates.iter().position(|c| {
            c.index != active_index
                && c.healthy
                && self.inner.uplinks[c.index].weight >= active_weight
                && c.status.of(gate_transport).consecutive_successes >= min_streak
                && {
                    let transport = c.status.of(gate_transport);
                    // `None` (never measured) counts as clean. `Some` only
                    // counts as clean when it is a *fresh* reading at or
                    // below the threshold — a stale ratio, however low the
                    // frozen number, is not evidence the candidate is
                    // currently clean; see this method's doc.
                    transport
                        .loss_ratio
                        .is_none_or(|ratio| transport.loss_ratio_fresh && ratio <= ratio_threshold)
                }
        })
    }

    fn latency_gap_exceeds(
        active_rtt: Duration,
        best_rtt: Duration,
        delta: Duration,
        ratio: f64,
    ) -> bool {
        active_rtt >= best_rtt.saturating_add(delta)
            && active_rtt.as_secs_f64() >= best_rtt.as_secs_f64() * ratio
    }

    fn fastest_eligible_latency_candidate(
        &self,
        candidates: &[CandidateState],
        active_index: usize,
        gate_transport: TransportKind,
    ) -> Option<(usize, Duration)> {
        let active_weight = self.inner.uplinks[active_index].weight;
        let min_streak = self.inner.probe.min_failures as u32;
        candidates
            .iter()
            .filter(|c| {
                c.index != active_index
                    && c.healthy
                    && self.inner.uplinks[c.index].weight >= active_weight
                    && c.status.of(gate_transport).consecutive_successes >= min_streak
            })
            .filter_map(|c| {
                let t = c.status.of(gate_transport);
                t.base_latency_fresh
                    .then_some(t.base_latency)
                    .flatten()
                    .map(|rtt| (c.index, rtt))
            })
            .min_by_key(|(_, rtt)| *rtt)
    }

    /// Evaluate and update `latency_elevated_since` for every uplink on each
    /// gate transport. Called at the end of every probe cycle (and directly in
    /// unit tests) so the episode clock advances and clears even when no new
    /// client connections arrive.
    pub(crate) async fn evaluate_latency_failover_episodes(&self, now: Instant) {
        let lb = &self.inner.load_balancing;
        if lb.mode != LoadBalancingMode::ActivePassive || !lb.latency_failover_armed() {
            for index in 0..self.inner.uplinks.len() {
                self.inner.with_status_mut(index, |status| {
                    status.tcp.latency_elevated_since = None;
                    status.udp.latency_elevated_since = None;
                });
            }
            return;
        }
        let Some(delta) = lb.latency_failover_delta else {
            return;
        };
        let ratio = lb.latency_failover_ratio;
        let gate_transports: &[TransportKind] = match lb.routing_scope {
            RoutingScope::Global => &[TransportKind::Tcp],
            RoutingScope::PerUplink => &[TransportKind::Tcp, TransportKind::Udp],
            RoutingScope::PerFlow | RoutingScope::PerClient => return,
        };

        for &gate_transport in gate_transports {
            let active_index = self.active_uplink_index_for_transport(gate_transport).await;
            let candidates = self.build_candidate_states(gate_transport, now);
            let elevated = active_index.and_then(|act_idx| {
                let active = candidates.iter().find(|c| c.index == act_idx && c.healthy)?;
                let act_status = active.status.of(gate_transport);
                if !act_status.base_latency_fresh {
                    return None;
                }
                let active_rtt = act_status.base_latency?;
                let (_, best_rtt) =
                    self.fastest_eligible_latency_candidate(&candidates, act_idx, gate_transport)?;
                Some(Self::latency_gap_exceeds(active_rtt, best_rtt, delta, ratio))
            }) == Some(true);

            for index in 0..self.inner.uplinks.len() {
                let is_active = active_index == Some(index);
                self.inner.with_status_mut(index, |status| {
                    status
                        .of_mut(gate_transport)
                        .update_latency_elevated_since(is_active && elevated, now);
                });
            }
        }
    }

    fn latency_failover_switch_target(
        &self,
        candidates: &[CandidateState],
        active_index: usize,
        gate_transport: TransportKind,
        now: Instant,
    ) -> Option<(usize, Duration, Duration)> {
        let lb = &self.inner.load_balancing;
        let delta = lb.latency_failover_delta?;
        let duration = lb.latency_failover_duration?;
        let active = candidates.iter().find(|c| c.index == active_index)?;
        let act_status = active.status.of(gate_transport);
        if !act_status.base_latency_fresh {
            return None;
        }
        let active_rtt = act_status.base_latency?;
        let elevated_since = active.status.of(gate_transport).latency_elevated_since?;
        if now.saturating_duration_since(elevated_since) < duration {
            return None;
        }
        let (best_index, best_rtt) =
            self.fastest_eligible_latency_candidate(candidates, active_index, gate_transport)?;
        if !Self::latency_gap_exceeds(active_rtt, best_rtt, delta, lb.latency_failover_ratio) {
            return None;
        }
        let pos = candidates.iter().position(|c| c.index == best_index)?;
        Some((pos, active_rtt, best_rtt))
    }

    fn h1_class_fields(
        &self,
        index: usize,
        uplink: &Uplink,
        transport: TransportKind,
        view: &super::status::TransportSelectionView,
        now: Instant,
    ) -> (bool, bool, bool) {
        if uplink.transport != UplinkTransport::Owf {
            return (false, false, false);
        }
        let h1_backing_off = view.h1_cap_until.is_some_and(|until| until > now);
        let wire = if self.inner.load_balancing.tun_wire_dial {
            self.active_wire(index, transport)
        } else {
            0
        };
        let mode = match transport {
            TransportKind::Tcp => self.effective_tcp_mode_for_wire_now(index, wire),
            TransportKind::Udp => self.effective_udp_mode_for_wire_now(index, wire),
        };
        let h1_mode = mode == TransportMode::XhttpH1;
        let h1_saturated = if h1_mode {
            let Some(spec) = crate::WireSpec::of(uplink, wire) else {
                return (true, true, h1_backing_off);
            };
            let Some(url) = spec.owf_url else {
                return (true, true, h1_backing_off);
            };
            outline_transport::owf::available_slots_for(url, spec.dial_network().socket_mark()) == 0
        } else {
            false
        };
        (h1_mode, h1_saturated, h1_backing_off)
    }

    fn build_candidate_states(
        &self,
        transport: TransportKind,
        now: Instant,
    ) -> Vec<CandidateState> {
        let scope = self.inner.load_balancing.routing_scope;
        self.inner
            .uplinks
            .iter()
            .enumerate()
            // Administratively-disabled uplinks (operator on/off) are excluded
            // from every candidate set: selection never picks them, and an
            // active uplink that is disabled drops out here so the next
            // dispatch fails over to an enabled standby.
            .filter(|(index, _)| self.inner.admin_enabled(*index))
            .filter(|(_, uplink)| supports_transport_for_scope(uplink, transport, scope))
            .map(|(index, uplink)| {
                // Health and score are resolved under the status lock (both are
                // pure reads), and only the `Copy` scoring projection escapes it
                // — no `UplinkStatus` clone per candidate.
                //
                // Score from the *view*, not the raw status: the view's
                // `base_latency` is the loss-inflated one
                // (`PerTransportStatus::base_latency_with`), while the raw
                // status's `TransportStatusView::base_latency` impl is
                // deliberately the uninflated value. Scoring from the raw
                // status here would silently discard the carrier-loss
                // penalty from every comparator that reads `CandidateState.score`
                // (`primary_order`, `initial_strict_order`) — exactly the gap
                // that let the 2026-08-02 incident's ordering survive.
                // `selection_health` still takes the raw status: it reads
                // fields (`last_any_wire_success`, `descent_window_*` gating
                // beyond latency) the view does not carry.
                let (healthy, score, status) = self.inner.with_status(index, |status| {
                    let view = status.selection_view(&self.inner.load_balancing, now);
                    (
                        selection_health(
                            status,
                            uplink,
                            transport,
                            now,
                            scope,
                            &self.inner.load_balancing,
                        ),
                        selection_score(
                            &view,
                            uplink.weight,
                            transport,
                            now,
                            &self.inner.load_balancing,
                            scope,
                        ),
                        view,
                    )
                });
                let (h1_mode, h1_saturated, h1_backing_off) =
                    self.h1_class_fields(index, uplink, transport, status.of(transport), now);
                CandidateState {
                    index,
                    uplink: uplink.clone(),
                    healthy,
                    score,
                    status,
                    h1_mode,
                    h1_saturated,
                    h1_backing_off,
                }
            })
            .collect()
    }

    fn strict_active_failure_details(
        &self,
        candidate: &CandidateState,
        gate_transport: TransportKind,
        now: Instant,
    ) -> Vec<String> {
        let include_probe_health = self.inner.probe.enabled();
        let mut transports = vec![gate_transport];
        if self.inner.load_balancing.routing_scope == RoutingScope::Global
            && candidate.uplink.supports_udp()
            && gate_transport != TransportKind::Udp
        {
            transports.push(TransportKind::Udp);
        }
        transports
            .into_iter()
            .filter_map(|transport| {
                transport_failover_detail(&candidate.status, transport, now, include_probe_health)
            })
            .collect()
    }

    /// Weighted-random permutation of healthy candidates by
    /// `weight * max(floor, penalty_weight * downgrade_weight * loss_weight * rtt_weight)`
    /// (ignoring small/moderate RTT differences so equal-weight uplinks share load,
    /// while heavily down-weighting downgraded, lossy, or severely RTT-inflated
    /// uplinks) while pushing unhealthy candidates to the tail ordered by `primary_order`.
    fn shuffle_healthy_candidates_weighted(
        &self,
        candidates: &mut [CandidateState],
        transport: TransportKind,
        now: Instant,
    ) {
        candidates.sort_by(|left, right| {
            healthy_first(left.healthy)
                .cmp(&healthy_first(right.healthy))
                .reverse()
        });
        let healthy_len = candidates.partition_point(|c| c.healthy);
        if healthy_len > 1 {
            let lb = &self.inner.load_balancing;
            let floor = lb.health_weight_floor;
            // Reference RTT from the fastest non-downgraded healthy candidate.
            let min_rtt_ms = candidates[..healthy_len]
                .iter()
                .filter_map(|c| {
                    let ts = c.status.of(transport);
                    if ts.descent_window_until.is_some_and(|u| now < u) {
                        return None;
                    }
                    ts.base_latency.map(|d| d.as_secs_f64() * 1000.0)
                })
                .filter(|ms| ms.is_finite() && *ms > 0.0)
                .reduce(f64::min);

            let weights: Vec<f64> = candidates[..healthy_len]
                .iter()
                .map(|c| {
                    let base_w = self.inner.uplinks[c.index].weight.max(0.0);
                    let ts = c.status.of(transport);
                    let penalty_w = crate::penalty::penalty_weight(&ts.penalty, now, lb, floor);
                    // Active H3 -> H2 carrier downgrade (sustained packet loss):
                    // drop weight to `floor` so clean H3 siblings carry the bulk of
                    // new flows while the downgrade backoff runs.
                    let downgrade_w = if ts.descent_window_until.is_some_and(|u| now < u) {
                        floor
                    } else {
                        1.0
                    };
                    // Non-linear carrier loss penalty: 0.1% noise barely moves the
                    // weight (~0.96), 0.5% halves it (0.50), 1% cuts to 0.20,
                    // >= 2.5% hits `floor`.
                    let loss_w = if ts.loss_ratio_fresh {
                        ts.loss_ratio
                            .map(|r| {
                                let scaled = r.clamp(0.0, 1.0) / 0.005;
                                (1.0 / (1.0 + scaled * scaled)).max(floor)
                            })
                            .unwrap_or(1.0)
                    } else {
                        1.0
                    };
                    // Severe RTT-inflation penalty (e.g. QUIC shaping pushing RTT
                    // to 400-900 ms against 30 ms healthy siblings). Moderate RTT
                    // differences (<= 250 ms or within 3x of the fastest sibling)
                    // remain unpenalized so healthy uplinks keep sharing load.
                    let rtt_w = match (min_rtt_ms, ts.base_latency) {
                        (Some(min_ms), Some(lat)) => {
                            let rtt_ms = lat.as_secs_f64() * 1000.0;
                            if rtt_ms > 250.0 && rtt_ms > min_ms * 3.0 {
                                let ratio = 250.0 / rtt_ms;
                                (ratio * ratio).max(floor)
                            } else {
                                1.0
                            }
                        },
                        _ => 1.0,
                    };
                    base_w * (penalty_w * downgrade_w * loss_w * rtt_w).max(floor)
                })
                .collect();
            let mut rng = rand::rng();
            let order = crate::penalty::weighted_permutation_with_rng(&weights, &mut rng);
            let snapshot: Vec<CandidateState> = candidates[..healthy_len].to_vec();
            for (dst, src_idx) in candidates[..healthy_len].iter_mut().zip(order) {
                *dst = snapshot[src_idx].clone();
            }
        }
        if healthy_len < candidates.len() {
            candidates[healthy_len..].sort_by(|left, right| self.primary_order(left, right));
        }
    }

    /// Exit-slot failover and non-exit failback for `single_exit` groups:
    /// - Keeps the current exit uplink as long as it is healthy and has
    ///   `allow_exit == true` (no automatic failback between preferred exits).
    /// - If the current exit is a non-exit emergency fallback (`allow_exit == false`)
    ///   and any `allow_exit == true` uplink is healthy, automatically fails back
    ///   to the best healthy preferred exit (clearing `pinned_home_id` and standby
    ///   pools via `SwitchIntent::OperatorSoft` so traffic leaves the fallback node).
    /// - If the current exit is unhealthy (or unset), picks the best healthy
    ///   `allow_exit == true` uplink by `failover_order`; only when every
    ///   `allow_exit == true` uplink is unhealthy does it fall back to a healthy
    ///   `allow_exit == false` uplink.
    pub(crate) async fn reselect_single_exit_after_probe(&self) {
        if !self.single_exit_uplink() {
            return;
        }
        let now = Instant::now();
        let current = self.global_active_uplink_index().await;
        let candidates = self.build_candidate_states(TransportKind::Tcp, now);
        if candidates.is_empty() {
            return;
        }
        let current_healthy = current.is_some_and(|active_idx| {
            candidates.iter().any(|c| c.index == active_idx && c.healthy)
        });
        let current_allows_exit =
            current.is_some_and(|active_idx| self.inner.uplinks[active_idx].allow_exit);
        let has_healthy_preferred_exit = candidates
            .iter()
            .any(|c| c.healthy && self.inner.uplinks[c.index].allow_exit);

        if current_healthy && (current_allows_exit || !has_healthy_preferred_exit) {
            return;
        }
        if !candidates.iter().any(|c| c.healthy) {
            return;
        }

        let failback_from_non_exit =
            current_healthy && !current_allows_exit && has_healthy_preferred_exit;
        let using_non_exit_fallback = !has_healthy_preferred_exit;
        let mut pool: Vec<CandidateState> = if has_healthy_preferred_exit {
            candidates
                .into_iter()
                .filter(|c| self.inner.uplinks[c.index].allow_exit)
                .collect()
        } else {
            candidates
        };

        let failed_host = if failback_from_non_exit {
            None
        } else {
            current
                .and_then(|idx| self.inner.uplinks.get(idx))
                .and_then(|u| Self::uplink_primary_host(u, TransportKind::Tcp))
        };
        pool.sort_by(|left, right| {
            self.failover_order(left, right, TransportKind::Tcp, failed_host, now)
        });
        let selected = pool[0].index;
        if current == Some(selected) {
            return;
        }
        let (reason, intent) = if failback_from_non_exit {
            (
                "failback: preferred exit uplink recovered",
                crate::types::SwitchIntent::OperatorSoft,
            )
        } else if using_non_exit_fallback {
            (
                "failover: fallback to non-exit uplink (all exit uplinks unhealthy)",
                crate::types::SwitchIntent::Failover,
            )
        } else if current.is_some() {
            ("failover: active exit uplink unhealthy", crate::types::SwitchIntent::Failover)
        } else {
            ("initial single_exit selection", crate::types::SwitchIntent::Failover)
        };
        self.set_active_uplink_index_for_transport(TransportKind::Tcp, selected, reason, intent)
            .await;
    }

    fn ordered_candidate_states(
        &self,
        transport: TransportKind,
        now: Instant,
    ) -> Vec<CandidateState> {
        let mut candidates = self.build_candidate_states(transport, now);
        if candidates.is_empty() {
            return candidates;
        }
        if self.single_exit_uplink() {
            self.shuffle_healthy_candidates_weighted(&mut candidates, transport, now);
        } else {
            candidates.sort_by(|left, right| self.primary_order(left, right));
        }

        // H1 class partition: non-H1 first, then unsaturated/clean H1, then
        // saturated/backoff H1. Stable sort keeps weight/score/shuffle order
        // within each class.
        candidates.sort_by(|left, right| {
            (!left.healthy, left.h1_class()).cmp(&(!right.healthy, right.h1_class()))
        });
        candidates
    }

    async fn ordered_candidates(
        &self,
        transport: TransportKind,
        target: Option<&TargetAddr>,
        client: Option<&str>,
    ) -> Vec<UplinkCandidate> {
        let routing_key =
            routing_key(transport, target, client, self.inner.load_balancing.routing_scope);
        let now = Instant::now();

        let mut candidates = self.ordered_candidate_states(transport, now);
        if candidates.is_empty() {
            return Vec::new();
        }

        let preferred_index = self
            .preferred_sticky_index(&routing_key, transport, &candidates)
            .await;
        if let Some(index) = preferred_index {
            if let Some(pos) = candidates.iter().position(|candidate| candidate.index == index) {
                let best_class = candidates
                    .first()
                    .map(|candidate| (candidate.healthy, candidate.h1_class()));
                let sticky_class = (candidates[pos].healthy, candidates[pos].h1_class());
                if Some(sticky_class) == best_class {
                    let sticky = candidates.remove(pos);
                    candidates.insert(0, sticky);
                }
            }
        } else if let Some(first) = candidates.first() {
            self.store_sticky_route(&routing_key, first.index).await;
        }

        candidates
            .into_iter()
            .map(|candidate| UplinkCandidate {
                index: candidate.index,
                uplink: candidate.uplink,
            })
            .collect()
    }

    pub(crate) async fn strict_transport_candidates(
        &self,
        transport: TransportKind,
        _target: Option<&TargetAddr>,
        failed_active_index: Option<usize>,
        commit_selection: bool,
    ) -> Vec<UplinkCandidate> {
        let now = Instant::now();
        let current_active = self.active_uplink_index_for_transport(transport).await;
        let mut candidates = self.build_candidate_states(transport, now);

        if candidates.is_empty() {
            return Vec::new();
        }

        if current_active.is_none() {
            candidates.sort_by(|left, right| self.initial_strict_order(left, right));
        } else {
            candidates.sort_by(|left, right| self.primary_order(left, right));
        }

        let gate_transport =
            strict_gate_transport(self.inner.load_balancing.routing_scope, transport);
        let mut switching_from_cooldown = false;
        let mut failover_reason: Option<String> = None;
        if let Some(active_index) = current_active {
            let active_failed = failed_active_index.is_some_and(|index| index == active_index);
            if let Some(candidate) =
                candidates.iter().find(|candidate| candidate.index == active_index)
            {
                // When probe is enabled it is the authoritative source of health.  Runtime
                // failures only set a cooldown; they do NOT update tcp_healthy/udp_healthy
                // when probe is enabled (see report_runtime_failure), so a single transient
                // connection error cannot trigger a permanent failover here.
                // Once the probe has confirmed the uplink is down (tcp/udp_healthy ==
                // Some(false)), we must switch even after the cooldown expires — otherwise
                // the dead uplink would be retried every failure_cooldown seconds.
                // When probe is disabled, runtime failures do set tcp_healthy = Some(false),
                // but that field is not used for the switch decision — instead we fall back
                // to cooldown-based gating so that failures can still cause a switch.
                let active_failure_details =
                    self.strict_active_failure_details(candidate, gate_transport, now);
                let probe_healthy = if self.inner.probe.enabled() {
                    !active_failure_details
                        .iter()
                        .any(|detail| detail.contains("probe marked active unhealthy"))
                } else {
                    true
                };
                // Global + probe enabled: probe is the sole gate — do not also require
                // !cooldown, because cooldown is not set by probe failures and we want
                // probe-confirmed health to immediately re-allow the primary.
                // All other cases (PerUplink / probe disabled): combine probe health with
                // cooldown so that transient runtime failures still trigger a temporary
                // switch while persistent probe failures cause a permanent switch.
                let should_keep = if self.inner.load_balancing.routing_scope == RoutingScope::Global
                    && self.inner.probe.enabled()
                {
                    probe_healthy
                } else {
                    probe_healthy && active_failure_details.is_empty()
                };
                if should_keep && !active_failed {
                    // Carrier-quality failover: a probe-healthy active that has
                    // been continuously running below its configured carrier
                    // (e.g. every dial silently capped `ws_h3 → ws_h2` =
                    // TCP-over-TCP) yields the leg to a clean, stable,
                    // equal-or-higher-weight sibling. Checked before both
                    // keep-paths — it is orthogonal to the weight-driven
                    // `auto_failback` rules below. Published as `Failover`: the
                    // active is alive, so sessions migrate instead of being cut
                    // — but only on a cluster, which is the gate the previous
                    // unconditional `soft = true` here was missing (off a
                    // cluster it advertised a migration that could only miss).
                    if let Some(pos) = self.carrier_degraded_switch_target(
                        &candidates,
                        active_index,
                        gate_transport,
                        now,
                    ) {
                        let target = candidates[pos].clone();
                        let reason = format!(
                            "carrier-degraded failover: active \"{}\" ran below its \
                             configured carrier beyond the threshold; switching to \
                             \"{}\" with a clean carrier",
                            self.inner.uplinks[active_index].name, target.uplink.name,
                        );
                        tracing::info!(
                            group = %self.inner.group_name,
                            from = %self.inner.uplinks[active_index].name,
                            to = %target.uplink.name,
                            transport = ?gate_transport,
                            "carrier-degraded failover: switching strict active uplink"
                        );
                        if commit_selection {
                            self.set_active_uplink_index_for_transport(
                                transport,
                                target.index,
                                reason,
                                crate::types::SwitchIntent::Failover,
                            )
                            .await;
                            let key = strict_route_key(
                                transport,
                                self.inner.load_balancing.routing_scope,
                            );
                            self.store_sticky_route(&key, target.index).await;
                        }
                        return vec![UplinkCandidate {
                            index: target.index,
                            uplink: target.uplink,
                        }];
                    }
                    // Loss-driven failover: a probe-healthy active whose
                    // actual data path has been continuously dropping packets
                    // — the RTT-blind 2026-08-02 incident signature, where
                    // probe health and EWMA both stayed clean — yields the
                    // leg to a clean, equal-or-higher-weight sibling. Same
                    // shape as the carrier-degraded check above (checked
                    // right beside it, same `Failover` publication so
                    // sessions migrate on a cluster instead of being cut);
                    // both knobs (`loss_failover_ratio`,
                    // `loss_failover_duration`) default off, so this is
                    // inert until an operator sets a threshold from their
                    // own fleet's measured loss.
                    if let Some(pos) = self.loss_failover_switch_target(
                        &candidates,
                        active_index,
                        gate_transport,
                        now,
                    ) {
                        let target = candidates[pos].clone();
                        let observed_ratio =
                            candidate.status.of(gate_transport).loss_ratio.unwrap_or(0.0);
                        let reason = format!(
                            "loss-driven failover: active \"{}\" ran {:.1}% packet loss \
                             (threshold {:.1}%) continuously beyond the configured duration; \
                             switching to \"{}\" with clean loss",
                            self.inner.uplinks[active_index].name,
                            observed_ratio * 100.0,
                            self.inner.load_balancing.loss_failover_ratio * 100.0,
                            target.uplink.name,
                        );
                        tracing::info!(
                            group = %self.inner.group_name,
                            from = %self.inner.uplinks[active_index].name,
                            to = %target.uplink.name,
                            transport = ?gate_transport,
                            loss_ratio = observed_ratio,
                            "loss-driven failover: switching strict active uplink"
                        );
                        if commit_selection {
                            // Labelled by `gate_transport`, not the dispatch
                            // `transport` this call was made for: the switch
                            // decision above was made entirely on
                            // `gate_transport`'s loss episode. Under
                            // `routing_scope = "global"`, `gate_transport` is
                            // always TCP (`strict_gate_transport`) regardless
                            // of whether a TCP or a UDP dispatch triggered
                            // this pass — labelling by `transport` there
                            // would double-count one logical TCP-loss-driven
                            // switch as one "tcp" and one "udp" series
                            // increment.
                            outline_metrics::record_loss_failover(
                                match gate_transport {
                                    TransportKind::Tcp => "tcp",
                                    TransportKind::Udp => "udp",
                                },
                                &self.inner.group_name,
                                &self.inner.uplinks[active_index].name,
                                &target.uplink.name,
                            );
                            self.set_active_uplink_index_for_transport(
                                transport,
                                target.index,
                                reason,
                                crate::types::SwitchIntent::Failover,
                            )
                            .await;
                            let key = strict_route_key(
                                transport,
                                self.inner.load_balancing.routing_scope,
                            );
                            self.store_sticky_route(&key, target.index).await;
                        }
                        return vec![UplinkCandidate {
                            index: target.index,
                            uplink: target.uplink,
                        }];
                    }
                    if let Some((pos, active_rtt, best_rtt)) = self.latency_failover_switch_target(
                        &candidates,
                        active_index,
                        gate_transport,
                        now,
                    ) {
                        let target = candidates[pos].clone();
                        let reason = format!(
                            "latency-driven failover: active \"{}\" ran {}ms RTT vs \"{}\" {}ms \
                             continuously beyond the configured duration; switching to faster \
                             sibling",
                            self.inner.uplinks[active_index].name,
                            active_rtt.as_millis(),
                            target.uplink.name,
                            best_rtt.as_millis(),
                        );
                        tracing::info!(
                            group = %self.inner.group_name,
                            from = %self.inner.uplinks[active_index].name,
                            to = %target.uplink.name,
                            transport = ?gate_transport,
                            active_rtt_ms = active_rtt.as_millis() as u64,
                            best_rtt_ms = best_rtt.as_millis() as u64,
                            "latency-driven failover: switching strict active uplink"
                        );
                        if commit_selection {
                            outline_metrics::record_latency_failover(
                                match gate_transport {
                                    TransportKind::Tcp => "tcp",
                                    TransportKind::Udp => "udp",
                                },
                                &self.inner.group_name,
                                &self.inner.uplinks[active_index].name,
                                &target.uplink.name,
                            );
                            self.inner.with_status_mut(active_index, |status| {
                                status.of_mut(gate_transport).latency_elevated_since = None;
                            });
                            self.inner.with_status_mut(target.index, |status| {
                                status.of_mut(gate_transport).latency_elevated_since = None;
                            });
                            self.set_active_uplink_index_for_transport(
                                transport,
                                target.index,
                                reason,
                                crate::types::SwitchIntent::Failover,
                            )
                            .await;
                            let key = strict_route_key(
                                transport,
                                self.inner.load_balancing.routing_scope,
                            );
                            self.store_sticky_route(&key, target.index).await;
                        }
                        return vec![UplinkCandidate {
                            index: target.index,
                            uplink: target.uplink,
                        }];
                    }
                    // When auto_failback is disabled (default), never switch away
                    // from a healthy active uplink — only failure triggers a switch.
                    if !self.inner.load_balancing.auto_failback {
                        if commit_selection {
                            let key = strict_route_key(
                                transport,
                                self.inner.load_balancing.routing_scope,
                            );
                            self.store_sticky_route(&key, active_index).await;
                        }
                        return vec![UplinkCandidate {
                            index: candidate.index,
                            uplink: candidate.uplink.clone(),
                        }];
                    }
                    // auto_failback = true: if a higher-priority healthy candidate
                    // exists, switch to it — but only once it has been consistently
                    // healthy for at least min_failures consecutive probe cycles.
                    // A single successful probe is not enough: the primary may be
                    // transiently up (e.g. service restarting) and returning traffic
                    // to it prematurely would break connections.
                    //
                    // IMPORTANT: auto_failback only ever switches to a
                    // *higher-priority* uplink.  Switching to a lower-priority
                    // uplink is a failover, not a failback; failovers must be
                    // driven by probe-confirmed failure, not by EWMA comparison.
                    //
                    // Priority is defined by `weight` (higher weight = more
                    // preferred, because score = EWMA / weight).  Index is used
                    // as a stable tiebreaker when weights are equal.
                    //
                    // The distinction matters under load: the active uplink's EWMA
                    // inflates (slower H3 connections feed higher latency samples)
                    // while the idle backup retains a low probe-derived EWMA.  If
                    // auto_failback used raw EWMA to pick "best", the backup would
                    // appear superior and trigger a spurious switch even though the
                    // active is probe-healthy and carrying real traffic.
                    //
                    // Weight is a stable, load-independent priority signal: we only
                    // failback to a candidate that has strictly higher weight than
                    // the active (or equal weight but lower config index).  If the
                    // active is already the highest-priority probe-healthy uplink,
                    // best is None and we keep the active without any switch.
                    let active_weight = self.inner.uplinks[active_index].weight;
                    let best = candidates
                        .iter()
                        .filter(|b| {
                            let b_weight = self.inner.uplinks[b.index].weight;
                            let higher_priority = b_weight > active_weight
                                || (b_weight == active_weight && b.index < active_index);
                            higher_priority
                                && match gate_transport {
                                    TransportKind::Tcp => b.status.tcp.healthy == Some(true),
                                    TransportKind::Udp => b.status.udp.healthy == Some(true),
                                }
                        })
                        .max_by(|a, b| {
                            let wa = self.inner.uplinks[a.index].weight;
                            let wb = self.inner.uplinks[b.index].weight;
                            wa.partial_cmp(&wb)
                                .unwrap_or(std::cmp::Ordering::Equal)
                                .then_with(|| b.index.cmp(&a.index)) // lower index wins
                        });
                    let is_best = best.is_none();
                    let best_is_stable = best.is_none_or(|b| {
                        let min = self.inner.probe.min_failures as u32;
                        let consecutive = match gate_transport {
                            TransportKind::Tcp => b.status.tcp.consecutive_successes,
                            TransportKind::Udp => b.status.udp.consecutive_successes,
                        };
                        consecutive >= min
                    });
                    if is_best || !best_is_stable {
                        if commit_selection {
                            let key = strict_route_key(
                                transport,
                                self.inner.load_balancing.routing_scope,
                            );
                            self.store_sticky_route(&key, active_index).await;
                        }
                        return vec![UplinkCandidate {
                            index: candidate.index,
                            uplink: candidate.uplink.clone(),
                        }];
                    }
                    // Current active is healthy but the best candidate is stable
                    // enough to switch to.  Fall through; switching_from_cooldown
                    // stays false so we use base (penalty-free) scoring.
                } else {
                    // Active uplink is unhealthy or on cooldown — switch with
                    // penalty-aware re-sort to avoid oscillating back immediately.
                    switching_from_cooldown = true;
                    let gate_label = transport_reason_label(gate_transport);
                    let mut details = vec![if active_failed {
                        format!("failover: {gate_label} runtime failure on active uplink")
                    } else {
                        active_failure_details
                            .first()
                            .cloned()
                            .map(|detail| format!("failover: {detail}"))
                            .unwrap_or_else(|| {
                                format!(
                                    "failover: {gate_label} active gate rejected current uplink"
                                )
                            })
                    }];
                    for detail in active_failure_details.iter().skip(1) {
                        details.push(detail.clone());
                    }
                    failover_reason = Some(details.join("; "));
                }
            } else {
                // Active uplink no longer in the candidate set — re-select.
                switching_from_cooldown = true;
                failover_reason = Some(format!(
                    "failover: active uplink no longer supports {}",
                    transport_reason_label(gate_transport)
                ));
            }
        }

        // When we are switching away from a failed active uplink (cooldown is
        // active), re-sort candidates so that unhealthy uplinks whose cooldown
        // expires sooner are tried first, with penalty-aware score as a
        // secondary key. For the initial selection (no previous active)
        // penalties are ignored to preserve the intent that strict-mode
        // selection is EWMA-driven.
        if switching_from_cooldown {
            let failed_host = current_active
                .and_then(|idx| self.inner.uplinks.get(idx))
                .and_then(|u| Self::uplink_primary_host(u, gate_transport));
            candidates.sort_by(|left, right| {
                self.failover_order(left, right, gate_transport, failed_host, now)
            });
        }

        if commit_selection {
            let selected = candidates[0].index;
            let reason = match (current_active, switching_from_cooldown) {
                (None, _) => "initial selection",
                (Some(_), false) => "auto-failback to higher priority uplink",
                (Some(_), true) => failover_reason
                    .as_deref()
                    .unwrap_or("failover: active unhealthy or in cooldown"),
            };
            self.set_active_uplink_index_for_transport(
                transport,
                selected,
                reason,
                crate::types::SwitchIntent::Failover,
            )
            .await;
            let key = strict_route_key(transport, self.inner.load_balancing.routing_scope);
            self.store_sticky_route(&key, selected).await;
            return vec![UplinkCandidate {
                index: selected,
                uplink: candidates[0].uplink.clone(),
            }];
        }

        candidates
            .into_iter()
            .map(|candidate| UplinkCandidate {
                index: candidate.index,
                uplink: candidate.uplink,
            })
            .collect()
    }

    /// Administratively enable or disable the uplink identified by `name`
    /// (operator on/off, surfaced as the dashboard toggle). Disabling takes the
    /// uplink out of *all* automatic machinery at once: the probe loop skips it,
    /// candidate selection / failover exclude it, and warm-standby refill stops.
    /// Enabling restores eligibility and wakes the probe loop to re-validate
    /// health before the uplink can carry traffic again.
    ///
    /// The toggle is persisted to the state store (by uplink name), so a
    /// disabled uplink stays parked across a process restart.
    ///
    /// On disable, sticky routes are dropped and — in strict (`active_passive`)
    /// scopes — strict selection is re-run immediately so traffic on the now
    /// disabled active uplink moves to an enabled standby without waiting for
    /// the next failure. Returns the resolved uplink index, or an error when no
    /// uplink in this group matches `name`.
    pub async fn set_uplink_enabled_by_name(&self, name: &str, enabled: bool) -> Result<usize> {
        let index = self
            .inner
            .uplinks
            .iter()
            .position(|u| u.name == name)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "uplink \"{}\" not found in group \"{}\"",
                    name,
                    self.inner.group_name
                )
            })?;
        let previous = self.inner.set_admin_enabled(index, enabled);
        if previous == enabled {
            // No change — avoid churning sticky routes / waking the probe loop.
            return Ok(index);
        }
        // Persist the toggle so a disabled uplink stays parked across restarts
        // (mirrors the active-uplink selection persistence).
        if let Some(store) = &self.inner.state_store {
            store
                .update_uplink_enabled(&self.inner.group_name, name, enabled)
                .await;
        }
        if enabled {
            // Newly eligible: re-probe promptly so health is fresh before the
            // selection path can route to it. `notify_one` (not
            // `notify_waiters`) because the probe loop is almost always inside
            // `probe_all()` rather than parked on `notified()` — only a stored
            // permit survives to wake the *next* park.
            self.inner.probe_wakeup.notify_one();
        } else {
            // Drop any sticky routes pinned to the now disabled uplink so the
            // next dispatch re-selects from the enabled set.
            self.inner.sticky_routes.write().await.clear();
            if let Some(pool) = self.inner.standby_pools.get(index) {
                pool.clear().await;
            }
            super::probe::warm_tcp::clear(self.inner.warm_tcp_probe_slot(index));
            super::probe::warm_udp::clear(self.inner.warm_udp_probe_slot(index));
            // In strict scopes, proactively move the active slot off the
            // disabled uplink instead of waiting for the next connection.
            if self.strict_active_uplink_for(TransportKind::Tcp) {
                let _ = self
                    .strict_transport_candidates(TransportKind::Tcp, None, None, true)
                    .await;
                let _ = self
                    .strict_transport_candidates(TransportKind::Udp, None, None, true)
                    .await;
            } else if self.single_exit_uplink() {
                self.reselect_single_exit_after_probe().await;
            }
            // Stored permit for the same reason as the enable edge above.
            self.inner.probe_wakeup.notify_one();
        }
        Ok(index)
    }

    /// Manually switch the active uplink for this group to the one identified
    /// by `name`. When `transport` is `Some(_)` and the group runs in
    /// `per_uplink` routing scope, only that transport is switched; otherwise
    /// both transports are updated. The selection is persisted via the state
    /// store (if configured) so it survives restarts.
    ///
    /// Returns the chosen uplink index. Errors when the group is not in
    /// `active_passive` mode or when the name does not match any configured
    /// uplink in this group.
    /// `soft = true` requests an operator *soft* switch: live sessions migrate
    /// to the new active uplink via cluster resume instead of being aborted with
    /// RST (the strict-abort watcher reads the `soft` bit off the published
    /// snapshot). Soft is only honoured on a cluster group (`shared_resume`);
    /// requested elsewhere it is clamped to a hard switch, and the returned
    /// `bool` reports the effective value so the caller can tell the operator
    /// whether the migration will actually happen. Everything else — the
    /// clean-slate status reset, sticky re-seed and probe wakeup — is identical
    /// to a hard switch, so the override sticks the same way.
    pub async fn set_active_uplink_by_name(
        &self,
        name: &str,
        transport: Option<TransportKind>,
        soft: bool,
    ) -> Result<(usize, bool)> {
        if self.inner.load_balancing.mode != LoadBalancingMode::ActivePassive
            && !self.single_exit_uplink()
        {
            bail!(
                "manual switch is only supported in active_passive or single_exit mode (group \"{}\" is {:?})",
                self.inner.group_name,
                self.inner.load_balancing.mode
            );
        }
        // A soft switch only migrates on a mesh cluster (uplinks share one
        // resume id); off a cluster there is nothing to resume onto, so clamp to
        // a hard switch and report the effective value to the caller.
        let applied_soft = soft && self.inner.load_balancing.shared_resume;
        let index = self
            .inner
            .uplinks
            .iter()
            .position(|u| u.name == name)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "uplink \"{}\" not found in group \"{}\"",
                    name,
                    self.inner.group_name
                )
            })?;

        if self.single_exit_uplink() {
            // In single_exit mode switching the active uplink moves the exit
            // host without resetting ingress uplink metrics or ingress sticky
            // routes; clear exit affinity and drop pooled standby carriers so
            // subsequent sessions immediately seed from the new exit host.
            self.clear_home_affinity();
            self.clear_all_standby_pools().await;
            self.set_active_uplink_index_for_transport(
                TransportKind::Tcp,
                index,
                "manual switch",
                crate::types::SwitchIntent::from_operator_soft(applied_soft),
            )
            .await;
            self.inner.probe_wakeup.notify_one();
            return Ok((index, applied_soft));
        }

        // Manual switch is a clean-slate signal from the operator: clear all
        // accumulated probe/runtime metrics so the auto-selection loop cannot
        // immediately revert to a different uplink based on stale health,
        // cooldowns, EWMA or penalties. Without this reset, a chosen uplink
        // whose `healthy == Some(false)` or whose cooldown is still active
        // would be overridden by `strict_transport_candidates` on the next
        // dispatch.
        self.reset_all_uplink_statuses();
        self.clear_home_affinity();
        // Drop sticky routes too — they may pin traffic to the previous active
        // uplink for sessions that already cached a routing decision. We
        // re-seed the relevant keys below.
        self.inner.sticky_routes.write().await.clear();

        if self.strict_global_active_uplink() {
            self.set_active_uplink_index_for_transport(
                TransportKind::Tcp,
                index,
                "manual switch",
                crate::types::SwitchIntent::from_operator_soft(applied_soft),
            )
            .await;
        } else if self.strict_per_uplink_active_uplink() {
            match transport {
                Some(t) => {
                    self.set_active_uplink_index_for_transport(
                        t,
                        index,
                        "manual switch",
                        crate::types::SwitchIntent::from_operator_soft(applied_soft),
                    )
                    .await;
                },
                None => {
                    self.set_active_uplink_index_for_transport(
                        TransportKind::Tcp,
                        index,
                        "manual switch",
                        crate::types::SwitchIntent::from_operator_soft(applied_soft),
                    )
                    .await;
                    self.set_active_uplink_index_for_transport(
                        TransportKind::Udp,
                        index,
                        "manual switch",
                        crate::types::SwitchIntent::from_operator_soft(applied_soft),
                    )
                    .await;
                },
            }
        }

        // Refresh sticky route(s) so the next dispatch immediately observes
        // the override instead of being routed by the old sticky entry.
        let scope = self.inner.load_balancing.routing_scope;
        if scope == RoutingScope::Global {
            let key = strict_route_key(TransportKind::Tcp, scope);
            self.store_sticky_route(&key, index).await;
        } else if scope == RoutingScope::PerUplink {
            for t in [TransportKind::Tcp, TransportKind::Udp] {
                if transport.is_none() || transport == Some(t) {
                    let key = strict_route_key(t, scope);
                    self.store_sticky_route(&key, index).await;
                }
            }
        }

        // Wake up the probe loop so a fresh health/latency reading is
        // collected immediately for the cleared statuses instead of waiting
        // for the next scheduled probe interval. `notify_one` stores a permit
        // when nobody is parked yet — the probe loop is usually mid-`probe_all()`
        // at this point, and a dropped wakeup would leave every status the
        // manual switch just reset at `None` for a whole probe interval.
        self.inner.probe_wakeup.notify_one();

        Ok((index, applied_soft))
    }

    /// Clear every per-uplink status field used by the auto-selection logic:
    /// healthy flags, cooldowns, EWMA/latency, penalties, consecutive
    /// success/failure counters, h3 downgrade gate, and last error. Called on
    /// manual switch so accumulated state from a degraded period does not
    /// influence the new selection.
    fn reset_all_uplink_statuses(&self) {
        for slot in self.inner.statuses.iter() {
            *slot.lock() = Default::default();
        }
        self.clear_home_affinity();
    }

    pub(crate) async fn set_active_uplink_index_for_transport(
        &self,
        transport: TransportKind,
        uplink_index: usize,
        reason: impl Into<String>,
        intent: crate::types::SwitchIntent,
    ) {
        let reason = reason.into();
        let uplink_name = self.inner.uplinks[uplink_index].name.as_str();
        let group_name = self.inner.group_name.as_str();

        let changed = {
            let mut active = self.inner.active_uplinks.write().await;
            let mut slot_changed = false;
            if self.has_global_active_slot() {
                let changed = active.global != Some(uplink_index);
                slot_changed = changed;
                active.global = Some(uplink_index);
                if changed || active.global_reason.is_none() || reason == "manual switch" {
                    active.global_reason = Some(reason.clone());
                }
                // Mirror to the sync snapshot consulted by `UpstreamTransportGuard`'s
                // `Drop` to classify a closing connection as belonging to the
                // active uplink or to a stranded one. Done while we hold the
                // async write so the two views never disagree across a pending
                // close racing with the switch.
                outline_metrics::set_global_active_uplink(group_name, Some(uplink_name));
            } else if self.strict_per_uplink_active_uplink() {
                match transport {
                    TransportKind::Tcp => {
                        let changed = active.tcp != Some(uplink_index);
                        slot_changed = changed;
                        active.tcp = Some(uplink_index);
                        if changed || active.tcp_reason.is_none() || reason == "manual switch" {
                            active.tcp_reason = Some(reason.clone());
                        }
                        outline_metrics::set_per_uplink_active_uplink(
                            group_name,
                            "tcp",
                            Some(uplink_name),
                        );
                    },
                    TransportKind::Udp => {
                        let changed = active.udp != Some(uplink_index);
                        slot_changed = changed;
                        active.udp = Some(uplink_index);
                        if changed || active.udp_reason.is_none() || reason == "manual switch" {
                            active.udp_reason = Some(reason.clone());
                        }
                        outline_metrics::set_per_uplink_active_uplink(
                            group_name,
                            "udp",
                            Some(uplink_name),
                        );
                    },
                }
            }

            // Publish a fresh snapshot under the same write-lock as the mutation,
            // eliminating TOCTOU race windows between updating active indices
            // and capturing the intent with the corresponding snapshot.
            let snapshot = crate::types::ActiveUplinksSnapshot {
                global: active.global,
                tcp: active.tcp,
                udp: active.udp,
                intent,
            };
            let _ = self.inner.active_uplinks_tx.send_if_modified(|current| {
                if *current == snapshot {
                    false
                } else {
                    *current = snapshot;
                    true
                }
            });
            slot_changed
        };

        if changed {
            if self.single_exit_uplink() {
                match intent {
                    crate::types::SwitchIntent::Failover => {
                        self.inner
                            .home_affinity_active
                            .store(true, std::sync::atomic::Ordering::Release);
                    },
                    crate::types::SwitchIntent::OperatorHard
                    | crate::types::SwitchIntent::OperatorSoft => {
                        self.clear_home_affinity();
                        self.clear_all_standby_pools().await;
                    },
                }
            } else {
                match intent {
                    crate::types::SwitchIntent::Failover => {
                        if self.inner.load_balancing.shared_resume
                            && self.inner.pinned_home_id.lock().id.is_some()
                        {
                            self.inner
                                .home_affinity_active
                                .store(true, std::sync::atomic::Ordering::Release);
                            // Clear warm-standby on the newly promoted uplink so
                            // pre-dialed carriers without `x-outline-home-affinity`
                            // are not handed to brand-new sessions.
                            self.clear_standby(uplink_index, TransportKind::Tcp).await;
                            self.clear_standby(uplink_index, TransportKind::Udp).await;
                        }
                    },
                    crate::types::SwitchIntent::OperatorHard
                    | crate::types::SwitchIntent::OperatorSoft => {
                        self.clear_home_affinity();
                    },
                }
            }
        }

        if let Some(store) = &self.inner.state_store {
            let uplink_name_owned = uplink_name.to_string();
            if self.has_global_active_slot() {
                store
                    .update_active(group_name, Some(Some(uplink_name_owned)), None, None)
                    .await;
            } else {
                match transport {
                    TransportKind::Tcp => {
                        store
                            .update_active(group_name, None, Some(Some(uplink_name_owned)), None)
                            .await;
                    },
                    TransportKind::Udp => {
                        store
                            .update_active(group_name, None, None, Some(Some(uplink_name_owned)))
                            .await;
                    },
                }
            }
        }
    }
}
