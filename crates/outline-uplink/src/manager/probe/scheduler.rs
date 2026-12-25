use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow};
use tokio::sync::Semaphore;
use tokio::time::{Instant, sleep};
use tracing::{debug, warn};

use crate::config::{ProbeConfig, TransportMode};

use super::super::super::probe::endpoint::unreachable_uplink_endpoints;
use super::super::super::probe::probe_uplink;
use super::super::super::selection::cooldown_active;
use super::super::super::types::{TransportKind, Uplink, UplinkManager};
use super::super::status::UplinkStatus;
use super::outcome::ProbeOutcome;
use super::warm_tcp::WarmTcpProbeSlot;
use super::warm_udp::WarmUdpProbeSlot;

/// What one uplink's probe task produced this cycle.
///
/// The endpoint-reachability check is advisory: it decides how *fast* a
/// failure escalates, never whether the uplink is failing. So a cycle always
/// carries a real probe outcome, plus the endpoint verdict on the cycles where
/// the check ran at all (see [`endpoint_check_worthwhile`]).
pub(super) struct ProbeCycle {
    /// `Some(labels)` when every endpoint refused a bare TCP connect.
    ///
    /// On its own this means very little: an uplink can be delivering traffic
    /// over an already-established H3/QUIC carrier while new TCP connections
    /// to the same `host:port` are being refused or blackholed. Field
    /// evidence — relay-d counted 463 such failures against `exit-c` while the
    /// TLS probe through it logged 4879 successes and zero errors — so
    /// condemning on this signal alone flapped a perfectly live uplink every
    /// cycle.
    unreachable_endpoints: Option<String>,
    outcome: Result<ProbeOutcome>,
}

/// Whether either plane's active wire has gone long enough without an RTT
/// measurement that ranking has started discounting it — the trigger for a
/// refresh pass over the fallback wire even while primary is perfectly
/// healthy.
///
/// Only wires other than primary qualify. Wire 0's slot is refreshed by the
/// regular probe every cycle by construction, so it can never be the stale one
/// here; a non-primary active wire, on the other hand, has no routine
/// refresher at all — the fallback-wire probe historically ran only when
/// primary was failing, and a real dial only lands on that wire once the
/// balancer has already chosen it. That is the loop this closes: a slot
/// measured while the carrier was broken kept the uplink from being chosen,
/// which kept anything from re-measuring it.
///
/// One half-life is deliberately earlier than the expiry horizon
/// ([`crate::rtt::EXPIRY_HALFLIVES`]): the point is to re-measure while the
/// decay is still recoverable, not to confirm the slot after ranking has
/// already written it off. It also bounds the cost — at most one extra probe
/// per multi-wire uplink per half-life (300 s by default), a rate set by the
/// half-life rather than by `probe.interval`, so tightening the probe schedule
/// does not multiply these.
fn active_wire_rtt_needs_refresh(status: &UplinkStatus, halflife: Duration, now: Instant) -> bool {
    if halflife.is_zero() {
        return false;
    }
    [&status.tcp, &status.udp].into_iter().any(|per| {
        per.active_wire != 0
            && per.active_wire_rtt_slot().age(now).is_none_or(|age| age >= halflife)
    })
}

/// Whether the regular probe agrees the uplink is unusable: it errored out,
/// or neither plane reached its target. A probe that got through on either
/// plane is proof the uplink still works, whatever the bare-TCP pre-check
/// thinks of it.
fn probe_confirms_failure(outcome: &Result<ProbeOutcome>) -> bool {
    match outcome {
        Err(_) => true,
        Ok(result) => !result.tcp_ok && (!result.udp_applicable || !result.udp_ok),
    }
}

/// Whether this cycle should pay for the bare-TCP endpoint check at all.
///
/// The check used to run ahead of the regular probe, once per cycle, whatever
/// the probe went on to say. But its verdict is only ever *consulted* when the
/// probe also failed — `probe_all` gates it on [`probe_confirms_failure`],
/// because "no endpoint accepts a connect" alone never condemns anything. So
/// on a healthy cycle the connects were paid for and the answer discarded.
///
/// That was not free. Every wire of an uplink usually dials the same
/// `host:port`, so the check is one connect-and-drop per uplink per cycle —
/// 8 640 a day at `interval = 10 s` — and the far end sees each of them as a
/// TCP connection that opens and closes without ever sending a ClientHello.
/// On a server terminating TLS with `[sni_fallback]` that is one log line per
/// connect: the fleet measured ~1 400/hour per server, from its own clients.
///
/// Deferring the check to the cycles whose outcome can actually use it costs
/// nothing in detection latency — a failing cycle still pays probe + check,
/// only in the other order — and takes the steady-state cost to zero.
fn endpoint_check_worthwhile(probe: &ProbeConfig, outcome: &Result<ProbeOutcome>) -> bool {
    probe.endpoint_check && probe_confirms_failure(outcome)
}

pub(super) fn uplink_uses_warm_probe_slots(transport: crate::config::UplinkTransport) -> bool {
    matches!(
        transport,
        crate::config::UplinkTransport::Vless
            | crate::config::UplinkTransport::Ss
            | crate::config::UplinkTransport::Owf
    )
}

pub(super) fn should_skip_probe_cycle_for_recent_activity(
    status: &UplinkStatus,
    now: Instant,
    interval: Duration,
    chunk0_failure_window: Duration,
    liveness_interval: Duration,
) -> bool {
    let tcp_active = status
        .tcp
        .last_active
        .is_some_and(|t| now.duration_since(t) < interval);
    let tcp_currently_healthy = status.tcp.healthy == Some(true);
    let tcp_no_cooldown = !cooldown_active(status, TransportKind::Tcp, now);
    // Override 1 — chunk-0 freshness: do not skip the cycle when a chunk-0
    // timeout was observed recently, even if real traffic is otherwise
    // flowing through the uplink. Rescued user-flows (failover_step
    // recovers chunk-0 stalls by handing off to a fallback wire) keep
    // `last_active` fresh, so the activity check would silence the probe
    // right when its signal matters most — exactly during a chunk-0
    // storm. Probing while the signal is fresh is what lets
    // `runtime_health_escalation` / `health_effective` catch up and
    // surface the symptom on the dashboard.
    let chunk0_signal_fresh = !chunk0_failure_window.is_zero()
        && (status
            .tcp
            .last_chunk0_failure_at
            .is_some_and(|t| now.saturating_duration_since(t) < chunk0_failure_window)
            || status.tcp.chunk0_consecutive_failures > 0);
    if chunk0_signal_fresh {
        return false;
    }
    // Override 2 — liveness: even on a perfectly healthy active uplink,
    // run the probe at least once every `liveness_interval` so the
    // metric `probe_runs_total{probe=...}` keeps a non-zero rate on
    // dashboards and operators get a continuous "this probe target is
    // still reachable through this path" signal. `Duration::ZERO`
    // disables the override (legacy behaviour: skip can hold
    // indefinitely while traffic flows). The first cycle after process
    // start has `last_full_probe_at = None`, which satisfies the
    // override and bootstraps the pulse without a special case.
    if !liveness_interval.is_zero()
        && status
            .last_full_probe_at
            .is_none_or(|t| now.saturating_duration_since(t) >= liveness_interval)
    {
        return false;
    }
    tcp_active && tcp_currently_healthy && tcp_no_cooldown
}

pub(super) fn should_skip_probe_cycle_for_standby(
    status: &UplinkStatus,
    now: Instant,
    standby_interval: Duration,
    chunk0_failure_window: Duration,
    group_degraded: bool,
) -> bool {
    if standby_interval.is_zero() || group_degraded {
        return false;
    }
    if status.tcp.healthy != Some(true)
        || status.udp.healthy == Some(false)
        || status.tcp.consecutive_failures > 0
        || status.udp.consecutive_failures > 0
    {
        return false;
    }
    if cooldown_active(status, TransportKind::Tcp, now)
        || cooldown_active(status, TransportKind::Udp, now)
    {
        return false;
    }
    let chunk0_signal_fresh = !chunk0_failure_window.is_zero()
        && (status
            .tcp
            .last_chunk0_failure_at
            .is_some_and(|t| now.saturating_duration_since(t) < chunk0_failure_window)
            || status.tcp.chunk0_consecutive_failures > 0);
    if chunk0_signal_fresh {
        return false;
    }
    let recently_active = status
        .tcp
        .last_active
        .is_some_and(|t| now.saturating_duration_since(t) < standby_interval)
        || status
            .udp
            .last_active
            .is_some_and(|t| now.saturating_duration_since(t) < standby_interval);
    if recently_active {
        return false;
    }
    status.next_standby_probe_at.is_some_and(|next| now < next)
}

/// Returns `interval` multiplied by a uniform random factor in `[0.70, 1.30]`
/// so standby uplinks desynchronise instead of probing in lockstep.
pub(super) fn standby_jittered(interval: Duration) -> Duration {
    use rand::RngExt;
    let ms = interval.as_millis().min(u128::from(u64::MAX)) as u64;
    if ms == 0 {
        return Duration::ZERO;
    }
    let lo = (ms.saturating_mul(70) / 100).max(1);
    let hi = (ms.saturating_mul(130) / 100).max(lo);
    let picked = rand::rng().random_range(lo..=hi);
    Duration::from_millis(picked)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_probe_attempt_with_timeout(
    dns_cache: Arc<outline_transport::DnsCache>,
    group: String,
    uplink: Uplink,
    probe: ProbeConfig,
    dial_limit: Arc<Semaphore>,
    effective_tcp_mode: TransportMode,
    effective_udp_mode: TransportMode,
    warm_tcp_slot: Option<WarmTcpProbeSlot>,
    warm_udp_slot: Option<WarmUdpProbeSlot>,
) -> Result<ProbeOutcome> {
    // Outer probe-cycle deadline budget: this is only a backstop now — each
    // plane owns per-stage `probe.timeout` deadlines internally, and the two
    // planes run concurrently, so the real wall-clock ceiling is ~2 ×
    // `probe.timeout` (one plane's carrier stage + app stage, back to back).
    // We still budget the *sum* of every enabled sub-probe stage so the outer
    // wrapper never aborts a plane mid-handshake before `record_attempt`
    // finalises its metric — a slack ceiling is fine, a tight one truncates
    // `probe="tls"` metrics at zero. Carrier (ws) and app (http/tcp/tls, dns)
    // are now separate stages, so each contributes its own `probe.timeout`.
    let tcp_budget = probe.ws.enabled as u32
        + (probe.http.is_some() || probe.tcp.is_some() || probe.tls.is_some()) as u32;
    let udp_budget = if uplink.supports_udp() {
        probe.ws.enabled as u32 + probe.dns.is_some() as u32
    } else {
        0
    };
    let transport_budgets = (tcp_budget + udp_budget).max(1);
    let timeout_duration = probe
        .timeout
        .saturating_mul(transport_budgets)
        .saturating_add(Duration::from_secs(1));
    let task_dns_cache = Arc::clone(&dns_cache);
    let task_group = group.clone();
    let task_uplink = uplink.clone();
    let task_probe = probe.clone();
    let mut probe_task = tokio::spawn(async move {
        probe_uplink(
            &task_dns_cache,
            &task_group,
            &task_uplink,
            &task_probe,
            dial_limit,
            effective_tcp_mode,
            effective_udp_mode,
            warm_tcp_slot,
            warm_udp_slot,
        )
        .await
    });
    let timeout_sleep = sleep(timeout_duration);
    tokio::pin!(timeout_sleep);
    let endpoint_watchdog_delay = if probe.endpoint_check {
        probe.endpoint_check_timeout.max(Duration::from_millis(500))
    } else {
        timeout_duration + Duration::from_secs(1)
    };

    tokio::select! {
        joined = &mut probe_task => match joined {
            Ok(result) => result,
            Err(error) => Err(anyhow!("probe task failed: {error}")),
        },
        _ = &mut timeout_sleep => {
            probe_task.abort();
            let _ = probe_task.await;
            Err(anyhow!("probe timed out after {:?}", timeout_duration))
        }
        Some(endpoints) = async {
            sleep(endpoint_watchdog_delay).await;
            unreachable_uplink_endpoints(
                &dns_cache,
                &group,
                &uplink,
                probe.endpoint_check_timeout,
            )
            .await
        }, if probe.endpoint_check => {
            probe_task.abort();
            let _ = probe_task.await;
            Err(anyhow!("probe aborted by L4 endpoint watchdog ({endpoints})"))
        }
    }
}

impl UplinkManager {
    pub fn spawn_probe_loop(&self) {
        if !self.inner.probe.enabled() {
            return;
        }

        let manager = self.clone();
        let mut shutdown = self.shutdown_rx();
        tokio::spawn(async move {
            manager.probe_all_with_wakeup(false).await;
            loop {
                // Wake up either when the scheduled interval elapses or when a
                // runtime failure triggers an early wakeup (probe_wakeup).
                let triggered_by_wakeup = tokio::select! {
                    biased;
                    _ = shutdown.changed() => break,
                    _ = sleep(outline_transport::jittered(manager.inner.probe.interval)) => false,
                    _ = manager.inner.probe_wakeup.notified() => true,
                };
                manager.probe_all_with_wakeup(triggered_by_wakeup).await;
            }
        });
    }

    pub(crate) async fn probe_all(&self) {
        self.probe_all_with_wakeup(false).await;
    }

    pub(crate) async fn probe_all_with_wakeup(&self, triggered_by_wakeup: bool) {
        let mut tasks = tokio::task::JoinSet::new();
        let now = Instant::now();
        let standby_interval = self.inner.probe.standby_interval;
        // Bypass standby backoff across the group if this cycle was triggered
        // by an urgent `probe_wakeup` or if any active uplink in the group is
        // unhealthy or in cooldown.
        let active_indices = {
            let active = self.inner.active_uplinks.read().await;
            [active.global, active.tcp, active.udp]
        };
        let group_degraded = if triggered_by_wakeup {
            true
        } else {
            active_indices.into_iter().flatten().any(|idx| {
                if !self.inner.admin_enabled(idx) {
                    return false;
                }
                let s = self.inner.read_status(idx);
                s.tcp.healthy != Some(true)
                    || s.udp.healthy == Some(false)
                    || s.tcp.consecutive_failures > 0
                    || s.udp.consecutive_failures > 0
                    || cooldown_active(&s, TransportKind::Tcp, now)
                    || cooldown_active(&s, TransportKind::Udp, now)
            })
        };
        for (index, uplink) in self.inner.uplinks.iter().enumerate() {
            // Administratively-disabled uplinks (operator on/off) are skipped
            // entirely: no probe, no health update. They are already excluded
            // from selection, so probing them would only burn handshakes.
            if !self.inner.admin_enabled(index) {
                continue;
            }
            // Skip the probe if recent traffic demonstrates the uplink is alive
            // AND it is already marked healthy.  We must NOT skip when the uplink
            // is unhealthy (tcp_healthy == Some(false) or None): in that case the
            // probe is the only mechanism that can confirm recovery and restore
            // the uplink to healthy status.  Skipping when unhealthy would leave
            // the health state stuck — a lingering session on the failed uplink
            // would prevent the probe from ever running and the uplink would
            // never come back online.
            {
                let status = self.inner.read_status(index);
                let s = &status;
                let threshold = self.inner.probe.interval;
                let chunk0_failure_window = self.inner.load_balancing.chunk0_failure_window;
                let liveness_interval = self.inner.probe.liveness_interval;
                // Recent traffic is enough to skip the probe only while there
                // is no active runtime-failure cooldown. Once a cooldown is
                // set, we must run the probe even in global scope so it can
                // confirm whether the active uplink is actually broken and let
                // strict selection move new sessions away from it. Operators
                // can disable the skip entirely via `skip_when_active = false`
                // — useful when they want continuous probe coverage on
                // dashboards even for the active uplink (the trade-off is
                // ~1 extra application-level handshake per cycle per active
                // uplink). The liveness override (`liveness_interval`) is
                // weaker — it lets skip hold up to that duration, then
                // forces a single cycle to pulse metrics, then can skip
                // again until the next interval. Default 5 min.
                let owf_recovery_due =
                    s.tcp.owf_recovery_probe_due(now) || s.udp.owf_recovery_probe_due(now);
                if self.inner.probe.skip_when_active
                    && !owf_recovery_due
                    && should_skip_probe_cycle_for_recent_activity(
                        s,
                        now,
                        threshold,
                        chunk0_failure_window,
                        liveness_interval,
                    )
                {
                    let udp_active =
                        s.udp.last_active.is_some_and(|t| now.duration_since(t) < threshold);
                    debug!(
                        uplink = %uplink.name,
                        last_active_tcp_ms = s.tcp.last_active.map(|t| now.duration_since(t).as_millis()),
                        last_active_udp_ms = s.udp.last_active.map(|t| now.duration_since(t).as_millis()),
                        udp_also_active = udp_active,
                        "skipping probe cycle: real traffic observed and uplink is healthy"
                    );
                    continue;
                }
                let is_active = active_indices.contains(&Some(index));
                if !is_active
                    && !owf_recovery_due
                    && should_skip_probe_cycle_for_standby(
                        s,
                        now,
                        standby_interval,
                        chunk0_failure_window,
                        group_degraded,
                    )
                {
                    debug!(
                        uplink = %uplink.name,
                        standby_remaining_ms = s
                            .next_standby_probe_at
                            .map(|t| t.saturating_duration_since(now).as_millis()),
                        "skipping probe cycle: healthy standby uplink within backoff window"
                    );
                    continue;
                }
            }
            // Past the skip gate — this cycle will run. Stamp
            // `last_full_probe_at` *now* so the liveness override in
            // `should_skip_probe_cycle_for_recent_activity` can read the
            // freshness on the next cycle without depending on the probe
            // result. Stamping early (vs. after the probe finishes via
            // `process_probe_ok` / `process_probe_err`) ensures a probe
            // that errors out hard still resets the liveness window —
            // otherwise a series of timeout-aborted cycles would
            // pin-pong the override every cycle instead of every
            // `liveness_interval`.
            self.inner.with_status_mut(index, |s| {
                s.last_full_probe_at = Some(now);
                s.next_standby_probe_at =
                    (!standby_interval.is_zero()).then(|| now + standby_jittered(standby_interval));
            });

            let uplink = uplink.clone();
            let probe = self.inner.probe.clone();
            let execution_limit = Arc::clone(&self.inner.probe_execution_limit);
            let dial_limit = Arc::clone(&self.inner.probe_dial_limit);
            let probe_attempts = probe.attempts.max(1);
            let group_name = self.inner.group_name.clone();
            let dns_cache = Arc::clone(&self.inner.dns_cache);
            // Use the effective TCP/UDP WS modes so that when H3 is in the
            // downgrade window the probe tests H2 connectivity instead.
            // This prevents the probe from clearing h3_*_downgrade_until
            // prematurely via a successful H3 ping/pong that does not
            // represent real data-path behaviour (the server may reject
            // actual streams with APPLICATION_CLOSE while still answering
            // ping/pong at the connection level).
            let effective_tcp_mode = self.effective_tcp_mode(index).await;
            let effective_udp_mode = self.effective_udp_mode(index).await;
            // VLESS, Shadowsocks-over-WS, and OWF (`stream-one` H2/H3) uplinks
            // reuse warm probe pipes; `XhttpH1` and plain SS are gated out
            // inside `run_http_probe` / `connect_probe_*`.
            let (warm_tcp_slot, warm_udp_slot): (
                Option<WarmTcpProbeSlot>,
                Option<WarmUdpProbeSlot>,
            ) = if uplink_uses_warm_probe_slots(uplink.transport) {
                (
                    Some(Arc::clone(self.inner.warm_tcp_probe_slot(index))),
                    Some(Arc::clone(self.inner.warm_udp_probe_slot(index))),
                )
            } else {
                (None, None)
            };
            tasks.spawn(async move {
                let _permit = execution_limit
                    .acquire_owned()
                    .await
                    .expect("probe execution semaphore closed");
                // Retry the probe up to `attempts` times within one cycle.
                // As soon as an attempt reports a *fully* healthy outcome we
                // accept it and stop; a partial failure (a plane's
                // `transport_ok`/`carrier_ok` came back false) or a hard error
                // (outer-deadline abort / task panic) is retried. This makes
                // each cycle resilient to transient network blips that would
                // otherwise needlessly increment the consecutive-failure
                // counter. `probe_uplink` is itself infallible now — a
                // single-plane timeout resolves to `*_ok = false` rather than
                // an `Err` — so the retry gate keys on the outcome contents,
                // not just `Ok`/`Err`.
                let mut outcome = Err(anyhow!("no probe attempts"));
                for attempt in 0..probe_attempts {
                    outcome = run_probe_attempt_with_timeout(
                        Arc::clone(&dns_cache),
                        group_name.clone(),
                        uplink.clone(),
                        probe.clone(),
                        Arc::clone(&dial_limit),
                        effective_tcp_mode,
                        effective_udp_mode,
                        warm_tcp_slot.clone(),
                        warm_udp_slot.clone(),
                    )
                    .await;
                    let fully_ok = matches!(
                        &outcome,
                        Ok(o) if o.tcp_ok
                            && o.tcp_carrier_ok
                            && (!o.udp_applicable || (o.udp_ok && o.udp_carrier_ok))
                    );
                    if fully_ok {
                        break;
                    }
                    if attempt + 1 < probe_attempts {
                        sleep(Duration::from_millis(500)).await;
                    }
                }
                // Endpoint-reachability check: one bare TCP connect per
                // distinct `host:port` of the uplink, all concurrent, bounded
                // by `endpoint_check_timeout`. Its job is to let a host that
                // is simply gone be escalated in one short deadline instead of
                // being rediscovered rank by rank and wire by wire, each step
                // paying the full `probe.timeout`.
                //
                // It does NOT decide the cycle. The regular probe above keeps
                // the last word on health — a bare connect cannot tell "the
                // server is gone" from "new TCP to it is being refused while
                // traffic rides a live QUIC carrier", and treating the two
                // alike condemned a working uplink. That is also why the
                // check runs *after* the probe rather than ahead of it: a
                // cycle the probe got through can never use the answer, so
                // dialing for it is pure cost (see
                // [`endpoint_check_worthwhile`]). A failing cycle pays the
                // same two stages it always did, in the other order.
                let unreachable_endpoints = if endpoint_check_worthwhile(&probe, &outcome) {
                    unreachable_uplink_endpoints(
                        &dns_cache,
                        &group_name,
                        &uplink,
                        probe.endpoint_check_timeout,
                    )
                    .await
                } else {
                    None
                };
                (
                    index,
                    uplink,
                    ProbeCycle { unreachable_endpoints, outcome },
                    effective_tcp_mode,
                    effective_udp_mode,
                )
            });
        }

        let mut h3_tcp_recovery_needed: Vec<(usize, Uplink)> = Vec::new();
        let mut h3_udp_recovery_needed: Vec<(usize, Uplink)> = Vec::new();

        while let Some(joined) = tasks.join_next().await {
            let (index, uplink, cycle, effective_tcp_mode, effective_udp_mode) = match joined {
                Ok(value) => value,
                Err(error) => {
                    warn!(error = %error, "probe task failed");
                    continue;
                },
            };
            let ProbeCycle { unreachable_endpoints, outcome } = cycle;
            // Endpoint verdict, applied only where the probe backs it up. The
            // two must agree before an uplink is condemned on this shortcut:
            // "no endpoint accepts a connect" alone is not evidence the uplink
            // is dead, but together with a probe that also failed to get
            // through, it says the failure is at the host — not at one carrier
            // rank or one wire — so the whole descent-and-rotate walk can be
            // skipped and health flipped now.
            //
            // The `probe_confirms_failure` guard is what the task-side
            // `endpoint_check_worthwhile` gate already keys on, so it is
            // redundant by construction — kept because this is where the
            // "both must agree" rule belongs, and a future caller that
            // populates the field differently must not slip past it.
            if self.inner.probe.endpoint_check {
                match &unreachable_endpoints {
                    Some(endpoints) if probe_confirms_failure(&outcome) => {
                        if self.note_endpoint_unreachable(index, &uplink, endpoints) {
                            self.inner.with_status_mut(index, |status| {
                                let now = Instant::now();
                                status.tcp.observe_owf_primary_probe(false, now);
                                status.udp.observe_owf_primary_probe(false, now);
                            });
                            // Condemned. The fallback-wire walk and the
                            // carrier-recovery re-probes below are pointless —
                            // every wire shares the endpoints just found dead.
                            // Standby pools are still cleared: they hold
                            // sockets to that host.
                            self.clear_standby(index, TransportKind::Tcp).await;
                            if uplink.supports_udp() {
                                self.clear_standby(index, TransportKind::Udp).await;
                            }
                            continue;
                        }
                        // Streak not deep enough yet — fall through and let the
                        // regular escalation handle this cycle as usual.
                    },
                    // Either some endpoint answered, or the probe got through
                    // (in which case the check was never run). Both mean the
                    // shortcut has no case to make, so its streak starts over.
                    _ => self.note_endpoint_reachable(index),
                }
            }
            let mut refill_tcp = false;
            let mut refill_udp = false;
            // Whether to chase up with a fallback-wire probe pass. Decided
            // against the primary outcome before the match consumes it.
            let primary_failing = match &outcome {
                Ok(r) => !r.tcp_ok || (r.udp_applicable && !r.udp_ok),
                Err(_) => true,
            };
            match outcome {
                Ok(result) => {
                    (refill_tcp, refill_udp) = self.process_probe_ok(
                        index,
                        &uplink,
                        result,
                        effective_tcp_mode,
                        effective_udp_mode,
                        &mut h3_tcp_recovery_needed,
                        &mut h3_udp_recovery_needed,
                    );
                },
                Err(error) => {
                    self.process_probe_err(
                        index,
                        &uplink,
                        error,
                        effective_tcp_mode,
                        effective_udp_mode,
                    );
                },
            }
            // Per-wire probe walk, for either of two reasons. When primary
            // failed, it validates the active fallback wire so
            // `last_any_wire_success` (and the dashboard / Prometheus
            // `*_health_effective` view) reflect a working fallback even on a
            // passive uplink with no client traffic. When primary is fine but
            // the active wire's RTT slot has gone stale, it is the only thing
            // that will ever re-measure that wire: ranking reads the slot,
            // ranking decides who gets traffic, and only traffic (or this
            // probe) writes the slot. No-op when the uplink has no fallbacks.
            let refresh_stale_wire_rtt = !primary_failing
                && active_wire_rtt_needs_refresh(
                    &self.inner.read_status(index),
                    self.inner.load_balancing.rtt_ewma_halflife,
                    Instant::now(),
                );
            if (primary_failing || refresh_stale_wire_rtt) && !uplink.fallbacks.is_empty() {
                self.run_fallback_wire_probe(
                    index,
                    &uplink,
                    Arc::clone(&self.inner.dns_cache),
                    self.inner.probe.clone(),
                    Arc::clone(&self.inner.probe_dial_limit),
                )
                .await;
            }

            if refill_tcp {
                self.spawn_refill(index, TransportKind::Tcp);
            } else {
                self.clear_standby(index, TransportKind::Tcp).await;
            }
            if refill_udp {
                self.spawn_refill(index, TransportKind::Udp);
            } else if uplink.supports_udp() {
                // Only clear UDP standby when UDP is actually configured.
                // Without this guard a TCP-only uplink would keep clearing an
                // already-empty UDP pool on every probe cycle.
                self.clear_standby(index, TransportKind::Udp).await;
            }
        }

        // Carrier-recovery re-probes: for each uplink where the regular
        // probe succeeded against the **capped** carrier during an
        // active downgrade window, run an explicit probe at the
        // **configured** carrier. A success clears the cap immediately
        // (instead of waiting out `mode_downgrade_duration`) so traffic
        // returns to configured the moment the server is confirmed
        // ready; a failure extends the window with `RecoveryReprobeFail`
        // to suppress oscillation while configured is still unstable.
        // Symmetric across WS+H3 and VLESS+XHTTP (H3/H2) configured uplinks.
        self.run_h3_recovery_probes(h3_tcp_recovery_needed, TransportKind::Tcp)
            .await;
        self.run_h3_recovery_probes(h3_udp_recovery_needed, TransportKind::Udp)
            .await;

        // Probe-driven failover: the cycle above may have flipped the strict
        // active uplink's health to Some(false), but strict selection otherwise
        // only re-runs on a client dial. Re-run it here so a healthy standby is
        // promoted as soon as the probe confirms the active is down, instead of
        // waiting for traffic — an idle TUN client right after a restart that
        // restored a now-dead active uplink would otherwise never fail over.
        // No-op for active_active and for a still-healthy active.
        self.evaluate_latency_failover_episodes(Instant::now()).await;
        self.reselect_strict_active_after_probe().await;
    }
}

#[cfg(test)]
#[path = "tests/scheduler.rs"]
mod tests;
