use std::time::Duration;

use tokio::time::Instant;
use tracing::{debug, warn};

use outline_metrics as metrics;

use super::super::error_classify::{
    classify_runtime_failure_cause, classify_runtime_failure_signature, is_try_again_close,
};
use outline_transport::payload_integrity_cause;

use super::super::penalty::{add_penalty, current_penalty};
use super::super::types::{TransportKind, UplinkManager};
use super::mode_downgrade::ModeDowngradeTrigger;

const FAST_PROBE_WAKEUP_MIN_INTERVAL: Duration = Duration::from_secs(2);
const BATTERY_SAFE_PROBE_WAKEUP_MIN_INTERVAL: Duration = Duration::from_secs(15);
const BATTERY_SAFE_PROBE_INTERVAL_THRESHOLD: Duration = Duration::from_secs(60);

fn uplink_shares_single_endpoint(
    uplink: &crate::config::UplinkConfig,
    transport: TransportKind,
) -> bool {
    let plane = match transport {
        TransportKind::Tcp => crate::wire_spec::Plane::Tcp,
        TransportKind::Udp => crate::wire_spec::Plane::Udp,
    };
    let total_wires = 1 + uplink.fallbacks.len();
    let mut expected: Option<(String, u16)> = None;
    for wire_idx in 0..total_wires {
        let Ok(wire) = u8::try_from(wire_idx) else {
            return false;
        };
        let Some(spec) = crate::wire_spec::WireSpec::of(uplink, wire) else {
            continue;
        };
        let Some(url) = spec.dial_url(plane) else {
            continue;
        };
        let Some(host) = url.host_str() else {
            return false;
        };
        let Some(port) = url.port_or_known_default() else {
            return false;
        };
        let key = (host.to_ascii_lowercase(), port);
        match &expected {
            Some(prev) if prev != &key => return false,
            None => expected = Some(key),
            _ => {},
        }
    }
    expected.is_some()
}

/// How much a liveness report is allowed to undo.
///
/// Both scopes prove the same narrow thing — bytes moved — but they differ in
/// what the caller can vouch for beyond that, and therefore in how much failure
/// evidence they may erase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LivenessScope {
    /// The caller owns the session end to end and its dial is what established
    /// the path (the SOCKS relay). Clears the failure streaks and the cooldown.
    Session,
    /// Bytes arrived from the uplink on a path someone else established (the
    /// TUN downlink readers). Clears the health verdict only.
    Delivery,
}

/// Records `now` as the most recent probe wakeup if at least `min_interval`
/// has elapsed since the previous one.  Returns `true` when the timestamp was
/// refreshed (caller should fire the wakeup), `false` when the rate-limit
/// window suppresses it.
fn mark_probe_wakeup(
    last_wakeup: &mut Option<Instant>,
    now: Instant,
    min_interval: Duration,
) -> bool {
    if last_wakeup.is_some_and(|prev| now.duration_since(prev) < min_interval) {
        return false;
    }
    *last_wakeup = Some(now);
    true
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn emit_runtime_failure_metrics(
    kind: &'static str,
    group_name: &str,
    uplink_name: &str,
    failure_cause: &'static str,
    failure_signature: &'static str,
    failure_other_detail: Option<&str>,
    already_in_cooldown: bool,
) {
    if !already_in_cooldown {
        metrics::record_runtime_failure(kind, group_name, uplink_name);
        metrics::record_runtime_failure_cause(kind, group_name, uplink_name, failure_cause);
        metrics::record_runtime_failure_signature(kind, group_name, uplink_name, failure_signature);
        if let Some(detail) = failure_other_detail {
            metrics::record_runtime_failure_other_detail(kind, group_name, uplink_name, detail);
        }
    } else {
        metrics::record_runtime_failure_suppressed(kind, group_name, uplink_name);
    }
}

impl UplinkManager {
    pub async fn runtime_failure_debug_state(
        &self,
        index: usize,
        transport: TransportKind,
    ) -> (Option<u128>, Option<u128>) {
        let now = Instant::now();
        if index >= self.inner.statuses.len() {
            return (None, None);
        }
        let status = self.inner.read_status(index);

        match transport {
            TransportKind::Tcp => (
                status
                    .tcp
                    .cooldown_until
                    .map(|deadline| deadline.saturating_duration_since(now).as_millis()),
                current_penalty(&status.tcp.penalty, now, &self.inner.load_balancing)
                    .map(|value| value.as_millis()),
            ),
            TransportKind::Udp => (
                status
                    .udp
                    .cooldown_until
                    .map(|deadline| deadline.saturating_duration_since(now).as_millis()),
                current_penalty(&status.udp.penalty, now, &self.inner.load_balancing)
                    .map(|value| value.as_millis()),
            ),
        }
    }

    pub async fn tcp_cooldown_debug_summary(&self) -> Vec<String> {
        let now = Instant::now();
        self.inner
            .uplinks
            .iter()
            .enumerate()
            .map(|(index, uplink)| {
                let status = self.inner.read_status(index);
                let cooldown_ms = status
                    .tcp
                    .cooldown_until
                    .map(|deadline| deadline.saturating_duration_since(now).as_millis())
                    .unwrap_or(0);
                let penalty_ms =
                    current_penalty(&status.tcp.penalty, now, &self.inner.load_balancing)
                        .map(|value| value.as_millis())
                        .unwrap_or(0);
                format!(
                    "{}#{}(healthy={:?},cooldown_ms={},penalty_ms={},last_error={})",
                    uplink.name,
                    index,
                    status.tcp.healthy,
                    cooldown_ms,
                    penalty_ms,
                    status.last_error.as_deref().unwrap_or("-")
                )
            })
            .collect()
    }

    /// Records a runtime failure on `index` with no per-wire attribution —
    /// used by callers that already know the failure is uplink-level (every
    /// wire on this uplink has been tried and exhausted, the failure happened
    /// before a specific wire was chosen, etc.). When the uplink has
    /// `[[outline.uplinks.fallbacks]]` configured and the caller knows which
    /// wire the failure attaches to, prefer [`Self::report_runtime_failure_for_wire`]
    /// so a failure on a non-active wire (session-local fallback churn) does
    /// not stack onto the parent uplink's runtime-failure streak and flap the
    /// whole uplink off the candidate set.
    pub async fn report_runtime_failure(
        &self,
        index: usize,
        transport: TransportKind,
        error: &anyhow::Error,
    ) {
        self.report_runtime_failure_inner(index, transport, None, error).await
    }

    /// Records a runtime failure that the caller attributes to a specific
    /// wire of `index`. When the uplink has multiple wires
    /// (primary + at least one fallback) and `attempted_wire` does **not**
    /// match the manager's current active wire for `transport`, the failure
    /// is recorded only as a suppressed metric: no penalty, no cooldown, no
    /// streak increment, no mode-downgrade hit, no standby-pool flush.  This
    /// is the runtime-failure mirror of [`Self::record_wire_outcome`]'s
    /// "failure on a non-active wire is session-local churn" rule — without
    /// it, a stale mid-session reset on a fallback wire that the manager has
    /// already moved away from would still pile uplink-level penalty onto a
    /// parent uplink whose active wire is fine.
    ///
    /// For single-wire uplinks (no fallbacks declared), this method behaves
    /// identically to [`Self::report_runtime_failure`]: there is no
    /// "non-active wire" to suppress against.
    pub async fn report_runtime_failure_for_wire(
        &self,
        index: usize,
        transport: TransportKind,
        attempted_wire: u8,
        error: &anyhow::Error,
    ) {
        self.report_runtime_failure_inner(index, transport, Some(attempted_wire), error)
            .await
    }

    /// Records a server-initiated downstream-throttle signal on `index`: the
    /// server observed sustained throttling on the carrier toward this client
    /// and asked it to move uplinks. Routed through the ordinary runtime-
    /// failure machine so the uplink takes a penalty + cooldown (unlike a 1013
    /// try-again, which is suppressed) and health-weighted selection migrates
    /// traffic to another uplink; recovery is automatic via the probe loop.
    pub async fn report_downstream_throttle(&self, index: usize, transport: TransportKind) {
        let error = anyhow::Error::new(outline_transport::DownstreamThrottle);
        self.report_runtime_failure(index, transport, &error).await;
    }

    /// Records a payload-integrity failure on `index`: a datagram/stream the
    /// AEAD could not open, one that was truncated, or an SS2022
    /// replay/reorder rejection. Counts it on
    /// `outline_ws_uplink_payload_integrity_errors_total{cause}` and stops
    /// there — no cooldown, no penalty, no runtime-failure streak, no carrier
    /// descent, no standby flush.
    ///
    /// Callers that can classify the error themselves (the TUN UDP flow
    /// reader) should call this directly, so the code reads the way the
    /// invariant does. Callers that cannot are still covered:
    /// [`Self::report_runtime_failure`] routes payload errors here before it
    /// touches any state.
    pub fn report_payload_integrity_failure(
        &self,
        index: usize,
        transport: TransportKind,
        cause: &'static str,
        error: &anyhow::Error,
    ) {
        let kind = match transport {
            TransportKind::Tcp => "tcp",
            TransportKind::Udp => "udp",
        };
        metrics::record_payload_integrity_error(
            kind,
            &self.inner.group_name,
            &self.inner.uplinks[index].name,
            cause,
        );
        debug!(
            uplink = %self.inner.uplinks[index].name,
            uplink_index = index,
            transport = ?transport,
            cause,
            error = %format!("{error:#}"),
            "payload-integrity failure not charged to the uplink: a corrupt payload is not a carrier fault",
        );
    }

    async fn report_runtime_failure_inner(
        &self,
        index: usize,
        transport: TransportKind,
        attempted_wire: Option<u8>,
        error: &anyhow::Error,
    ) {
        let wire = attempted_wire.unwrap_or_else(|| self.active_wire(index, transport));
        let mode = match transport {
            crate::TransportKind::Tcp => self.effective_tcp_mode_for_wire(index, wire).await,
            crate::TransportKind::Udp => self.effective_udp_mode_for_wire(index, wire).await,
        };
        if let Some(family) = crate::wire_spec::WireSpec::of(&self.inner.uplinks[index], wire)
            .and_then(|spec| {
                spec.diagnostic_family(
                    match transport {
                        crate::TransportKind::Tcp => crate::Plane::Tcp,
                        crate::TransportKind::Udp => crate::Plane::Udp,
                    },
                    mode,
                )
            })
        {
            if !outline_transport::is_target_connect_rejected(error) {
                let stage = match classify_runtime_failure_cause(error) {
                    "timeout" => "timeout",
                    "connect" => "connect",
                    _ => "runtime",
                };
                outline_metrics::record_diagnostic_event(family, stage);
            }
        } else if let Some(failure) =
            outline_transport::find_typed::<outline_transport::OwfCarrierFailure>(error)
        {
            let carrier = match failure.mode {
                outline_transport::TransportMode::XhttpH1 => "h1",
                outline_transport::TransportMode::XhttpH2 => "h2",
                outline_transport::TransportMode::XhttpH3 => "h3",
                _ => "",
            };
            if !carrier.is_empty() {
                outline_metrics::record_diagnostic_event(carrier, "runtime");
            }
        }
        // Wire-attribution gate: a failure that the caller pins to a wire
        // other than the manager's current active wire is treated as
        // session-local churn and never penalises the parent uplink.
        // Mirrors `record_wire_outcome`'s same-named rule on the dial path.
        // Skipped for single-wire uplinks (no fallbacks declared) so the
        // legacy behaviour stays bit-for-bit identical there.
        if let Some(wire) = attempted_wire {
            let total_wires = 1 + self.inner.uplinks[index].fallbacks.len();
            if total_wires > 1 {
                let active = self.active_wire(index, transport);
                if wire != active {
                    let kind = match transport {
                        TransportKind::Tcp => "tcp",
                        TransportKind::Udp => "udp",
                    };
                    metrics::record_runtime_failure_suppressed(
                        kind,
                        &self.inner.group_name,
                        &self.inner.uplinks[index].name,
                    );
                    debug!(
                        uplink = %self.inner.uplinks[index].name,
                        uplink_index = index,
                        transport = ?transport,
                        attempted_wire = wire,
                        active_wire = active,
                        error = %format!("{error:#}"),
                        "runtime uplink failure suppressed: attributed to a non-active wire",
                    );
                    return;
                }
            }
        }

        // Payload-integrity gate. A datagram the AEAD could not open, a
        // truncated one, or an SS2022 replay/reorder rejection is evidence
        // about the *bytes*, never about the carrier that delivered them: the
        // carrier did its job, what arrived was corrupt. Charging it here
        // would stamp a cooldown and drive the `xhttp_h3 → xhttp_h2` descent
        // for the whole uplink — a "fix" that cannot repair corruption and
        // instead demotes a healthy QUIC carrier to UDP-over-TCP for the
        // window. Measured on 198.51.100.104: a ~0.1 % corrupt-datagram rate
        // (11 of 10 959) opened 682 cap windows in 16 h, leaving the uplink
        // degraded 69.6 % of the time.
        //
        // Same invariant the probe half already enforces by splitting
        // `carrier_ok` from `transport_ok`: the carrier descends only on
        // evidence about the carrier. The affected flow is still torn down by
        // its own caller (its replay state is out of step); it just no longer
        // takes the uplink down with it. The counter below is the
        // operator-visible signal that the corruption is happening at all.
        //
        // Placed ahead of every mutation on purpose — this is the single
        // choke point every ingress (TUN UDP, TUN TCP, SOCKS5) reports
        // through, so no caller can reintroduce the misattribution.
        if let Some(payload_cause) = payload_integrity_cause(error) {
            self.report_payload_integrity_failure(index, transport, payload_cause, error);
            return;
        }

        if outline_transport::is_target_connect_rejected(error)
            || outline_transport::is_owf_config_rejected(error)
            || outline_transport::is_owf_h1_flow_cap_reached(error)
            || outline_transport::is_owf_upstream_reset(error)
        {
            if outline_transport::is_owf_h1_flow_cap_reached(error) {
                self.note_owf_h1_cap(index, transport, tokio::time::Instant::now());
            }
            debug!(
                uplink = %self.inner.uplinks[index].name,
                uplink_index = index,
                transport = ?transport,
                error = %format!("{error:#}"),
                "runtime uplink failure ignored for health streak: target, OWF config rejection, H1 flow cap, or upstream reset"
            );
            return;
        }

        let failure_cause = classify_runtime_failure_cause(error);
        let failure_signature = classify_runtime_failure_signature(error);
        // A server-initiated downstream-throttle signal — counted per transport
        // for the dashboard so an operator can see which uplink was nudged off
        // by throttling and how often.
        let is_downstream_throttle = failure_cause == "throttle";
        // A 1013 "try again later" is a per-target upstream failure, not an
        // uplink/tunnel fault. The dispatch layer still retries the flow, but we
        // must NOT take an uplink cooldown for it — a routine per-destination
        // 1013 would otherwise drive `health_effective` DOWN for the cooldown
        // window and flap the uplink indicator even though the tunnel is fine.
        // The consecutive-runtime-failure counter below is still incremented, so
        // a genuinely dead backend (1013 on everything) still escalates to a
        // health flip and failover; only the cooldown/penalty is suppressed.
        let is_try_again = is_try_again_close(error);
        let error_text = format!("{error:#}");
        let failure_other_detail = (failure_signature == "other")
            .then(|| metrics::normalize_other_runtime_failure_detail(&error_text));
        let now = Instant::now();
        let uplink_name = self.inner.uplinks[index].name.clone();
        let group_name = self.inner.group_name.clone();
        // Note for the `shuffle_wires` case: when the dial loop has just
        // exhausted the whole wire chain, `record_wire_outcome` has already
        // flipped this uplink unhealthy and stamped its cooldown, so the
        // caller's uplink-level report arriving here immediately afterwards
        // finds `already_in_cooldown` and is absorbed — counted on
        // `runtime_failures_suppressed_total`, logged at DEBUG. That is by
        // design; see the note next to the `chain_exhausted` warn in
        // `active_wire.rs`.
        //
        // shuffle_wires accounting. When the round is still in progress
        // (active wire has not yet completed a full forward pass without
        // success), we suppress the probe-style uplink-level `healthy =
        // Some(false)` flip so the LB does not drop this uplink before
        // wire rotation has had a chance to play out. The flip is
        // forced inside `record_wire_outcome` the moment the chain is
        // exhausted, so this gate only delays — never silences — the
        // hand-off to another uplink.
        let uplink_total_wires = 1 + self.inner.uplinks[index].fallbacks.len();
        let shuffle_wires = self.inner.uplinks[index].shuffle_wires;
        let shuffle_wires_round_mode = shuffle_wires && uplink_total_wires > 1;
        let endpoint_unreachable =
            outline_transport::find_typed::<outline_transport::EndpointUnreachable>(error)
                .is_some();
        let single_endpoint_uplink = endpoint_unreachable
            && self
                .inner
                .uplinks
                .get(index)
                .is_some_and(|u| uplink_shares_single_endpoint(u, transport));
        let wakeup_min_interval = self.probe_wakeup_min_interval();
        // Read pre-mutation state to determine already_in_cooldown.
        let already_in_cooldown = {
            let s = self.inner.read_status(index);
            match transport {
                TransportKind::Tcp => s.tcp.cooldown_until.is_some_and(|d| d > now),
                TransportKind::Udp => s.udp.cooldown_until.is_some_and(|d| d > now),
            }
        };
        let probe_enabled = self.inner.probe.enabled();
        let failure_cooldown = self.inner.load_balancing.failure_cooldown;
        let load_balancing = self.inner.load_balancing.clone();
        // Same threshold the probe uses to flip `healthy`. Reusing it keeps
        // operator expectations consistent: "after N failed attempts the uplink
        // is considered down" applies to both signals.
        let runtime_failure_threshold = self.inner.probe.min_failures.max(1) as u32;
        // Time-decay for the runtime-failure streak: a new failure that arrives
        // more than `runtime_failure_window` after the previous one starts a
        // fresh streak (counter reset to 1) instead of stacking onto an old
        // one. Without this, sparse transient errors on a low-traffic uplink
        // accumulate indefinitely (the counter only resets on real data
        // transfer or a successful probe), so two unrelated errors minutes
        // apart escalate to a spurious `healthy = Some(false)` flip and the
        // active uplink flaps through the whole pool.
        // `Duration::ZERO` disables decay (legacy behaviour) for callers that
        // explicitly want it.
        let runtime_failure_window = self.inner.load_balancing.runtime_failure_window;
        // Dedicated decay window for the chunk-0 timeout streak. Wider than
        // `runtime_failure_window` so sparse but recurring chunk-0 timeouts
        // (silent upstream — handshake passes, no response bytes follow)
        // accumulate to the same `runtime_failure_threshold` instead of
        // being decayed away by the generic counter's tighter window.
        // `Duration::ZERO` disables the dedicated counter (chunk-0
        // timeouts then only feed the generic `consecutive_runtime_failures`).
        let chunk0_failure_window = self.inner.load_balancing.chunk0_failure_window;
        let is_chunk0_timeout = failure_signature == "chunk0_timeout";
        // Data-plane failures only escalate to a health flip when the probe is
        // the authoritative signal AND we are in strict global mode — that is
        // the configuration where `should_keep` ignores cooldown, so without an
        // explicit health flip the active uplink would never lose its slot
        // until the slow probe cycle catches up.
        let runtime_health_escalation = probe_enabled && self.strict_global_active_uplink();

        let kind = match transport {
            TransportKind::Tcp => "tcp",
            TransportKind::Udp => "udp",
        };
        emit_runtime_failure_metrics(
            kind,
            &group_name,
            &uplink_name,
            failure_cause,
            failure_signature,
            failure_other_detail.as_deref(),
            already_in_cooldown,
        );

        // Apply mutation under the per-uplink lock.
        self.inner.with_status_mut(index, |status| {
            status.last_error = Some(error_text.clone());
            match transport {
                TransportKind::Tcp => {
                    if is_downstream_throttle {
                        status.tcp.downstream_throttle_count =
                            status.tcp.downstream_throttle_count.saturating_add(1);
                        status.tcp.last_downstream_throttle_at = Some(now);
                    }
                    if !already_in_cooldown && !is_try_again {
                        if !probe_enabled {
                            add_penalty(&mut status.tcp.penalty, now, &load_balancing);
                        }
                        status.tcp.cooldown_until = Some(now + failure_cooldown);
                    }
                    // When probe is enabled it is the authoritative source of
                    // tcp_healthy.  A single runtime connection failure is not
                    // sufficient evidence that the server is down — only the probe
                    // can confirm that.  Setting tcp_healthy here would cause a
                    // global-scope failover on every transient error, which is exactly
                    // what we want to avoid.  When probe is disabled there is no other
                    // health signal, so fall back to marking the uplink unhealthy
                    // immediately so that cooldown-based gating can still trigger a switch.
                    if !probe_enabled && !is_try_again {
                        status.tcp.healthy = Some(false);
                    }
                    // Track consecutive data-plane failures separately from probe
                    // failures so that under strict global + probe-enabled the
                    // dispatch path can escalate to a health flip after enough
                    // back-to-back failures, without waiting up to two probe
                    // cycles for the slow signal to confirm what every new
                    // connection is already observing.
                    let stale_streak = !runtime_failure_window.is_zero()
                        && status.tcp.last_runtime_failure_at.is_some_and(|t| {
                            now.saturating_duration_since(t) > runtime_failure_window
                        });
                    if stale_streak {
                        status.tcp.consecutive_runtime_failures = 1;
                    } else {
                        status.tcp.consecutive_runtime_failures =
                            status.tcp.consecutive_runtime_failures.saturating_add(1);
                    }
                    status.tcp.last_runtime_failure_at = Some(now);
                    let tcp_round_active = shuffle_wires_round_mode
                        && (status.tcp.wires_failed_in_round as usize) < uplink_total_wires;
                    if runtime_health_escalation
                        && status.tcp.consecutive_runtime_failures >= runtime_failure_threshold
                        && !tcp_round_active
                    {
                        status.tcp.healthy = Some(false);
                    }
                    if single_endpoint_uplink {
                        status.tcp.wires_failed_in_round = 0;
                        status.tcp.consecutive_runtime_failures =
                            status.tcp.consecutive_runtime_failures.max(runtime_failure_threshold);
                        status.tcp.healthy = Some(false);
                        status.tcp.cooldown_until = Some(now + failure_cooldown);
                    }
                    // Chunk-0 timeouts ride a parallel streak with a wider
                    // decay window — see `chunk0_failure_window` rationale
                    // above. This catches the slow-burn pattern that the
                    // generic counter decays away: the same threshold
                    // (`probe.min_failures`) flips healthy without waiting
                    // for a tight cluster of generic errors.
                    if is_chunk0_timeout && !chunk0_failure_window.is_zero() {
                        let stale_chunk0 = status.tcp.last_chunk0_failure_at.is_some_and(|t| {
                            now.saturating_duration_since(t) > chunk0_failure_window
                        });
                        if stale_chunk0 {
                            status.tcp.chunk0_consecutive_failures = 1;
                        } else {
                            status.tcp.chunk0_consecutive_failures =
                                status.tcp.chunk0_consecutive_failures.saturating_add(1);
                        }
                        status.tcp.last_chunk0_failure_at = Some(now);
                        if runtime_health_escalation
                            && status.tcp.chunk0_consecutive_failures >= runtime_failure_threshold
                            && !tcp_round_active
                        {
                            status.tcp.healthy = Some(false);
                        }
                    }
                    if probe_enabled && !already_in_cooldown {
                        mark_probe_wakeup(
                            &mut status.tcp.last_probe_wakeup,
                            now,
                            wakeup_min_interval,
                        );
                    }
                },
                TransportKind::Udp => {
                    if is_downstream_throttle {
                        status.udp.downstream_throttle_count =
                            status.udp.downstream_throttle_count.saturating_add(1);
                        status.udp.last_downstream_throttle_at = Some(now);
                    }
                    if !already_in_cooldown && !is_try_again {
                        // Same rationale as TCP above: when probe is enabled, defer
                        // penalty to the probe confirmation path to avoid inflating
                        // the score of a healthy-but-loaded uplink.
                        if !probe_enabled {
                            add_penalty(&mut status.udp.penalty, now, &load_balancing);
                        }
                        status.udp.cooldown_until = Some(now + failure_cooldown);
                    }
                    if !probe_enabled && !is_try_again {
                        status.udp.healthy = Some(false);
                    }
                    let stale_streak = !runtime_failure_window.is_zero()
                        && status.udp.last_runtime_failure_at.is_some_and(|t| {
                            now.saturating_duration_since(t) > runtime_failure_window
                        });
                    if stale_streak {
                        status.udp.consecutive_runtime_failures = 1;
                    } else {
                        status.udp.consecutive_runtime_failures =
                            status.udp.consecutive_runtime_failures.saturating_add(1);
                    }
                    status.udp.last_runtime_failure_at = Some(now);
                    let udp_round_active = shuffle_wires_round_mode
                        && (status.udp.wires_failed_in_round as usize) < uplink_total_wires;
                    if runtime_health_escalation
                        && status.udp.consecutive_runtime_failures >= runtime_failure_threshold
                        && !udp_round_active
                    {
                        status.udp.healthy = Some(false);
                    }
                    if single_endpoint_uplink {
                        status.udp.wires_failed_in_round = 0;
                        status.udp.consecutive_runtime_failures =
                            status.udp.consecutive_runtime_failures.max(runtime_failure_threshold);
                        status.udp.healthy = Some(false);
                        status.udp.cooldown_until = Some(now + failure_cooldown);
                    }
                    if probe_enabled && !already_in_cooldown {
                        mark_probe_wakeup(
                            &mut status.udp.last_probe_wakeup,
                            now,
                            wakeup_min_interval,
                        );
                    }
                },
            }
        });
        // Read back post-mutation state for logging / wakeup decision.
        let (cooldown_until, penalty_ms, should_wake_probe) = {
            let status = self.inner.read_status(index);
            let load_balancing = &self.inner.load_balancing;
            match transport {
                TransportKind::Tcp => (
                    status.tcp.cooldown_until,
                    current_penalty(&status.tcp.penalty, now, load_balancing)
                        .map(|v| v.as_millis()),
                    probe_enabled
                        && !already_in_cooldown
                        && status
                            .tcp
                            .last_probe_wakeup
                            .is_some_and(|t| now.duration_since(t) < wakeup_min_interval),
                ),
                TransportKind::Udp => (
                    status.udp.cooldown_until,
                    current_penalty(&status.udp.penalty, now, load_balancing)
                        .map(|v| v.as_millis()),
                    probe_enabled
                        && !already_in_cooldown
                        && status
                            .udp
                            .last_probe_wakeup
                            .is_some_and(|t| now.duration_since(t) < wakeup_min_interval),
                ),
            }
        };

        let cooldown_ms = cooldown_until
            .map(|deadline| deadline.saturating_duration_since(Instant::now()).as_millis());
        if already_in_cooldown {
            debug!(
                uplink = %uplink_name,
                uplink_index = index,
                transport = ?transport,
                cooldown_ms,
                penalty_ms,
                error = %format!("{error:#}"),
                "runtime uplink failure observed while uplink is already in cooldown"
            );
        } else {
            warn!(
                uplink = %uplink_name,
                uplink_index = index,
                transport = ?transport,
                cooldown_ms,
                penalty_ms,
                error = %format!("{error:#}"),
                "runtime uplink failure recorded"
            );
            // Wake the probe loop immediately so it can confirm the failure
            // without waiting for the next scheduled interval.
            if should_wake_probe {
                metrics::record_probe_wakeup(
                    &self.inner.group_name,
                    &uplink_name,
                    kind,
                    "runtime_failure",
                    "sent",
                );
                self.inner.probe_wakeup.notify_one();
            } else if self.inner.probe.enabled() {
                metrics::record_probe_wakeup(
                    &self.inner.group_name,
                    &uplink_name,
                    kind,
                    "runtime_failure",
                    "suppressed",
                );
                debug!(
                    uplink = %uplink_name,
                    uplink_index = index,
                    transport = ?transport,
                    min_interval_secs = wakeup_min_interval.as_secs(),
                    "probe wakeup suppressed by runtime-failure rate limit"
                );
            }
        }

        // Apply H3 → H2 downgrade for this transport kind — but NOT for a 1013
        // "try again later". That is a per-target upstream failure, not a
        // carrier fault: capping the carrier on routine per-destination 1013s
        // flaps ws_h3 -> ws_h2 and tears down every flow on the wire (the
        // observed Yandex/SFTP breakage). Cooldown/penalty are already
        // suppressed above for the same reason; the consecutive-failure counter
        // still ticks, so a backend that 1013s on everything still escalates.
        //
        // Attribution matters here: the wire gate above only guarantees the
        // failure is on the *active* wire, which may well be a fallback. The
        // descent must land in that wire's own slot — capping the primary's
        // carrier from a broken fallback would drag every wire-0 dial down
        // with it (`effective_tcp_mode` is what those dials read), and leaving
        // the fallback's slot empty would pin `wire_is_at_carrier_floor` below
        // the floor so shuffle_wires rotation could never leave the wire.
        // Callers with no wire attribution, and single-wire uplinks, keep the
        // legacy primary-slot path bit-for-bit.
        if !is_try_again {
            let trigger = ModeDowngradeTrigger::RuntimeFailure(error);
            match attempted_wire {
                Some(wire) if uplink_total_wires > 1 => {
                    self.extend_mode_downgrade_for_wire(index, transport, wire, trigger)
                },
                _ => self.extend_mode_downgrade(index, transport, trigger),
            }
        }

        self.clear_standby(index, transport).await;

        // shuffle_wires: feed runtime failures into the per-wire
        // streak so wire rotation advances on data-plane errors the
        // same way it advances on dial/probe errors. Without this,
        // patterns like "ws upstream read idle for 300s on datagram
        // channel" (an idle session on the active wire, not a dial
        // failure) would never tick the round counter — the wire
        // would stay pinned to wire 0 forever and the dashboard
        // would show no rotation. Attribution: if the caller passed
        // an `attempted_wire`, honour it; otherwise attribute to the
        // current active wire (the failure happened on a session
        // that started on the wire `new sessions` lands on).
        // record_wire_outcome filters non-active-wire attributions
        // internally, so misattribution is a no-op.
        if shuffle_wires_round_mode && !single_endpoint_uplink {
            let active = self.active_wire(index, transport);
            let attribution = attempted_wire.unwrap_or(active);
            self.record_wire_outcome(index, transport, attribution, false, uplink_total_wires);
        }
    }

    pub(crate) fn probe_wakeup_min_interval(&self) -> Duration {
        if self.inner.probe.interval >= BATTERY_SAFE_PROBE_INTERVAL_THRESHOLD {
            BATTERY_SAFE_PROBE_WAKEUP_MIN_INTERVAL
        } else {
            FAST_PROBE_WAKEUP_MIN_INTERVAL
        }
    }

    pub async fn runtime_failure_probe_wakeup_debug_state(
        &self,
        index: usize,
        transport: TransportKind,
    ) -> Option<u128> {
        let now = Instant::now();
        if index >= self.inner.statuses.len() {
            return None;
        }
        let status = self.inner.read_status(index);
        match transport {
            TransportKind::Tcp => status
                .tcp
                .last_probe_wakeup
                .map(|t| now.saturating_duration_since(t).as_millis()),
            TransportKind::Udp => status
                .udp
                .last_probe_wakeup
                .map(|t| now.saturating_duration_since(t).as_millis()),
        }
    }

    /// Called when real traffic successfully flows through a session this
    /// caller owns end to end (the SOCKS relay).
    ///
    /// Updates the activity timestamp (rate-limited to once per 5 s to keep
    /// write-lock contention low for high-frequency UDP callers), marks the
    /// transport as healthy, resets consecutive-failure counters, and clears
    /// any active failure cooldown.  A successful data transfer is stronger
    /// evidence of liveness than a probe ping/pong, so we treat it
    /// accordingly.
    pub async fn report_active_traffic(&self, index: usize, transport: TransportKind) {
        self.report_liveness(index, transport, LivenessScope::Session).await
    }

    /// Called when downlink bytes arrive from an uplink on the TUN path.
    ///
    /// Weaker than [`Self::report_active_traffic`] on purpose. The TUN engine
    /// carries every app on the device through one uplink, so a single
    /// long-lived flow's downlink proves that *this* path still delivers — it
    /// says nothing about whether fresh dials succeed. Erasing the failure
    /// streaks and the cooldown on that evidence would let one busy flow mask a
    /// group where every new connection fails, and suppress the failover that
    /// evidence should trigger.
    ///
    /// So this clears the health verdict and nothing else: enough to leave a
    /// "no link" state that no other signal can lift when no `[probe]` is
    /// configured, while selection keeps treating the uplink as unproven until
    /// the cooldown expires on its own.
    pub async fn report_downlink_delivery(&self, index: usize, transport: TransportKind) {
        self.report_liveness(index, transport, LivenessScope::Delivery).await
    }

    async fn report_liveness(&self, index: usize, transport: TransportKind, scope: LivenessScope) {
        let now = Instant::now();
        // Fast path: skip the write lock when we recently reported for this
        // transport. Read the stamp under the lock without cloning the whole
        // status — it owns several Vecs + a String, and this runs per downlink
        // chunk on the SOCKS relay.
        //
        // Skipping is only safe while there is nothing to repair. A standing
        // `Some(false)` verdict makes this report the one signal that can lift
        // it where no `[probe]` is configured, and the rate limit — meant to
        // spare a lock, not to gate health — would hold the tunnel at "no link"
        // for up to five seconds past the traffic disproving it. A failure
        // landing right after a chunk is exactly that case, so it is common.
        let can_skip = self.inner.with_status(index, |s| {
            let plane = s.of(transport);
            let recent = plane
                .last_active
                .is_some_and(|t| now.duration_since(t) < Duration::from_secs(5));
            recent && plane.healthy != Some(false)
        });
        if can_skip {
            return;
        }
        let uplink_name = self.inner.uplinks[index].name.clone();
        // Double-check after acquiring the write lock to avoid a race where
        // two callers both pass the fast-path read.
        let probe_enabled = self.inner.probe.enabled();
        let mut did_update = false;
        self.inner.with_status_mut(index, |status| {
            let needs_repair = status.of(transport).healthy == Some(false);
            let last = match transport {
                TransportKind::Tcp => &mut status.tcp.last_active,
                TransportKind::Udp => &mut status.udp.last_active,
            };
            if !needs_repair && last.is_some_and(|t| now.duration_since(t) < Duration::from_secs(5))
            {
                return;
            }
            *last = Some(now);
            did_update = true;
            // When probe is enabled it is the authoritative source of tcp_healthy /
            // udp_healthy.  Overriding it here would let an in-flight session on a
            // probe-marked-unhealthy uplink keep resetting the health flag to
            // Some(true), preventing the failover from taking effect in
            // active-passive / global scope.  When probe is disabled there is no
            // other health signal, so we update the health state from traffic.
            match transport {
                TransportKind::Tcp => {
                    // Real data flowing on this transport invalidates the
                    // runtime-failure streak regardless of who owns the health
                    // bit — even when probe is authoritative, we should not
                    // escalate to a health flip while the data path is alive.
                    // Session scope only: see `report_downlink_delivery` for why
                    // TUN downlink must not erase this evidence.
                    if scope == LivenessScope::Session {
                        status.tcp.consecutive_runtime_failures = 0;
                        status.tcp.chunk0_consecutive_failures = 0;
                    }
                    if !probe_enabled {
                        status.tcp.healthy = Some(true);
                        if scope == LivenessScope::Session {
                            status.tcp.consecutive_failures = 0;
                            // When probe is disabled active traffic is the only
                            // health signal, so clear the cooldown immediately.
                            status.tcp.cooldown_until = None;
                        }
                    }
                    // When probe is enabled it is the authoritative source of health.
                    // Do not clear the cooldown from in-flight traffic: a session
                    // that was established *before* a runtime failure and is still
                    // exchanging data does not prove the uplink is healthy for *new*
                    // sessions.  The probe wakeup fired at failure time will clear
                    // the cooldown within seconds once it confirms connectivity.
                    // Clearing it here would let new sessions route to a recently-
                    // failed uplink before the probe has had a chance to confirm.
                },
                TransportKind::Udp => {
                    if scope == LivenessScope::Session {
                        status.udp.consecutive_runtime_failures = 0;
                    }
                    if !probe_enabled {
                        status.udp.healthy = Some(true);
                        if scope == LivenessScope::Session {
                            status.udp.consecutive_failures = 0;
                            status.udp.cooldown_until = None;
                        }
                    }
                },
            }
        });
        if !did_update {
            return;
        }
        debug!(
            uplink = %uplink_name,
            transport = ?transport,
            scope = ?scope,
            "real traffic activity recorded"
        );
    }

    /// Called when the upstream WebSocket closes unexpectedly mid-session
    /// (server-initiated close, not a client disconnect).  Does not set a
    /// full runtime-failure cooldown — that would penalise the uplink for
    /// normal per-connection lifetime limits — but clears the activity
    /// timestamp so that the next probe cycle is not skipped.  This ensures
    /// the probe detects a downed server promptly instead of waiting for
    /// `probe.interval` of silence.
    ///
    /// Exception: when traffic was active very recently (within
    /// `failure_cooldown`), the timestamp is preserved.  Under load servers
    /// close connections frequently due to per-connection lifetime limits;
    /// clearing the timestamp each time would force probe cycles during the
    /// busiest moments, which risks false-negative health readings and
    /// spurious failovers.  The scheduled probe interval provides a more
    /// reliable signal once the burst subsides.
    pub async fn report_upstream_close(&self, index: usize, transport: TransportKind) {
        let now = Instant::now();
        let threshold = self.inner.load_balancing.failure_cooldown;
        self.inner.with_status_mut(index, |status| match transport {
            TransportKind::Tcp => {
                let recently_active = status
                    .tcp
                    .last_active
                    .is_some_and(|t| now.duration_since(t) < threshold);
                if !recently_active {
                    status.tcp.last_active = None;
                }
            },
            TransportKind::Udp => {
                let recently_active = status
                    .udp
                    .last_active
                    .is_some_and(|t| now.duration_since(t) < threshold);
                if !recently_active {
                    status.udp.last_active = None;
                }
            },
        });
    }

    /// Feed a connection-establishment latency sample into the RTT EWMA for
    /// the given uplink and transport.  Called when a fresh (non-standby)
    /// WebSocket connection is established so that real path quality is
    /// reflected in routing scores alongside probe-derived measurements.
    pub async fn report_connection_latency(
        &self,
        index: usize,
        transport: TransportKind,
        latency: Duration,
    ) {
        let alpha = self.inner.load_balancing.rtt_ewma_alpha;
        let now = Instant::now();
        self.inner.with_status_mut(index, |status| match transport {
            TransportKind::Tcp => {
                status.tcp.rtt_ewma.record(Some(latency), alpha, now);
            },
            TransportKind::Udp => {
                status.udp.rtt_ewma.record(Some(latency), alpha, now);
            },
        });
    }

    /// Wire-aware variant of [`Self::report_connection_latency`]: `wire == 0`
    /// delegates verbatim (primary's own `rtt_ewma` slot); `wire >= 1` folds
    /// the sample into that wire's per-fallback-wire RTT EWMA slot instead —
    /// the same slot the fallback-wire probe writes
    /// (`crate::manager::status::PerTransportStatus::fallback_rtt_ewma`, fed
    /// by `crate::manager::probe::wire`) — so a fallback dial's real
    /// connection latency feeds the same measurement the probe loop uses for
    /// scoring, rather than mis-parking it under primary's.
    pub async fn report_connection_latency_for_wire(
        &self,
        index: usize,
        transport: TransportKind,
        wire: u8,
        latency: Duration,
    ) {
        if wire == 0 {
            return self.report_connection_latency(index, transport, latency).await;
        }
        let alpha = self.inner.load_balancing.rtt_ewma_alpha;
        let now = Instant::now();
        self.inner.with_status_mut(index, |status| {
            let per = match transport {
                TransportKind::Tcp => &mut status.tcp,
                TransportKind::Udp => &mut status.udp,
            };
            per.record_fallback_wire_latency(wire, Some(latency), alpha, now);
        });
    }
}

#[cfg(test)]
#[path = "tests/failures.rs"]
mod tests;
