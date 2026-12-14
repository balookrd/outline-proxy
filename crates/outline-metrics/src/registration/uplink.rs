use std::collections::HashSet;
use std::sync::{Mutex, OnceLock};

use super::macros::register_labeled;
use prometheus::{GaugeVec, IntCounterVec, IntGaugeVec, Registry};

/// Maximum number of distinct normalized `detail` label values that the
/// `uplink_runtime_failure_other_details_total` metric may track globally.
///
/// `normalize_other_runtime_failure_detail` routes errors that did not match
/// any known signature through this limit.  Once `MAX_DETAIL_CARDINALITY`
/// unique values have been observed, further unseen values are replaced by the
/// sentinel `"other_overflow"` so that a burst of novel error texts cannot
/// cause unbounded growth in the Prometheus label cardinality.
///
/// 64 is intentionally conservative: any deployment with more than 64
/// distinct *un-classifiable* error patterns has a far bigger problem than
/// metric cardinality.
const MAX_DETAIL_CARDINALITY: usize = 64;

static DETAIL_SEEN: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();

pub fn normalize_other_runtime_failure_detail(error_text: &str) -> String {
    let normalized = normalize_detail_string(error_text);
    intern_detail(normalized)
}

/// Normalize an error string to a compact, metric-safe token.
/// Returns `[a-z_#]+`, max 48 characters, digits replaced by `#`.
fn normalize_detail_string(error_text: &str) -> String {
    let first_line = error_text
        .lines()
        .find(|line| !line.trim().is_empty())
        .unwrap_or("other");
    let mut normalized = String::with_capacity(first_line.len().min(48));
    let mut prev_underscore = false;
    for ch in first_line.to_ascii_lowercase().chars() {
        let mapped = if ch.is_ascii_alphabetic() {
            ch
        } else if ch.is_ascii_digit() {
            '#'
        } else {
            '_'
        };
        if mapped == '_' {
            if prev_underscore {
                continue;
            }
            prev_underscore = true;
        } else {
            prev_underscore = false;
        }
        normalized.push(mapped);
        if normalized.len() >= 48 {
            break;
        }
    }
    let normalized = normalized.trim_matches('_').chars().take(48).collect::<String>();
    if normalized.is_empty() {
        "other".to_string()
    } else {
        normalized
    }
}

/// Guard against unbounded Prometheus label cardinality.
///
/// Returns `detail` unchanged if it has been seen before or if the global
/// pool has not yet reached `MAX_DETAIL_CARDINALITY`.  Once the cap is hit,
/// any *new* unseen value is replaced by `"other_overflow"` so the number
/// of distinct `detail` label values emitted to Prometheus is bounded.
fn intern_detail(detail: String) -> String {
    let pool = DETAIL_SEEN.get_or_init(|| Mutex::new(HashSet::new()));
    // Unwrap: poisoning can only happen on panic inside the lock, which we
    // never do.  Recovering from a poisoned mutex is not worth the complexity.
    let mut seen = pool.lock().unwrap_or_else(|e| e.into_inner());
    if seen.contains(&detail) {
        return detail;
    }
    if seen.len() >= MAX_DETAIL_CARDINALITY {
        return "other_overflow".to_string();
    }
    seen.insert(detail.clone());
    detail
}

#[cfg(test)]
#[path = "tests/uplink.rs"]
mod tests;

pub(super) struct UplinkFields {
    pub(super) uplink_selected_total: IntCounterVec,
    pub(super) uplink_runtime_failures_total: IntCounterVec,
    pub(super) uplink_runtime_failures_suppressed_total: IntCounterVec,
    pub(super) uplink_runtime_failure_causes_total: IntCounterVec,
    pub(super) uplink_runtime_failure_signatures_total: IntCounterVec,
    pub(super) uplink_runtime_failure_other_details_total: IntCounterVec,
    pub(super) uplink_payload_integrity_errors_total: IntCounterVec,
    pub(super) uplink_failovers_total: IntCounterVec,
    pub(super) uplink_loss_failovers_total: IntCounterVec,
    pub(super) uplink_latency_failovers_total: IntCounterVec,
    pub(super) uplink_mid_session_retries_total: IntCounterVec,
    pub(super) uplink_health: GaugeVec,
    pub(super) uplink_health_effective: GaugeVec,
    pub(super) uplink_latency_seconds: GaugeVec,
    pub(super) uplink_rtt_ewma_seconds: GaugeVec,
    pub(super) uplink_active_wire_rtt_ewma_seconds: GaugeVec,
    pub(super) uplink_active_wire_rtt_age_seconds: GaugeVec,
    pub(super) uplink_carrier_loss_ratio: GaugeVec,
    pub(super) uplink_carrier_loss_observed_packets: GaugeVec,
    pub(super) uplink_loss_elevated_seconds: GaugeVec,
    pub(super) uplink_latency_elevated_seconds: GaugeVec,
    pub(super) uplink_latency_inflated_seconds: GaugeVec,
    pub(super) uplink_penalty_seconds: GaugeVec,
    pub(super) uplink_effective_latency_seconds: GaugeVec,
    pub(super) uplink_score_seconds: GaugeVec,
    pub(super) uplink_weight: GaugeVec,
    pub(super) uplink_enabled: IntGaugeVec,
    pub(super) uplink_cert_expiry_timestamp_seconds: GaugeVec,
    pub(super) uplink_cooldown_seconds: GaugeVec,
    pub(super) uplink_standby_ready: IntGaugeVec,
    pub(super) uplink_active_wire_index: IntGaugeVec,
    pub(super) uplink_active_wire_pin_remaining_seconds: GaugeVec,
    pub(super) uplink_mode_downgrade_remaining_seconds: GaugeVec,
    pub(super) uplink_mode_downgrade_capped_to_info: IntGaugeVec,
    pub(super) uplink_configured_fallbacks_count: IntGaugeVec,
    pub(super) selection_mode_info: IntGaugeVec,
    pub(super) routing_scope_info: IntGaugeVec,
    pub(super) group_bypass_active: IntGaugeVec,
    pub(super) global_active_uplink_info: IntGaugeVec,
    pub(super) per_uplink_active_uplink_info: IntGaugeVec,
    pub(super) sticky_routes_total: IntGaugeVec,
    pub(super) sticky_routes_by_uplink: IntGaugeVec,
    pub(super) uplink_fingerprint_profile_strategy_info: IntGaugeVec,
    pub(super) uplink_open_connections: IntGaugeVec,
    pub(super) uplink_connection_close_total: IntCounterVec,
    pub(super) socks_tcp_strict_aborts_total: IntCounterVec,
    pub(super) soft_switch_total: IntCounterVec,
    pub(super) uplink_reselect_total: IntCounterVec,
    pub(super) resume_lookup_total: IntCounterVec,
}

pub(super) fn build(registry: &Registry) -> UplinkFields {
    let uplink_selected_total = register_labeled!(
        registry,
        IntCounterVec,
        "outline_ws_uplink_selected_total",
        "Times an uplink was selected for a transport.",
        ["transport", "group", "uplink"]
    );
    let uplink_runtime_failures_total = register_labeled!(
        registry,
        IntCounterVec,
        "outline_ws_uplink_runtime_failures_total",
        "Runtime transport failures by uplink.",
        ["transport", "group", "uplink"]
    );
    let uplink_runtime_failures_suppressed_total = register_labeled!(
        registry,
        IntCounterVec,
        "outline_ws_uplink_runtime_failures_suppressed_total",
        "Runtime failures observed while the uplink was already in cooldown.",
        ["transport", "group", "uplink"]
    );
    let uplink_runtime_failure_causes_total = register_labeled!(
        registry,
        IntCounterVec,
        "outline_ws_uplink_runtime_failure_causes_total",
        "Runtime transport failures by uplink and classified cause.",
        ["transport", "group", "uplink", "cause"]
    );
    let uplink_runtime_failure_signatures_total = register_labeled!(
        registry,
        IntCounterVec,
        "outline_ws_uplink_runtime_failure_signatures_total",
        "Runtime transport failures by uplink and normalized failure signature.",
        ["transport", "group", "uplink", "signature"]
    );
    let uplink_runtime_failure_other_details_total = register_labeled!(
        registry,
        IntCounterVec,
        "outline_ws_uplink_runtime_failure_other_details_total",
        "Runtime transport failures that remained in the 'other' bucket, grouped by a normalized raw detail signature.",
        ["transport", "group", "uplink", "detail"]
    );
    let uplink_payload_integrity_errors_total = register_labeled!(
        registry,
        IntCounterVec,
        "outline_ws_uplink_payload_integrity_errors_total",
        "Datagrams/streams that failed payload integrity (AEAD open, truncated datagram, SS2022 replay or reorder) on an uplink. Deliberately NOT counted as a runtime failure: the payload was corrupt, the carrier was not, so these take no cooldown and drive no carrier downgrade.",
        ["transport", "group", "uplink", "cause"]
    );
    let uplink_failovers_total = register_labeled!(
        registry,
        IntCounterVec,
        "outline_ws_uplink_failovers_total",
        "Runtime failovers from one uplink to another.",
        ["transport", "group", "from_uplink", "to_uplink"]
    );
    let uplink_loss_failovers_total = register_labeled!(
        registry,
        IntCounterVec,
        "outline_ws_uplink_loss_failovers_total",
        "Strict-mode active-uplink switches caused by loss_failover_ratio / loss_failover_secs \
         (a pinned active uplink that has been continuously carrying packet loss above the \
         configured ratio, past the configured duration, yielded to a clean sibling). Distinct \
         from outline_ws_uplink_failovers_total, which counts data-plane / runtime failovers, \
         not this strict-mode active-slot switch. `transport` is the transport whose loss \
         episode actually gated the decision, not necessarily the transport of the dispatch \
         that triggered this reassessment — under routing_scope = \"global\" the gate is \
         always TCP, so a UDP dispatch that surfaces a TCP-loss-driven switch is counted \
         under transport=\"tcp\", not \"udp\".",
        ["transport", "group", "from_uplink", "to_uplink"]
    );
    let uplink_latency_failovers_total = register_labeled!(
        registry,
        IntCounterVec,
        "outline_ws_uplink_latency_failovers_total",
        "Strict-mode active-uplink switches caused by latency_failover_delta_ms / \
         latency_failover_secs (a pinned active uplink whose latency continuously exceeded \
         the fastest healthy stable sibling beyond the configured threshold). `transport` is \
         the gate transport that made the decision.",
        ["transport", "group", "from_uplink", "to_uplink"]
    );
    let uplink_mid_session_retries_total = register_labeled!(
        registry,
        IntCounterVec,
        "outline_ws_uplink_mid_session_retries_total",
        "Ack-Prefix Protocol mid-session retries on the pinned-relay uplink path, by outcome. \
         `success` = redial + replay completed and the relay continued; `failed_redial` = the \
         redial itself failed (no new transport to migrate to); `failed_replay` = redial \
         succeeded but the server's reported `up_acked` offset fell outside the local ring \
         buffer; `buffer_overflow` = a single uplink chunk exceeded the buffer cap so the \
         retry budget for the session was burned without a redial attempt.",
        ["transport", "group", "uplink", "outcome"]
    );
    let uplink_health = register_labeled!(
        registry,
        GaugeVec,
        "outline_ws_uplink_health",
        "Probe-confirmed uplink health by transport. Reflects only the primary wire's probe verdict; an uplink whose primary is down but whose fallback is delivering traffic still shows 0 here.",
        ["group", "transport", "uplink"]
    );
    let uplink_health_effective = register_labeled!(
        registry,
        GaugeVec,
        "outline_ws_uplink_health_effective",
        "Effective uplink health by transport: 1 when probe-confirmed OR (for uplinks with at least one fallback) when any wire has dialed successfully within the runtime-failure window. The 'is this uplink delivering traffic?' signal that dashboards should prefer; equals `outline_ws_uplink_health` for single-wire uplinks.",
        ["group", "transport", "uplink"]
    );
    let uplink_latency_seconds = register_labeled!(
        registry,
        GaugeVec,
        "outline_ws_uplink_latency_seconds",
        "Last observed uplink probe latency.",
        ["group", "transport", "uplink"]
    );
    let uplink_rtt_ewma_seconds = register_labeled!(
        registry,
        GaugeVec,
        "outline_ws_uplink_rtt_ewma_seconds",
        "EWMA RTT latency on the primary wire (kept for backward compatibility — \
         see active_wire_rtt_ewma_seconds for the wire actually carrying traffic).",
        ["group", "transport", "uplink"]
    );
    // Latency of the wire that **new sessions currently land on**.
    // Equals `rtt_ewma_seconds` while `active_wire == 0`; on a fallback
    // it reads the corresponding per-fallback-wire EWMA slot. Lets
    // operators alert / graph against the carrier actually in use rather
    // than primary's (potentially stale, potentially belonging to a now-
    // broken wire) measurement.
    let uplink_active_wire_rtt_ewma_seconds = register_labeled!(
        registry,
        GaugeVec,
        "outline_ws_uplink_active_wire_rtt_ewma_seconds",
        "EWMA RTT latency of the wire currently carrying traffic on this uplink \
         (primary's EWMA when active_wire == 0, the matching fallback's slot otherwise). \
         Absent once the slot has gone unmeasured for four rtt_ewma_halflife periods — \
         at that point there is no current measurement for this wire, and ranking has \
         moved on down the chain (see outline_ws_uplink_latency_inflated_seconds).",
        ["group", "transport", "uplink"]
    );
    // Age of the measurement behind the gauge above. Without it, a gap
    // between the measured and the ranked latency has two indistinguishable
    // causes — carrier-loss inflation of a fresh sample, or age-weighting of
    // a stale one — and the 2026-08-10 field incident showed that telling
    // them apart from the metrics alone was impossible.
    let uplink_active_wire_rtt_age_seconds = register_labeled!(
        registry,
        GaugeVec,
        "outline_ws_uplink_active_wire_rtt_age_seconds",
        "Age of the RTT measurement behind outline_ws_uplink_active_wire_rtt_ewma_seconds. \
         Ranking weights that measurement by 0.5^(age / rtt_ewma_halflife), so a large age \
         here explains a ranked latency that has drifted away from the measured one. Absent \
         when the wire has never been measured.",
        ["group", "transport", "uplink"]
    );
    let uplink_carrier_loss_ratio = register_labeled!(
        registry,
        GaugeVec,
        "outline_ws_uplink_carrier_loss_ratio",
        "Smoothed packet-loss ratio measured on the carrier of the wire currently \
         carrying traffic (QUIC lost/sent, TCP retransmits/segments out). Absent \
         when no sampling window has cleared the minimum-volume threshold. When a \
         wire's tcp and udp planes share one carrier, the two series are the same \
         carrier measured twice, not independent readings.",
        ["group", "transport", "uplink"]
    );
    let uplink_carrier_loss_observed_packets = register_labeled!(
        registry,
        GaugeVec,
        "outline_ws_uplink_carrier_loss_observed_packets",
        "Packets observed behind outline_ws_uplink_carrier_loss_ratio — how much \
         traffic the loss verdict is based on. Duplicated across tcp/udp when both \
         planes share one carrier (compare outline_ws_uplink_active_wire_index).",
        ["group", "transport", "uplink"]
    );
    let uplink_loss_elevated_seconds = register_labeled!(
        registry,
        GaugeVec,
        "outline_ws_uplink_loss_elevated_seconds",
        "How long the active-wire loss ratio has been continuously above \
         loss_failover_ratio (the loss-driven strict-mode failover episode). Absent while no \
         episode is running. Compare against loss_failover_secs to see how close an uplink is \
         to a loss-driven failover before it fires.",
        ["group", "transport", "uplink"]
    );
    let uplink_latency_elevated_seconds = register_labeled!(
        registry,
        GaugeVec,
        "outline_ws_uplink_latency_elevated_seconds",
        "How long the active uplink's latency has continuously exceeded the fastest healthy \
         stable sibling beyond latency_failover_delta_ms / latency_failover_ratio. Absent \
         when latency failover is disabled; 0 when armed with no active episode.",
        ["group", "transport", "uplink"]
    );
    let uplink_latency_inflated_seconds = register_labeled!(
        registry,
        GaugeVec,
        "outline_ws_uplink_latency_inflated_seconds",
        "Latency selection actually ranks by: the active wire's RTT EWMA, falling back \
         to primary's EWMA and then the last probe sample, after carrier-loss \
         inflation. At loss_latency_penalty_k = 0 this is that base latency \
         uninflated — but it can still be present when \
         outline_ws_uplink_active_wire_rtt_ewma_seconds is absent, e.g. right after a \
         wire flip before the active wire has its own RTT sample.",
        ["group", "transport", "uplink"]
    );
    let uplink_penalty_seconds = register_labeled!(
        registry,
        GaugeVec,
        "outline_ws_uplink_penalty_seconds",
        "Current failure penalty applied to an uplink.",
        ["group", "transport", "uplink"]
    );
    let uplink_effective_latency_seconds = register_labeled!(
        registry,
        GaugeVec,
        "outline_ws_uplink_effective_latency_seconds",
        "Latency used for uplink ranking, including penalty.",
        ["group", "transport", "uplink"]
    );
    let uplink_score_seconds = register_labeled!(
        registry,
        GaugeVec,
        "outline_ws_uplink_score_seconds",
        "Final weighted uplink selection score.",
        ["group", "transport", "uplink"]
    );
    let uplink_weight = register_labeled!(
        registry,
        GaugeVec,
        "outline_ws_uplink_weight",
        "Configured static weight for each uplink.",
        ["group", "uplink"]
    );
    // Published for every configured uplink, disabled ones included — that is
    // the whole point. An operator switching an uplink off via the dashboard
    // takes it out of the probe loop, so its `uplink_health` series stops
    // appearing entirely, and "switched off by hand" becomes indistinguishable
    // from "not probed yet" or "metrics broken". This series says which it is.
    let uplink_enabled = register_labeled!(
        registry,
        IntGaugeVec,
        "outline_ws_uplink_enabled",
        "Whether an uplink is administratively enabled (1) or switched off by an operator via \
         /control/uplink_enabled (0). Runtime state, not persisted across restarts.",
        ["group", "uplink"]
    );
    let uplink_cert_expiry_timestamp_seconds = register_labeled!(
        registry,
        GaugeVec,
        "outline_ws_uplink_cert_expiry_timestamp_seconds",
        "notAfter of the soonest-expiring TLS certificate among an uplink's \
         endpoints, as a Unix timestamp in seconds. Absent until the first \
         cert check completes or for uplinks with no TLS endpoint.",
        ["group", "uplink", "endpoint"]
    );
    let uplink_cooldown_seconds = register_labeled!(
        registry,
        GaugeVec,
        "outline_ws_uplink_cooldown_seconds",
        "Remaining cooldown time for an uplink.",
        ["group", "transport", "uplink"]
    );
    let uplink_standby_ready = register_labeled!(
        registry,
        IntGaugeVec,
        "outline_ws_uplink_standby_ready",
        "Currently available warm-standby websocket connections.",
        ["group", "transport", "uplink"]
    );
    let uplink_active_wire_index = register_labeled!(
        registry,
        IntGaugeVec,
        "outline_ws_uplink_active_wire_index",
        "Index into [primary, fallbacks[0], fallbacks[1], ...] of the wire that new sessions on this uplink+transport currently start with. 0 = primary; non-zero = sticky-fallback after consecutive primary failures. Always 0 for uplinks declared without `[[outline.uplinks.fallbacks]]`.",
        ["group", "transport", "uplink"]
    );
    let uplink_active_wire_pin_remaining_seconds = register_labeled!(
        registry,
        GaugeVec,
        "outline_ws_uplink_active_wire_pin_remaining_seconds",
        "Seconds remaining on the active-wire auto-failback pin for this uplink+transport. Visible only while a non-primary wire is sticky; the metric is cleared once the pin expires and active snaps back to primary.",
        ["group", "transport", "uplink"]
    );
    let uplink_configured_fallbacks_count = register_labeled!(
        registry,
        IntGaugeVec,
        "outline_ws_uplink_configured_fallbacks",
        "Number of fallback transports declared under `[[outline.uplinks.fallbacks]]` for this uplink. Identity-level (no transport label).",
        ["group", "uplink"]
    );
    let uplink_mode_downgrade_remaining_seconds = register_labeled!(
        registry,
        GaugeVec,
        "outline_ws_uplink_mode_downgrade_remaining_seconds",
        "Seconds remaining on the per-uplink mode-downgrade window for this transport. \
         Visible only while a window is active (runtime-failure / probe-failure / \
         silent-fallback have set or extended `mode_downgrade_until`); the metric \
         is cleared once the window expires. Manual switch via the control plane \
         resets this to 0 instantly.",
        ["group", "transport", "uplink"]
    );
    let uplink_mode_downgrade_capped_to_info = register_labeled!(
        registry,
        IntGaugeVec,
        "outline_ws_uplink_mode_downgrade_capped_to_info",
        "Family-aware ceiling carrier the dispatcher returns from `effective_*_mode` \
         while the per-uplink mode-downgrade window is active. The label `mode` \
         carries the capped carrier (one of `ws_h2`, `ws_h1`, `xhttp_h2`, `xhttp_h1`, \
         `quic`); the gauge is 1 on the active cap and 0 on every other mode. All \
         labels are 0 when no cap is set.",
        ["group", "transport", "uplink", "mode"]
    );
    let selection_mode_info = register_labeled!(
        registry,
        IntGaugeVec,
        "outline_ws_selection_mode_info",
        "Configured load-balancing selection mode.",
        ["group", "mode"]
    );
    let routing_scope_info = register_labeled!(
        registry,
        IntGaugeVec,
        "outline_ws_routing_scope_info",
        "Configured routing scope.",
        ["group", "scope"]
    );
    let group_bypass_active = register_labeled!(
        registry,
        IntGaugeVec,
        "outline_ws_group_bypass_active",
        "1 while the group's `bypass_when_down` is diverting new flows of this \
         transport direct (tunnel bypass) because the group has no healthy uplink, \
         0 while traffic is tunnelling normally. Published only for groups with \
         `bypass_when_down = true` — absence of the series means the option is off. \
         The TUN path bypasses only when both transports read 1.",
        ["group", "transport"]
    );
    let global_active_uplink_info = register_labeled!(
        registry,
        IntGaugeVec,
        "outline_ws_global_active_uplink_info",
        "Currently selected active uplink for global routing scope.",
        ["group", "uplink"]
    );
    let per_uplink_active_uplink_info = register_labeled!(
        registry,
        IntGaugeVec,
        "outline_ws_per_uplink_active_uplink_info",
        "Currently selected active uplink per transport protocol for per_uplink routing scope.",
        ["group", "transport", "uplink"]
    );
    let sticky_routes_total = register_labeled!(
        registry,
        IntGaugeVec,
        "outline_ws_sticky_routes",
        "Current number of sticky routes per uplink group.",
        ["group"]
    );
    let sticky_routes_by_uplink = register_labeled!(
        registry,
        IntGaugeVec,
        "outline_ws_sticky_routes_by_uplink",
        "Current number of sticky routes pinned to each uplink.",
        ["group", "uplink"]
    );
    let uplink_fingerprint_profile_strategy_info = register_labeled!(
        registry,
        IntGaugeVec,
        "outline_ws_uplink_fingerprint_profile_strategy_info",
        "Effective browser-fingerprint diversification strategy for this uplink. \
         The label `strategy` is one of `none`, `per_host_stable`, `random`; \
         the gauge is 1 on the active strategy and 0 on the others. Effective \
         means the per-uplink override if set, otherwise the process-wide \
         default wired by `--fingerprint-profile` / top-level \
         `fingerprint_profile`.",
        ["group", "uplink", "strategy"]
    );
    let uplink_open_connections = register_labeled!(
        registry,
        IntGaugeVec,
        "outline_ws_uplink_open_connections",
        "Currently open upstream transports attributed to this uplink, by transport \
         (`tcp`/`udp`). Incremented when a connection is dialled through the uplink, \
         decremented on close. In `Global` / `PerUplink` `active_passive` modes the \
         ingress layer aborts established sessions on switch (SOCKS5 sends TCP RST \
         and TUN sends RST+ACK), so a sustained non-zero reading on a non-active \
         uplink usually points at a stuck transport (drop is still in flight, \
         half-closed downlink waiting on `post_client_eof_downstream`, etc.) rather \
         than the by-design migration gap. Cross-reference with \
         `outline_ws_global_active_uplink_info` / \
         `outline_ws_per_uplink_active_uplink_info` and \
         `outline_ws_socks_tcp_strict_aborts_total` — see the dashboard panel \
         `Inactive uplink open connections (leak)`.",
        ["group", "transport", "uplink"]
    );
    let uplink_connection_close_total = register_labeled!(
        registry,
        IntCounterVec,
        "outline_ws_uplink_connection_close_total",
        "Upstream transports closed, classified by whether the uplink they were dialled \
         through was still the active one at close time. `classification` is \
         `active` when the uplink was still active, `inactive` when the active pointer \
         had flipped to a different uplink in the meantime (the connection was a \
         stranded survivor of a switchover), or `unknown` when no active-uplink snapshot \
         was available (e.g. `PerFlow` scope where the concept does not apply). \
         `rate(... {classification=\"inactive\"}[5m])` measures the speed at which \
         leaked sessions drain after a switchover.",
        ["group", "transport", "uplink", "classification"]
    );
    let socks_tcp_strict_aborts_total = register_labeled!(
        registry,
        IntCounterVec,
        "outline_ws_socks_tcp_strict_aborts_total",
        "SOCKS5 TCP sessions forcibly terminated because the group is in \
         `active_passive` mode and the active uplink changed away from the one the \
         session was pinned to. The session is closed with TCP RST so the client \
         reconnects through the new active uplink (egress consistency). `reason` mirrors \
         the TUN-side event labels: `global_switch` for an active-uplink flip.",
        ["group", "uplink", "reason"]
    );
    let soft_switch_total = register_labeled!(
        registry,
        IntCounterVec,
        "outline_ws_soft_switch_total",
        "Operator-triggered cluster soft-switch migrations attempted per session, by \
         outcome. Only counted once an operator soft switch is in effect for the group \
         (`shared_resume` cluster). `migrated` = the session moved to the new edge \
         cross-node (resume redial + replay succeeded); `redial_failed` = the migration \
         redial failed, so the session falls back to an RST teardown and reconnects; \
         `not_ws_family` = the new active uplink is not SS/VLESS-over-WS so it cannot \
         present the group resume id; `no_candidate` = the new active index resolved to \
         no dial candidate; `same_uplink` = the switch target equals the session's \
         current uplink (no-op).",
        ["group", "outcome"]
    );
    let uplink_reselect_total = register_labeled!(
        registry,
        IntCounterVec,
        "outline_ws_uplink_reselect_total",
        "Scheduled / manual weighted-random re-selection of the strict active uplink, by \
         outcome. `switched` = the active slot moved to a new weighted-random pick (the \
         current active is always excluded — a forced rotation); `no_candidate` = no \
         healthy, enabled, off-cooldown candidate besides the current active existed, \
         nothing changed; `skipped` = the group is not in active_passive mode, or its \
         routing scope has no single strict active slot to rotate (only global / \
         per_uplink have one).",
        ["group", "outcome"]
    );
    let resume_lookup_total = register_labeled!(
        registry,
        IntCounterVec,
        "outline_ws_resume_lookup_total",
        "Resume-cache lookups when dialing an uplink wire, by transport, scope and \
         result. `scope=group` means the resume id is shared across the group's edges \
         (cluster `shared_resume`) so a `hit` is a cross-node-capable resume presented \
         to whichever edge the wire landed on; `scope=uplink` is the standalone \
         per-uplink resume. `result=hit` = a stored Session ID was presented (a resume \
         attempt); `miss` = none was cached (a fresh session).",
        ["transport", "scope", "result"]
    );

    UplinkFields {
        uplink_selected_total,
        uplink_runtime_failures_total,
        uplink_runtime_failures_suppressed_total,
        uplink_runtime_failure_causes_total,
        uplink_runtime_failure_signatures_total,
        uplink_runtime_failure_other_details_total,
        uplink_payload_integrity_errors_total,
        uplink_failovers_total,
        uplink_loss_failovers_total,
        uplink_latency_failovers_total,
        uplink_mid_session_retries_total,
        uplink_health,
        uplink_health_effective,
        uplink_latency_seconds,
        uplink_rtt_ewma_seconds,
        uplink_active_wire_rtt_ewma_seconds,
        uplink_active_wire_rtt_age_seconds,
        uplink_carrier_loss_ratio,
        uplink_carrier_loss_observed_packets,
        uplink_loss_elevated_seconds,
        uplink_latency_elevated_seconds,
        uplink_latency_inflated_seconds,
        uplink_penalty_seconds,
        uplink_effective_latency_seconds,
        uplink_score_seconds,
        uplink_weight,
        uplink_enabled,
        uplink_cert_expiry_timestamp_seconds,
        uplink_cooldown_seconds,
        uplink_standby_ready,
        uplink_active_wire_index,
        uplink_active_wire_pin_remaining_seconds,
        uplink_mode_downgrade_remaining_seconds,
        uplink_mode_downgrade_capped_to_info,
        uplink_configured_fallbacks_count,
        selection_mode_info,
        routing_scope_info,
        group_bypass_active,
        global_active_uplink_info,
        per_uplink_active_uplink_info,
        sticky_routes_total,
        sticky_routes_by_uplink,
        uplink_fingerprint_profile_strategy_info,
        uplink_open_connections,
        uplink_connection_close_total,
        socks_tcp_strict_aborts_total,
        soft_switch_total,
        uplink_reselect_total,
        resume_lookup_total,
    }
}
