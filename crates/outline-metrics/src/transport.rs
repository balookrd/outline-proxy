use super::METRICS;
use prometheus::IntCounter;
use std::sync::LazyLock;
use std::time::Duration;

pub const DIRECT_UPLINK_LABEL: &str = "direct";
/// Group label used for traffic that routes outside all uplinks (direct route).
/// Kept distinct from uplink group names so Grafana can separate direct
/// traffic from tunnelled traffic by the `group` dimension alone.
pub const DIRECT_GROUP_LABEL: &str = "direct";

pub fn record_transport_connect(source: &'static str, mode: &'static str, result: &'static str) {
    METRICS
        .transport_connects_total
        .with_label_values(&[source, mode, result])
        .inc();
}

pub fn add_transport_connects_active(source: &'static str, mode: &'static str, delta: i64) {
    METRICS
        .transport_connects_active
        .with_label_values(&[source, mode])
        .add(delta);
}

/// Record a WebSocket carrier writer task stopping because a sink write failed.
///
/// `writer` names the writer (`"ss"` for the SS-over-WS writer, `"frame"` for
/// the VLESS / datagram frame writer) and `reason` is `"peer_closed"` when the
/// carrier was already closed (the routine case, logged at debug) or `"error"`
/// for a genuine write failure (still logged at warn). Both label sets are
/// closed compile-time constants — four series in total.
pub fn record_carrier_writer_termination(writer: &'static str, reason: &'static str) {
    METRICS
        .carrier_writer_terminations_total
        .with_label_values(&[writer, reason])
        .inc();
}

/// Label for endpoints dialed by the pooled WS-over-H3 carrier.
pub const H3_ENDPOINT_KIND_WS: &str = "ws_h3";
/// Label for endpoints dialed by an XHTTP-over-H3 session.
pub const H3_ENDPOINT_KIND_XHTTP: &str = "xhttp_h3";
/// Label for endpoints dialed by an OWF-over-H3 session.
pub const H3_ENDPOINT_KIND_OWF: &str = "owf_h3";

/// A QUIC client endpoint was bound. Paired with
/// [`record_h3_endpoint_closed`] by an RAII guard in `outline-transport`, so
/// the gauge counts endpoints that are actually alive.
pub fn record_h3_endpoint_opened(kind: &'static str) {
    METRICS.h3_endpoints_active.with_label_values(&[kind]).inc();
}

/// A QUIC client endpoint was dropped, closing its UDP socket.
pub fn record_h3_endpoint_closed(kind: &'static str) {
    METRICS.h3_endpoints_active.with_label_values(&[kind]).dec();
}

/// Publish one pool's census: `busy` carriers are carrying traffic, `idle`
/// ones hold an endpoint while carrying nothing. `kind` matches the label used
/// by [`record_h3_endpoint_opened`], so the two gauges join. Called from the
/// maintenance sweep, which already walks each pool.
pub fn set_h3_pool_carriers(kind: &'static str, idle: usize, busy: usize) {
    METRICS
        .h3_pool_carriers
        .with_label_values(&[kind, "idle"])
        .set(i64::try_from(idle).unwrap_or(i64::MAX));
    METRICS
        .h3_pool_carriers
        .with_label_values(&[kind, "busy"])
        .set(i64::try_from(busy).unwrap_or(i64::MAX));
}

/// A pooled carrier was opened by a fresh dial. Pair with
/// [`record_h3_carrier_reaped`]: a node where the two track each other is
/// paying handshakes to reclaim memory it needs again moments later.
pub fn record_h3_carrier_dialed(kind: &'static str) {
    METRICS.h3_carriers_dialed_total.with_label_values(&[kind]).inc();
}

/// A QUIC dial started extra handshakes from fresh source ports; `extra_won`
/// says whether one of them finished before the first attempt.
pub fn record_quic_dial_hedge(kind: &'static str, extra_won: bool) {
    let result = if extra_won { "won" } else { "lost" };
    METRICS
        .quic_dial_hedges_total
        .with_label_values(&[kind, result])
        .inc();
}

/// An idle pooled carrier was closed and its endpoint released.
pub fn record_h3_carrier_reaped(kind: &'static str) {
    METRICS.h3_carriers_reaped_total.with_label_values(&[kind]).inc();
}

/// Observes how many streams a pooled H3 carrier served over its lifetime
/// (`stat="opened"`) and its peak number of simultaneously active streams
/// (`stat="peak"`). Recorded when the carrier is dropped, so the histogram
/// exposes connection fan-out and slot packing without a per-session gauge.
pub fn record_h3_carrier_streams(kind: &'static str, opened: u64, peak: u64) {
    METRICS
        .h3_carrier_streams
        .with_label_values(&[kind, "opened"])
        .observe(opened as f64);
    METRICS
        .h3_carrier_streams
        .with_label_values(&[kind, "peak"])
        .observe(peak as f64);
}

/// Publishes the number of streams currently active on pooled H3 carriers for
/// one pool. Updated by the pool maintenance sweep alongside the carrier
/// census (`set_h3_pool_carriers`); scaled to zero on pool clear.
pub fn set_h3_pool_active_streams(kind: &'static str, active: u64) {
    METRICS
        .h3_pool_active_streams
        .with_label_values(&[kind])
        .set(i64::try_from(active).unwrap_or(i64::MAX));
}

pub fn record_upstream_transport(
    source: &'static str,
    protocol: &'static str,
    result: &'static str,
) {
    METRICS
        .upstream_transports_total
        .with_label_values(&[source, protocol, result])
        .inc();
}

pub fn add_upstream_transports_active(source: &'static str, protocol: &'static str, delta: i64) {
    METRICS
        .upstream_transports_active
        .with_label_values(&[source, protocol])
        .add(delta);
}

/// Adjust the per-uplink open-connection gauge. `transport` is the wire-side
/// label (`"tcp"` or `"udp"`); `delta` is `+1` on dial completion and `-1`
/// on close.
///
/// The gauge is the principal observability hook for "stranded sessions on
/// non-active uplinks" in `Global` / `PerUplink` modes — see
/// [`record_uplink_connection_close`] for the matching close-time counter.
pub fn add_uplink_open_connections(group: &str, transport: &str, uplink: &str, delta: i64) {
    METRICS
        .uplink_open_connections
        .with_label_values(&[group, transport, uplink])
        .add(delta);
}

/// Record an upstream-transport close, classified against the currently-active
/// uplink for this group + transport. `classification` should be one of
/// `"active"`, `"inactive"`, or `"unknown"`; passing other strings is allowed
/// but defeats the dashboard panel `Inactive uplink leak rate`.
///
/// Callers that own a binding should consult [`current_active_uplink`] and
/// pass the resolved tag rather than asserting against a stale snapshot.
///
/// [`current_active_uplink`]: crate::current_active_uplink
pub fn record_uplink_connection_close(
    group: &str,
    transport: &str,
    uplink: &str,
    classification: &'static str,
) {
    METRICS
        .uplink_connection_close_total
        .with_label_values(&[group, transport, uplink, classification])
        .inc();
}

pub fn record_request(command: &'static str) {
    METRICS.socks_requests_total.with_label_values(&[command]).inc();
}

pub fn add_bytes(
    protocol: &'static str,
    direction: &'static str,
    group: &str,
    uplink: &str,
    bytes: usize,
) {
    METRICS
        .bytes_total
        .with_label_values(&[protocol, direction, group, uplink])
        .inc_by(u64::try_from(bytes).unwrap_or(u64::MAX));
}

pub fn add_udp_datagram(direction: &'static str, group: &str, uplink: &str) {
    METRICS
        .udp_datagrams_total
        .with_label_values(&[direction, group, uplink])
        .inc();
}

// ── Pre-resolved byte / datagram counter handles ───────────────────────────
//
// `add_bytes` / `add_udp_datagram` hash their label tuple and probe the
// registry on every chunk / datagram. The relay hot paths resolve the concrete
// `IntCounter` once (per flow / per task / per uplink) via the handles below
// and then only touch the atomic, dropping the per-frame label hashing that
// the CPU audit flagged as the top data-plane cost. See
// [`crate::FailoverCounter`] for the mid-flow failover re-resolve invariant and
// the counter-vs-histogram caching caveat.

/// Pre-resolved [`outline_ws_bytes_total`] handle for one
/// `(protocol, direction, group, uplink)` series. Resolve once with
/// [`flow_bytes_counter`] and call [`add`](Self::add) on the hot loop; the
/// exported value is identical to the per-call [`add_bytes`] path.
///
/// [`outline_ws_bytes_total`]: crate
#[derive(Clone)]
pub struct FlowBytesCounter(IntCounter);

impl FlowBytesCounter {
    /// Adds `bytes` to the resolved counter (saturating at `u64::MAX`), exactly
    /// as [`add_bytes`] does.
    #[inline]
    pub fn add(&self, bytes: usize) {
        self.0.inc_by(u64::try_from(bytes).unwrap_or(u64::MAX));
    }
}

/// Resolves the [`FlowBytesCounter`] for one label tuple. The series and value
/// are identical to [`add_bytes`]; this only pre-pays the registry lookup so a
/// hot loop can cache the handle.
pub fn flow_bytes_counter(
    protocol: &str,
    direction: &str,
    group: &str,
    uplink: &str,
) -> FlowBytesCounter {
    FlowBytesCounter(
        METRICS
            .bytes_total
            .with_label_values(&[protocol, direction, group, uplink]),
    )
}

/// Pre-resolved datagram + byte counter pair for one UDP `(direction, group,
/// uplink)`. Every UDP relay site bumps both `outline_ws_udp_datagrams_total`
/// and `outline_ws_bytes_total{protocol="udp"}`, so they are bundled to resolve
/// together and stay in lock-step. Both are `IntCounter`s (cache-safe).
#[derive(Clone)]
pub struct UdpFlowCounters {
    datagrams: IntCounter,
    bytes: IntCounter,
}

impl UdpFlowCounters {
    /// Records one datagram carrying `bytes` payload — mirrors
    /// [`add_udp_datagram`] plus [`add_bytes`]`("udp", …)` in a single call.
    #[inline]
    pub fn record(&self, bytes: usize) {
        self.datagrams.inc();
        self.bytes.inc_by(u64::try_from(bytes).unwrap_or(u64::MAX));
    }
}

/// Resolves the [`UdpFlowCounters`] pair for one UDP label tuple. Equivalent to
/// resolving `udp_datagrams_total{direction,group,uplink}` and
/// `bytes_total{protocol="udp",direction,group,uplink}`.
pub fn udp_flow_counters(direction: &str, group: &str, uplink: &str) -> UdpFlowCounters {
    UdpFlowCounters {
        datagrams: METRICS
            .udp_datagrams_total
            .with_label_values(&[direction, group, uplink]),
        bytes: METRICS
            .bytes_total
            .with_label_values(&["udp", direction, group, uplink]),
    }
}

// Direct-route traffic carries the constant `(group, uplink) = (direct,
// direct)` labels, so its handles are process-global. Back each of the four
// cells with a `LazyLock` so a per-datagram direct read-loop (which has no
// per-task local to cache in) resolves the handle exactly once.
static DIRECT_TCP_UP: LazyLock<FlowBytesCounter> =
    LazyLock::new(|| flow_bytes_counter("tcp", "up", DIRECT_GROUP_LABEL, DIRECT_UPLINK_LABEL));
static DIRECT_TCP_DOWN: LazyLock<FlowBytesCounter> =
    LazyLock::new(|| flow_bytes_counter("tcp", "down", DIRECT_GROUP_LABEL, DIRECT_UPLINK_LABEL));
static DIRECT_UDP_UP: LazyLock<UdpFlowCounters> =
    LazyLock::new(|| udp_flow_counters("up", DIRECT_GROUP_LABEL, DIRECT_UPLINK_LABEL));
static DIRECT_UDP_DOWN: LazyLock<UdpFlowCounters> =
    LazyLock::new(|| udp_flow_counters("down", DIRECT_GROUP_LABEL, DIRECT_UPLINK_LABEL));

/// Cached [`FlowBytesCounter`] for direct-route TCP traffic. `direction` is
/// `"up"` (client→target) or `"down"` (target→client); any other value maps to
/// `"down"`.
pub fn direct_tcp_bytes(direction: &str) -> &'static FlowBytesCounter {
    match direction {
        "up" => &DIRECT_TCP_UP,
        _ => &DIRECT_TCP_DOWN,
    }
}

/// Cached [`UdpFlowCounters`] for direct-route UDP traffic. `direction` is
/// `"up"` / `"down"` as in [`direct_tcp_bytes`].
pub fn direct_udp_counters(direction: &str) -> &'static UdpFlowCounters {
    match direction {
        "up" => &DIRECT_UDP_UP,
        _ => &DIRECT_UDP_DOWN,
    }
}

pub fn record_dropped_oversized_udp_packet(direction: &'static str, cause: &'static str) {
    METRICS
        .udp_oversized_dropped_total
        .with_label_values(&[direction, cause])
        .inc();
}

/// Records one client datagram dropped because it could not be decoded.
/// `cause` is the decode stage that rejected it: `"parse"` (SOCKS5 UDP
/// request header) or `"reassembly"` (fragment sequence).
pub fn record_dropped_malformed_udp_packet(cause: &'static str) {
    METRICS.udp_malformed_dropped_total.with_label_values(&[cause]).inc();
}

/// One UDP packet carried as an HTTP/3 datagram. `direction` is `"up"` /
/// `"down"`, `transport` `"ws_h3"` / `"xhttp_h3"` / `"owf_h3"`, `proto`
/// `"ss"` / `"vless"` / `"owf"`.
pub fn record_udp_h3_datagram(
    direction: &'static str,
    transport: &'static str,
    proto: &'static str,
) {
    METRICS
        .udp_h3_datagrams_total
        .with_label_values(&[direction, transport, proto])
        .inc();
}

/// One UDP packet of a datagram-negotiated session that rode the stream
/// instead. Labels as in [`record_udp_h3_datagram`], plus `reason`: on `"up"`
/// `"unarmed"` (a VLESS packet before the server's first reply opened the
/// datagram gate), `"too_large"` (did not fit the current datagram size) or
/// `"send_failed"` (quinn refused it for another reason); on `"down"` always
/// `"stream"` (the server chose the stream; its own counter says why).
pub fn record_udp_h3_datagram_fallback(
    direction: &'static str,
    transport: &'static str,
    proto: &'static str,
    reason: &'static str,
) {
    METRICS
        .udp_h3_datagram_fallback_total
        .with_label_values(&[direction, transport, proto, reason])
        .inc();
}

/// One inbound HTTP/3 datagram dropped. `reason` is `"unknown_stream"`,
/// `"closed_stream"` (the stream unregistered less than 10 s ago),
/// `"queue_full"` (the stream's receive queue overflowed in a burst),
/// `"queue_stalled"` (it overflowed and its consumer had not read for 50 ms)
/// or `"malformed"`
/// (demultiplexer, or a VLESS datagram that is not one record),
/// or `"early"` (a VLESS datagram before the response header).
pub fn record_udp_h3_datagram_dropped(reason: &'static str) {
    METRICS
        .udp_h3_datagram_dropped_total
        .with_label_values(&[reason])
        .inc();
}

/// One HTTP/3 request stream that offered UDP over HTTP/3 datagrams. `state`
/// is `"negotiated"` (the server echoed the offer) or `"declined"`. Counts
/// anchor streams, including standby-pool refills and probe dials, not user
/// sessions.
pub fn record_udp_h3_datagram_session(transport: &'static str, state: &'static str) {
    METRICS
        .udp_h3_datagram_sessions_total
        .with_label_values(&[transport, state])
        .inc();
}

/// One path sample of an HTTP/3 connection that carries UDP datagrams;
/// `black_holes` is 0 or 1 (capped per sample), `lost_probes` a delta since
/// its previous sample;
/// `current_mtu` is `None` on the close-time sample (not a histogram point).
pub fn record_quic_path_sample(
    transport: &'static str,
    current_mtu: Option<u16>,
    black_holes: u64,
    lost_probes: u64,
) {
    if let Some(mtu) = current_mtu {
        METRICS
            .quic_path_mtu_bytes
            .with_label_values(&[transport])
            .observe(f64::from(mtu));
    }
    METRICS
        .quic_black_holes_total
        .with_label_values(&[transport])
        .inc_by(black_holes);
    METRICS
        .quic_mtu_probes_lost_total
        .with_label_values(&[transport])
        .inc_by(lost_probes);
}

pub fn record_uplink_selected(transport: &'static str, group: &str, uplink: &str) {
    METRICS
        .uplink_selected_total
        .with_label_values(&[transport, group, uplink])
        .inc();
}

pub fn record_runtime_failure(transport: &'static str, group: &str, uplink: &str) {
    METRICS
        .uplink_runtime_failures_total
        .with_label_values(&[transport, group, uplink])
        .inc();
}

pub fn record_runtime_failure_cause(
    transport: &'static str,
    group: &str,
    uplink: &str,
    cause: &'static str,
) {
    METRICS
        .uplink_runtime_failure_causes_total
        .with_label_values(&[transport, group, uplink, cause])
        .inc();
}

pub fn record_runtime_failure_signature(
    transport: &'static str,
    group: &str,
    uplink: &str,
    signature: &'static str,
) {
    METRICS
        .uplink_runtime_failure_signatures_total
        .with_label_values(&[transport, group, uplink, signature])
        .inc();
}

pub fn record_runtime_failure_other_detail(
    transport: &'static str,
    group: &str,
    uplink: &str,
    detail: &str,
) {
    METRICS
        .uplink_runtime_failure_other_details_total
        .with_label_values(&[transport, group, uplink, detail])
        .inc();
}

pub fn record_runtime_failure_suppressed(transport: &'static str, group: &str, uplink: &str) {
    METRICS
        .uplink_runtime_failures_suppressed_total
        .with_label_values(&[transport, group, uplink])
        .inc();
}

/// Counts a payload-integrity failure observed on `uplink` — an AEAD open
/// failure, a truncated datagram, or an SS2022 replay/reorder rejection.
///
/// Separate from `record_runtime_failure*` on purpose: those drive cooldown,
/// penalty and the carrier-downgrade cascade, and a corrupt payload is
/// evidence about the *content*, never about the carrier that delivered it.
/// This counter is the operator-visible signal that the degradation exists —
/// see `outline_ws_uplink_payload_integrity_errors_total`.
pub fn record_payload_integrity_error(
    transport: &'static str,
    group: &str,
    uplink: &str,
    cause: &'static str,
) {
    METRICS
        .uplink_payload_integrity_errors_total
        .with_label_values(&[transport, group, uplink, cause])
        .inc();
}

pub fn record_failover(transport: &'static str, group: &str, from_uplink: &str, to_uplink: &str) {
    METRICS
        .uplink_failovers_total
        .with_label_values(&[transport, group, from_uplink, to_uplink])
        .inc();
}

/// Counts a strict-mode active-uplink switch caused by
/// `loss_failover_ratio` / `loss_failover_secs` — a pinned active that has
/// been continuously carrying packet loss above the configured ratio, past
/// the configured duration, yielding to a clean sibling. Distinct from
/// [`record_failover`] (data-plane / runtime failovers): this is the
/// strict-mode active-slot switch counted at
/// `outline_ws_uplink_loss_failovers_total`.
///
/// `transport` must be the gate transport the decision was actually made
/// on (`strict_gate_transport` in `outline-uplink`), not necessarily the
/// dispatch transport of the call that triggered the reassessment — under
/// `routing_scope = "global"` the gate is always TCP, so labelling by the
/// dispatch transport would double-count one logical switch as both a
/// "tcp" and a "udp" series increment.
pub fn record_loss_failover(
    transport: &'static str,
    group: &str,
    from_uplink: &str,
    to_uplink: &str,
) {
    METRICS
        .uplink_loss_failovers_total
        .with_label_values(&[transport, group, from_uplink, to_uplink])
        .inc();
}

/// Counts a strict-mode active-uplink switch caused by
/// `latency_failover_delta_ms` / `latency_failover_secs`.
pub fn record_latency_failover(
    transport: &'static str,
    group: &str,
    from_uplink: &str,
    to_uplink: &str,
) {
    METRICS
        .uplink_latency_failovers_total
        .with_label_values(&[transport, group, from_uplink, to_uplink])
        .inc();
}

/// Counts SOCKS5 TCP sessions that were forcibly aborted because the active
/// uplink changed away from the one the session was pinned to (strict
/// `active_passive` mode). The session is closed with TCP RST so the client
/// reconnects through the new active uplink — see
/// `outline_ws_socks_tcp_strict_aborts_total`.
pub fn record_socks_tcp_strict_abort(group: &str, uplink: &str, reason: &'static str) {
    METRICS
        .socks_tcp_strict_aborts_total
        .with_label_values(&[group, uplink, reason])
        .inc();
}

/// Records the outcome of one mid-session retry attempt on the
/// pinned-relay path. `outcome` should be one of the canonical values
/// described on the `outline_ws_uplink_mid_session_retries_total`
/// metric registration:
/// - `success` — retry replayed the v1 uplink suffix and (when v2 was
///   engaged) the v2 downlink suffix without truncation;
/// - `failed_redial` — the redial itself or the v1/v2 control-frame
///   consume timed out / errored;
/// - `failed_replay` — the v1 uplink replay write failed mid-suffix;
/// - `buffer_overflow` — the v1 client-side ring buffer overflowed
///   under `tcp_mid_session_retry_overflow_policy = "soft"`;
/// - `downlink_truncated` — v2 was engaged and the server's `ORDR`
///   frame carried `REPLAY_TRUNCATED`; honoured under the same
///   overflow policy.
///
/// Passing other values is technically allowed (Prometheus does not
/// validate label cardinality at insert time) but defeats the
/// dashboard's pre-built panels.
pub fn record_mid_session_retry(
    transport: &'static str,
    group: &str,
    uplink: &str,
    outcome: &'static str,
) {
    METRICS
        .uplink_mid_session_retries_total
        .with_label_values(&[transport, group, uplink, outcome])
        .inc();
}

/// Counts one operator cluster soft-switch migration attempt for `group`, by
/// `outcome` (`migrated` / `redial_failed` / `not_ws_family` / `no_candidate` /
/// `same_uplink`). See `outline_ws_soft_switch_total`.
pub fn record_soft_switch(group: &str, outcome: &'static str) {
    METRICS.soft_switch_total.with_label_values(&[group, outcome]).inc();
}

/// Record a scheduled/manual weighted re-selection attempt for a group
/// (`switched`, `no_candidate`, `skipped`). See `outline_ws_uplink_reselect_total`.
pub fn record_uplink_reselect(group: &str, outcome: &'static str) {
    METRICS
        .uplink_reselect_total
        .with_label_values(&[group, outcome])
        .inc();
}

/// Counts one resume-cache lookup at an uplink dial, by `transport`
/// (`tcp`/`udp`), `scope` (`group` for cluster `shared_resume`, else `uplink`)
/// and `result` (`hit`/`miss`). See `outline_ws_resume_lookup_total`.
pub fn record_resume_lookup(transport: &'static str, scope: &'static str, result: &'static str) {
    METRICS
        .resume_lookup_total
        .with_label_values(&[transport, scope, result])
        .inc();
}

pub fn record_probe(
    group: &str,
    uplink: &str,
    transport: &'static str,
    probe: &'static str,
    success: bool,
    duration: Duration,
) {
    METRICS
        .probe_runs_total
        .with_label_values(&[
            group,
            uplink,
            transport,
            probe,
            if success { "success" } else { "error" },
        ])
        .inc();
    METRICS
        .probe_duration_seconds
        .with_label_values(&[group, uplink, transport, probe])
        .observe(duration.as_secs_f64());
}

pub fn add_probe_bytes(
    group: &str,
    uplink: &str,
    transport: &'static str,
    probe: &'static str,
    direction: &'static str,
    bytes: usize,
) {
    METRICS
        .probe_bytes_total
        .with_label_values(&[group, uplink, transport, probe, direction])
        .inc_by(u64::try_from(bytes).unwrap_or(u64::MAX));
}

pub fn record_probe_wakeup(
    group: &str,
    uplink: &str,
    transport: &'static str,
    reason: &'static str,
    result: &'static str,
) {
    METRICS
        .probe_wakeups_total
        .with_label_values(&[group, uplink, transport, reason, result])
        .inc();
}

pub fn record_warm_standby_acquire(
    transport: &'static str,
    group: &str,
    uplink: &str,
    outcome: &'static str,
) {
    METRICS
        .warm_standby_acquire_total
        .with_label_values(&[transport, group, uplink, outcome])
        .inc();
}

/// `result` must stay low-cardinality: `"success"`, `"error"`, or
/// `"wire_changed"` (the dial came back after its pool had rotated onto
/// another wire, so the carrier was dropped rather than pooled).
pub fn record_warm_standby_refill(
    transport: &'static str,
    group: &str,
    uplink: &str,
    result: &'static str,
) {
    METRICS
        .warm_standby_refill_total
        .with_label_values(&[transport, group, uplink, result])
        .inc();
}

/// Record an HTTP request served by the control or metrics listener.
///
/// `path` must be a low-cardinality label — a known route like `"/metrics"` or
/// `"/switch"`, or `"other"` for unmatched paths. Never pass a raw request URI
/// here: it would let an external caller inflate the label set.
pub fn record_metrics_http_request(path: &'static str, status: u16) {
    METRICS
        .metrics_http_requests_total
        .with_label_values(&[path, status.to_string().as_str()])
        .inc();
}
