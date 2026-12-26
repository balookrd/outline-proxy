//! Prometheus metrics facade for outline-client.
//!
//! The crate has one feature flag:
//!
//! * `prometheus` (default on) — real implementation. Emissions are recorded
//!   into a lazy global `prometheus::Registry`; all recording functions are
//!   inlineable and cheap.
//! * disabled — every recording function becomes a no-op. No prometheus
//!   dependency is linked in. Designed for router / minimal builds.
//!
//! Either way the crate exposes the same public function signatures, so
//! consumers (main binary + subcrates that only record metrics) compile
//! unchanged.

#[cfg(feature = "diagnostics")]
pub mod diagnostics;

mod snapshot_types;
pub use snapshot_types::*;

mod active_uplink;
pub use active_uplink::{
    current_active_uplink, set_global_active_uplink, set_per_uplink_active_uplink,
};

// Backend-agnostic (`Arc<str>`-only) hot-path counter-handle cache. Compiled in
// both real and stub builds; generic over the resolved handle type.
mod counter_cache;
pub use counter_cache::FailoverCounter;

#[cfg(feature = "prometheus")]
mod owf;
#[cfg(feature = "prometheus")]
mod process;
#[cfg(feature = "prometheus")]
mod registration;
#[cfg(feature = "prometheus")]
mod session;
#[cfg(feature = "prometheus")]
mod snapshot;
#[cfg(feature = "prometheus")]
#[cfg(test)]
mod tests;
#[cfg(feature = "prometheus")]
mod transport;
#[cfg(all(feature = "prometheus", feature = "tun"))]
mod tun;

#[cfg(all(feature = "prometheus", feature = "tun"))]
use prometheus::IntGauge;
#[cfg(feature = "prometheus")]
use prometheus::{Gauge, GaugeVec, Histogram, HistogramVec, IntCounterVec, IntGaugeVec, Registry};
#[cfg(feature = "prometheus")]
use std::sync::LazyLock;

#[cfg(feature = "prometheus")]
pub use self::owf::{
    add_owf_frame_bytes, record_owf_broken_stream, record_owf_config_rejected, record_owf_dial,
    record_owf_fallback, record_owf_h1_flow_cap_rejected, record_owf_h1_flow_wait,
    record_owf_h1_post_error, record_owf_h2_carrier_dialed, record_owf_h2_redial,
    record_owf_record_size, record_owf_stream_close, set_owf_h2_pool_carriers,
};
#[cfg(feature = "prometheus")]
pub use self::process::{init, update_process_memory};
#[cfg(feature = "prometheus")]
pub use self::registration::uplink::normalize_other_runtime_failure_detail;
#[cfg(feature = "prometheus")]
pub use self::session::{SessionTracker, track_session};
#[cfg(feature = "prometheus")]
pub use self::snapshot::render_prometheus;
#[cfg(feature = "prometheus")]
pub use self::transport::{
    DIRECT_GROUP_LABEL, DIRECT_UPLINK_LABEL, FlowBytesCounter, H3_ENDPOINT_KIND_OWF,
    H3_ENDPOINT_KIND_WS, H3_ENDPOINT_KIND_XHTTP, UdpFlowCounters, add_bytes, add_probe_bytes,
    add_transport_connects_active, add_udp_datagram, add_uplink_open_connections,
    add_upstream_transports_active, direct_tcp_bytes, direct_udp_counters, flow_bytes_counter,
    record_carrier_writer_termination, record_dropped_malformed_udp_packet,
    record_dropped_oversized_udp_packet, record_failover, record_h3_carrier_dialed,
    record_h3_carrier_reaped, record_h3_carrier_streams, record_h3_endpoint_closed,
    record_h3_endpoint_opened, record_latency_failover, record_loss_failover,
    record_metrics_http_request, record_mid_session_retry, record_payload_integrity_error,
    record_probe, record_probe_wakeup, record_quic_dial_hedge, record_quic_path_sample,
    record_request, record_resume_lookup, record_runtime_failure, record_runtime_failure_cause,
    record_runtime_failure_other_detail, record_runtime_failure_signature,
    record_runtime_failure_suppressed, record_socks_tcp_strict_abort, record_soft_switch,
    record_transport_connect, record_udp_h3_datagram, record_udp_h3_datagram_dropped,
    record_udp_h3_datagram_fallback, record_udp_h3_datagram_session,
    record_uplink_connection_close, record_uplink_reselect, record_uplink_selected,
    record_upstream_transport, record_warm_standby_acquire, record_warm_standby_refill,
    set_h3_pool_active_streams, set_h3_pool_carriers, udp_flow_counters,
};
#[cfg(all(feature = "prometheus", feature = "tun"))]
pub use self::tun::{
    TunFlowCounterU64, TunFlowGaugeF64, TunFlowGaugeI64, TunTcpFlowGauges,
    acquire_tun_ipsec_nat_keepalive_slot, add_tun_device_packets,
    add_tun_tcp_ack_progress_stall_flows, add_tun_tcp_ack_progress_stall_seconds,
    add_tun_tcp_async_connects_active, add_tun_tcp_backlog_pressure_flows,
    add_tun_tcp_backlog_pressure_seconds, add_tun_tcp_buffered_client_segments,
    add_tun_tcp_flows_active, add_tun_tcp_inflight_bytes, add_tun_tcp_inflight_segments,
    add_tun_tcp_pending_server_bytes, add_tun_tcp_retransmission_timeout_seconds,
    add_tun_tcp_smoothed_rtt_seconds, add_tun_tcp_zero_window_flows, move_tun_flow_active,
    record_tun_flow_closed, record_tun_flow_created, record_tun_icmp_local_reply,
    record_tun_ip_fragment_received, record_tun_ip_reassembly,
    record_tun_ipsec_nat_keepalive_packet, record_tun_packet, record_tun_tcp_async_connect,
    record_tun_tcp_event, record_tun_tcp_sniff, record_tun_udp_event, record_tun_udp_forward_error,
    record_tun_udp_sniff, release_tun_ipsec_nat_keepalive_slot, set_tun_carrier_flows_active,
    set_tun_config, set_tun_ip_fragment_sets_active, tun_tcp_flow_gauges,
};

#[cfg(feature = "prometheus")]
static METRICS: LazyLock<Metrics> = LazyLock::new(Metrics::new);

#[cfg(feature = "prometheus")]
struct Metrics {
    registry: Registry,
    build_info: IntGaugeVec,

    start_time_seconds: Gauge,
    socks_requests_total: IntCounterVec,
    sessions_active: IntGaugeVec,
    session_duration_seconds: HistogramVec,
    bytes_total: IntCounterVec,
    udp_datagrams_total: IntCounterVec,
    udp_oversized_dropped_total: IntCounterVec,
    udp_malformed_dropped_total: IntCounterVec,
    udp_h3_datagrams_total: IntCounterVec,
    udp_h3_datagram_fallback_total: IntCounterVec,
    udp_h3_datagram_dropped_total: IntCounterVec,
    udp_h3_datagram_sessions_total: IntCounterVec,
    quic_path_mtu_bytes: HistogramVec,
    quic_black_holes_total: IntCounterVec,
    quic_mtu_probes_lost_total: IntCounterVec,
    uplink_selected_total: IntCounterVec,
    uplink_runtime_failures_total: IntCounterVec,
    uplink_runtime_failures_suppressed_total: IntCounterVec,
    uplink_runtime_failure_causes_total: IntCounterVec,
    uplink_runtime_failure_signatures_total: IntCounterVec,
    uplink_runtime_failure_other_details_total: IntCounterVec,
    uplink_payload_integrity_errors_total: IntCounterVec,
    uplink_failovers_total: IntCounterVec,
    uplink_loss_failovers_total: IntCounterVec,
    uplink_latency_failovers_total: IntCounterVec,
    uplink_mid_session_retries_total: IntCounterVec,
    probe_runs_total: IntCounterVec,
    probe_duration_seconds: HistogramVec,
    probe_bytes_total: IntCounterVec,
    probe_wakeups_total: IntCounterVec,
    warm_standby_acquire_total: IntCounterVec,
    warm_standby_refill_total: IntCounterVec,
    process_resident_memory_bytes: Gauge,
    process_virtual_memory_bytes: Gauge,
    process_heap_allocated_bytes: Gauge,
    process_heap_resident_bytes: Gauge,
    process_heap_free_bytes: Gauge,
    process_heap_mode_info: IntGaugeVec,
    process_open_fds: Gauge,
    process_threads: Gauge,
    process_fd_by_type: GaugeVec,
    process_sockets_by_state: IntGaugeVec,
    transport_connects_total: IntCounterVec,
    transport_connects_active: IntGaugeVec,
    upstream_transports_total: IntCounterVec,
    upstream_transports_active: IntGaugeVec,
    metrics_http_requests_total: IntCounterVec,
    carrier_writer_terminations_total: IntCounterVec,
    h3_endpoints_active: IntGaugeVec,
    h3_pool_carriers: IntGaugeVec,
    h3_carriers_reaped_total: IntCounterVec,
    h3_carriers_dialed_total: IntCounterVec,
    h3_carrier_streams: HistogramVec,
    h3_pool_active_streams: IntGaugeVec,
    quic_dial_hedges_total: IntCounterVec,
    #[cfg(feature = "tun")]
    tun_packets_total: IntCounterVec,
    #[cfg(feature = "tun")]
    tun_device_packets_total: IntCounterVec,
    #[cfg(feature = "tun")]
    tun_flows_total: IntCounterVec,
    #[cfg(feature = "tun")]
    tun_flow_duration_seconds: HistogramVec,
    #[cfg(feature = "tun")]
    tun_flows_active: IntGaugeVec,
    #[cfg(feature = "tun")]
    tun_icmp_local_replies_total: IntCounterVec,
    #[cfg(feature = "tun")]
    tun_udp_forward_errors_total: IntCounterVec,
    #[cfg(feature = "tun")]
    tun_ip_fragments_total: IntCounterVec,
    #[cfg(feature = "tun")]
    tun_ip_reassemblies_total: IntCounterVec,
    #[cfg(feature = "tun")]
    tun_ip_fragment_sets_active: IntGaugeVec,
    #[cfg(feature = "tun")]
    tun_max_flows: IntGauge,
    #[cfg(feature = "tun")]
    tun_max_carrier_flows: IntGauge,
    #[cfg(feature = "tun")]
    tun_carrier_flows_active: IntGauge,
    #[cfg(feature = "tun")]
    tun_carrier_flow_memory_estimate_bytes: IntGauge,
    #[cfg(feature = "tun")]
    tun_idle_timeout_seconds: Gauge,
    #[cfg(feature = "tun")]
    tun_ipsec_nat_keepalive_flows_active: IntGaugeVec,
    #[cfg(feature = "tun")]
    tun_ipsec_nat_keepalive_packets_total: IntCounterVec,
    #[cfg(feature = "tun")]
    tun_tcp_events_total: IntCounterVec,
    #[cfg(feature = "tun")]
    tun_udp_events_total: IntCounterVec,
    #[cfg(feature = "tun")]
    tun_tcp_sniff_total: IntCounterVec,
    #[cfg(feature = "tun")]
    tun_udp_sniff_total: IntCounterVec,
    #[cfg(feature = "tun")]
    tun_tcp_async_connects_total: IntCounterVec,
    #[cfg(feature = "tun")]
    tun_tcp_async_connects_active: IntGauge,
    #[cfg(feature = "tun")]
    tun_tcp_flows_active: IntGaugeVec,
    #[cfg(feature = "tun")]
    tun_tcp_inflight_segments: IntGaugeVec,
    #[cfg(feature = "tun")]
    tun_tcp_inflight_bytes: IntGaugeVec,
    #[cfg(feature = "tun")]
    tun_tcp_pending_server_bytes: IntGaugeVec,
    #[cfg(feature = "tun")]
    tun_tcp_buffered_client_segments: IntGaugeVec,
    #[cfg(feature = "tun")]
    tun_tcp_zero_window_flows: IntGaugeVec,
    #[cfg(feature = "tun")]
    tun_tcp_backlog_pressure_flows: IntGaugeVec,
    #[cfg(feature = "tun")]
    tun_tcp_backlog_pressure_seconds: GaugeVec,
    #[cfg(feature = "tun")]
    tun_tcp_ack_progress_stall_flows: IntGaugeVec,
    #[cfg(feature = "tun")]
    tun_tcp_ack_progress_stall_seconds: GaugeVec,
    #[cfg(feature = "tun")]
    tun_tcp_retransmission_timeout_seconds: GaugeVec,
    #[cfg(feature = "tun")]
    tun_tcp_smoothed_rtt_seconds: GaugeVec,
    #[cfg(feature = "tun")]
    tun_tcp_bbr_btlbw_bytes_per_second: IntGaugeVec,
    #[cfg(feature = "tun")]
    tun_tcp_bbr_pacing_rate_bytes_per_second: IntGaugeVec,
    #[cfg(feature = "tun")]
    tun_tcp_bbr_loss_cap_bytes_per_second: IntGaugeVec,
    #[cfg(feature = "tun")]
    tun_tcp_bbr_inflight_hi_bytes: IntGaugeVec,
    #[cfg(feature = "tun")]
    tun_tcp_bbr_inflight_lo_bytes: IntGaugeVec,
    #[cfg(feature = "tun")]
    tun_tcp_bbr_loss_capped_flows: IntGaugeVec,
    #[cfg(feature = "tun")]
    tun_tcp_bbr_min_rtt_seconds: GaugeVec,
    #[cfg(feature = "tun")]
    tun_tcp_bbr_loss_episodes_total: IntCounterVec,
    uplink_health: GaugeVec,
    uplink_health_effective: GaugeVec,
    uplink_latency_seconds: GaugeVec,
    uplink_rtt_ewma_seconds: GaugeVec,
    uplink_active_wire_rtt_ewma_seconds: GaugeVec,
    uplink_active_wire_rtt_age_seconds: GaugeVec,
    uplink_carrier_loss_ratio: GaugeVec,
    uplink_carrier_loss_observed_packets: GaugeVec,
    uplink_loss_elevated_seconds: GaugeVec,
    uplink_latency_elevated_seconds: GaugeVec,
    uplink_latency_inflated_seconds: GaugeVec,
    uplink_penalty_seconds: GaugeVec,
    uplink_effective_latency_seconds: GaugeVec,
    uplink_score_seconds: GaugeVec,
    uplink_weight: GaugeVec,
    uplink_enabled: IntGaugeVec,
    uplink_cert_expiry_timestamp_seconds: GaugeVec,
    uplink_cooldown_seconds: GaugeVec,
    uplink_standby_ready: IntGaugeVec,
    uplink_active_wire_index: IntGaugeVec,
    uplink_active_wire_pin_remaining_seconds: GaugeVec,
    uplink_mode_downgrade_remaining_seconds: GaugeVec,
    uplink_mode_downgrade_capped_to_info: IntGaugeVec,
    uplink_configured_fallbacks_count: IntGaugeVec,
    selection_mode_info: IntGaugeVec,
    routing_scope_info: IntGaugeVec,
    group_bypass_active: IntGaugeVec,
    global_active_uplink_info: IntGaugeVec,
    per_uplink_active_uplink_info: IntGaugeVec,
    sticky_routes_total: IntGaugeVec,
    sticky_routes_by_uplink: IntGaugeVec,
    uplink_fingerprint_profile_strategy_info: IntGaugeVec,
    uplink_open_connections: IntGaugeVec,
    uplink_connection_close_total: IntCounterVec,
    socks_tcp_strict_aborts_total: IntCounterVec,
    soft_switch_total: IntCounterVec,
    uplink_reselect_total: IntCounterVec,
    resume_lookup_total: IntCounterVec,
    owf_dial_total: IntCounterVec,
    owf_fallback_total: IntCounterVec,
    owf_config_rejected_total: IntCounterVec,
    owf_stream_close_total: IntCounterVec,
    owf_broken_stream_bytes: HistogramVec,
    owf_broken_stream_duration_seconds: HistogramVec,
    owf_h2_pool_carriers: IntGaugeVec,
    owf_h2_carriers_dialed_total: IntCounterVec,
    owf_h2_redials_total: IntCounterVec,
    owf_h1_flow_cap_rejected_total: IntCounterVec,
    owf_h1_flow_wait_seconds: Histogram,
    owf_h1_post_errors_total: IntCounterVec,
    owf_frame_bytes_total: IntCounterVec,
    owf_record_size_bytes: HistogramVec,
}

// ── Stub (prometheus feature disabled) ────────────────────────────────────

#[cfg(not(feature = "prometheus"))]
mod stub;
#[cfg(not(feature = "prometheus"))]
pub use stub::*;

/// Records a bounded Android diagnostic event when that feature is enabled.
pub fn record_diagnostic_event(carrier: &'static str, stage: &'static str) {
    #[cfg(all(feature = "diagnostics", not(feature = "prometheus")))]
    diagnostics::DIAGNOSTICS.record(carrier, stage);
    #[cfg(any(not(feature = "diagnostics"), feature = "prometheus"))]
    let _ = (carrier, stage);
}
