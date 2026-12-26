use super::macros::{register_histogram, register_labeled};
use prometheus::{HistogramVec, IntCounterVec, IntGaugeVec, Registry};

pub(super) struct TransportFields {
    pub(super) transport_connects_total: IntCounterVec,
    pub(super) transport_connects_active: IntGaugeVec,
    pub(super) upstream_transports_total: IntCounterVec,
    pub(super) upstream_transports_active: IntGaugeVec,
    pub(super) metrics_http_requests_total: IntCounterVec,
    pub(super) carrier_writer_terminations_total: IntCounterVec,
    pub(super) h3_endpoints_active: IntGaugeVec,
    pub(super) h3_pool_carriers: IntGaugeVec,
    pub(super) h3_carriers_reaped_total: IntCounterVec,
    pub(super) h3_carriers_dialed_total: IntCounterVec,
    pub(super) h3_carrier_streams: HistogramVec,
    pub(super) h3_pool_active_streams: IntGaugeVec,
    pub(super) quic_dial_hedges_total: IntCounterVec,
}

pub(super) fn build(registry: &Registry) -> TransportFields {
    let transport_connects_total = register_labeled!(
        registry,
        IntCounterVec,
        "outline_ws_transport_connects_total",
        "Transport websocket connect attempts by source, mode and result.",
        ["source", "mode", "result"]
    );
    let transport_connects_active = register_labeled!(
        registry,
        IntGaugeVec,
        "outline_ws_transport_connects_active",
        "Currently active transport websocket connect attempts by source and mode.",
        ["source", "mode"]
    );
    let upstream_transports_total = register_labeled!(
        registry,
        IntCounterVec,
        "outline_ws_upstream_transports_total",
        "Established upstream websocket transports by source, protocol and result.",
        ["source", "protocol", "result"]
    );
    let upstream_transports_active = register_labeled!(
        registry,
        IntGaugeVec,
        "outline_ws_upstream_transports_active",
        "Currently active established upstream websocket transports by source and protocol.",
        ["source", "protocol"]
    );
    let metrics_http_requests_total = register_labeled!(
        registry,
        IntCounterVec,
        "outline_ws_metrics_http_requests_total",
        "HTTP requests served by the control and metrics listeners by path and status code.",
        ["path", "status"]
    );

    let carrier_writer_terminations_total = register_labeled!(
        registry,
        IntCounterVec,
        "outline_ws_carrier_writer_terminations_total",
        "WebSocket carrier writer tasks stopped by a failed sink write, by writer and reason.",
        ["writer", "reason"]
    );

    // Every QUIC endpoint owns a private UDP socket AND a receive buffer of
    // `max_udp_payload_size * gro_segments * BATCH_SIZE` — 2.87 MiB on Linux
    // with GRO. That makes the endpoint count, not the flow count, the thing
    // that sizes this process's memory, and it is invisible in every metric we
    // had. Split by who dialed: the `ws_h3` pool keeps carriers alive across
    // idle periods (a reaper could shrink it), while `xhttp_h3` has no pool at
    // all and its endpoints live exactly as long as their session.
    let h3_endpoints_active = register_labeled!(
        registry,
        IntGaugeVec,
        "outline_ws_h3_endpoints_active",
        "Live QUIC client endpoints, one private UDP socket and ~2.9 MiB receive buffer each, by what dialed them.",
        ["kind"]
    );
    // `idle` carriers hold an endpoint while carrying nothing: keep-alive PINGs
    // stop QUIC's idle timeout from ever closing them, so they persist until
    // something evicts them. Labelled by pool because the two behave very
    // differently — `ws_h3` carriers outlive their traffic, `xhttp_h3` ones are
    // opened on demand by sessions.
    let h3_pool_carriers = register_labeled!(
        registry,
        IntGaugeVec,
        "outline_ws_h3_pool_carriers",
        "Shared H3 carriers held in a connection pool, by pool and by whether they are carrying traffic right now.",
        ["kind", "state"]
    );

    // Closing an idle carrier is the only way its socket and 2.87 MiB buffer
    // come back: QUIC never closes one by itself, because keep-alive PINGs
    // outrun the idle timeout.
    let h3_carriers_reaped_total = register_labeled!(
        registry,
        IntCounterVec,
        "outline_ws_h3_carriers_reaped_total",
        "Pooled H3 carriers closed for carrying nothing, by pool.",
        ["kind"]
    );

    // The counterpart of `reaped`: without it, carrier churn can only be
    // inferred from a reap count that does not move the endpoint total, which
    // is how an idle node's turnover went unmeasured. Dials cost a QUIC and an
    // HTTP/3 handshake each, so the ratio against `reaped` is what says whether
    // the warm floor is set too low.
    let h3_carriers_dialed_total = register_labeled!(
        registry,
        IntCounterVec,
        "outline_ws_h3_carriers_dialed_total",
        "Pooled H3 carriers opened by a fresh dial, by pool.",
        ["kind"]
    );

    // Per-carrier stream fan-out and live active-stream gauge. `h3_session_pool`
    // multiplexes OWF and XHTTP sessions onto shared carriers; without these the
    // load-per-carrier and slot-packing health of the pool is invisible (only the
    // endpoint/buffer cost is exported). Histogram is observed when a carrier is
    // dropped: `opened` = total streams served, `peak` = max simultaneous.
    let h3_carrier_streams = register_histogram!(
        registry,
        "outline_ws_h3_carrier_streams",
        "Streams served by a pooled H3 carrier over its lifetime (stat=\"opened\") and its peak simultaneously active streams (stat=\"peak\"), by pool.",
        [0.0, 1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 128.0, 256.0],
        ["kind", "stat"]
    );
    let h3_pool_active_streams = register_labeled!(
        registry,
        IntGaugeVec,
        "outline_ws_h3_pool_active_streams",
        "Streams currently active on pooled H3 carriers, by pool.",
        ["kind"]
    );

    // A QUIC handshake silent past the first hedge point races further dials
    // from fresh source ports (`outline-transport` `quic::dial_race`). `won`
    // means a later attempt finished first: the path discarded the first
    // flow, which a lone dial would have waited out to the carrier budget.
    // `lost` means the first attempt won anyway, so the hedge only cost a
    // spare handshake: a share that grows with RTT says the schedule is tight.
    let quic_dial_hedges_total = register_labeled!(
        registry,
        IntCounterVec,
        "outline_ws_quic_dial_hedges_total",
        "QUIC dials that raced extra handshakes from fresh source ports, by dialer and by whether an extra attempt won.",
        ["kind", "result"]
    );

    TransportFields {
        transport_connects_total,
        transport_connects_active,
        upstream_transports_total,
        upstream_transports_active,
        metrics_http_requests_total,
        carrier_writer_terminations_total,
        h3_endpoints_active,
        h3_pool_carriers,
        h3_carriers_reaped_total,
        h3_carriers_dialed_total,
        h3_carrier_streams,
        h3_pool_active_streams,
        quic_dial_hedges_total,
    }
}
