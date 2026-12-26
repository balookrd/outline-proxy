use super::macros::{register_histogram, register_histogram_scalar, register_labeled};
use prometheus::{Histogram, HistogramVec, IntCounterVec, IntGaugeVec, Registry};

pub(super) struct OwfFields {
    pub(super) owf_dial_total: IntCounterVec,
    pub(super) owf_fallback_total: IntCounterVec,
    pub(super) owf_config_rejected_total: IntCounterVec,
    pub(super) owf_stream_close_total: IntCounterVec,
    pub(super) owf_broken_stream_bytes: HistogramVec,
    pub(super) owf_broken_stream_duration_seconds: HistogramVec,
    pub(super) owf_h2_pool_carriers: IntGaugeVec,
    pub(super) owf_h2_carriers_dialed_total: IntCounterVec,
    pub(super) owf_h2_redials_total: IntCounterVec,
    pub(super) owf_h1_flow_cap_rejected_total: IntCounterVec,
    pub(super) owf_h1_flow_wait_seconds: Histogram,
    pub(super) owf_h1_post_errors_total: IntCounterVec,
    pub(super) owf_frame_bytes_total: IntCounterVec,
    pub(super) owf_record_size_bytes: HistogramVec,
}

pub(super) fn build(registry: &Registry) -> OwfFields {
    let owf_dial_total = register_labeled!(
        registry,
        IntCounterVec,
        "outline_ws_owf_dial_total",
        "OWF dial outcomes by carrier (h3 / h2 / h1), browser fingerprint family \
         (chrome / firefox / safari / default), failure/completion stage \
         (ok / l4 / tls / http_status / accept_tag / open_ok / h1_cap / timeout / other), \
         owning uplink and dial source (traffic / probe).",
        ["carrier", "fp", "stage", "uplink", "source"]
    );
    let owf_fallback_total = register_labeled!(
        registry,
        IntCounterVec,
        "outline_ws_owf_fallback_total",
        "OWF carrier ladder fallbacks (h3 -> h2, h2 -> h1) by classified reason \
         (timeout / l4 / l4 / tls / goaway / accept_tag / other), owning uplink and \
         dial source (traffic / probe).",
        ["from", "to", "reason", "uplink", "source"]
    );
    let owf_config_rejected_total = register_labeled!(
        registry,
        IntCounterVec,
        "outline_ws_owf_config_rejected_total",
        "OWF dial rejections classified as OwfConfigRejected, broken down by carrier, \
         reason (http_status / accept_tag_mismatch / accept_tag_eof / config), \
         HTTP status class (2xx / 3xx / 4xx / 5xx / none), owning uplink and dial source \
         (traffic / probe).",
        ["carrier", "reason", "status_class", "uplink", "source"]
    );
    let owf_stream_close_total = register_labeled!(
        registry,
        IntCounterVec,
        "outline_ws_owf_stream_close_total",
        "Closed OWF client streams by carrier (h3 / h2 / h1), transport (tcp / udp), \
         terminal cause (clean_fin / client_cancel / upstream_reset / server_reset / \
         protocol_reset / target_rejected / carrier_broken / dropped) and owning uplink.",
        ["carrier", "cause", "transport", "uplink"]
    );
    let owf_broken_stream_bytes = register_histogram!(
        registry,
        "outline_ws_owf_broken_stream_bytes",
        "Payload bytes transferred before an OWF stream terminated abnormally \
         (carrier_broken or protocol_reset), by carrier, direction (up / down) and uplink. \
         Exposes DPI byte-threshold resets (e.g. 16 KiB / 32 KiB).",
        [
            64.0,
            256.0,
            1024.0,
            4096.0,
            16384.0,
            32768.0,
            65536.0,
            262144.0,
            1048576.0,
            10485760.0,
            104857600.0
        ],
        ["carrier", "direction", "uplink"]
    );
    let owf_broken_stream_duration_seconds = register_histogram!(
        registry,
        "outline_ws_owf_broken_stream_duration_seconds",
        "Lifetime of OWF streams that terminated abnormally (carrier_broken or \
         protocol_reset), by carrier and uplink. Exposes DPI time-threshold resets.",
        [0.1, 0.5, 1.0, 2.0, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0, 900.0],
        ["carrier", "uplink"]
    );
    let owf_h2_pool_carriers = register_labeled!(
        registry,
        IntGaugeVec,
        "outline_ws_owf_h2_pool_carriers",
        "Shared OWF HTTP/2 carriers held in the connection pool, by state (active / idle).",
        ["state"]
    );
    let owf_h2_carriers_dialed_total = register_labeled!(
        registry,
        IntCounterVec,
        "outline_ws_owf_h2_carriers_dialed_total",
        "Fresh OWF HTTP/2 pooled carrier dial attempts by result (ok / error / timeout).",
        ["result"]
    );
    let owf_h2_redials_total = register_labeled!(
        registry,
        IntCounterVec,
        "outline_ws_owf_h2_redials_total",
        "Pooled OWF HTTP/2 carrier redials triggered during stream open, by reason \
         (accept_tag_timeout / goaway / dead / other), owning uplink and dial source \
         (traffic / probe).",
        ["reason", "uplink", "source"]
    );
    let owf_h1_flow_cap_rejected_total = register_labeled!(
        registry,
        IntCounterVec,
        "outline_ws_owf_h1_flow_cap_rejected_total",
        "OWF HTTP/1.1 packet-up dials rejected by the per-server concurrent flow cap \
         (after the 5s slot wait or when the 64-waiter limit is exhausted), by owning \
         uplink and dial source (traffic / probe).",
        ["uplink", "source"]
    );
    let owf_h1_flow_wait_seconds = register_histogram_scalar!(
        registry,
        Histogram,
        "outline_ws_owf_h1_flow_wait_seconds",
        "Time OWF HTTP/1.1 packet-up dials wait for a per-server concurrent flow slot.",
        [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 4.0, 5.0]
    );
    let owf_h1_post_errors_total = register_labeled!(
        registry,
        IntCounterVec,
        "outline_ws_owf_h1_post_errors_total",
        "OWF HTTP/1.1 packet-up POST request failures by reason \
         (timeout / http_status / io / body), owning uplink and dial source \
         (traffic / probe).",
        ["reason", "uplink", "source"]
    );
    let owf_frame_bytes_total = register_labeled!(
        registry,
        IntCounterVec,
        "outline_ws_owf_frame_bytes_total",
        "OWF wire bytes by carrier (h3 / h2 / h1), direction (up / down) and kind \
         (payload / pad / cover), for tracking padding and early-shaping overhead.",
        ["carrier", "direction", "kind"]
    );
    let owf_record_size_bytes = register_histogram!(
        registry,
        "outline_ws_owf_record_size_bytes",
        "Distribution of OWF wire record/chunk sizes in bytes by carrier (h3 / h2 / h1) \
         and direction (up / down), for tuning padding and shaping against statistical DPI.",
        [64.0, 128.0, 256.0, 512.0, 1024.0, 2048.0, 4096.0, 8192.0, 16384.0, 32768.0],
        ["carrier", "direction"]
    );

    OwfFields {
        owf_dial_total,
        owf_fallback_total,
        owf_config_rejected_total,
        owf_stream_close_total,
        owf_broken_stream_bytes,
        owf_broken_stream_duration_seconds,
        owf_h2_pool_carriers,
        owf_h2_carriers_dialed_total,
        owf_h2_redials_total,
        owf_h1_flow_cap_rejected_total,
        owf_h1_flow_wait_seconds,
        owf_h1_post_errors_total,
        owf_frame_bytes_total,
        owf_record_size_bytes,
    }
}
