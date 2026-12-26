//! OWF protocol DPI-diagnostic and transport observability recorders.

use std::time::Duration;

use super::METRICS;

/// Records an OWF dial outcome by carrier, browser fingerprint family, stage,
/// owning uplink, and dial source (`traffic` / `probe`).
pub fn record_owf_dial(
    carrier: &'static str,
    fp: &'static str,
    stage: &'static str,
    uplink: &str,
    source: &'static str,
) {
    METRICS
        .owf_dial_total
        .with_label_values(&[carrier, fp, stage, uplink, source])
        .inc();
}

/// Records an OWF carrier-ladder fallback (`h3` -> `h2`, `h2` -> `h1`) by reason,
/// owning uplink, and dial source (`traffic` / `probe`).
pub fn record_owf_fallback(
    from: &'static str,
    to: &'static str,
    reason: &'static str,
    uplink: &str,
    source: &'static str,
) {
    METRICS
        .owf_fallback_total
        .with_label_values(&[from, to, reason, uplink, source])
        .inc();
}

/// Records an `OwfConfigRejected` failure broken down by carrier, reason,
/// HTTP status class, owning uplink, and dial source (`traffic` / `probe`).
pub fn record_owf_config_rejected(
    carrier: &'static str,
    reason: &'static str,
    status_class: &'static str,
    uplink: &str,
    source: &'static str,
) {
    METRICS
        .owf_config_rejected_total
        .with_label_values(&[carrier, reason, status_class, uplink, source])
        .inc();
}

/// Records an OWF client stream close by carrier, terminal cause, transport (`tcp` / `udp`)
/// and owning uplink.
pub fn record_owf_stream_close(
    carrier: &'static str,
    cause: &'static str,
    transport: &'static str,
    uplink: &str,
) {
    METRICS
        .owf_stream_close_total
        .with_label_values(&[carrier, cause, transport, uplink])
        .inc();
}

/// Records byte volume and lifetime histograms for an abnormally terminated OWF stream.
pub fn record_owf_broken_stream(
    carrier: &'static str,
    uplink: &str,
    bytes_up: u64,
    bytes_down: u64,
    duration: Duration,
) {
    METRICS
        .owf_broken_stream_bytes
        .with_label_values(&[carrier, "up", uplink])
        .observe(bytes_up as f64);
    METRICS
        .owf_broken_stream_bytes
        .with_label_values(&[carrier, "down", uplink])
        .observe(bytes_down as f64);
    METRICS
        .owf_broken_stream_duration_seconds
        .with_label_values(&[carrier, uplink])
        .observe(duration.as_secs_f64());
}

/// Sets the current active/idle count of pooled OWF HTTP/2 carriers.
pub fn set_owf_h2_pool_carriers(active: usize, idle: usize) {
    METRICS
        .owf_h2_pool_carriers
        .with_label_values(&["active"])
        .set(active as i64);
    METRICS
        .owf_h2_pool_carriers
        .with_label_values(&["idle"])
        .set(idle as i64);
}

/// Records a fresh OWF HTTP/2 pooled carrier dial attempt by result (`ok` / `error` / `timeout`).
pub fn record_owf_h2_carrier_dialed(result: &'static str) {
    METRICS
        .owf_h2_carriers_dialed_total
        .with_label_values(&[result])
        .inc();
}

/// Records a pooled OWF HTTP/2 carrier redial by reason (`accept_tag_timeout` / `goaway` / `dead` / `other`),
/// owning uplink, and dial source (`traffic` / `probe`).
pub fn record_owf_h2_redial(reason: &'static str, uplink: &str, source: &'static str) {
    METRICS
        .owf_h2_redials_total
        .with_label_values(&[reason, uplink, source])
        .inc();
}

/// Records an OWF HTTP/1.1 `packet-up` dial rejected by the per-server concurrent flow cap,
/// by owning uplink and dial source (`traffic` / `probe`).
pub fn record_owf_h1_flow_cap_rejected(uplink: &str, source: &'static str) {
    METRICS
        .owf_h1_flow_cap_rejected_total
        .with_label_values(&[uplink, source])
        .inc();
}

/// Records the wait time an OWF HTTP/1.1 `packet-up` dial spent acquiring a per-server flow slot.
pub fn record_owf_h1_flow_wait(wait: std::time::Duration) {
    METRICS.owf_h1_flow_wait_seconds.observe(wait.as_secs_f64());
}

/// Records an OWF HTTP/1.1 `packet-up` `POST` failure by reason (`timeout` / `http_status` / `io` / `body`),
/// owning uplink, and dial source (`traffic` / `probe`).
pub fn record_owf_h1_post_error(reason: &'static str, uplink: &str, source: &'static str) {
    METRICS
        .owf_h1_post_errors_total
        .with_label_values(&[reason, uplink, source])
        .inc();
}

/// Adds OWF frame bytes by carrier, direction (`up` / `down`), and kind (`payload` / `pad` / `cover`).
pub fn add_owf_frame_bytes(
    carrier: &'static str,
    direction: &'static str,
    kind: &'static str,
    bytes: u64,
) {
    if bytes == 0 {
        return;
    }
    METRICS
        .owf_frame_bytes_total
        .with_label_values(&[carrier, direction, kind])
        .inc_by(bytes);
}

/// Observes the wire size of one OWF record/chunk by carrier (`h3` / `h2` / `h1`) and direction (`up` / `down`).
pub fn record_owf_record_size(carrier: &'static str, direction: &'static str, bytes: usize) {
    if bytes == 0 {
        return;
    }
    METRICS
        .owf_record_size_bytes
        .with_label_values(&[carrier, direction])
        .observe(bytes as f64);
}
