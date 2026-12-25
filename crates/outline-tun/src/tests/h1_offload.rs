use std::time::Duration;

use crate::h1_offload::{H1_OFFLOAD_MIN_AGE, H1_OFFLOAD_MIN_BYTES, is_long_h1_flow};

#[test]
fn is_long_h1_flow_age_or_bytes_boundaries() {
    assert!(!is_long_h1_flow(Duration::from_millis(4_999), 0));
    assert!(is_long_h1_flow(H1_OFFLOAD_MIN_AGE, 0));
    assert!(!is_long_h1_flow(Duration::ZERO, H1_OFFLOAD_MIN_BYTES - 1));
    assert!(is_long_h1_flow(Duration::ZERO, H1_OFFLOAD_MIN_BYTES));
}

#[test]
fn is_h1_offload_due_requires_h1_long_session_and_retry_ready() {
    use outline_transport::TransportMode;

    use crate::h1_offload::{H1_OFFLOAD_RETRY, is_h1_offload_due};

    let long = Duration::from_secs(5);
    assert!(is_h1_offload_due(Some(TransportMode::XhttpH1), long, 0, None, true));
    assert!(!is_h1_offload_due(Some(TransportMode::XhttpH3), long, 0, None, true));
    assert!(!is_h1_offload_due(Some(TransportMode::XhttpH2), long, 0, None, true));
    assert!(!is_h1_offload_due(None, long, 0, None, true));
    assert!(!is_h1_offload_due(
        Some(TransportMode::XhttpH1),
        Duration::from_secs(1),
        0,
        None,
        true
    ));
    assert!(!is_h1_offload_due(
        Some(TransportMode::XhttpH1),
        long,
        0,
        Some(Duration::from_secs(1)),
        true
    ));
    assert!(is_h1_offload_due(
        Some(TransportMode::XhttpH1),
        long,
        0,
        Some(H1_OFFLOAD_RETRY),
        true
    ));
    assert!(!is_h1_offload_due(Some(TransportMode::XhttpH1), long, 0, None, false));
}
