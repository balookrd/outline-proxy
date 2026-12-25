use std::time::Duration;

use crate::h1_offload::{H1_OFFLOAD_MIN_AGE, H1_OFFLOAD_MIN_BYTES, is_long_h1_flow};

#[test]
fn is_long_h1_flow_age_or_bytes_boundaries() {
    assert!(!is_long_h1_flow(Duration::from_millis(4_999), 0));
    assert!(is_long_h1_flow(H1_OFFLOAD_MIN_AGE, 0));
    assert!(!is_long_h1_flow(Duration::ZERO, H1_OFFLOAD_MIN_BYTES - 1));
    assert!(is_long_h1_flow(Duration::ZERO, H1_OFFLOAD_MIN_BYTES));
}
