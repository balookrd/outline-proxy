use std::time::Duration;

#[tokio::test]
async fn reset_owf_carriers_returns_zero_when_pool_empty() {
    let removed = crate::reset_owf_carriers("edge1.example.com", 443).await;
    assert_eq!(removed, 0);
}

#[test]
fn carrier_reset_gate_enforces_backoff_window() {
    let mut gate = crate::owf::CarrierResetGate::new(Duration::from_secs(15));
    let t0 = tokio::time::Instant::now();
    assert!(gate.try_acquire_at(t0), "first reset should be allowed");
    assert!(
        !gate.try_acquire_at(t0 + Duration::from_secs(5)),
        "reset within backoff window must be suppressed"
    );
    assert!(
        gate.try_acquire_at(t0 + Duration::from_secs(16)),
        "reset after backoff window should be allowed again"
    );
}
