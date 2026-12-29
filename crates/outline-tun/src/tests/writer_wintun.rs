use crate::writer::retry_wintun_send;
use std::sync::atomic::{AtomicUsize, Ordering};

#[tokio::test]
async fn wintun_write_retry_succeeds_after_transient_ring_full() {
    let attempts = AtomicUsize::new(0);
    let result = retry_wintun_send(|| {
        let n = attempts.fetch_add(1, Ordering::SeqCst);
        if n < 3 {
            Err(anyhow::anyhow!("ring full"))
        } else {
            Ok(())
        }
    })
    .await;
    assert!(result.is_ok(), "transient ring-full must succeed after retry: {result:?}");
    assert_eq!(attempts.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn wintun_write_retry_fails_when_budget_exhausted() {
    let attempts = AtomicUsize::new(0);
    let result = retry_wintun_send(|| {
        attempts.fetch_add(1, Ordering::SeqCst);
        Err::<(), _>(anyhow::anyhow!("ring permanently full"))
    })
    .await;
    assert!(result.is_err(), "exhausted retry budget must return error");
    assert!(attempts.load(Ordering::SeqCst) > 1, "must retry before giving up");
}
