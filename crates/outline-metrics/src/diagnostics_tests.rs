use super::DiagnosticQueue;

#[test]
fn disabled_collection_discards_and_rejects_late_events() {
    let queue = DiagnosticQueue::default();
    queue.set_enabled(true);
    queue.record("h3", "timeout");
    queue.set_enabled(false);
    queue.record("h2", "timeout");
    queue.set_enabled(true);
    assert!(queue.drain().is_empty());
}

#[test]
fn overflow_keeps_the_latest_events() {
    let queue = DiagnosticQueue::default();
    queue.set_enabled(true);
    for _ in 0..600 {
        queue.record("h3", "timeout");
    }
    queue.record("h2", "protocol");
    let events = queue.drain();
    assert_eq!(events.len(), 500);
    assert_eq!(events.last(), Some(&("h2", "protocol")));
    assert!(queue.drain().is_empty());
}
