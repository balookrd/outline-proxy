use crate::diagnostics::DiagnosticQueue;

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

#[test]
fn successful_carrier_events_are_throttled_without_suppressing_failures() {
    let queue = DiagnosticQueue::default();
    queue.set_enabled(true);

    queue.record_at("h3", "ok", 1_000);
    queue.record_at("h3", "ok", 1_059);
    queue.record_at("h3", "timeout", 1_059);
    queue.record_at("h3", "ok", 1_060);

    assert_eq!(
        queue.drain_timed(),
        vec![("h3", "ok", 1_000), ("h3", "timeout", 1_059), ("h3", "ok", 1_060)]
    );
}

#[test]
fn draining_preserves_the_time_the_event_was_recorded() {
    let queue = DiagnosticQueue::default();
    queue.set_enabled(true);
    let before = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    queue.record("h3", "timeout");
    let after = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let events = queue.drain_timed();
    assert_eq!(events.len(), 1);
    assert_eq!((events[0].0, events[0].1), ("h3", "timeout"));
    assert!((before..=after).contains(&events[0].2));
}
