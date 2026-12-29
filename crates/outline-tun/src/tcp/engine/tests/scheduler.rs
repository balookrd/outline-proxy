use std::time::{Duration, Instant};

use super::super::scheduler::FlowScheduler;
use super::test_flow_key;

#[test]
fn earlier_deadlines_replace_the_existing_entry_for_a_flow() {
    let scheduler = FlowScheduler::new();
    let key = test_flow_key(12345);
    let now = Instant::now();

    for offset in (1..=10_000).rev() {
        scheduler.schedule(key.clone(), now + Duration::from_micros(offset));
    }

    let entries = scheduler.entries_for_tests();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0], (now + Duration::from_micros(1), key.clone()));
    assert!(scheduler.drain_due(now).is_empty());
    assert_eq!(scheduler.drain_due(now + Duration::from_micros(1)), vec![(entries[0].0, key)]);
    assert!(scheduler.entries_for_tests().is_empty());
}
