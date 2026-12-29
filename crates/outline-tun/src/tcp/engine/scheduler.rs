use std::collections::{BTreeSet, HashMap};
use std::time::Instant;

use parking_lot::Mutex;
use tokio::sync::Notify;

use super::super::TcpFlowKey;

/// Priority queue of flow maintenance deadlines.
///
/// Each flow has at most one queued deadline. An earlier deadline replaces
/// the existing one; a later deadline remains covered by the earlier wake-up.
/// The maintenance loop re-plans against the flow's canonical deadline.
pub(in crate::tcp) struct FlowScheduler {
    entries: Mutex<Entries>,
    wake: Notify,
}

#[derive(Default)]
struct Entries {
    deadlines: BTreeSet<(Instant, TcpFlowKey)>,
    by_flow: HashMap<TcpFlowKey, Instant>,
}

impl FlowScheduler {
    pub(in crate::tcp) fn new() -> Self {
        Self {
            entries: Mutex::new(Entries::default()),
            wake: Notify::new(),
        }
    }

    /// Enqueue a flow to be inspected at `deadline`. Wakes the loop.
    pub(in crate::tcp) fn schedule(&self, key: TcpFlowKey, deadline: Instant) {
        let mut entries = self.entries.lock();
        if let Some(&previous) = entries.by_flow.get(&key) {
            if previous <= deadline {
                return;
            }
            entries.deadlines.remove(&(previous, key.clone()));
        }
        entries.by_flow.insert(key.clone(), deadline);
        entries.deadlines.insert((deadline, key));
        drop(entries);
        self.wake.notify_one();
    }

    /// Peek the earliest scheduled deadline without popping.
    pub(in crate::tcp) fn peek_deadline(&self) -> Option<Instant> {
        self.entries.lock().deadlines.first().map(|(deadline, _)| *deadline)
    }

    /// Pop all entries whose deadline has arrived.
    ///
    /// Returns `(deadline, key)` pairs. Callers verify each deadline against
    /// the flow's current state before performing maintenance.
    pub(in crate::tcp) fn drain_due(&self, now: Instant) -> Vec<(Instant, TcpFlowKey)> {
        let mut entries = self.entries.lock();
        let mut out = Vec::new();
        while let Some((deadline, _)) = entries.deadlines.first() {
            if *deadline > now {
                break;
            }
            let (deadline, key) = entries.deadlines.pop_first().expect("first succeeded");
            entries.by_flow.remove(&key);
            out.push((deadline, key));
        }
        out
    }

    pub(in crate::tcp) async fn wait(&self) {
        self.wake.notified().await;
    }

    /// Every queued `(deadline, key)`.
    /// Used by the reschedule tests to assert the coverage invariant that lets
    /// a *later* deadline skip the push (see `reschedule_flow`).
    #[cfg(test)]
    pub(in crate::tcp) fn entries_for_tests(&self) -> Vec<(Instant, TcpFlowKey)> {
        self.entries.lock().deadlines.iter().cloned().collect()
    }
}
