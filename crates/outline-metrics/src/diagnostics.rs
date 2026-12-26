use std::collections::VecDeque;
use std::sync::Mutex;

#[derive(Default)]
pub struct DiagnosticQueue(Mutex<State>);

#[derive(Default)]
struct State {
    enabled: bool,
    generation: u64,
    events: VecDeque<(&'static str, &'static str, u64)>,
    last_success: [Option<u64>; 3],
}

impl DiagnosticQueue {
    pub fn set_enabled(&self, enabled: bool) {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        state.enabled = enabled;
        if !enabled {
            state.generation = state.generation.wrapping_add(1);
            state.events.clear();
            state.last_success = [None; 3];
        }
    }

    pub fn generation(&self) -> Option<u64> {
        let state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        state.enabled.then_some(state.generation)
    }

    pub fn record(&self, carrier: &'static str, reason: &'static str) {
        let time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.record_at(carrier, reason, time);
    }

    fn record_at(&self, carrier: &'static str, reason: &'static str, time: u64) {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if !state.enabled {
            return;
        }
        let success_index = match (carrier, reason) {
            ("h1", "ok") => Some(0),
            ("h2", "ok") => Some(1),
            ("h3", "ok") => Some(2),
            _ => None,
        };
        if let Some(index) = success_index {
            if state.last_success[index].is_some_and(|last| time.saturating_sub(last) < 60) {
                return;
            }
            state.last_success[index] = Some(time);
        }
        if state.events.len() == 500 {
            state.events.pop_front();
        }
        state.events.push_back((carrier, reason, time));
    }

    pub fn drain(&self) -> Vec<(&'static str, &'static str)> {
        self.drain_timed()
            .into_iter()
            .map(|(carrier, reason, _)| (carrier, reason))
            .collect()
    }

    pub fn drain_timed(&self) -> Vec<(&'static str, &'static str, u64)> {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        state.events.drain(..).collect()
    }
}

pub static DIAGNOSTICS: std::sync::LazyLock<DiagnosticQueue> =
    std::sync::LazyLock::new(DiagnosticQueue::default);

#[cfg(test)]
#[path = "diagnostics_tests.rs"]
mod tests;
