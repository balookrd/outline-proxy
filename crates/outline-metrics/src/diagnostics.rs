use std::collections::VecDeque;
use std::sync::Mutex;

#[derive(Default)]
pub struct DiagnosticQueue(Mutex<State>);

#[derive(Default)]
struct State {
    enabled: bool,
    generation: u64,
    events: VecDeque<(&'static str, &'static str, u64)>,
}

impl DiagnosticQueue {
    pub fn set_enabled(&self, enabled: bool) {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        state.enabled = enabled;
        if !enabled {
            state.generation = state.generation.wrapping_add(1);
            state.events.clear();
        }
    }

    pub fn generation(&self) -> Option<u64> {
        let state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        state.enabled.then_some(state.generation)
    }

    pub fn record(&self, carrier: &'static str, reason: &'static str) {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if !state.enabled {
            return;
        }
        if state.events.len() == 500 {
            state.events.pop_front();
        }
        let time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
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
