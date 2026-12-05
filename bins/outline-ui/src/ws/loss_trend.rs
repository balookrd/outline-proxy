//! Per-uplink carrier packet-loss trend tracker for the WS Topology view.
//!
//! Each `outline-client` exposes only its current smoothed carrier loss ratio
//! (`tcp_carrier_loss_ratio` / `udp_carrier_loss_ratio`) on `/control/topology`.
//! Keeping a lightweight in-memory tracker here — fed by both a background
//! poller and on-demand `/ws/dashboard/api/topology` requests — lets the UI
//! display rising/falling loss arrows immediately on first page load without
//! requiring changes on the client nodes.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tracing::debug;

use super::{WsState, api};

/// Minimum ratio change (0.001 = 0.1 percentage points, matching the UI's
/// `formatLossPct` display precision) required to register a trend step.
pub const LOSS_TREND_MIN_DELTA: f64 = 0.001;

/// How long an active trend arrow stays visible after the loss ratio stops
/// changing, so an operator glancing at the page still sees recent movement.
pub const LOSS_TREND_HOLD: Duration = Duration::from_secs(30);

/// Floor for the background poller cadence so a very small `refresh_ms` does
/// not hammer the fleet when no browser is open.
const MIN_POLL_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LossTrendDir {
    Up,
    Down,
}

impl LossTrendDir {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Up => "up",
            Self::Down => "down",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LossTrend {
    pub dir: LossTrendDir,
    /// Signed ratio delta (0.0–1.0) from the previous anchor to the current
    /// sample, e.g. `+0.012` (+1.2 pp) or `-0.005` (-0.5 pp).
    pub delta: f64,
}

#[derive(Debug, Clone, Copy)]
struct LossTrendEntry {
    /// Baseline ratio used to detect the next `>= LOSS_TREND_MIN_DELTA` move.
    /// Kept fixed while noise stays below the threshold so slow monotonic drift
    /// accumulates and triggers once it crosses 0.1 pp.
    anchor_ratio: f64,
    trend: Option<LossTrend>,
    trend_at: Option<Instant>,
}

type InstanceLossState = HashMap<(String, String), LossTrendEntry>;

/// Thread-safe, bounded per-instance loss trend tracker.
///
/// Memory is bounded by the configured instances and the groups/uplinks present
/// in each instance's latest topology response (removed uplinks are pruned on
/// every observation).
#[derive(Debug, Default)]
pub struct LossTrendTracker {
    instances: Mutex<HashMap<String, InstanceLossState>>,
}

impl LossTrendTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a topology payload fetched by the background poller without
    /// mutating it.
    pub fn observe_topology(&self, instance: &str, topology: &Value, now: Instant) {
        let mut guard = self.instances.lock().unwrap_or_else(|e| e.into_inner());
        let inst_map = guard.entry(instance.to_string()).or_default();
        let Some(groups) = topology
            .get("instance")
            .and_then(|v| v.get("groups"))
            .and_then(Value::as_array)
        else {
            return;
        };

        let mut seen = HashSet::new();
        for group in groups {
            let Some(group_name) = group.get("name").and_then(Value::as_str) else {
                continue;
            };
            let Some(uplinks) = group.get("uplinks").and_then(Value::as_array) else {
                continue;
            };
            for uplink in uplinks {
                let Some(uplink_name) = uplink.get("name").and_then(Value::as_str) else {
                    continue;
                };
                let key = (group_name.to_string(), uplink_name.to_string());
                let ratio = primary_loss_ratio(uplink);
                let _ = update_entry(inst_map, &key, ratio, now);
                seen.insert(key);
            }
        }
        inst_map.retain(|k, _| seen.contains(k));
    }

    /// Records a topology payload served to the UI and annotates each uplink
    /// object in-place with `loss_trend` (`"up"` | `"down"`) and
    /// `loss_trend_delta` (`f64`) whenever a trend is active.
    pub fn observe_and_annotate(&self, instance: &str, topology: &mut Value, now: Instant) {
        let mut guard = self.instances.lock().unwrap_or_else(|e| e.into_inner());
        let inst_map = guard.entry(instance.to_string()).or_default();
        let Some(groups) = topology
            .get_mut("instance")
            .and_then(|v| v.get_mut("groups"))
            .and_then(Value::as_array_mut)
        else {
            return;
        };

        let mut seen = HashSet::new();
        for group in groups {
            let Some(group_name) = group.get("name").and_then(Value::as_str).map(str::to_string)
            else {
                continue;
            };
            let Some(uplinks) = group.get_mut("uplinks").and_then(Value::as_array_mut) else {
                continue;
            };
            for uplink in uplinks {
                let Some(uplink_name) =
                    uplink.get("name").and_then(Value::as_str).map(str::to_string)
                else {
                    continue;
                };
                let key = (group_name.clone(), uplink_name);
                let ratio = primary_loss_ratio(uplink);
                let active = update_entry(inst_map, &key, ratio, now);
                if let Some(obj) = uplink.as_object_mut() {
                    if let Some(trend) = active {
                        obj.insert("loss_trend".to_string(), json!(trend.dir.as_str()));
                        obj.insert("loss_trend_delta".to_string(), json!(trend.delta));
                    } else {
                        obj.remove("loss_trend");
                        obj.remove("loss_trend_delta");
                    }
                }
                seen.insert(key);
            }
        }
        inst_map.retain(|k, _| seen.contains(k));
    }
}

/// Matches the frontend's `primaryLossRatio()`: the worse (larger) of the TCP
/// and UDP carrier loss ratios, or `None` when neither leg has a finite sample.
pub(crate) fn primary_loss_ratio(uplink: &Value) -> Option<f64> {
    let tcp = uplink
        .get("tcp_carrier_loss_ratio")
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite());
    let udp = uplink
        .get("udp_carrier_loss_ratio")
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite());
    match (tcp, udp) {
        (Some(t), Some(u)) => Some(t.max(u)),
        (Some(t), None) => Some(t),
        (None, Some(u)) => Some(u),
        (None, None) => None,
    }
}

fn update_entry(
    inst_map: &mut InstanceLossState,
    key: &(String, String),
    current: Option<f64>,
    now: Instant,
) -> Option<LossTrend> {
    let Some(current) = current else {
        inst_map.remove(key);
        return None;
    };

    let Some(prev) = inst_map.get_mut(key) else {
        inst_map.insert(
            key.clone(),
            LossTrendEntry {
                anchor_ratio: current,
                trend: None,
                trend_at: None,
            },
        );
        return None;
    };

    let delta = current - prev.anchor_ratio;
    if delta.abs() >= LOSS_TREND_MIN_DELTA {
        let dir = if delta > 0.0 {
            LossTrendDir::Up
        } else {
            LossTrendDir::Down
        };
        let trend = LossTrend { dir, delta };
        prev.anchor_ratio = current;
        prev.trend = Some(trend);
        prev.trend_at = Some(now);
        return Some(trend);
    }

    if let (Some(trend), Some(trend_at)) = (prev.trend, prev.trend_at) {
        if now.saturating_duration_since(trend_at) < LOSS_TREND_HOLD {
            return Some(trend);
        }
        // Hold expired: clear the stale arrow and rebase the anchor to the
        // current settled reading.
        prev.trend = None;
        prev.trend_at = None;
        prev.anchor_ratio = current;
    }

    None
}

/// Spawns a background task that periodically fetches `/control/topology` for
/// every configured WS instance to keep [`LossTrendTracker`] warm even when no
/// browser tab is open. Stops cleanly when `shutdown` is signalled.
pub fn spawn_loss_poller(
    state: WsState,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if state.instances.is_empty() {
            return;
        }
        let interval = Duration::from_millis(state.refresh_ms).max(MIN_POLL_INTERVAL);
        loop {
            if *shutdown.borrow() {
                break;
            }
            poll_once(&state).await;
            tokio::select! {
                _ = tokio::time::sleep(interval) => {}
                res = shutdown.changed() => {
                    if res.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    })
}

async fn poll_once(state: &WsState) {
    let mut tasks = JoinSet::new();
    for inst in state.instances.iter().cloned() {
        let state = state.clone();
        tasks.spawn(async move {
            match api::fetch_topology(&state, &inst).await {
                Ok(topology) => {
                    state.loss_trends.observe_topology(&inst.name, &topology, Instant::now());
                },
                Err(error) => {
                    debug!(instance = %inst.name, error = %error, "background loss-trend poll failed");
                },
            }
        });
    }
    while tasks.join_next().await.is_some() {}
}
