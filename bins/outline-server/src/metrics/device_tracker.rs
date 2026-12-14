//! Bounded per-user OWF device tracker.
//!
//! Tracks up to [`MAX_DEVICES_PER_USER`] recently active [`OwfDeviceId`]s per
//! user without registering per-device series in `PrometheusRecorder` (which
//! never evicts counters or gauges). Metrics are rendered directly at scrape
//! time in [`DeviceTracker::append_to_prometheus_output`].

use std::{
    fmt::Write as _,
    sync::{
        Arc,
        atomic::{AtomicU8, AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use dashmap::DashMap;
use outline_wire::owf::OwfDeviceId;
use parking_lot::Mutex;
use serde::Serialize;

use super::labels::Protocol;

/// Maximum distinct devices tracked concurrently per user (LRU eviction).
pub const MAX_DEVICES_PER_USER: usize = 16;

/// Window (in seconds) within which a device counts toward `outline_ss_user_active_devices`.
pub const DEVICE_ACTIVE_WINDOW_SECS: u64 = 300;

/// Global upper bound on distinct users stored in [`DeviceTracker`] to bound memory.
pub const MAX_TRACKED_USERS: usize = 4096;

/// Per-device atomic counters and metadata.
#[derive(Debug)]
pub struct DeviceEntry {
    pub device_id: OwfDeviceId,
    pub first_seen_unix: u64,
    pub last_seen_unix: AtomicU64,
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
    pub last_transport: AtomicU8,
}

impl DeviceEntry {
    fn new(device_id: OwfDeviceId, protocol: Protocol, now_unix: u64) -> Self {
        Self {
            device_id,
            first_seen_unix: now_unix,
            last_seen_unix: AtomicU64::new(now_unix),
            bytes_up: AtomicU64::new(0),
            bytes_down: AtomicU64::new(0),
            last_transport: AtomicU8::new(protocol.as_index() as u8),
        }
    }

    /// Adds client->target payload bytes on the hot path without locks or allocations.
    #[inline]
    pub fn record_up(&self, bytes: u64) {
        if bytes > 0 {
            self.bytes_up.fetch_add(bytes, Ordering::Relaxed);
            self.last_seen_unix.store(unix_now_secs(), Ordering::Relaxed);
        }
    }

    /// Adds target->client payload bytes on the hot path without locks or allocations.
    #[inline]
    pub fn record_down(&self, bytes: u64) {
        if bytes > 0 {
            self.bytes_down.fetch_add(bytes, Ordering::Relaxed);
            self.last_seen_unix.store(unix_now_secs(), Ordering::Relaxed);
        }
    }

    pub fn last_transport(&self) -> Protocol {
        Protocol::from_index(self.last_transport.load(Ordering::Relaxed) as usize)
    }
}

/// JSON snapshot of a single device for Control API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeviceSnapshot {
    pub device_id: String,
    pub first_seen_unix: u64,
    pub last_seen_unix: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub last_transport: &'static str,
    pub active: bool,
}

/// JSON snapshot of a user's tracked devices for Control API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UserDevicesSnapshot {
    pub user: String,
    pub active_devices: usize,
    pub devices: Vec<DeviceSnapshot>,
}

/// Thread-safe, bounded per-user LRU registry of OWF client devices.
pub struct DeviceTracker {
    users: DashMap<Arc<str>, Mutex<Vec<Arc<DeviceEntry>>>>,
    insert_lock: Mutex<()>,
    max_devices_per_user: usize,
    active_window_secs: u64,
    max_users: usize,
}

impl Default for DeviceTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl DeviceTracker {
    pub fn new() -> Self {
        Self::with_limits(MAX_DEVICES_PER_USER, DEVICE_ACTIVE_WINDOW_SECS, MAX_TRACKED_USERS)
    }

    pub fn with_limits(
        max_devices_per_user: usize,
        active_window_secs: u64,
        max_users: usize,
    ) -> Self {
        Self {
            users: DashMap::new(),
            insert_lock: Mutex::new(()),
            max_devices_per_user: max_devices_per_user.max(1),
            active_window_secs,
            max_users: max_users.max(1),
        }
    }

    /// Registers or refreshes `device_id` for `user` and returns its cached handle.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn record_or_get(
        &self,
        user: &Arc<str>,
        device_id: OwfDeviceId,
        protocol: Protocol,
    ) -> Arc<DeviceEntry> {
        self.record_or_get_at(user, device_id, protocol, unix_now_secs())
    }

    /// Registers or refreshes `device_id` for `user` only if `is_active()` returns `true`
    /// when inserting a new user bucket (preventing deleted-user resurrection).
    pub fn record_or_get_if_active(
        &self,
        user: &Arc<str>,
        device_id: OwfDeviceId,
        protocol: Protocol,
        is_active: impl FnOnce() -> bool,
    ) -> Option<Arc<DeviceEntry>> {
        let now_unix = unix_now_secs();
        if let Some(bucket) = self.users.get(user) {
            return Some(upsert_in_bucket(
                &bucket,
                device_id,
                protocol,
                now_unix,
                self.max_devices_per_user,
            ));
        }

        let _insert_guard = self.insert_lock.lock();
        if let Some(bucket) = self.users.get(user) {
            return Some(upsert_in_bucket(
                &bucket,
                device_id,
                protocol,
                now_unix,
                self.max_devices_per_user,
            ));
        }
        if !is_active() {
            return None;
        }

        while self.users.len() >= self.max_users {
            if !self.evict_oldest_user() {
                break;
            }
        }

        let bucket = self
            .users
            .entry(Arc::clone(user))
            .or_insert_with(|| Mutex::new(Vec::with_capacity(4)));
        Some(upsert_in_bucket(
            &bucket,
            device_id,
            protocol,
            now_unix,
            self.max_devices_per_user,
        ))
    }

    /// Deterministic version of [`Self::record_or_get`] accepting an explicit UNIX timestamp.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn record_or_get_at(
        &self,
        user: &Arc<str>,
        device_id: OwfDeviceId,
        protocol: Protocol,
        now_unix: u64,
    ) -> Arc<DeviceEntry> {
        if let Some(bucket) = self.users.get(user) {
            return upsert_in_bucket(
                &bucket,
                device_id,
                protocol,
                now_unix,
                self.max_devices_per_user,
            );
        }

        let _insert_guard = self.insert_lock.lock();
        if let Some(bucket) = self.users.get(user) {
            return upsert_in_bucket(
                &bucket,
                device_id,
                protocol,
                now_unix,
                self.max_devices_per_user,
            );
        }

        while self.users.len() >= self.max_users {
            if !self.evict_oldest_user() {
                break;
            }
        }

        let bucket = self
            .users
            .entry(Arc::clone(user))
            .or_insert_with(|| Mutex::new(Vec::with_capacity(4)));
        upsert_in_bucket(&bucket, device_id, protocol, now_unix, self.max_devices_per_user)
    }

    fn evict_oldest_user(&self) -> bool {
        let mut oldest_key: Option<Arc<str>> = None;
        let mut oldest_seen = u64::MAX;

        for entry in self.users.iter() {
            let max_seen = entry
                .value()
                .lock()
                .iter()
                .map(|d| d.last_seen_unix.load(Ordering::Relaxed))
                .max()
                .unwrap_or(0);
            if max_seen < oldest_seen {
                oldest_seen = max_seen;
                oldest_key = Some(Arc::clone(entry.key()));
            }
        }

        if let Some(key) = oldest_key {
            self.users.remove(&key).is_some()
        } else {
            false
        }
    }

    /// Removes all tracked devices for `user_id` (e.g. when the user is deleted via Control API).
    #[cfg(any(feature = "control", test))]
    pub fn remove_user(&self, user_id: &str) {
        let _insert_guard = self.insert_lock.lock();
        self.users.remove(user_id);
    }

    /// Returns a sorted snapshot of all tracked users and their devices.
    pub fn snapshot(&self, now_unix: u64) -> Vec<UserDevicesSnapshot> {
        let mut out = Vec::with_capacity(self.users.len());
        for entry in self.users.iter() {
            let user = entry.key().to_string();
            let guard = entry.value().lock();
            let mut active_devices = 0usize;
            let mut devices: Vec<DeviceSnapshot> = guard
                .iter()
                .map(|d| {
                    let last_seen = d.last_seen_unix.load(Ordering::Relaxed);
                    let active = now_unix.saturating_sub(last_seen) <= self.active_window_secs;
                    if active {
                        active_devices += 1;
                    }
                    DeviceSnapshot {
                        device_id: d.device_id.to_hex(),
                        first_seen_unix: d.first_seen_unix,
                        last_seen_unix: last_seen,
                        bytes_up: d.bytes_up.load(Ordering::Relaxed),
                        bytes_down: d.bytes_down.load(Ordering::Relaxed),
                        last_transport: d.last_transport().as_str(),
                        active,
                    }
                })
                .collect();
            devices.sort_by(|a, b| {
                b.last_seen_unix
                    .cmp(&a.last_seen_unix)
                    .then_with(|| a.device_id.cmp(&b.device_id))
            });
            out.push(UserDevicesSnapshot { user, active_devices, devices });
        }
        out.sort_by(|a, b| a.user.cmp(&b.user));
        out
    }

    /// Appends per-device Prometheus metrics directly to `out` without touching `PrometheusRecorder`.
    pub fn append_to_prometheus_output(&self, out: &mut String, now_unix: u64) {
        let snap = self.snapshot(now_unix);
        if snap.is_empty() {
            return;
        }

        let has_any_device = snap.iter().any(|u| !u.devices.is_empty());
        if !has_any_device {
            return;
        }

        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }

        out.push_str(
            "# HELP outline_ss_device_payload_bytes_total Total OWF payload bytes transferred per user and device.\n",
        );
        out.push_str("# TYPE outline_ss_device_payload_bytes_total counter\n");
        for user_snap in &snap {
            let escaped_user = escape_prom_label_value(&user_snap.user);
            for dev in &user_snap.devices {
                let _ = writeln!(
                    out,
                    "outline_ss_device_payload_bytes_total{{user=\"{escaped_user}\",device=\"{}\",direction=\"up\"}} {}",
                    dev.device_id, dev.bytes_up
                );
                let _ = writeln!(
                    out,
                    "outline_ss_device_payload_bytes_total{{user=\"{escaped_user}\",device=\"{}\",direction=\"down\"}} {}",
                    dev.device_id, dev.bytes_down
                );
            }
        }

        out.push_str(
            "# HELP outline_ss_user_active_devices Number of distinct OWF devices active for a user within the active window.\n",
        );
        out.push_str("# TYPE outline_ss_user_active_devices gauge\n");
        for user_snap in &snap {
            let escaped_user = escape_prom_label_value(&user_snap.user);
            let _ = writeln!(
                out,
                "outline_ss_user_active_devices{{user=\"{escaped_user}\"}} {}",
                user_snap.active_devices
            );
        }
    }
}

fn upsert_in_bucket(
    bucket: &Mutex<Vec<Arc<DeviceEntry>>>,
    device_id: OwfDeviceId,
    protocol: Protocol,
    now_unix: u64,
    max_devices: usize,
) -> Arc<DeviceEntry> {
    let mut entries = bucket.lock();
    if let Some(existing) = entries.iter().find(|e| e.device_id == device_id) {
        existing.last_seen_unix.store(now_unix, Ordering::Relaxed);
        existing
            .last_transport
            .store(protocol.as_index() as u8, Ordering::Relaxed);
        return Arc::clone(existing);
    }

    if entries.len() >= max_devices
        && let Some((evict_idx, _)) = entries
            .iter()
            .enumerate()
            .min_by_key(|(_, e)| (e.last_seen_unix.load(Ordering::Relaxed), e.first_seen_unix))
    {
        entries.swap_remove(evict_idx);
    }

    let entry = Arc::new(DeviceEntry::new(device_id, protocol, now_unix));
    entries.push(Arc::clone(&entry));
    entry
}

fn escape_prom_label_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
    out
}

pub(crate) fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
#[path = "tests/device_tracker.rs"]
mod tests;
