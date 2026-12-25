//! Shared thresholds for offloading long-lived OWF H1 TUN flows to H3/H2.

use std::time::Duration;

/// A flow is considered long-lived when it reaches this age.
pub(crate) const H1_OFFLOAD_MIN_AGE: Duration = Duration::from_secs(5);
/// Or when it has carried at least this many bytes (either direction).
pub(crate) const H1_OFFLOAD_MIN_BYTES: u64 = 512 * 1024;
/// Retry/cooldown after a skipped or failed offload attempt.
pub(crate) const H1_OFFLOAD_RETRY: Duration = Duration::from_secs(30);
/// How often a flow on H1 checks whether it should be offloaded.
pub(crate) const H1_OFFLOAD_CHECK_INTERVAL: Duration = Duration::from_secs(1);
/// Maximum concurrent offload migrations per TUN engine.
pub(crate) const H1_OFFLOAD_MAX_IN_FLIGHT: usize = 8;

/// Whether a flow with the given age and total byte count is long-lived
/// enough to be offloaded from H1.
pub(crate) fn is_long_h1_flow(age: Duration, bytes: u64) -> bool {
    age >= H1_OFFLOAD_MIN_AGE || bytes >= H1_OFFLOAD_MIN_BYTES
}
