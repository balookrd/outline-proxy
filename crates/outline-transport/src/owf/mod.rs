//! Client-side OWF (`Outline Wire Format`) transport over HTTP/3, HTTP/2, and HTTP/1.1.

pub(crate) mod accept_tag;
pub(crate) mod codec_io;
pub mod cookie_cache;
pub(crate) mod error;
pub(crate) mod h1;
pub(crate) mod h2_dialer;
pub(crate) mod h2_pool;
pub(crate) mod h3_dialer;
#[cfg(feature = "h3")]
pub(crate) mod h3_pool;
pub(crate) mod http_date;
pub mod tcp;
pub mod udp;

pub use cookie_cache::{OwfCookieCache, global_cookie_cache};
pub use h1::{
    H1_WAITERS_LIMIT, OWF_H1_FLOW_ACQUIRE_TIMEOUT, OWF_H1_MAX_CONCURRENT_FLOWS,
    available_slots_for, is_server_saturated,
};
#[cfg(any(test, feature = "test-helpers"))]
#[doc(hidden)]
pub use h1::{h1_permit_semaphore_for_server_for_test, h1_waiters_in_use_for_test};
pub use outline_wire::owf::{OwfDeviceId, OwfDeviceIdParseError};
pub use tcp::{
    ConnectedOwfTcp, DialSource, OPEN_OK_TIMEOUT, OwfDialOptions, OwfTcpReader, OwfTcpWriter,
    connect_owf_tcp, resolve_owf_url_fp_pin_silent,
};
pub use udp::{
    ConnectedOwfUdp, OwfUdpDialOptions, OwfUdpTransport, connect_owf_udp,
    connect_owf_udp_resume_only,
};

/// Extra headroom above per-address L4 dial budgets for lock acquisition and
/// `OPEN`/`accept_tag` exchange so the outer timeout does not pre-empt L4
/// classification or valid slow-address completion.
pub(super) const OWF_DIAL_OPEN_HEADROOM: std::time::Duration = std::time::Duration::from_secs(5);

/// Total outer dial/redial budget across resolved dual-stack addresses,
/// allowing fallback to subsequent addresses after an L4 connect timeout on an
/// earlier address (capped at 4 addresses).
pub(crate) fn dual_stack_dial_budget(
    per_addr: std::time::Duration,
    addr_count: usize,
) -> std::time::Duration {
    per_addr * (addr_count.clamp(1, 4) as u32)
}

/// Outer `timeout(...)` budget for dual-stack OWF dial/redial including headroom
/// for pool lock contention and `OPEN`/`accept_tag` exchange.
pub(crate) fn dual_stack_outer_budget(
    per_addr: std::time::Duration,
    addr_count: usize,
) -> std::time::Duration {
    dual_stack_dial_budget(per_addr, addr_count).saturating_add(OWF_DIAL_OPEN_HEADROOM)
}

/// Rate-limiting gate preventing carrier reset storms on transient target timeouts.
#[derive(Debug)]
pub struct CarrierResetGate {
    backoff: std::time::Duration,
    last_reset: Option<tokio::time::Instant>,
}

impl CarrierResetGate {
    pub fn new(backoff: std::time::Duration) -> Self {
        Self { backoff, last_reset: None }
    }

    pub fn try_acquire(&mut self) -> bool {
        self.try_acquire_at(tokio::time::Instant::now())
    }

    pub fn try_acquire_at(&mut self, now: tokio::time::Instant) -> bool {
        if let Some(prev) = self.last_reset
            && now.saturating_duration_since(prev) < self.backoff
        {
            return false;
        }
        self.last_reset = Some(now);
        true
    }
}

#[cfg(test)]
#[path = "tests/mod.rs"]
mod tests;

/// Owning uplink of the current dial scope, or `"unknown"` outside one.
pub(super) fn current_uplink_label() -> std::sync::Arc<str> {
    crate::current_dial_uplink().unwrap_or_else(|| std::sync::Arc::from("unknown"))
}

fn record_dial(source: DialSource, carrier: &'static str, fp: &'static str, stage: &'static str) {
    let uplink = current_uplink_label();
    outline_metrics::record_owf_dial(carrier, fp, stage, &uplink, source.as_metric_source());
    if source == DialSource::Traffic {
        outline_metrics::record_diagnostic_event(carrier, stage);
    }
}

fn record_fallback(source: DialSource, from: &'static str, to: &'static str, reason: &'static str) {
    let uplink = current_uplink_label();
    outline_metrics::record_owf_fallback(from, to, reason, &uplink, source.as_metric_source());
    if source == DialSource::Traffic {
        outline_metrics::record_diagnostic_event(from, "fallback");
    }
}
