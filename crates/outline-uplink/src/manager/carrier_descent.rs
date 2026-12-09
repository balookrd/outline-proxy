//! The carrier-descent ladder: the pure transition table behind the
//! per-uplink carrier downgrade/recovery machinery.
//!
//! This module owns *which* carrier follows which — descent on failure
//! ([`one_step_down`]), recovery walk-up ([`one_step_up`]), the family
//! split and rank ordering, and the floor predicate. It is deliberately
//! state-free: windows, caps, failure streaks and grace counters live in
//! [`super::status::PerTransportStatus`] and are driven by
//! [`super::mode_downgrade`]. Keeping the ladder separate means the
//! protocol-shaped part (the transition table) is auditable and tested in
//! one place, independent of the bookkeeping.

use outline_transport::TransportMode;

use crate::config::UplinkTransport;

/// Family designator for [`one_step_down`] / [`rank`]. The downgrade
/// chain is split into the WS family (`WsH1` ≺ `WsH2` ≺ `WsH3`) and the
/// XHTTP family (`XhttpH1` ≺ `XhttpH2` ≺ `XhttpH3`). Cap updates inside an
/// active window only respect rank within the same family — a cross-family
/// previous cap is treated as stale and overwritten.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Family {
    Ws,
    Xhttp,
}

pub(super) fn family(mode: TransportMode) -> Family {
    match mode {
        TransportMode::WsH1 | TransportMode::WsH2 | TransportMode::WsH3 => Family::Ws,
        TransportMode::XhttpH1 | TransportMode::XhttpH2 | TransportMode::XhttpH3 => Family::Xhttp,
    }
}

/// Rank inside a family. Lower = more downgraded. Used to enforce the
/// "monotonically downward" rule on the cap field. Cross-family
/// comparisons are not meaningful — the caller checks [`family`] first.
pub(super) fn rank(mode: TransportMode) -> u8 {
    match mode {
        TransportMode::WsH1 => 0,
        TransportMode::WsH2 => 1,
        TransportMode::WsH3 => 2,
        TransportMode::XhttpH1 => 0,
        TransportMode::XhttpH2 => 1,
        TransportMode::XhttpH3 => 2,
    }
}

/// Map a failed carrier to the carrier the next dial should attempt.
/// Returns `None` when the failed carrier is already the deepest
/// fallback in its family — there is no further step to cap to.
///
/// Both family chains walk:
/// `WsH3 ↔ WsH1` (Phase 0 skips `WsH2` in auto-descent; an explicit
/// `WsH2` config still steps down to `WsH1`) and
/// `XhttpH3 → XhttpH2 → XhttpH1`.
pub(super) fn one_step_down(failed: TransportMode) -> Option<TransportMode> {
    match failed {
        TransportMode::WsH3 | TransportMode::WsH2 => Some(TransportMode::WsH1),
        TransportMode::XhttpH3 => Some(TransportMode::XhttpH2),
        TransportMode::XhttpH2 => Some(TransportMode::XhttpH1),
        TransportMode::WsH1 | TransportMode::XhttpH1 => None,
    }
}

/// Transport-aware variant of [`one_step_down`]: `UplinkTransport::Owf`
/// stops at the `XhttpH2` floor in Phase 1a (OWF has no `XhttpH1` carrier).
pub(super) fn one_step_down_for_transport(
    transport: UplinkTransport,
    failed: TransportMode,
) -> Option<TransportMode> {
    match transport {
        UplinkTransport::Owf => match failed {
            TransportMode::XhttpH3 => Some(TransportMode::XhttpH2),
            _ => None,
        },
        UplinkTransport::Ss | UplinkTransport::Vless => one_step_down(failed),
    }
}

/// `true` when this transport mode is the bottom of its carrier-downgrade
/// stack — i.e. [`one_step_down`] would return `None`. Used by the
/// shuffle_wires wire-advance gate: as long as the active wire's
/// effective mode is **above** the floor, a runtime / probe / dial
/// failure on this wire is funnelled into the carrier-cascade
/// machinery (`extend_mode_downgrade` caps one rank lower) instead of
/// the per-wire failure streak, so the wire never advances away from
/// h3 / h2 before its own carrier stack has been walked down to
/// the floor. Once the wire is at the floor, failures resume their normal
/// role of driving wire-rotation.
#[cfg(test)]
pub(crate) fn is_carrier_floor_mode(mode: TransportMode) -> bool {
    one_step_down(mode).is_none()
}

/// Transport-aware counterpart to [`is_carrier_floor_mode`]: `Owf` hits its
/// carrier floor at `XhttpH2` in Phase 1a.
pub(crate) fn is_carrier_floor_mode_for_transport(
    transport: UplinkTransport,
    mode: TransportMode,
) -> bool {
    one_step_down_for_transport(transport, mode).is_none()
}

/// Inverse of [`one_step_down`]: map a capped carrier to the next
/// higher rank in its own family. Drives the walk-up path that lifts
/// a probe-confirmed cap one rank at a time toward the configured
/// carrier when the capped carrier itself proves healthy. Returns
/// `None` at the top of each family (`WsH3`, `XhttpH3`) — the walk-up
/// has arrived and there is nothing higher to lift the cap to.
pub(super) fn one_step_up(capped: TransportMode) -> Option<TransportMode> {
    match capped {
        TransportMode::WsH1 | TransportMode::WsH2 => Some(TransportMode::WsH3),
        TransportMode::XhttpH1 => Some(TransportMode::XhttpH2),
        TransportMode::XhttpH2 => Some(TransportMode::XhttpH3),
        TransportMode::WsH3 | TransportMode::XhttpH3 => None,
    }
}

#[cfg(test)]
#[path = "tests/carrier_descent.rs"]
mod tests;
