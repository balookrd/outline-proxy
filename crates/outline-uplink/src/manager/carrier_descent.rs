//! The carrier-descent ladder: the pure transition table behind the
//! per-uplink carrier downgrade/recovery machinery.
//!
//! This module owns *which* carrier follows which — descent on failure
//! ([`one_step_down`]), recovery walk-up ([`one_step_up`]), and the
//! rank ordering and floor predicate. It is deliberately state-free:
//! windows, caps, failure streaks and grace counters live in
//! [`super::status::PerTransportStatus`] and are driven by
//! [`super::mode_downgrade`]. Keeping the ladder separate means the
//! protocol-shaped part (the transition table) is auditable and tested in
//! one place, independent of the bookkeeping.

use outline_transport::TransportMode;

use crate::config::UplinkTransport;

/// Rank inside the XHTTP carrier family. Lower = more downgraded. Used to
/// enforce the "monotonically downward" rule on the cap field.
pub(super) fn rank(mode: TransportMode) -> u8 {
    match mode {
        TransportMode::XhttpH1 => 0,
        TransportMode::XhttpH2 => 1,
        TransportMode::XhttpH3 => 2,
    }
}

/// Map a failed carrier to the carrier the next dial should attempt.
/// Returns `None` when the failed carrier is already the deepest
/// fallback in its family — there is no further step to cap to.
///
/// The chain walks `XhttpH3 → XhttpH2 → XhttpH1`.
pub(super) fn one_step_down(failed: TransportMode) -> Option<TransportMode> {
    match failed {
        TransportMode::XhttpH3 => Some(TransportMode::XhttpH2),
        TransportMode::XhttpH2 => Some(TransportMode::XhttpH1),
        TransportMode::XhttpH1 => None,
    }
}

/// Transport-aware variant of [`one_step_down`]: all transports walk their full
/// family ladder (`Owf` walks `XhttpH3 → XhttpH2 → XhttpH1`).
pub(super) fn one_step_down_for_transport(
    transport: UplinkTransport,
    failed: TransportMode,
) -> Option<TransportMode> {
    match transport {
        UplinkTransport::Ss | UplinkTransport::Vless | UplinkTransport::Owf => {
            one_step_down(failed)
        },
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

/// Transport-aware counterpart to [`is_carrier_floor_mode`].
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
/// `None` at the top of the family (`XhttpH3`) — the walk-up
/// has arrived and there is nothing higher to lift the cap to.
pub(super) fn one_step_up(capped: TransportMode) -> Option<TransportMode> {
    match capped {
        TransportMode::XhttpH1 => Some(TransportMode::XhttpH2),
        TransportMode::XhttpH2 => Some(TransportMode::XhttpH3),
        TransportMode::XhttpH3 => None,
    }
}

#[cfg(test)]
#[path = "tests/carrier_descent.rs"]
mod tests;
