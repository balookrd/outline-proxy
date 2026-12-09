//! Cross-transport session resumption.
//!
//! When a client transport stream closes (mid-session, for any reason)
//! the upstream relay state is moved into an in-memory orphan registry
//! instead of being torn down. A subsequent client connect — possibly on
//! a different transport — can present the Session ID it received earlier
//! and reattach to the parked upstream without re-establishing the
//! connection to the destination host.
//!
//! See `docs/SESSION-RESUMPTION.md` for the wire format and the lifecycle
//! contract.

mod config;
pub(crate) mod downlink_ring;
mod owf_udp_park;
mod parked;
mod registry;

pub(super) use config::ResumptionConfig;
pub(crate) use outline_wire::resume::SessionId;
pub(super) use owf_udp_park::ParkedOwfUdp;
#[allow(unused_imports)] // Re-exported for tests and phase 3.3 metrics checks.
pub(super) use owf_udp_park::{ActiveOwfUdpState, MAX_PARKED_UDP_BYTES, MAX_PARKED_UDP_PACKETS};
pub(super) use parked::{
    Parked, ParkedMuxSubConn, ParkedMuxSubKind, ParkedOwfTcp, ParkedProtocol, ParkedSsUdpStream,
    ParkedTcp, ParkedVlessMux, ParkedVlessUdpSingle,
};
pub(super) use registry::{
    ClusterIdentity, LiveOwfGuard, OrphanRegistry, PARK_HARVEST_WAIT, ParkProbe, ParkQuery,
    ParkReservation, ParkShape, ResumeMiss, ResumeOutcome,
};

#[cfg(test)]
#[path = "tests/owf_park.rs"]
mod owf_park_tests;
