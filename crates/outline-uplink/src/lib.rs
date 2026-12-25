//! Uplink lifecycle management: candidate selection, health probing, failover,
//! warm-standby pools, sticky per-destination routes, and TOML-backed state
//! persistence across restarts.  The top-level entry point is
//! [`UplinkRegistry`], which holds one [`UplinkManager`] per configured group.

pub mod config;
mod diagnostics;
pub mod dial;
pub use diagnostics::send_diagnostic_batch;
mod error_classify;
mod loss;
pub mod owf_share_link;

mod manager;
mod penalty;
mod probe;
mod registry;
mod routing_key;
mod rtt;
mod selection;
pub mod share_link;
pub mod ss_share_link;
pub mod state;
mod time;
mod types;
pub mod wire_spec;

pub use config::{
    CipherKind, DnsProbeConfig, FallbackTransport, HttpProbeConfig, LoadBalancingConfig,
    LoadBalancingMode, OverflowPolicy, OwfDeviceId, OwfSecret, ProbeConfig, RoutingScope,
    ServerAddr, TargetAddr, TcpProbeConfig, TlsProbeConfig, TlsProbeTarget, TransportMode,
    UplinkConfig, UplinkGroupConfig, UplinkTransport, VlessUdpMuxLimits, WsProbeConfig,
};
pub use owf_share_link::OwfShareLink;
pub use share_link::VlessShareLink;
pub use ss_share_link::SsShareLink;
#[cfg(test)]
mod tests;

pub use manager::{ReselectOutcome, WireAttempt, deduplicate_attempted_uplink_names};
pub use registry::{UplinkGroupHandle, UplinkRegistry, log_registry_summary};
pub use state::StateStore;
pub use types::{
    ActiveUplinksSnapshot, StickyRouteSnapshot, SwitchIntent, TransportKind, Uplink,
    UplinkCandidate, UplinkManager, UplinkManagerSnapshot, UplinkSnapshot,
};
pub use wire_spec::{Plane, WireSpec};
