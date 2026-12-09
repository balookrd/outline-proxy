//! Server-side OWF (`Outline Wire Format`) transport for H3, H2 (`stream-one`), and H1 (`packet-up`).

use std::time::Duration;

pub(in crate::server) mod auth;
pub(in crate::server) mod h1_packet_up;
pub(in crate::server) mod h2_axum;
pub(in crate::server) mod h3;
pub(in crate::server) mod relay_tcp;
pub(in crate::server) mod relay_udp;

pub(in crate::server) use auth::{OwfRoute, OwfUser};
pub(in crate::server) use h1_packet_up::{
    OwfAxumState, OwfH1Registry, owf_h1_get_handler, owf_h1_post_handler,
};
pub(in crate::server) use h2_axum::owf_h2_handler;
pub(in crate::server) use h3::owf_h3_handle;
#[cfg(test)]
pub(in crate::server) use relay_tcp::{OwfDownlinkSink, OwfUplinkSource, run_owf_session};

pub(in crate::server) const OPEN_READ_TIMEOUT: Duration = Duration::from_secs(10);
pub(in crate::server) const OWF_CONNECT_BUDGET: Duration = Duration::from_secs(10);
pub(in crate::server) const FIRST_RESPONSE_HOLD_WITH_DATA: Duration = Duration::from_millis(1500);
pub(in crate::server) const SERVER_FIRST_HOLD: Duration = Duration::from_millis(50);
const OWF_DOWNLINK_CHANNEL_CAPACITY: usize = 64;
