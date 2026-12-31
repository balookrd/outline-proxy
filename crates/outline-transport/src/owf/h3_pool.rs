//! Carrier pool for OWF-over-H3 sessions (`owf_h3`).
//!
//! Uses an isolated [`crate::h3_session_pool::H3SessionPool`] registry with its
//! own slot bounds (`OWF_H3_CARRIER_MIN/CAP/MAX`) and `owf_h3` telemetry /
//! `conn_life` labels so OWF never shares QUIC connections or blast radii with
//! fallback `xhttp_h3` sessions on the same server port.

use std::net::SocketAddr;

use anyhow::Result;
use outline_metrics as metrics;

#[cfg(test)]
pub(crate) use crate::h3_session_pool::H3SessionKey as OwfH3Key;
pub(crate) use crate::h3_session_pool::{
    Acquired, H3PoolPolicy, H3SessionPool, PooledCarrier, ReusedCarrier,
};

const OWF_H3_CARRIER_MIN: u8 = 2;
const OWF_H3_CARRIER_CAP: u64 = 32;
const OWF_H3_CARRIER_MAX: u8 = 8;

const REAP_AFTER_SWEEPS: u32 = 24;
const REAP_KEEP_WARM: u8 = 1;

const _: () = assert!(OWF_H3_CARRIER_MIN >= 2);
const _: () = assert!(OWF_H3_CARRIER_MIN < OWF_H3_CARRIER_MAX);
const _: () = assert!(OWF_H3_CARRIER_CAP > 0);

static POOL: H3SessionPool = H3SessionPool::new(H3PoolPolicy {
    min: OWF_H3_CARRIER_MIN,
    cap: OWF_H3_CARRIER_CAP,
    max: OWF_H3_CARRIER_MAX,
    reap_after_sweeps: REAP_AFTER_SWEEPS,
    reap_keep_warm: REAP_KEEP_WARM,
    endpoint_kind: metrics::H3_ENDPOINT_KIND_OWF,
    dial_label: "owf/h3 QUIC",
    conn_life_mode: "owf_h3",
});

pub(crate) async fn acquire(
    server_addr: SocketAddr,
    host: &str,
    port: u16,
    mark: crate::SocketMark,
    disable_udp_gso: bool,
) -> Result<Acquired> {
    POOL.acquire(server_addr, host, port, mark, disable_udp_gso).await
}

pub(crate) async fn redial(
    stale: ReusedCarrier,
    server_addr: SocketAddr,
    host: &str,
    mark: crate::SocketMark,
    disable_udp_gso: bool,
) -> Result<PooledCarrier> {
    POOL.redial(stale, server_addr, host, mark, disable_udp_gso).await
}

pub(crate) async fn gc() {
    POOL.gc().await;
}

pub(crate) async fn clear() {
    POOL.clear().await;
}

pub(crate) async fn reset_stalled_carriers(server_name: &str, server_port: u16) -> usize {
    POOL.reset_stalled_carriers(server_name, server_port).await
}

#[cfg(test)]
#[path = "tests/h3_pool.rs"]
mod tests;
