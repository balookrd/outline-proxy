//! Carrier pool for XHTTP-over-H3 sessions.
//!
//! Shares the parameterised [`crate::h3_session_pool::H3SessionPool`] engine
//! with [`crate::owf::h3_pool`], backed by its own isolated registry and
//! telemetry labels (`xhttp_h3`).

use std::net::SocketAddr;

use anyhow::Result;
use outline_metrics as metrics;

#[cfg(test)]
pub(crate) use crate::h3_session_pool::H3SessionKey as XhttpH3Key;
pub(crate) use crate::h3_session_pool::{
    Acquired, H3PoolPolicy, H3SessionPool, PooledCarrier, ReusedCarrier,
};

const XHTTP_H3_CARRIER_MIN: u8 = 2;
const XHTTP_H3_CARRIER_CAP: u64 = 32;
const XHTTP_H3_CARRIER_MAX: u8 = 8;

const REAP_AFTER_SWEEPS: u32 = 24;
const REAP_KEEP_WARM: u8 = 1;

const _: () = assert!(XHTTP_H3_CARRIER_MIN >= 2);
const _: () = assert!(XHTTP_H3_CARRIER_MIN < XHTTP_H3_CARRIER_MAX);
const _: () = assert!(XHTTP_H3_CARRIER_CAP > 0);

static POOL: H3SessionPool = H3SessionPool::new(H3PoolPolicy {
    min: XHTTP_H3_CARRIER_MIN,
    cap: XHTTP_H3_CARRIER_CAP,
    max: XHTTP_H3_CARRIER_MAX,
    reap_after_sweeps: REAP_AFTER_SWEEPS,
    reap_keep_warm: REAP_KEEP_WARM,
    endpoint_kind: metrics::H3_ENDPOINT_KIND_XHTTP,
    dial_label: "xhttp/h3 QUIC",
    conn_life_mode: "xhttp_h3",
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

#[cfg(test)]
#[path = "tests/h3_pool.rs"]
mod tests;
