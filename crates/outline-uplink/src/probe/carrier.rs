//! Connectivity-only probe: carrier handshake. Verifies that the transport
//! layer can be established but does not exercise the tunnelled payload —
//! data-path correctness is covered by the http / dns / tcp_tunnel sub-probes.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use futures_util::SinkExt;
use tokio::sync::Semaphore;
use tracing::debug;

use outline_transport::{
    DialNetworkOptions, DnsCache, SsPathKind, TransportDialOptions, TransportOperation,
    connect_transport,
};

use crate::config::TransportMode;

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_carrier_probe(
    cache: &DnsCache,
    _group: &str,
    uplink_name: &str,
    transport: &'static str,
    url: &url::Url,
    mode: TransportMode,
    network: DialNetworkOptions,
    combined_ss_kind: Option<SsPathKind>,
    dial_limit: Arc<Semaphore>,
    _pong_timeout: Duration,
) -> Result<Option<TransportMode>> {
    let _permit = dial_limit.acquire_owned().await.expect("probe dial semaphore closed");
    // Verify carrier connectivity only — TCP connect + TLS + HTTP upgrade.
    // The data-path is checked by the http / dns sub-probes that follow.
    let mut carrier_stream = connect_transport(
        // Historical source/probe labels ("probe_ws", probe="ws") are kept
        // unchanged so existing metrics dashboards and alerts keep matching.
        TransportDialOptions::new(cache, url, mode, "probe_ws")
            .with_network(network)
            .with_combined_ss_kind(combined_ss_kind),
    )
    .await
    .with_context(|| TransportOperation::Connect {
        target: format!("carrier probe to {url}"),
    })?;
    let downgraded_from = carrier_stream.downgraded_from();

    debug!(
        uplink = %uplink_name,
        transport,
        probe = "ws",
        url = %url,
        "carrier probe connected, closing"
    );
    if let Err(error) = carrier_stream.close().await {
        debug!(
            uplink = %uplink_name,
            transport,
            probe = "ws",
            url = %url,
            error = %error,
            "probe carrier close returned error during teardown"
        );
    }
    Ok(downgraded_from)
}
