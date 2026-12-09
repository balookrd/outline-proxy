mod attribution;
mod chunk0_failover;
mod failover_step;
mod first_chunk;
mod pinned_relay;
mod replay;
mod retry;

use std::collections::HashSet;
use std::sync::Arc;

use anyhow::{Result, anyhow};
use tokio::net::TcpStream;
use tracing::{debug, info};

use outline_metrics as metrics;
use socks5_proto::{
    SOCKS_REP_NOT_ALLOWED, SOCKS_REP_SUCCESS, TargetAddr, send_reply, socket_addr_to_target,
};

use outline_uplink::TransportKind;

use super::super::Route;
use super::direct::relay_tcp_direct;
use super::failover::{ActiveTcpUplink, connect_tcp_uplink};
use crate::proxy::TcpTimeouts;

use chunk0_failover::{Chunk0FailoverParams, try_uplinks};
use pinned_relay::run_relay;
use replay::ReplayBufState;

pub async fn serve_tcp_connect(
    mut client: TcpStream,
    dispatch: Route,
    target: TargetAddr,
    dns_cache: Arc<outline_transport::DnsCache>,
    timeouts: TcpTimeouts,
) -> Result<()> {
    let uplinks = match dispatch {
        Route::Direct { fwmark, dscp } => {
            info!(target = %target, "TCP route: direct connection");
            return relay_tcp_direct(
                client,
                target,
                outline_net::SocketMark::new(fwmark, dscp),
                &dns_cache,
                timeouts,
            )
            .await;
        },
        Route::Drop => {
            info!(target = %target, "TCP route: policy drop");
            return reject_tcp_connection(client, &target).await;
        },
        Route::Group { name, manager } => {
            debug!(target = %target, group = %name, "TCP route: dispatching via group");
            manager
        },
    };

    let session = metrics::track_session("tcp");
    let result = async {
        // Per-client affinity (`routing_scope = "per_client"`) keys uplink
        // selection on the ingress client's source IP. Captured once here and
        // ignored by every other routing scope. `peer_addr` can fail on an
        // already-reset socket — fall back to `None` (the shared default key)
        // rather than aborting the connection.
        let client_id = client.peer_addr().ok().map(|addr| addr.ip().to_string());
        let client_id = client_id.as_deref();

        // ── Initial uplink selection ─────────────────────────────────────────
        let mut last_error = None;
        let mut selected = None;
        let strict_transport = uplinks.strict_active_uplink_for(TransportKind::Tcp);
        let chunk0_attempt_timeout = uplinks.load_balancing().tcp_chunk0_failover_timeout;
        let mut tried_indexes = HashSet::new();
        loop {
            let mut candidates = uplinks.tcp_candidates_for(&target, client_id).await;
            if strict_transport {
                candidates.truncate(1);
            }
            if candidates.is_empty() {
                break;
            }
            let mut progressed = false;
            for candidate in candidates {
                if strict_transport && !tried_indexes.insert(candidate.index) {
                    continue;
                }
                progressed = true;
                match connect_tcp_uplink(&uplinks, &candidate, &target).await {
                    Ok(connected) => {
                        selected = Some((candidate, connected));
                        break;
                    },
                    Err(error) => {
                        uplinks
                            .report_runtime_failure(candidate.index, TransportKind::Tcp, &error)
                            .await;
                        last_error = Some(format!("{}: {error:#}", candidate.uplink.name));
                    },
                }
            }
            if selected.is_some() || !strict_transport || !progressed {
                break;
            }
        }

        let (candidate, connected) = selected.ok_or_else(|| {
            anyhow!(
                "all TCP uplinks failed: {}",
                last_error.unwrap_or_else(|| "no uplinks available".to_string())
            )
        })?;
        let mut active = ActiveTcpUplink::new(candidate.clone(), connected);
        uplinks
            .confirm_selected_uplink_for(TransportKind::Tcp, Some(&target), client_id, active.index)
            .await;
        metrics::record_uplink_selected("tcp", uplinks.group_name(), &active.name);
        info!(
            uplink = %active.name,
            weight = candidate.uplink.weight,
            target = %target,
            "selected TCP uplink"
        );

        let bound_addr = socket_addr_to_target(client.local_addr()?);
        send_reply(&mut client, SOCKS_REP_SUCCESS, &bound_addr).await?;

        let (mut client_read, mut client_write) = client.into_split();
        let retry_buffer_cap = uplinks.load_balancing().tcp_mid_session_retry_buffer_bytes;
        let mut replay = ReplayBufState::with_retry_cap(retry_buffer_cap);

        // ── Chunk-0 failover ─────────────────────────────────────────────────
        let chunk0_params = Chunk0FailoverParams {
            uplinks: &uplinks,
            target: &target,
            client_id,
            strict_transport,
            chunk0_attempt_timeout,
            timeouts: &timeouts,
        };
        let first_chunk = match try_uplinks(
            &chunk0_params,
            &mut active,
            &mut tried_indexes,
            &mut client_read,
            &mut client_write,
            &mut replay,
        )
        .await?
        {
            Some(chunk) => chunk,
            None => return Ok(()),
        };

        // Seed the mid-session retry ring with the bytes sent on the winning
        // chunk-0 attempt so `up_acked` offsets stay aligned with the server.
        let seeded_ring = replay.into_seeded_ring(retry_buffer_cap);

        // ── Pinned bidirectional relay ───────────────────────────────────────
        let target_label: Arc<str> = Arc::from(target.to_string());
        run_relay(
            uplinks,
            active,
            target,
            target_label,
            first_chunk,
            client_read,
            client_write,
            &timeouts,
            Some(seeded_ring),
        )
        .await
    }
    .await;

    session.finish(result.is_ok());
    result
}

/// Send a SOCKS5 reply with REP=0x02 (connection not allowed by ruleset) and
/// close the client connection. Used when a matched route has `via = "drop"`.
async fn reject_tcp_connection(mut client: TcpStream, target: &TargetAddr) -> Result<()> {
    let bound_addr = socket_addr_to_target(client.local_addr()?);
    send_reply(&mut client, SOCKS_REP_NOT_ALLOWED, &bound_addr).await?;
    debug!(target = %target, "TCP route: drop reply sent");
    Ok(())
}

#[cfg(test)]
mod tests;
