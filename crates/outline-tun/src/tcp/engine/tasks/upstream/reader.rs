use std::sync::Arc;
use std::time::Instant;

use tokio::sync::{Mutex, watch};
use tracing::{debug, warn};

use outline_metrics as metrics;
use outline_transport::TcpReader;
use outline_uplink::TransportKind;

use super::super::super::super::TcpFlowKey;
use super::super::super::super::maintenance::commit_flow_changes;
use super::super::super::super::state_machine::{
    ServerFlush, TcpFlowState, TcpFlowStatus, assess_server_backlog_pressure, flush_server_output,
    server_fin_sent,
};
use super::super::super::{
    ActiveUplinkVerdict, TunTcpEngine, active_uplink_verdict, key_group_and_uplink,
};
use super::backlog::BacklogGate;
use super::migrate::{MigrationOutcome, MigrationTrigger};
use crate::h1_offload::{H1_OFFLOAD_CHECK_INTERVAL, is_h1_offload_due};

impl TunTcpEngine {
    pub(in crate::tcp::engine) fn spawn_upstream_reader(
        &self,
        key: TcpFlowKey,
        flow: Arc<Mutex<TcpFlowState>>,
        mut upstream_reader: TcpReader,
        mut close_rx: watch::Receiver<bool>,
    ) {
        let engine = self.clone();
        tokio::spawn(async move {
            // Downlink byte counter, cached across reads. `key_group_and_uplink`
            // hands back ptr-stable `Arc<str>` clones for the flow's group and
            // uplink; a mid-flow failover swaps `uplink_name` for a fresh `Arc`,
            // which re-resolves the handle onto the new series (old series stops
            // growing) via the `Arc::ptr_eq` check inside `FailoverCounter`.
            let mut down_bytes = metrics::FailoverCounter::new();
            // Woken by every active-uplink change so an *idle* flow reacts to an
            // operator switch too. Polling only at the top of the loop would
            // leave a flow parked in `read_chunk` on the old uplink until the
            // next downstream byte — which, on a soft switch, is precisely the
            // long-lived quiet connection the migration exists to save.
            let mut active_rx = { flow.lock().await.routing.manager.subscribe_active_uplinks() };
            let mut next_h1_offload_check = tokio::time::Instant::now() + H1_OFFLOAD_CHECK_INTERVAL;
            loop {
                let (manager, uplink_index, h1_timer_armed) = {
                    let state = flow.lock().await;
                    (
                        state.routing.manager.clone(),
                        state.routing.uplink_index,
                        matches!(
                            state.carrier_mode,
                            Some(outline_transport::TransportMode::XhttpH1)
                        ) || cfg!(test),
                    )
                };
                match active_uplink_verdict(&manager, uplink_index) {
                    ActiveUplinkVerdict::Stay => {},
                    ActiveUplinkVerdict::Abort => {
                        engine.abort_flow_with_rst(&key, "global_switch").await;
                        return;
                    },
                    // Operator soft switch on a `shared_resume` cluster: carry
                    // the flow over to the new active instead of resetting it.
                    // The flow's own Session ID carries its home shard, so the
                    // redial through the new edge reaches the home that parked
                    // the upstream. Anything short of a confirmed hit falls
                    // through to the RST a hard switch would have given — a
                    // soft switch still converges, it just tries first.
                    ActiveUplinkVerdict::SoftMigrate { target } => {
                        sync_reader_session_id(&flow, &upstream_reader).await;
                        let (group_name, uplink_name) = key_group_and_uplink(&flow).await;
                        // The old reader goes *into* the migration: unlike a
                        // carrier death, the carrier is still alive here and has
                        // to be retired before the redial, or the server has
                        // nothing parked to re-attach.
                        let trigger = MigrationTrigger::SoftSwitch {
                            target,
                            retire: Box::new(upstream_reader),
                        };
                        match engine.try_migrate_carrier_for(&key, &flow, trigger).await {
                            MigrationOutcome::Migrated(fresh_reader) => {
                                metrics::record_tun_tcp_event(
                                    &group_name,
                                    &uplink_name,
                                    "soft_switch_migrated",
                                );
                                upstream_reader = *fresh_reader;
                                continue;
                            },
                            MigrationOutcome::NotMigrated => {
                                metrics::record_tun_tcp_event(
                                    &group_name,
                                    &uplink_name,
                                    "soft_switch_migration_failed",
                                );
                                engine.abort_flow_with_rst(&key, "global_switch").await;
                                return;
                            },
                        }
                    },
                }

                if matches!(
                    engine.await_downlink_backlog_room(&key, &flow, &mut close_rx).await,
                    BacklogGate::Stop
                ) {
                    return;
                }

                let read_result = tokio::select! {
                    _ = close_rx.changed() => {
                        if *close_rx.borrow() {
                            debug!("upstream TCP flow reader cancelled");
                            return;
                        }
                        continue;
                    }
                    // The group repointed. Go round and let the verdict above
                    // decide: stay, migrate, or reset.
                    _ = active_rx.changed() => continue,
                    _ = async {
                        if h1_timer_armed {
                            tokio::time::sleep_until(next_h1_offload_check).await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {
                        next_h1_offload_check =
                            tokio::time::Instant::now() + H1_OFFLOAD_CHECK_INTERVAL;
                        let due = {
                            let state = flow.lock().await;
                            let last_attempt_age =
                                state.last_h1_offload_at.map(|at| at.elapsed());
                            is_h1_offload_due(
                                state.carrier_mode,
                                state.timestamps.created_at.elapsed(),
                                state.client_bytes.saturating_add(state.server_bytes),
                                last_attempt_age,
                                state.resume.session_id.is_some(),
                            ) && state
                                .resume
                                .migration_block(
                                    engine.inner.tcp.carrier_migration,
                                    Instant::now(),
                                )
                                .is_none()
                        };
                        if !due {
                            continue;
                        }
                        let Ok(_offload_permit) =
                            engine.inner.h1_offload.clone().try_acquire_owned()
                        else {
                            continue;
                        };
                        let (manager, uplink_index, target, group_name, uplink_name) = {
                            let mut state = flow.lock().await;
                            state.last_h1_offload_at = Some(Instant::now());
                            (
                                state.routing.manager.clone(),
                                state.routing.uplink_index,
                                state.routing.target.clone(),
                                state.routing.group_name.clone(),
                                state.routing.uplink_name.clone(),
                            )
                        };
                        let picked = manager
                            .pick_h1_offload_target(
                                outline_uplink::TransportKind::Tcp,
                                uplink_index,
                                Some(&target),
                                None,
                            )
                            .await;
                        let Some((target_index, wire)) = picked else {
                            metrics::record_tun_tcp_event(
                                &group_name,
                                &uplink_name,
                                "h1_offload_skipped",
                            );
                            continue;
                        };
                        sync_reader_session_id(&flow, &upstream_reader).await;
                        let trigger = MigrationTrigger::H1Offload {
                            target: target_index,
                            wire,
                            retire: Box::new(upstream_reader),
                        };
                        match engine.try_migrate_carrier_for(&key, &flow, trigger).await {
                            MigrationOutcome::Migrated(fresh_reader) => {
                                upstream_reader = *fresh_reader;
                                continue;
                            },
                            MigrationOutcome::NotMigrated => {
                                let already_closing = {
                                    let state = flow.lock().await;
                                    matches!(
                                        state.status,
                                        TcpFlowStatus::TimeWait | TcpFlowStatus::Closed
                                    )
                                };
                                if !already_closing {
                                    engine.abort_flow_with_rst(&key, "h1_offload_failed").await;
                                }
                                return;
                            },
                        }
                    },
                    result = upstream_reader.read_chunk() => result,
                };
                match read_result {
                    Ok(chunk) => {
                        if chunk.is_empty() {
                            continue;
                        }
                        let chunk_len = chunk.len();
                        let (flush, backlog_pressure, uplink_name) = {
                            let mut state = flow.lock().await;
                            if matches!(state.status, TcpFlowStatus::Closed) {
                                return;
                            }
                            if let Some(sid) = upstream_reader.issued_session_id() {
                                state.resume.remember_session_id(sid);
                            }
                            state.timestamps.last_seen = Instant::now();
                            engine.record_flow_activity(&mut state);
                            state.charge_pending_server(chunk.len());
                            // v2 `X-Outline-Resume-Down-Acked` accounting: the
                            // flow has *accepted* these bytes the moment they land
                            // in its downlink buffer — from here our own TCP state
                            // machine owns delivering (and retransmitting) them to
                            // the TUN client, so a resume must never ask the server
                            // to replay them again. Counting at the client's ACK
                            // instead would make the server re-send bytes we
                            // already hold. Recording only; no redial reads it yet.
                            state.resume.record_downlink_payload(chunk.len());
                            state.server_bytes =
                                state.server_bytes.saturating_add(chunk_len as u64);
                            state.pending_server_data.push_back(chunk);
                            let flush = flush_server_output(&mut state);
                            let backlog_pressure = assess_server_backlog_pressure(
                                &mut state,
                                &engine.inner.tcp,
                                Instant::now(),
                                flush.as_ref().map(|flush| flush.window_stalled).unwrap_or(false),
                            );
                            commit_flow_changes(&mut state, &engine.inner.tcp);
                            (flush, backlog_pressure, state.routing.uplink_name.clone())
                        };

                        // Proven delivery: bytes arriving *from* the uplink are
                        // this path's liveness evidence, the same signal the
                        // SOCKS relay reports in `pinned_relay`. Without it
                        // `healthy` is a one-way door whenever no `[probe]` is
                        // configured (the Android profile's shape): runtime
                        // failures clear the flag and nothing here sets it back,
                        // so a network change leaves the group reading "no link"
                        // for the lifetime of the process while it carries
                        // traffic. Deliberately not reported on the uplink
                        // direction — writing bytes into the tunnel proves only
                        // that we wrote them. The call rate-limits itself to one
                        // status write per 5 s, so this stays cheap per chunk.
                        manager
                            .report_downlink_delivery(uplink_index, TransportKind::Tcp)
                            .await;

                        if backlog_pressure.should_abort {
                            engine.abort_tun_tcp_backlog(&key, &flow, &backlog_pressure).await;
                            return;
                        } else if backlog_pressure.exceeded {
                            debug!(
                                uplink = %uplink_name,
                                pending_bytes = backlog_pressure.pending_bytes,
                                limit_bytes = engine.inner.tcp.max_pending_server_bytes,
                                over_limit_ms = backlog_pressure.over_limit_ms.unwrap_or_default(),
                                no_progress_ms = backlog_pressure.no_progress_ms.unwrap_or_default(),
                                window_stalled = backlog_pressure.window_stalled,
                                "TUN TCP flow is under backlog pressure, delaying abort"
                            );
                        }

                        match flush {
                            Ok(flush) => {
                                let (group_name, uplink_name) = key_group_and_uplink(&flow).await;
                                if let Err(error) = engine
                                    .write_server_flush(&key, flush, &group_name, &uplink_name)
                                    .await
                                {
                                    warn!(error = %format!("{error:#}"), "failed to write TUN TCP flush");
                                    engine.close_flow(&key, "write_tun_error").await;
                                    return;
                                }
                                down_bytes
                                    .get(&group_name, &uplink_name, |group, uplink| {
                                        metrics::flow_bytes_counter("tcp", "down", group, uplink)
                                    })
                                    .add(chunk_len);
                            },
                            Err(error) => {
                                warn!(error = %format!("{error:#}"), "failed to build TUN TCP data packet");
                                engine.close_flow(&key, "build_packet_error").await;
                                return;
                            },
                        }
                    },
                    Err(error) => {
                        // Transport errors (e.g. QUIC APPLICATION_CLOSE /
                        // H3_INTERNAL_ERROR) set closed_cleanly=false.  Report
                        // them as uplink runtime failures so the penalty system
                        // can switch to a backup uplink or fall back to H2/H1.
                        // Clean WebSocket closes (FIN, Close frame) do not
                        // indicate an uplink problem and are not reported.
                        let carrier_died = !upstream_reader.closed_cleanly()
                            && !outline_transport::is_owf_upstream_reset(&error)
                            && !outline_transport::is_target_connect_rejected(&error)
                            && !outline_transport::is_owf_server_reset(&error)
                            && !outline_transport::is_owf_config_rejected(&error);
                        if carrier_died {
                            sync_reader_session_id(&flow, &upstream_reader).await;
                            let (uplink_index, flow_manager) = {
                                let state = flow.lock().await;
                                (state.routing.uplink_index, state.routing.manager.clone())
                            };
                            if crate::error_classify::is_carrier_closed(&error) {
                                flow_manager
                                    .report_upstream_close(uplink_index, TransportKind::Tcp)
                                    .await;
                            } else {
                                engine
                                    .report_tcp_runtime_failure(&flow_manager, uplink_index, &error)
                                    .await;
                            }
                        }

                        // The carrier died under a flow that was working. The
                        // server still holds this flow's upstream, parked under
                        // the Session ID it minted for it — so try to re-attach it
                        // on a fresh carrier and carry on, rather than handing the
                        // application a disconnect it never had to see.
                        //
                        // Only a *dirty* death qualifies: a clean close is the
                        // server telling us the upstream itself reached EOF, which
                        // is a real FIN and must stay one. And migration happens
                        // only on a confirmed resume hit — anything less falls
                        // through to the teardown below, unchanged. See
                        // `migrate.rs`.
                        if carrier_died
                            && !outline_transport::is_owf_protocol_reset(&error)
                            && let MigrationOutcome::Migrated(fresh_reader) =
                                engine.try_migrate_carrier(&key, &flow).await
                        {
                            upstream_reader = *fresh_reader;
                            continue;
                        }

                        let is_target_or_upstream_reset =
                            should_abort_with_rst(upstream_reader.closed_cleanly(), &error);
                        if is_target_or_upstream_reset {
                            debug!(error = %format!("{error:#}"), "upstream TCP target/upstream reset; aborting TUN flow with RST");
                            engine.abort_flow_with_rst(&key, "upstream_reset").await;
                            return;
                        }

                        debug!(error = %format!("{error:#}"), "upstream TCP flow reader ended");
                        let flush = {
                            let mut state = flow.lock().await;
                            if state.status == TcpFlowStatus::Closed
                                || server_fin_sent(state.status)
                            {
                                Ok(ServerFlush::default())
                            } else {
                                state.server_fin_pending = true;
                                let flush = flush_server_output(&mut state);
                                commit_flow_changes(&mut state, &engine.inner.tcp);
                                flush
                            }
                        };

                        match flush {
                            Ok(flush) => {
                                let (group_name, uplink_name) = key_group_and_uplink(&flow).await;
                                if let Err(write_error) = engine
                                    .write_server_flush(&key, flush, &group_name, &uplink_name)
                                    .await
                                {
                                    warn!(error = %format!("{write_error:#}"), "failed to write deferred TUN TCP FIN/data");
                                    engine.close_flow(&key, "write_tun_error").await;
                                    return;
                                }
                            },
                            Err(flush_error) => {
                                warn!(error = %format!("{flush_error:#}"), "failed to flush deferred server FIN/data");
                                engine.close_flow(&key, "build_packet_error").await;
                                return;
                            },
                        }

                        let should_close = {
                            let state = flow.lock().await;
                            state.status == TcpFlowStatus::Closed
                        };
                        if should_close {
                            engine.close_flow(&key, "upstream_closed").await;
                        }
                        return;
                    },
                }
            }
        });
    }
}

async fn sync_reader_session_id(flow: &Arc<Mutex<TcpFlowState>>, reader: &TcpReader) {
    if let Some(sid) = reader.issued_session_id() {
        let mut state = flow.lock().await;
        state.resume.remember_session_id(sid);
    }
}

fn should_abort_with_rst(closed_cleanly: bool, error: &anyhow::Error) -> bool {
    !closed_cleanly
        && (outline_transport::is_owf_upstream_reset(error)
            || outline_transport::is_owf_server_reset(error)
            || outline_transport::is_owf_protocol_reset(error)
            || outline_transport::is_owf_config_rejected(error)
            || outline_transport::is_target_connect_rejected(error))
}

#[cfg(test)]
#[path = "tests/reader.rs"]
mod tests;
