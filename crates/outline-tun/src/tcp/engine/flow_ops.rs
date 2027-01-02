use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use anyhow::{Result, bail};
use tokio::sync::{Mutex, Notify, watch};
use tracing::debug;

use outline_metrics as metrics;
use outline_uplink::TransportKind;

use super::super::maintenance::commit_flow_changes;
use super::super::state_machine::{
    BbrState, FlowControlSignals, FlowResume, FlowRouting, FlowTimestamps, TcpFlowState,
    TcpFlowStatus, build_flow_packet, build_flow_syn_ack_packet, clear_flow_metrics,
    decode_client_window, set_flow_status,
};
use super::super::wire::{ParsedTcpPacket, build_reset_response};
use super::super::{
    TCP_FLAG_ACK, TCP_FLAG_RST, TCP_FLAG_SYN, TCP_INITIAL_RTO, TCP_ZERO_WINDOW_PROBE_BASE_INTERVAL,
    TcpFlowKey,
};
use super::eviction::eviction_index_needs_refresh;
use super::{
    TunTcpEngine, cancel_upstream_writer, close_upstream_writer, ip_family_from_version,
    ip_to_target,
};
use crate::TunRoute;

// Dropping this guard detaches the old incarnation and wakes its tasks if
// teardown is cancelled. The write gate is disabled before creating it.
pub(super) struct FlowRetirement {
    inner: Arc<super::TunTcpEngineInner>,
    key: TcpFlowKey,
    flow: Arc<Mutex<TcpFlowState>>,
    id: u64,
    close_signal: watch::Sender<bool>,
    counted_retired: Option<Arc<std::sync::atomic::AtomicBool>>,
}

impl Drop for FlowRetirement {
    fn drop(&mut self) {
        self.inner
            .flows
            .remove_if(&self.key, |_, current| Arc::ptr_eq(current, &self.flow));
        self.inner.eviction_index.remove(&self.key, self.id);
        self.inner.carrier_eviction_index.remove(&self.key, self.id);
        if let Some(flag) = self.counted_retired.take()
            && flag.swap(false, std::sync::atomic::Ordering::AcqRel)
        {
            self.inner
                .retired_flows
                .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        }
        let _ = self.close_signal.send(true);
    }
}

impl TunTcpEngine {
    pub(super) async fn handle_new_flow(
        &self,
        key: TcpFlowKey,
        packet: ParsedTcpPacket,
    ) -> Result<()> {
        if (packet.flags & TCP_FLAG_SYN) == 0 || (packet.flags & TCP_FLAG_ACK) != 0 {
            let reset = build_reset_response(&packet)?;
            self.write_unscoped_packet_or_log(&reset).await?;
            metrics::record_tun_packet("down", ip_family_from_version(packet.version), "tcp_rst");
            return Ok(());
        }

        let target = ip_to_target(key.remote_ip, key.remote_port);
        let route = self.inner.dispatch.resolve(&target, TransportKind::Tcp).await;
        let (manager, route) = match &route {
            TunRoute::Group { manager, .. } => (manager.clone(), route.clone()),
            TunRoute::Direct { .. } => {
                // For direct flows, use a dummy manager (default group); the
                // actual connect skips the uplink pipeline entirely.
                (self.inner.dispatch.default_group().clone(), route)
            },
            TunRoute::Drop { reason } => {
                let reset = build_reset_response(&packet)?;
                self.write_unscoped_packet_or_log(&reset).await?;
                metrics::record_tun_packet(
                    "down",
                    ip_family_from_version(packet.version),
                    "tcp_rst",
                );
                debug!(remote = %target, reason, "TUN TCP route: dropping flow");
                return Ok(());
            },
        };

        if !self.begin_pending_connect(key.clone()).await {
            debug!(remote = %target, "ignoring duplicate SYN while TUN TCP connect is already in progress");
            return Ok(());
        }

        let server_isn = rand::random::<u32>();
        let flow_id = self.inner.next_flow_id.fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        let (close_signal, close_rx) = watch::channel(false);
        let scheduler = Arc::clone(&self.inner.scheduler);
        let idle_timeout = self.inner.idle_timeout;
        let state = Arc::new(Mutex::new(TcpFlowState {
            id: flow_id,
            write_active: Arc::new(tokio::sync::RwLock::new(true)),
            retired_slot: None,
            retiring_counted: None,
            key: key.clone(),
            gso_enabled: self.inner.gso_enabled,
            routing: FlowRouting {
                uplink_index: usize::MAX,
                uplink_name: Arc::from("connecting"),
                group_name: Arc::from(manager.group_name()),
                manager: manager.clone(),
                route: route.clone(),
                // The literal IP the client addressed. Connection sniffing may
                // replace it with the domain it recovers from the first client
                // bytes, before the dial (`tasks/upstream/connect.rs`).
                target: target.clone(),
                upstream_carrier: None,
            },
            // No carrier yet: the connect task arms this with the Session ID the
            // server issues for this flow (tunneled flows only).
            resume: FlowResume::disarmed(),
            signals: FlowControlSignals {
                close_signal,
                upstream_pump: Arc::new(Notify::new()),
                carrier_migration: Arc::new(Notify::new()),
                server_drain: Arc::new(Notify::new()),
                scheduler,
                idle_timeout,
            },
            status: TcpFlowStatus::SynReceived,
            client_bytes: 0,
            server_bytes: 0,
            carrier_mode: None,
            last_h1_offload_at: None,
            rcv_nxt: packet.sequence_number.wrapping_add(1),
            client_window_scale: packet.window_scale.unwrap_or(0),
            client_sack_permitted: packet.sack_permitted,
            client_max_segment_size: packet.max_segment_size,
            timestamps_enabled: packet.timestamp_value.is_some(),
            recent_client_timestamp: packet.timestamp_value,
            server_timestamp_offset: rand::random::<u32>(),
            client_window: u32::from(packet.window_size),
            client_window_end: server_isn
                .wrapping_add(1)
                .wrapping_add(decode_client_window(&packet, packet.window_scale.unwrap_or(0))),
            client_window_update_seq: packet.sequence_number,
            client_window_update_ack: packet.acknowledgement_number,
            server_seq: server_isn.wrapping_add(1),
            last_client_ack: packet.sequence_number.wrapping_add(1),
            duplicate_ack_count: 0,
            fast_recovery_end: None,
            recovery_epoch: 0,
            receive_window_capacity: self.inner.tcp.initial_receive_window(),
            smoothed_rtt: None,
            rttvar: TCP_INITIAL_RTO / 2,
            retransmission_timeout: TCP_INITIAL_RTO,
            bbr: BbrState::new(now, self.inner.tcp.downlink_max_rate_bps),
            pending_server_data: VecDeque::new(),
            pending_server_bytes_total: 0,
            pending_budget_global: Some(Arc::clone(&self.inner.pending_server_bytes_global)),
            // Taken in `insert_flow`, once the flow is actually admitted: a flow
            // rejected there must not have consumed a slot.
            carrier_slot: None,
            backlog_limit_exceeded_since: None,
            last_ack_progress_at: now,
            pending_client_data: VecDeque::new(),
            unacked_server_segments: VecDeque::new(),
            sack_scoreboard: Vec::new(),
            pipe_bytes: 0,
            pipe_segments: 0,
            first_tx_mstamp: now,
            earliest_unsacked_sent: None,
            unacked_reordered: false,
            pending_client_segments: VecDeque::new(),
            server_fin_pending: false,
            zero_window_probe_backoff: TCP_ZERO_WINDOW_PROBE_BASE_INTERVAL,
            next_zero_window_probe_at: None,
            unacked_in_order_segments: 0,
            delayed_ack_deadline: None,
            keepalive_probes_sent: 0,
            last_keepalive_probe_at: None,
            reported: super::super::state_machine::ReportedFlowMetrics::default(),
            flow_gauges: None,
            timestamps: FlowTimestamps {
                created_at: now,
                status_since: now,
                last_seen: now,
            },
            eviction_indexed_at: now,
            next_scheduled_deadline: None,
        }));

        if let Err(error) = self.insert_flow(key.clone(), Arc::clone(&state)).await {
            self.finish_pending_connect(&key).await;
            return Err(error);
        }
        self.finish_pending_connect(&key).await;

        let scoped = self.for_flow(key.clone(), Arc::clone(&state)).await;
        let syn_ack = {
            let mut state = state.lock().await;
            commit_flow_changes(&mut state, &self.inner.tcp);
            build_flow_syn_ack_packet(&state, server_isn, packet.sequence_number.wrapping_add(1))?
        };
        let engine_for_error = scoped.clone();
        let key_for_error = key.clone();
        let on_error = move |error: anyhow::Error| {
            tracing::warn!(
                error = %format!("{error:#}"),
                "failed to write SYN/ACK packet to TUN; closing TCP flow"
            );
            tokio::spawn(async move {
                engine_for_error.close_flow(&key_for_error, "write_tun_error").await;
            });
        };
        if let Err(error) = scoped.write_scoped_packet_or_report(syn_ack, on_error).await {
            // No upstream carrier or per-flow task exists yet, so closing
            // synchronously avoids leaving a half-open entry for a retried SYN
            // and cannot wait on upstream teardown.
            scoped.close_flow(&key, "write_tun_error").await;
            return Err(error);
        }
        metrics::record_tun_packet("down", ip_family_from_version(packet.version), "tcp_synack");
        scoped.spawn_upstream_connect(
            key,
            target,
            flow_id,
            state,
            close_rx,
            ip_family_from_version(packet.version),
        );
        Ok(())
    }

    pub(super) async fn begin_pending_connect(&self, key: TcpFlowKey) -> bool {
        let mut guard = self.inner.pending_connects.lock().await;
        guard.insert(key)
    }

    pub(super) async fn finish_pending_connect(&self, key: &TcpFlowKey) {
        self.inner.pending_connects.lock().await.remove(key);
    }

    pub(super) async fn evict_flow_for_admission(&self, is_new_syn: bool) -> Result<()> {
        let mut skipped = Vec::new();
        let mut evicted = false;

        while let Some(candidate) = self.inner.eviction_index.pop_oldest() {
            let flow = self.lookup_flow(&candidate.key).await;
            let status = if let Some(flow) = flow {
                let guard = flow.lock().await;
                if guard.id == candidate.flow_id {
                    Some(guard.status)
                } else {
                    None
                }
            } else {
                None
            };

            match status {
                Some(TcpFlowStatus::Established) if is_new_syn && skipped.len() < 32 => {
                    // Do not evict an established flow for an unconfirmed SYN if other candidates exist
                    skipped.push(candidate);
                },
                Some(_) => {
                    if self
                        .abort_flow_with_rst_if_id(&candidate.key, candidate.flow_id, "evicted")
                        .await
                    {
                        evicted = true;
                        break;
                    }
                },
                None => {
                    continue;
                },
            }
        }

        // Put skipped established flows back into eviction index
        for item in skipped {
            if let Some(flow) = self.lookup_flow(&item.key).await {
                let state = flow.lock().await;
                if state.id == item.flow_id {
                    self.inner.eviction_index.upsert(
                        item.key,
                        item.flow_id,
                        state.timestamps.last_seen,
                    );
                }
            }
        }

        if !evicted {
            bail!("TUN TCP flow table limit reached and no suitable flow could be evicted");
        }
        Ok(())
    }

    pub(super) fn active_flow_count(&self) -> usize {
        self.inner
            .flows
            .len()
            .saturating_sub(self.inner.retired_flows.load(std::sync::atomic::Ordering::Acquire))
    }

    pub(super) async fn insert_flow(
        &self,
        key: TcpFlowKey,
        flow: Arc<Mutex<TcpFlowState>>,
    ) -> Result<()> {
        let (flow_id, group_name, uplink_name, last_seen, is_tunnelled, is_new_syn) = {
            let state = flow.lock().await;
            (
                state.id,
                state.routing.group_name.clone(),
                state.routing.uplink_name.clone(),
                state.timestamps.last_seen,
                matches!(state.routing.route, TunRoute::Group { .. }),
                matches!(state.status, TcpFlowStatus::SynReceived),
            )
        };

        // The TUN read loop admits new keys serially. Reserve up to another
        // max_flows entries for shutdown in progress, then wait for a later
        // SYN by rejecting this one without evicting any live flow.
        if self.inner.flows.len() >= self.inner.max_flows.saturating_mul(2)
            && !self.inner.flows.contains_key(&key)
        {
            bail!("TUN TCP flow table is full while old flows are closing");
        }
        while self.active_flow_count() >= self.inner.max_flows {
            self.evict_flow_for_admission(is_new_syn).await?;
        }

        // Carriers, not flows, are what `max_carrier_flows` bounds: a tunnelled
        // flow dials its own and costs ~28× a direct one in RSS. The budget is
        // shared with the UDP engine, so the ceiling covers every carrier in the
        // process rather than a per-protocol slice of it — counting the two
        // paths separately let them together reach roughly twice the cap.
        if is_tunnelled && let Some(slots) = self.inner.carrier_slots.get() {
            let slot = loop {
                if let Some(slot) = slots.try_acquire() {
                    break slot;
                }
                // Evict from the carrier index, never the shared one: its
                // oldest entry may well be a direct flow, and tearing that
                // down would free no carrier at all.
                let Some(candidate) = self.inner.carrier_eviction_index.pop_oldest() else {
                    bail!("TUN TCP carrier limit reached and no tunnelled flow could be evicted")
                };
                debug!(
                    evicted_flow_id = candidate.flow_id,
                    admitted_flow_id = flow_id,
                    // Shared with the UDP engine, so this can exceed the
                    // TCP flow count on its own.
                    carriers_in_use = slots.in_use(),
                    carrier_limit = slots.cap(),
                    "TUN TCP carrier budget full: evicting the least recently used tunnelled flow"
                );
                if self
                    .abort_flow_with_rst_if_id(&candidate.key, candidate.flow_id, "carrier_cap")
                    .await
                {
                    // The victim returns its slot only once its state is
                    // dropped, so claim the place we just made directly.
                    break slots.acquire_evicted();
                }
            };
            flow.lock().await.carrier_slot = Some(slot);
            self.inner
                .carrier_eviction_index
                .upsert(key.clone(), flow_id, last_seen);
        }

        if let Some(prev) = self.inner.flows.insert(key.clone(), flow) {
            // If a retiring incarnation still resided under `key`, replacing it
            // removes it from `flows` without waiting for `FlowRetirement::drop`.
            let flag = prev.lock().await.retiring_counted.take();
            if let Some(flag) = flag
                && flag.swap(false, std::sync::atomic::Ordering::AcqRel)
            {
                self.inner
                    .retired_flows
                    .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
            }
        }
        self.inner.eviction_index.upsert(key, flow_id, last_seen);
        metrics::record_tun_tcp_event(&group_name, &uplink_name, "flow_created");

        Ok(())
    }

    // Keep the old map entry until its final write completes. No DashMap
    // guard is held across an await. The per-incarnation gate prevents any
    // pending TUN write from overtaking teardown or a later SYNACK.
    pub(super) async fn begin_retire_flow(
        &self,
        key: &TcpFlowKey,
    ) -> Option<(Arc<Mutex<TcpFlowState>>, FlowRetirement)> {
        let flow = self.lookup_flow(key).await?;
        self.begin_retire_flow_exact(key, &flow, None).await
    }

    async fn begin_retire_flow_exact(
        &self,
        key: &TcpFlowKey,
        flow: &Arc<Mutex<TcpFlowState>>,
        expected_flow_id: Option<u64>,
    ) -> Option<(Arc<Mutex<TcpFlowState>>, FlowRetirement)> {
        let (write_active, id, close_signal) = {
            let state = flow.lock().await;
            if expected_flow_id.is_some_and(|expected| state.id != expected) {
                return None;
            }
            (Arc::clone(&state.write_active), state.id, state.signals.close_signal.clone())
        };
        let mut active = write_active.write_owned().await;
        let current = self.lookup_flow(key).await?;
        if !Arc::ptr_eq(flow, &current) || !*active {
            return None;
        }
        if expected_flow_id.is_some_and(|expected| expected != id) {
            return None;
        }
        let counted = Arc::new(std::sync::atomic::AtomicBool::new(true));
        {
            let mut state = flow.lock().await;
            *active = false;
            self.inner
                .retired_flows
                .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            state.retiring_counted = Some(Arc::clone(&counted));
        }
        // No subsequent scoped write can proceed. Release the gate before
        // waiting for carrier shutdown or the final unscoped RST.
        drop(active);
        let still_in_map = self
            .inner
            .flows
            .get(key)
            .is_some_and(|entry| Arc::ptr_eq(entry.value(), flow));
        if !still_in_map && counted.swap(false, std::sync::atomic::Ordering::AcqRel) {
            self.inner
                .retired_flows
                .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        }
        let retirement = FlowRetirement {
            inner: Arc::clone(&self.inner),
            key: key.clone(),
            flow: Arc::clone(flow),
            id,
            close_signal,
            counted_retired: Some(counted),
        };
        Some((Arc::clone(flow), retirement))
    }

    pub(super) async fn abort_flow_with_rst(&self, key: &TcpFlowKey, reason: &'static str) {
        let Some((flow, _active)) = self.begin_retire_flow(key).await else {
            return;
        };
        self.abort_removed_flow_with_rst(key, Arc::clone(&flow), reason).await;
    }

    pub(in crate::tcp::engine) async fn abort_flow_with_rst_if_id(
        &self,
        key: &TcpFlowKey,
        expected_flow_id: u64,
        reason: &'static str,
    ) -> bool {
        // SNI re-routing runs in the new flow's scope but needs to evict a
        // different flow by its exact id. Keep the scope for its own key.
        let unscoped;
        let engine = match &self.scope {
            Some(scope) if scope.key != *key => {
                unscoped = Self {
                    inner: Arc::clone(&self.inner),
                    scope: None,
                };
                &unscoped
            },
            _ => self,
        };
        let Some(flow) = engine.lookup_flow(key).await else {
            self.inner.eviction_index.remove(key, expected_flow_id);
            self.inner.carrier_eviction_index.remove(key, expected_flow_id);
            return false;
        };
        if flow.lock().await.id != expected_flow_id {
            self.inner.eviction_index.remove(key, expected_flow_id);
            self.inner.carrier_eviction_index.remove(key, expected_flow_id);
            return false;
        }
        // Retire the exact incarnation whose id matched above. Re-looking up a
        // fresh flow with the same 4-tuple here would reset the replacement.
        let Some((flow, _retirement)) = engine
            .begin_retire_flow_exact(key, &flow, Some(expected_flow_id))
            .await
        else {
            return false;
        };
        engine
            .abort_removed_flow_with_rst(key, Arc::clone(&flow), reason)
            .await;
        true
    }

    async fn abort_removed_flow_with_rst(
        &self,
        key: &TcpFlowKey,
        flow: Arc<Mutex<TcpFlowState>>,
        reason: &'static str,
    ) {
        let (
            flow_id,
            group_name,
            uplink_name,
            _duration,
            upstream_carrier,
            close_signal,
            rst_packet,
        ) = {
            let mut state = flow.lock().await;
            let rst_packet = if matches!(state.status, TcpFlowStatus::Closed) {
                None
            } else {
                build_flow_packet(
                    &state,
                    state.server_seq,
                    state.rcv_nxt,
                    TCP_FLAG_RST | TCP_FLAG_ACK,
                    &[],
                )
                .ok()
            };
            state.status = TcpFlowStatus::Closed;
            clear_flow_metrics(&mut state);
            self.inner.eviction_index.remove(key, state.id);
            self.inner.carrier_eviction_index.remove(key, state.id);
            (
                state.id,
                state.routing.group_name.clone(),
                state.routing.uplink_name.clone(),
                state.timestamps.created_at.elapsed(),
                state.routing.upstream_carrier.clone(),
                state.signals.close_signal.clone(),
                rst_packet,
            )
        };

        if let Some(packet) = rst_packet {
            let _ = self.write_unscoped_packet_or_log(&packet).await;
            #[cfg(test)]
            super::trace_teardown("rst");
            metrics::record_tun_packet("down", ip_family_from_version(key.version), "tcp_rst");
        }
        cancel_upstream_writer(upstream_carrier).await;
        let _ = close_signal.send(true);
        #[cfg(test)]
        super::trace_teardown("signal");
        metrics::record_tun_tcp_event(&group_name, &uplink_name, reason);
        debug!(flow_id, uplink = %uplink_name, reason, "aborted TUN TCP flow");
    }

    pub(super) async fn close_flow(&self, key: &TcpFlowKey, reason: &'static str) {
        if let Some((flow, _active)) = self.begin_retire_flow(key).await {
            let (flow_id, group_name, uplink_name, _duration, upstream_carrier, close_signal) = {
                let mut state = flow.lock().await;
                set_flow_status(&mut state, TcpFlowStatus::Closed);
                clear_flow_metrics(&mut state);
                self.inner.eviction_index.remove(key, state.id);
                self.inner.carrier_eviction_index.remove(key, state.id);
                (
                    state.id,
                    state.routing.group_name.clone(),
                    state.routing.uplink_name.clone(),
                    state.timestamps.created_at.elapsed(),
                    state.routing.upstream_carrier.clone(),
                    state.signals.close_signal.clone(),
                )
            };
            if local_close_needs_cancel(reason) {
                cancel_upstream_writer(upstream_carrier).await;
            } else {
                close_upstream_writer(upstream_carrier).await;
            }
            let _ = close_signal.send(true);
            #[cfg(test)]
            super::trace_teardown("signal");
            metrics::record_tun_tcp_event(&group_name, &uplink_name, reason);
            debug!(flow_id, uplink = %uplink_name, reason, "closed TUN TCP flow");
        }
    }

    /// Refresh the flow's position in the eviction (LRU) index after its
    /// `last_seen` advanced.
    ///
    /// Runs on every accepted packet and every downlink chunk, so it must not
    /// touch the engine-wide eviction lock on each call: the index is only
    /// re-keyed once `last_seen` has moved a whole `TCP_EVICTION_INDEX_QUANTUM`
    /// past the value already indexed (tracked per flow in
    /// `eviction_indexed_at`, so the decision itself is lock-free). See
    /// [`eviction_index_needs_refresh`] for why a coarse LRU order is enough.
    pub(super) fn record_flow_activity(&self, state: &mut TcpFlowState) {
        if matches!(state.status, TcpFlowStatus::Closed) {
            return;
        }
        let last_seen = state.timestamps.last_seen;
        if !eviction_index_needs_refresh(state.eviction_indexed_at, last_seen) {
            return;
        }
        state.eviction_indexed_at = last_seen;
        self.inner
            .eviction_index
            .upsert(state.key.clone(), state.id, last_seen);
    }
}

/// Whether tearing a flow down for `reason` is a local close that should
/// cancel the OWF stream (`Reset(Abort)` + `client_cancel`) rather than take
/// the clean FIN path. Default-true on purpose: every teardown reason except
/// `upstream_closed` and `last_ack_acked` is a local close, so a new
/// non-cancel close reason must be added to the denylist here. An existing
/// terminal carrier failure is preserved by `cancel_local_close` itself.
pub(super) fn local_close_needs_cancel(reason: &str) -> bool {
    !matches!(reason, "upstream_closed" | "last_ack_acked")
}
