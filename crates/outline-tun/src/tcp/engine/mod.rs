use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(any(windows, test))]
use anyhow::Context;
use anyhow::Result;
use dashmap::DashMap;
use tokio::sync::Mutex;

use super::state_machine::{
    ServerDataPacket, ServerFlush, UpstreamCarrier, build_flow_ack_packet,
    build_flow_syn_ack_packet,
};
use crate::atomic_counter::CounterU64;
use crate::config::TunTcpConfig;
use crate::wire::L4Checksum;
use crate::{SharedTunWriter, TunRouting};
use outline_metrics as metrics;
use outline_uplink::{TransportKind, UplinkManager};

use self::eviction::FlowEvictionIndex;
use self::tasks::upstream::connect::ConnectFailureCache;
use super::state_machine::TcpFlowState;
use super::wire::parse_tcp_packet;
use super::{
    TCP_CONNECT_FAILURE_CACHE_CAP, TCP_CONNECT_FAILURE_TTL, TCP_FLAG_ACK, TCP_FLAG_RST, TcpFlowKey,
};

mod connect;
mod eviction;
mod flow_ops;
mod packet;
pub(in crate::tcp) mod scheduler;
mod tasks;
#[cfg(test)]
pub(crate) mod tests;

#[derive(Clone)]
pub struct TunTcpEngine {
    pub(super) inner: Arc<TunTcpEngineInner>,
    // Tasks for one incarnation must never act on a later flow with the same tuple.
    scope: Option<FlowScope>,
}

#[derive(Clone)]
struct FlowScope {
    key: TcpFlowKey,
    flow: Arc<Mutex<TcpFlowState>>,
    write_active: Arc<MutexWriteActive>,
}

type MutexWriteActive = tokio::sync::RwLock<bool>;

pub(super) struct TunTcpEngineInner {
    pub(super) writer: SharedTunWriter,
    pub(super) dispatch: TunRouting,
    pub(super) flows: DashMap<TcpFlowKey, Arc<Mutex<TcpFlowState>>>,
    /// Flows that have entered retirement but keep their `flows` map entry
    /// until the final carrier shutdown write completes. They no longer occupy
    /// admission capacity: `max_flows` bounds live flows, not teardown tails.
    retired_flows: std::sync::atomic::AtomicUsize,
    pub(in crate::tcp::engine) eviction_index: FlowEvictionIndex,
    pub(super) pending_connects: Mutex<HashSet<TcpFlowKey>>,
    /// Negative cache of direct-connect destinations that recently failed, so a
    /// reconnect storm to an unreachable origin fails fast instead of parking a
    /// connect task per attempt.
    pub(super) connect_failures: Mutex<ConnectFailureCache>,
    pub(super) next_flow_id: CounterU64,
    pub(super) max_flows: usize,
    // Detached pumps are bounded separately from the active flow table.
    retired_slots: Arc<tokio::sync::Semaphore>,
    /// Engine-wide running total of pending downlink bytes across all flows.
    /// Each flow holds an `Arc` clone and keeps it current through its
    /// `charge/discharge_pending_server` helpers (settled by `Drop`); the
    /// downlink-backpressure gate compares it against
    /// `tcp.pending_server_budget_bytes` to park readers when the host-wide
    /// sum — not any single flow — is what's running away.
    pub(super) pending_server_bytes_global: Arc<std::sync::atomic::AtomicUsize>,
    /// Admission gate for upstream dials (`[tun] max_concurrent_upstream_dials`),
    /// shared with the UDP engine so the cap covers the *process-wide* dial
    /// fan-out. A flow burst used to launch one carrier handshake per SYN at
    /// once (141 concurrent TLS/WS/QUIC dials in the 2026-07-18 livelock);
    /// with the gate, excess connect tasks queue for a permit — held for the
    /// dial only, never for the flow's lifetime — and the burst handshakes in
    /// small waves instead. Unset (`OnceLock` empty) = no limit.
    pub(super) dial_admission: std::sync::OnceLock<Arc<tokio::sync::Semaphore>>,
    /// Process-wide budget of live carriers (`[tun] max_carrier_flows`), shared
    /// with the UDP engine so the ceiling covers every tunnelled flow rather
    /// than a per-protocol slice of it. Only flows routed to a group take a
    /// slot; direct flows are ~28× cheaper and stay outside the cap.
    /// Unset (`OnceLock` empty) = no accounting.
    pub(super) carrier_slots: std::sync::OnceLock<Arc<crate::carrier_slots::CarrierSlots>>,
    /// Eviction index holding *only* the flows that own a carrier slot. Kept
    /// apart from `eviction_index`, which also carries direct flows: popping a
    /// direct victim would tear down a flow without freeing the carrier the
    /// admission actually needs.
    pub(in crate::tcp::engine) carrier_eviction_index: FlowEvictionIndex,
    pub(super) idle_timeout: Duration,
    /// TUN fd negotiated TSO offload — new flows inherit this into
    /// `TcpFlowState::gso_enabled` to enable super-segment downlink writes.
    pub(super) gso_enabled: bool,
    pub(super) tcp: Arc<TunTcpConfig>,
    pub(super) dns_cache: Arc<outline_transport::DnsCache>,
    /// Shared deadline priority queue for the central maintenance loop.
    /// Flows push new deadlines here whenever their state changes; the
    /// single `spawn_maintenance_loop` task consumes entries in time order.
    pub(super) scheduler: Arc<scheduler::FlowScheduler>,
    /// Bounds concurrent H1 offload migrations.
    pub(super) h1_offload: Arc<tokio::sync::Semaphore>,
}

impl TunTcpEngine {
    pub(crate) fn new(
        writer: SharedTunWriter,
        dispatch: TunRouting,
        max_flows: usize,
        idle_timeout: Duration,
        gso_enabled: bool,
        tcp: TunTcpConfig,
        dns_cache: Arc<outline_transport::DnsCache>,
    ) -> Self {
        let engine = Self {
            scope: None,
            inner: Arc::new(TunTcpEngineInner {
                writer,
                dispatch,
                flows: DashMap::new(),
                retired_flows: std::sync::atomic::AtomicUsize::new(0),
                eviction_index: FlowEvictionIndex::new(),
                pending_connects: Mutex::new(HashSet::new()),
                connect_failures: Mutex::new(ConnectFailureCache::new(
                    TCP_CONNECT_FAILURE_TTL,
                    TCP_CONNECT_FAILURE_CACHE_CAP,
                )),
                next_flow_id: CounterU64::new(1),
                max_flows,
                retired_slots: Arc::new(tokio::sync::Semaphore::new(
                    max_flows.min(tokio::sync::Semaphore::MAX_PERMITS),
                )),
                pending_server_bytes_global: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                dial_admission: std::sync::OnceLock::new(),
                carrier_slots: std::sync::OnceLock::new(),
                carrier_eviction_index: FlowEvictionIndex::new(),
                idle_timeout,
                gso_enabled,
                tcp: Arc::new(tcp),
                dns_cache,
                scheduler: Arc::new(scheduler::FlowScheduler::new()),
                h1_offload: Arc::new(tokio::sync::Semaphore::new(
                    crate::h1_offload::H1_OFFLOAD_MAX_IN_FLIGHT,
                )),
            }),
        };
        engine.spawn_cleanup_loop();
        engine.spawn_maintenance_loop();
        engine
    }

    pub fn dns_cache(&self) -> &outline_transport::DnsCache {
        &self.inner.dns_cache
    }

    /// Install the process-wide upstream-dial admission semaphore. Called once
    /// at engine wiring (before any traffic) with the semaphore shared with
    /// the UDP engine; a second call is ignored. Never called when the limit
    /// is disabled, leaving the gate open.
    pub(crate) fn set_dial_admission(&self, semaphore: Arc<tokio::sync::Semaphore>) {
        let _ = self.inner.dial_admission.set(semaphore);
    }

    /// Install the process-wide carrier-slot budget, shared with the UDP engine.
    /// Called once at engine wiring (before any traffic); a second call is
    /// ignored. Left unset only in tests that do not exercise the cap.
    pub(crate) fn set_carrier_slots(&self, slots: Arc<crate::carrier_slots::CarrierSlots>) {
        let _ = self.inner.carrier_slots.set(slots);
    }

    /// Test shim: feed a packet whose checksum came from the sender (what the
    /// test packet builders emit), mirroring the no-vnet read path.
    #[cfg(test)]
    pub(crate) async fn handle_packet_unverified(&self, packet: &[u8]) -> Result<()> {
        self.handle_packet(packet, L4Checksum::Unverified, Instant::now())
            .await
    }

    /// Feed one inbound TCP packet from the TUN read loop. `checksum` states
    /// where the segment's TCP checksum came from — see [`L4Checksum`]. Crate
    /// -internal: the read loop is the only caller, and it is the only place
    /// that knows the provenance.
    pub(crate) async fn handle_packet(
        &self,
        packet: &[u8],
        checksum: L4Checksum,
        read_at: Instant,
    ) -> Result<()> {
        let parsed = parse_tcp_packet(packet, checksum)?;
        let key = TcpFlowKey {
            version: parsed.version,
            client_ip: parsed.source_ip,
            client_port: parsed.source_port,
            remote_ip: parsed.destination_ip,
            remote_port: parsed.destination_port,
        };
        let ip_family = ip_family_from_version(parsed.version);
        let flow = self.lookup_flow(&key).await;
        match flow {
            Some(flow) => {
                if self.reopen_time_wait(&key, &flow, &parsed).await {
                    return self.handle_new_flow(key, parsed).await;
                }
                let scoped = self.for_flow(key, Arc::clone(&flow)).await;
                scoped.handle_existing_flow(flow, parsed, read_at).await
            },
            None if (parsed.flags & TCP_FLAG_RST) != 0 => {
                metrics::record_tun_packet("down", ip_family, "tcp_rst_observed");
                Ok(())
            },
            None => self.handle_new_flow(key, parsed).await,
        }
    }

    async fn for_flow(&self, key: TcpFlowKey, flow: Arc<Mutex<TcpFlowState>>) -> Self {
        let write_active = Arc::clone(&flow.lock().await.write_active);
        Self {
            inner: Arc::clone(&self.inner),
            scope: Some(FlowScope { key, flow, write_active }),
        }
    }

    pub(super) async fn lookup_flow(&self, key: &TcpFlowKey) -> Option<Arc<Mutex<TcpFlowState>>> {
        let flow = self.inner.flows.get(key).map(|v| Arc::clone(v.value()))?;
        if let Some(scope) = &self.scope
            && (scope.key != *key || !Arc::ptr_eq(&scope.flow, &flow))
        {
            return None;
        }
        Some(flow)
    }

    // Hold the incarnation's read gate until a queued write is enqueued.
    // Retirement takes the write gate before publishing a replacement, so a
    // delayed write cannot reach the device after the replacement's SYNACK.
    // On a queued backend the gate is released once the packet is enqueued,
    // before awaiting the worker/retry result, so a client RST teardown on the
    // shared read loop never waits behind Wintun backpressure.
    async fn write_scoped_packet(&self, packet: &[u8]) -> Result<()> {
        let active = if let Some(scope) = &self.scope {
            let active = scope.write_active.read().await;
            if !*active {
                return Ok(());
            }
            Some(active)
        } else {
            None
        };
        #[cfg(any(windows, test))]
        if let Some(writer) = self.inner.writer.queued_writer() {
            let pending = writer
                .submit(packet.to_vec())
                .context("failed to write packet to Wintun")?;
            drop(active);
            return pending.wait().await;
        }
        let _active = active;
        self.inner.writer.write_packet(packet).await
    }

    async fn write_scoped_data(&self, packet: &ServerDataPacket) -> Result<()> {
        let active = if let Some(scope) = &self.scope {
            let active = scope.write_active.read().await;
            if !*active {
                return Ok(());
            }
            Some(active)
        } else {
            None
        };
        #[cfg(any(windows, test))]
        if let Some(writer) = self.inner.writer.queued_writer() {
            let total_len =
                packet.header.len() + packet.payload.iter().map(|chunk| chunk.len()).sum::<usize>();
            let mut flattened = Vec::with_capacity(total_len);
            flattened.extend_from_slice(&packet.header);
            for chunk in &packet.payload {
                flattened.extend_from_slice(chunk);
            }
            let pending = writer
                .submit(flattened)
                .context("failed to write data packet to Wintun")?;
            drop(active);
            return pending.wait().await;
        }
        let _active = active;
        self.inner
            .writer
            .write_data_packet(&packet.header, &packet.payload, packet.vnet)
            .await
    }

    pub(super) async fn write_scoped_packet_or_report<F>(
        &self,
        packet: Vec<u8>,
        on_error: F,
    ) -> Result<()>
    where
        F: FnOnce(anyhow::Error) + Send + 'static,
    {
        let _active = if let Some(scope) = &self.scope {
            let active = scope.write_active.read().await;
            if !*active {
                return Ok(());
            }
            Some(active)
        } else {
            None
        };
        self.inner.writer.write_packet_or_report(packet, on_error).await
    }

    async fn write_scoped_data_or_report<F>(
        &self,
        packet: &ServerDataPacket,
        on_error: F,
    ) -> Result<()>
    where
        F: FnOnce(anyhow::Error) + Send + 'static,
    {
        let _active = if let Some(scope) = &self.scope {
            let active = scope.write_active.read().await;
            if !*active {
                return Ok(());
            }
            Some(active)
        } else {
            None
        };
        self.inner
            .writer
            .write_data_packet_or_report(&packet.header, &packet.payload, packet.vnet, on_error)
            .await
    }

    pub(super) async fn write_unscoped_packet_or_log(&self, packet: &[u8]) -> Result<()> {
        self.inner
            .writer
            .write_packet_or_report(packet.to_vec(), |error| {
                tracing::warn!(
                    error = %format!("{error:#}"),
                    "failed to write packet to TUN"
                );
            })
            .await
    }

    // Only a SYN with a strictly newer negotiated timestamp can replace a
    // TIME-WAIT incarnation. Other states and ambiguous timestamps retain the
    // normal validation path.
    async fn reopen_time_wait(
        &self,
        key: &TcpFlowKey,
        flow: &Arc<Mutex<TcpFlowState>>,
        packet: &super::wire::ParsedTcpPacket,
    ) -> bool {
        use super::state_machine::timestamp_lt;
        use super::{TCP_FLAG_FIN, TCP_FLAG_SYN};
        if packet.flags & (TCP_FLAG_SYN | TCP_FLAG_ACK | TCP_FLAG_RST | TCP_FLAG_FIN)
            != TCP_FLAG_SYN
        {
            return false;
        }
        let write_active = {
            let state = flow.lock().await;
            if state.status != super::state_machine::TcpFlowStatus::TimeWait
                || !state.timestamps_enabled
                || !state
                    .recent_client_timestamp
                    .zip(packet.timestamp_value)
                    .is_some_and(|(old, new)| timestamp_lt(old, new))
            {
                return false;
            }
            Arc::clone(&state.write_active)
        };
        let mut active = write_active.write().await;
        let mut state = flow.lock().await;
        let newer = state.timestamps_enabled
            && state
                .recent_client_timestamp
                .zip(packet.timestamp_value)
                .is_some_and(|(old, new)| timestamp_lt(old, new));
        if !*active
            || state.status != super::state_machine::TcpFlowStatus::TimeWait
            || state.resume.migration_in_flight()
            || !newer
        {
            return false;
        }
        let Ok(slot) = Arc::clone(&self.inner.retired_slots).try_acquire_owned() else {
            return false;
        };
        if self
            .inner
            .flows
            .remove_if(key, |_, current| Arc::ptr_eq(current, flow))
            .is_none()
        {
            return false;
        }
        *active = false;
        state.retired_slot = Some(slot);
        // Keep TIME-WAIT on the detached incarnation so its existing pump
        // drains queued client bytes and then half-closes the carrier.
        super::state_machine::clear_flow_metrics(&mut state);
        self.inner.eviction_index.remove(key, state.id);
        self.inner.carrier_eviction_index.remove(key, state.id);
        let pump = state.signals.upstream_pump.clone();
        drop(state);
        drop(active);
        pump.notify_one();
        true
    }

    fn spawn_close_on_write_tun_error(&self, key: &TcpFlowKey) {
        let engine = self.clone();
        let key_for_error = key.clone();
        tokio::spawn(async move {
            engine.close_flow(&key_for_error, "write_tun_error").await;
        });
    }

    pub(super) async fn write_tun_packet_or_close_flow(
        &self,
        key: &TcpFlowKey,
        packet: &[u8],
    ) -> Result<()> {
        let engine = self.clone();
        let key_for_error = key.clone();
        let on_error = move |error: anyhow::Error| {
            tracing::warn!(
                error = %format!("{error:#}"),
                "failed to write packet to TUN; closing TCP flow"
            );
            tokio::spawn(async move {
                engine.close_flow(&key_for_error, "write_tun_error").await;
            });
        };
        if let Err(error) = self.write_scoped_packet_or_report(packet.to_vec(), on_error).await {
            self.spawn_close_on_write_tun_error(key);
            return Err(error);
        }
        Ok(())
    }

    /// Write one downlink packet: a TSO super-segment when `vnet` is set,
    /// otherwise a single IP packet. The IP/TCP header and the payload are
    /// written vectored so the payload is not copied into a packet buffer.
    async fn write_server_data_packet(&self, packet: &ServerDataPacket) -> Result<()> {
        self.write_scoped_data(packet).await
    }

    /// [`write_server_data_packet`] variant that closes the flow on write error.
    async fn write_server_data_or_close_flow(
        &self,
        key: &TcpFlowKey,
        packet: &ServerDataPacket,
    ) -> Result<()> {
        let engine = self.clone();
        let key_for_error = key.clone();
        let on_error = move |error: anyhow::Error| {
            tracing::warn!(
                error = %format!("{error:#}"),
                "failed to write data packet to TUN; closing TCP flow"
            );
            tokio::spawn(async move {
                engine.close_flow(&key_for_error, "write_tun_error").await;
            });
        };
        if let Err(error) = self.write_scoped_data_or_report(packet, on_error).await {
            self.spawn_close_on_write_tun_error(key);
            return Err(error);
        }
        Ok(())
    }

    // Emit the packets produced by `flush_server_output` to the TUN,
    // recording per-stage metrics (window-stall, data, zero-window probe,
    // deferred FIN). On write failure the caller is expected to close the
    // flow — this method records the first failure and bubbles it up.
    pub(super) async fn write_server_flush(
        &self,
        key: &TcpFlowKey,
        flush: ServerFlush,
        group_name: &str,
        uplink_name: &str,
    ) -> Result<()> {
        let ip_family = ip_family_from_version(key.version);
        if flush.window_stalled {
            metrics::record_tun_tcp_event(group_name, uplink_name, "window_stall");
            metrics::record_tun_packet("down", ip_family, "tcp_window_stall");
        }
        for packet in flush.data_packets {
            self.write_server_data_packet(&packet).await?;
            metrics::record_tun_packet("down", ip_family, "tcp_data");
        }
        if let Some(packet) = flush.probe_packet {
            metrics::record_tun_tcp_event(group_name, uplink_name, "zero_window_probe");
            self.write_scoped_packet(&packet).await?;
            metrics::record_tun_packet("down", ip_family, "tcp_window_probe");
        }
        if let Some(packet) = flush.fin_packet {
            metrics::record_tun_tcp_event(group_name, uplink_name, "deferred_fin_sent");
            self.write_scoped_packet(&packet).await?;
            metrics::record_tun_packet("down", ip_family, "tcp_fin");
        }
        Ok(())
    }

    /// Variant of [`write_server_flush`] that closes the flow on the first
    /// TUN-write error instead of bubbling the error up to the caller. Used
    /// by the per-packet path in `handle_existing_flow`, where a write
    /// failure means the flow is dead and the caller cannot retry.
    pub(super) async fn write_server_flush_or_close(
        &self,
        key: &TcpFlowKey,
        flush: ServerFlush,
        group_name: &str,
        uplink_name: &str,
    ) -> Result<()> {
        let ip_family = ip_family_from_version(key.version);
        if flush.window_stalled {
            metrics::record_tun_tcp_event(group_name, uplink_name, "window_stall");
            metrics::record_tun_packet("down", ip_family, "tcp_window_stall");
        }
        for packet in flush.data_packets {
            self.write_server_data_or_close_flow(key, &packet).await?;
            metrics::record_tun_packet("down", ip_family, "tcp_data");
        }
        if let Some(packet) = flush.probe_packet {
            metrics::record_tun_tcp_event(group_name, uplink_name, "zero_window_probe");
            self.write_tun_packet_or_close_flow(key, &packet).await?;
            metrics::record_tun_packet("down", ip_family, "tcp_window_probe");
        }
        if let Some(packet) = flush.fin_packet {
            metrics::record_tun_tcp_event(group_name, uplink_name, "deferred_fin_sent");
            self.write_tun_packet_or_close_flow(key, &packet).await?;
            metrics::record_tun_packet("down", ip_family, "tcp_fin");
        }
        Ok(())
    }

    /// Build a pure-ACK packet from the current state (server_seq /
    /// rcv_nxt), drop the passed-in state guard so the TUN write
    /// doesn't run under the per-flow lock, then write the packet and
    /// record the `tcp_ack` metric.
    pub(super) async fn write_pure_ack_and_drop(
        &self,
        state: tokio::sync::MutexGuard<'_, TcpFlowState>,
        ip_family: &'static str,
    ) -> Result<()> {
        let ack = build_flow_ack_packet(&state, state.server_seq, state.rcv_nxt, TCP_FLAG_ACK)?;
        let key = state.key.clone();
        drop(state);
        self.write_tun_packet_or_close_flow(&key, &ack).await?;
        metrics::record_tun_packet("down", ip_family, "tcp_ack");
        Ok(())
    }

    /// Build a SYN/ACK retransmit from the current state and write it to
    /// the TUN, mirroring [`write_pure_ack_and_drop`] for the handshake
    /// path. The state guard is dropped before the async write.
    pub(super) async fn write_syn_ack_and_drop(
        &self,
        state: tokio::sync::MutexGuard<'_, TcpFlowState>,
        ip_family: &'static str,
    ) -> Result<()> {
        let syn_ack =
            build_flow_syn_ack_packet(&state, state.server_seq.wrapping_sub(1), state.rcv_nxt)?;
        let key = state.key.clone();
        drop(state);
        self.write_tun_packet_or_close_flow(&key, &syn_ack).await?;
        metrics::record_tun_packet("down", ip_family, "tcp_synack");
        Ok(())
    }

    pub(super) async fn write_ack_packet_with_event(
        &self,
        key: &TcpFlowKey,
        ack: Vec<u8>,
        ip_family: &'static str,
        group_name: &str,
        uplink_name: &str,
        event: &'static str,
    ) -> Result<()> {
        self.write_tun_packet_or_close_flow(key, &ack).await?;
        metrics::record_tun_tcp_event(group_name, uplink_name, event);
        metrics::record_tun_packet("down", ip_family, "tcp_ack");
        Ok(())
    }

    pub(super) async fn report_tcp_runtime_failure(
        &self,
        manager: &UplinkManager,
        uplink_index: usize,
        error: &anyhow::Error,
    ) {
        if uplink_index == usize::MAX {
            return;
        }
        manager
            .report_runtime_failure(uplink_index, TransportKind::Tcp, error)
            .await;
    }

    pub(super) async fn report_tcp_runtime_failure_and_abort(
        &self,
        key: &TcpFlowKey,
        manager: &UplinkManager,
        uplink_index: usize,
        error: &anyhow::Error,
        reason: &'static str,
    ) {
        self.report_tcp_runtime_failure(manager, uplink_index, error).await;
        self.abort_flow_with_rst(key, reason).await;
    }
}

const UPSTREAM_WRITER_TEARDOWN_TIMEOUT: Duration = Duration::from_secs(2);

pub(super) async fn close_upstream_writer(carrier: Option<Arc<Mutex<UpstreamCarrier>>>) {
    let Some(carrier) = carrier else {
        return;
    };
    let _ = tokio::time::timeout(UPSTREAM_WRITER_TEARDOWN_TIMEOUT, async {
        let mut carrier = carrier.lock().await;
        let _ = carrier.writer.close().await;
    })
    .await;
    #[cfg(test)]
    trace_teardown("writer_finish");
}

pub(super) async fn cancel_upstream_writer(carrier: Option<Arc<Mutex<UpstreamCarrier>>>) {
    let Some(carrier) = carrier else {
        return;
    };
    let _ = tokio::time::timeout(UPSTREAM_WRITER_TEARDOWN_TIMEOUT, async {
        let mut carrier = carrier.lock().await;
        let _ = carrier.writer.cancel_local_close().await;
    })
    .await;
    #[cfg(test)]
    trace_teardown("writer_cancel");
}

// Ordering trace for teardown tests. It is a no-op outside a
// `with_teardown_trace` scope, so parallel tests never interfere.
#[cfg(test)]
tokio::task_local! {
    static TEARDOWN_TRACE: std::cell::RefCell<Vec<&'static str>>;
}

#[cfg(test)]
fn trace_teardown(step: &'static str) {
    let _ = TEARDOWN_TRACE.try_with(|trace| trace.borrow_mut().push(step));
}

/// Runs `future` while recording teardown steps and returns them in order.
#[cfg(test)]
pub(super) async fn with_teardown_trace<R>(
    future: impl std::future::Future<Output = R>,
) -> (R, Vec<&'static str>) {
    TEARDOWN_TRACE
        .scope(std::cell::RefCell::new(Vec::new()), async {
            let result = future.await;
            let trace = TEARDOWN_TRACE.with(|trace| trace.borrow().clone());
            (result, trace)
        })
        .await
}

pub(super) async fn key_uplink_name(flow: &Arc<Mutex<TcpFlowState>>) -> Arc<str> {
    flow.lock().await.routing.uplink_name.clone()
}

/// Fetches `(group_name, uplink_name)` for a flow — used where both are
/// needed for the `group`/`uplink` Prometheus labels.
pub(super) async fn key_group_and_uplink(flow: &Arc<Mutex<TcpFlowState>>) -> (Arc<str>, Arc<str>) {
    let state = flow.lock().await;
    (state.routing.group_name.clone(), state.routing.uplink_name.clone())
}

pub(super) use crate::wire::{ip_family_from_version, ip_to_target, target_socket_addr};

/// What a strict-`active_passive` group's active-uplink pointer says about a
/// flow bound to `flow_uplink_index`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ActiveUplinkVerdict {
    /// Leave the flow alone: the group is not strict, the flow is still on the
    /// active uplink, or it is not bound to one yet.
    Stay,
    /// The pointer moved off this flow's uplink on a switch that is meant to
    /// abandon it: an operator **hard** switch or hard scheduled reselect (a
    /// drain — see [`SwitchIntent::OperatorHard`]), or any switch at all off a
    /// `shared_resume` group, where there is nothing to migrate into. Tear the
    /// flow down with RST, exactly as this group always has.
    Abort,
    /// The pointer moved off this flow's uplink on a switch that is *not* a
    /// decision to abandon it — an operator soft switch, or any machine-driven
    /// repoint (probe/runtime failover, auto-failback, carrier-degraded, initial
    /// selection). Carry the flow over to `target` via cluster resume instead of
    /// resetting it. Only ever produced on a `shared_resume` group.
    SoftMigrate { target: usize },
}

/// Policy predicate: what to do with a flow bound to `flow_uplink_index` given
/// the group's current active-uplink selection. The `usize::MAX` sentinel marks
/// a flow that hasn't been bound to an uplink yet (SynReceived mid-handshake) —
/// such flows are never disturbed.
///
/// Reads the published [`ActiveUplinksSnapshot`] rather than the manager's async
/// `active_uplinks` lock: the snapshot is pushed inside every mutation of that
/// lock, so the two never disagree, and it is the only view that carries the
/// switch [`SwitchIntent`] at all — without which every kind of repoint is
/// indistinguishable from a drain and every live flow gets RST. Being a plain
/// `borrow()` also keeps the TUN ingress path (which consults this per packet)
/// off an async lock.
pub(super) fn active_uplink_verdict(
    manager: &UplinkManager,
    flow_uplink_index: usize,
) -> ActiveUplinkVerdict {
    if flow_uplink_index == usize::MAX || !manager.strict_active_uplink_for(TransportKind::Tcp) {
        return ActiveUplinkVerdict::Stay;
    }
    let snapshot = manager.active_uplinks_snapshot();
    let Some(active) = snapshot.tcp_for(manager.strict_global_active_uplink()) else {
        return ActiveUplinkVerdict::Stay;
    };
    if active == flow_uplink_index {
        return ActiveUplinkVerdict::Stay;
    }
    if snapshot.intent.migrates_live_flows(manager.shared_resume()) {
        ActiveUplinkVerdict::SoftMigrate { target: active }
    } else {
        ActiveUplinkVerdict::Abort
    }
}
