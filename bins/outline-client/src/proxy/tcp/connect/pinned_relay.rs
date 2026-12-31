use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use socks5_proto::TargetAddr;
use tokio::io::AsyncWriteExt;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::Mutex;
use tracing::{debug, warn};

use outline_metrics as metrics;
use outline_net::{RelayReadBuf, STREAM_INITIAL_READ_CAPACITY};
use outline_transport::{SessionId, TcpReader, TcpWriter};
use shadowsocks_crypto::SHADOWSOCKS_MAX_PAYLOAD;

use outline_uplink::{OverflowPolicy, TransportKind, UplinkManager, UplinkTransport};

use super::super::failover::{ActiveTcpUplink, ConnectedTcpUplink, redial_for_mid_session_retry};
use super::super::session::{DriveExit, IdleGuard, UplinkOutcome, drive_tcp_session_tasks};
use crate::client_io::ClientIo;
use crate::proxy::TcpTimeouts;
use outline_transport::uplink_replay::{ClientUpstreamRingBuffer, ReplayError};

fn supports_mid_session_retry(transport: UplinkTransport) -> bool {
    matches!(transport, UplinkTransport::Ss | UplinkTransport::Vless | UplinkTransport::Owf)
}

enum UplinkIo {
    Readable,
    KeepaliveSent,
}

/// Wait until the client read half is readable (→ [`UplinkIo::Readable`]) or,
/// if a keepalive interval is configured and elapses first, send an upstream
/// keepalive (→ [`UplinkIo::KeepaliveSent`]). Parks on readiness rather than on
/// `read(buf)` so the receive buffer is only live while data is actually
/// present — the caller runs this through [`RelayReadBuf::park`], which hands
/// the buffer back once the park outlives the idle grace, so an idle pinned
/// relay holds no per-connection buffer.
async fn await_readable_or_keepalive(
    client_read: &OwnedReadHalf,
    keepalive_interval: Option<Duration>,
    writer: &Mutex<TcpWriter>,
) -> Result<UplinkIo> {
    if writer.lock().await.has_pending_open() {
        tokio::select! {
            ready = client_read.readable() => {
                ready.map_err(ClientIo::ReadFailed)?;
                return Ok(UplinkIo::Readable);
            }
            _ = tokio::time::sleep(Duration::from_millis(50)) => {
                writer
                    .lock()
                    .await
                    .flush_pending_open()
                    .await
                    .context("OWF pending OPEN flush failed")?;
                return Ok(UplinkIo::KeepaliveSent);
            }
        }
    }
    if let Some(interval) = keepalive_interval {
        tokio::select! {
            ready = client_read.readable() => {
                ready.map_err(ClientIo::ReadFailed)?;
                Ok(UplinkIo::Readable)
            }
            _ = tokio::time::sleep(outline_transport::jittered(interval)) => {
                writer
                    .lock()
                    .await
                    .send_keepalive()
                    .await
                    .context("upstream TCP keepalive failed")?;
                Ok(UplinkIo::KeepaliveSent)
            }
        }
    } else {
        client_read.readable().await.map_err(ClientIo::ReadFailed)?;
        Ok(UplinkIo::Readable)
    }
}

/// Client→upstream half of one relay leg: reads the SOCKS client, records
/// every chunk in the mid-session retry ring (when the session is eligible)
/// and sends it upstream, emitting keepalives while the client stays quiet.
struct UplinkPump {
    uplinks: UplinkManager,
    name: Arc<str>,
    client_read: Arc<Mutex<OwnedReadHalf>>,
    ring: Option<Arc<Mutex<ClientUpstreamRingBuffer>>>,
    writer: Arc<Mutex<TcpWriter>>,
    activity: tokio::sync::mpsc::Sender<()>,
    keepalive_interval: Option<Duration>,
    overflow_policy: OverflowPolicy,
    buffer_cap: usize,
}

impl UplinkPump {
    async fn run(self) -> Result<UplinkOutcome> {
        let mut chunks_sent: u64 = 0;
        // The pinned relay keeps a fixed uplink for the whole leg, so
        // resolve the uplink byte counter once instead of per chunk.
        let up_bytes =
            metrics::flow_bytes_counter("tcp", "up", self.uplinks.group_name(), &self.name);
        // One read buffer for the whole leg, reused across chunks. Stream
        // reads are never truncated by a short buffer, so the window starts
        // at 16 KiB and doubles (up to the SS max-payload chunk ceiling)
        // only once a read saturates it — a small request no longer sizes
        // its read at 64 KiB, a bulk upload still gets there. `park`
        // releases the allocation while the client half stays quiet.
        let mut read_buf =
            RelayReadBuf::adaptive(STREAM_INITIAL_READ_CAPACITY, SHADOWSOCKS_MAX_PAYLOAD);
        loop {
            let read = {
                // INVARIANT: this task is the only holder of the read
                // guard, which is why keeping it across the readiness wait
                // is safe — `await_readable_or_keepalive` parks for as long
                // as the client stays quiet (unbounded), and on the
                // keepalive arm it also awaits an upstream write. Under a
                // second reader that hold would become a latency mine, so
                // adding one means parking readiness outside the lock and
                // taking the guard only for `try_read_buf`.
                let cr_guard = self.client_read.lock().await;
                match read_buf
                    .park(await_readable_or_keepalive(
                        &cr_guard,
                        self.keepalive_interval,
                        &self.writer,
                    ))
                    .await?
                {
                    UplinkIo::Readable => {},
                    UplinkIo::KeepaliveSent => continue,
                }
                match cr_guard.try_read_buf(read_buf.ready()) {
                    Ok(read) => read,
                    Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        continue;
                    },
                    Err(error) => return Err(ClientIo::ReadFailed(error).into()),
                }
            };
            if read == 0 {
                // Client-side EOF. Signal upstream half-close (Close
                // frame for WS, half-close FIN for sockets) and
                // exit the uplink task. Downlink is NOT aborted —
                // a server may still have in-flight bytes (SSH
                // banner, HTTP response after request body) and
                // tearing the upstream down eagerly would truncate
                // them.
                let supports_half_close = self.writer.lock().await.supports_half_close();
                debug!(
                    uplink = %self.name,
                    transport_supports_tcp_half_close = supports_half_close,
                    "client closed SOCKS TCP session; initiating upstream half-close and awaiting downlink"
                );
                self.writer.lock().await.close().await?;
                break;
            }
            up_bytes.add(read);
            // Push BEFORE send so the buffer's `total_sent` matches
            // the bytes the server will see if the send succeeds.
            // Order matters for the Ack-Prefix offset semantics:
            // server reports bytes it ACKED, so anything we pushed
            // but failed to send is still counted in our buffer and
            // a future replay will re-emit it.
            if let Some(r) = &self.ring {
                let mut r_guard = r.lock().await;
                if let Err(push_err) = r_guard.push(read_buf.filled()) {
                    // Single-chunk overflow: replay can never
                    // reconstruct this byte range. The configured
                    // policy decides whether the active session
                    // limps on (Soft — surfaces `failed_replay` on
                    // any future retry) or dies on the spot (Hard
                    // — guarantees retry-correctness for the rest
                    // of the deployment).
                    metrics::record_mid_session_retry(
                        "tcp",
                        self.uplinks.group_name(),
                        &self.name,
                        "buffer_overflow",
                    );
                    match self.overflow_policy {
                        outline_uplink::OverflowPolicy::Soft => {
                            debug!(
                                uplink = %self.name,
                                error = ?push_err,
                                policy = "soft",
                                "uplink chunk exceeds mid-session retry buffer cap; \
                                 letting the chunk through, future retries will surface \
                                 failed_replay"
                            );
                        },
                        outline_uplink::OverflowPolicy::Hard => {
                            debug!(
                                uplink = %self.name,
                                error = ?push_err,
                                policy = "hard",
                                "uplink chunk exceeds mid-session retry buffer cap; \
                                 dropping session per overflow policy"
                            );
                            drop(r_guard);
                            return Err(anyhow::anyhow!(
                                "mid-session retry buffer overflow on uplink {} \
                                 (chunk_len={}, cap={}); session dropped per \
                                 tcp_mid_session_retry_overflow_policy = \"hard\"",
                                self.name,
                                read,
                                self.buffer_cap,
                            ));
                        },
                    }
                }
            }
            self.writer.lock().await.send_chunk(read_buf.filled()).await?;
            let _ = self.activity.try_send(());
            chunks_sent += 1;
            if chunks_sent == 1 {
                debug!(uplink = %self.name, "first chunk sent to upstream");
            }
            // NOTE: do NOT call `report_active_traffic` here. Sending a
            // chunk to the upstream only proves we wrote bytes into the
            // tunnel — it is NOT proof the data path delivers. A degraded
            // server accepts the bytes and then closes the data path
            // (`Close 1013`), so stamping liveness on send let a
            // handshake-alive / data-dead uplink clear its data-plane
            // death streak on every flow and keep the strict-global active
            // slot forever. Liveness is reported only on the *downlink*
            // path below (bytes actually received from upstream and
            // delivered to the client = proven delivery).
        }
        Ok(UplinkOutcome::Finished)
    }
}

/// Upstream→client half of one relay leg: flushes `first_chunk` (the bytes
/// chunk-0 failover already received, or a v2 downlink replay suffix after a
/// redial), then forwards upstream chunks to the SOCKS client, advancing
/// `client_acked_offset` only after each write lands.
struct DownlinkPump {
    uplinks: UplinkManager,
    name: Arc<str>,
    active_index: usize,
    client_write: Arc<Mutex<OwnedWriteHalf>>,
    client_acked_offset: Arc<std::sync::atomic::AtomicU64>,
    session_id: Arc<Mutex<Option<SessionId>>>,
    reader: TcpReader,
    first_chunk: Option<Vec<u8>>,
    activity: tokio::sync::mpsc::Sender<()>,
}

impl DownlinkPump {
    async fn run(mut self) -> Result<()> {
        // The pinned relay keeps a fixed uplink for the whole leg, so
        // resolve the downlink byte counter once and reuse it for the
        // first chunk and every subsequent chunk.
        let down_bytes =
            metrics::flow_bytes_counter("tcp", "down", self.uplinks.group_name(), &self.name);
        let already_forwarded = if let Some(fc) = self.first_chunk {
            if !fc.is_empty() {
                down_bytes.add(fc.len());
                let mut cw_guard = self.client_write.lock().await;
                cw_guard.write_all(&fc).await.map_err(ClientIo::WriteFailed)?;
                drop(cw_guard);
                // Increment AFTER the write succeeds — the v2
                // counter is the offset of bytes that have actually
                // reached the SOCKS5 client. A failed write is
                // accounted for via session teardown, not by
                // bumping the counter.
                self.client_acked_offset
                    .fetch_add(fc.len() as u64, std::sync::atomic::Ordering::Relaxed);
                let _ = self.activity.try_send(());
                self.uplinks
                    .report_active_traffic(self.active_index, TransportKind::Tcp)
                    .await;
                1u64
            } else {
                0u64
            }
        } else {
            0u64
        };

        let mut chunks_forwarded: u64 = already_forwarded;
        let mut session_id_captured = false;
        loop {
            let read_res = self.reader.read_chunk().await;
            if !session_id_captured && let Some(sid) = self.reader.issued_session_id() {
                let mut guard = self.session_id.lock().await;
                if guard.is_none() {
                    *guard = Some(sid);
                }
                session_id_captured = true;
            }
            let chunk = match read_res {
                Ok(chunk) => chunk,
                Err(_err) if self.reader.closed_cleanly() => {
                    if chunks_forwarded == 0 {
                        debug!(
                            uplink = %self.name,
                            "upstream closed before sending any data"
                        );
                    }
                    break;
                },
                Err(err) => return Err(err),
            };
            if chunk.is_empty() {
                // An empty decrypted payload is not valid in SS;
                // treat it as EOF rather than busy-looping.
                break;
            }
            chunks_forwarded += 1;
            down_bytes.add(chunk.len());
            let mut cw_guard = self.client_write.lock().await;
            cw_guard.write_all(&chunk).await.map_err(ClientIo::WriteFailed)?;
            drop(cw_guard);
            // v2 downlink counter: bump after the write completes
            // so the reported offset only ever reflects bytes the
            // SOCKS5 client has observed.
            self.client_acked_offset
                .fetch_add(chunk.len() as u64, std::sync::atomic::Ordering::Relaxed);
            let _ = self.activity.try_send(());
            self.uplinks
                .report_active_traffic(self.active_index, TransportKind::Tcp)
                .await;
        }
        let mut cw_guard = self.client_write.lock().await;
        cw_guard.shutdown().await.context("client shutdown failed")?;
        Ok(())
    }
}

/// Drives the long-lived bidirectional relay between the SOCKS client
/// and the pinned upstream after chunk-0 failover has completed.
///
/// Spawns an uplink task (client→upstream) and a downlink task
/// (upstream→client), wires them through an idle watcher, and reports
/// any mid-stream transport failures back to the uplink manager so
/// that broken transports trigger the H3→H2 downgrade and flush stale
/// standby connections promptly.
///
/// When the group's `tcp_mid_session_retry_buffer_bytes` is non-zero
/// AND the uplink is configured for SS-WS, the relay also wires the
/// Ack-Prefix Protocol mid-session retry path:
///
///   1. Every uplink chunk is appended to a bounded
///      [`ClientUpstreamRingBuffer`] before being sent.
///   2. On the first retriable mid-session failure, the relay
///      re-dials the same uplink with the Ack-Prefix capability bit
///      set, parses the server-reported `up_acked` offset from the
///      new SS reader, replays the buffered tail starting at that
///      offset, and resumes the relay loop with the fresh transport.
///   3. The retry budget is `1` per session — a second mid-session
///      reset propagates as before.
///
/// Outcomes are surfaced on
/// `outline_ws_uplink_mid_session_retries_total{outcome}` with
/// `outcome ∈ {success, failed_redial, failed_replay,
/// buffer_overflow}`. The downlink direction is intentionally NOT
/// replayed — v1 narrows zero-loss replay to the uplink only, so SSH-
/// style sessions still observe downlink byte gaps on retry.
#[allow(clippy::too_many_arguments)]
pub(super) async fn run_relay(
    uplinks: UplinkManager,
    active: ActiveTcpUplink,
    target: TargetAddr,
    target_label: Arc<str>,
    first_chunk: Vec<u8>,
    client_read: OwnedReadHalf,
    client_write: OwnedWriteHalf,
    timeouts: &TcpTimeouts,
    seeded_ring: Option<ClientUpstreamRingBuffer>,
) -> Result<()> {
    // Once chunk-0 failover completed and we received the first upstream
    // bytes, this SOCKS TCP session is pinned to the uplink that completed
    // setup. The pinned uplink cannot be migrated transparently — different
    // uplinks usually have different egress IPs, and the upstream server
    // does not know how to resume a session that started elsewhere.
    //
    // In `active_passive` mode (`strict_active_uplink_for(TCP)` is true)
    // the session is also forcibly torn down with TCP RST whenever the
    // manager's active pointer flips away from this session's uplink —
    // mirroring the TUN engine's `should_migrate_tcp_flow` policy so the
    // SOCKS5 ingress reaches the same egress-consistency guarantee.
    //
    // In all other cases the session ends only on a real transport error
    // (optionally re-dialled within the same uplink via the Ack-Prefix
    // Protocol mid-session retry path).
    // Mutable across iterations: an operator soft switch migrates this session
    // to the group's new active uplink (below), re-pointing all three at the
    // new uplink so the next iteration's strict-abort watcher tracks it.
    let mut active_index = active.index;
    let mut active_name = Arc::clone(&active.name);
    let mut candidate = active.candidate.clone();
    let strict_global = uplinks.strict_global_active_uplink();
    let strict_active = strict_global || uplinks.strict_per_uplink_active_uplink();

    let lb_snapshot = uplinks.load_balancing();
    let buffer_cap = lb_snapshot.tcp_mid_session_retry_buffer_bytes;
    let configured_budget = lb_snapshot.tcp_mid_session_retry_budget;
    let overflow_policy = lb_snapshot.tcp_mid_session_retry_overflow_policy;
    let consume_timeout = lb_snapshot.tcp_mid_session_retry_consume_timeout;
    let symmetric_replay_enabled = lb_snapshot.tcp_symmetric_replay_enabled;
    let symmetric_replay_max_bytes = lb_snapshot.tcp_symmetric_replay_max_bytes;
    let keepalive_interval = lb_snapshot.tcp_active_keepalive_interval;
    // Mid-session retry operates on WS-family uplinks (SS-WS and
    // VLESS-WS as of v1.1) — the SS-direct-socket path bypasses the
    // WS layer and has no Ack-Prefix support, so the
    // orchestrator skips retry for those uplinks rather than
    // dialling a path that would not give us the offset header.
    //
    // Both knobs gate eligibility independently — buffer_bytes=0 OR
    // budget=0 disables retry. This lets operators turn off retry by
    // touching either knob, and lets a future deployment toggle the
    // budget while keeping the buffer warm.
    let retry_eligible = buffer_cap > 0
        && configured_budget > 0
        && supports_mid_session_retry(candidate.uplink.transport);
    let mut budget: u8 = if retry_eligible { configured_budget } else { 0 };

    let ring: Option<Arc<Mutex<ClientUpstreamRingBuffer>>> = retry_eligible.then(|| {
        let initial = seeded_ring.unwrap_or_else(|| ClientUpstreamRingBuffer::new(buffer_cap));
        Arc::new(Mutex::new(initial))
    });

    // The client halves are wrapped only so the post-loop tail can reclaim them
    // (`Arc::try_unwrap` + `into_inner` in `force_client_rst`) after the data
    // tasks are gone; the mutexes are ownership plumbing, not contention
    // control. Exactly ONE task ever locks the read half — the current
    // iteration's uplink task — and exactly one ever locks the write half — the
    // downlink task. A second reader would deadlock behind the uplink task,
    // which holds the read guard across an unbounded await (see the read loop
    // below); a second writer would only interleave client bytes. Keep the
    // single-holder-per-half rule, or move readiness parking out of the guard
    // first.
    let client_read = Arc::new(Mutex::new(client_read));
    let client_write = Arc::new(Mutex::new(client_write));
    // Cumulative bytes the downlink task has successfully forwarded to
    // the SOCKS5 client over the lifetime of this session. Survives
    // mid-session retries unchanged — the same `Arc` is cloned into
    // each iteration's downlink closure. Used by the v2 Symmetric
    // Downlink Replay path on retry redial: the orchestrator reads
    // this counter and emits it as `X-Outline-Resume-Down-Acked`,
    // which the server uses to compute `replay_from(offset)` against
    // its parked downlink ring. Always tracked (regardless of whether
    // v2 is configured) so the counter is consistent if v2 is toggled
    // mid-deployment via config reload.
    let client_acked_offset = Arc::new(std::sync::atomic::AtomicU64::new(0));

    // Per-iteration owned values. After a successful redial they are
    // replaced with the fresh transport; until that moment, the closures
    // own them by move.
    let mut writer = active.writer;
    let mut reader = active.reader;
    // Tracks which wire of the parent uplink the current transport rides.
    // Carried across mid-session retries so the post-loop
    // `report_runtime_failure_for_wire` attributes the final mid-session
    // error to the wire that was actually live when it died — without this,
    // a mid-session reset on a fallback wire would always be charged
    // against the parent uplink as if every wire had been tried, undoing
    // the per-wire suppression added in `report_runtime_failure_for_wire`.
    let mut current_wire_index: u8 = active.wire_index;
    // This session's own server-issued Session ID (`None` against a server
    // without resumption, or on a direct-socket carrier). It is the ONLY id
    // this session may ever present as `X-Outline-Resume`: on a resume hit the
    // server ignores the handshake target and re-attaches whatever upstream is
    // parked under the id, so presenting an id minted for another session would
    // silently splice this session onto that session's destination. Refreshed
    // after every successful redial — the server mints a new id on the hit.
    let session_id = Arc::new(Mutex::new(active.session_id));
    let mut shared_owf_sid = reader.shared_issued_session();
    // The first chunk is what chunk-0 failover already received from the
    // upstream — it must be flushed downstream before we start reading
    // from the new SS reader. Iteration 0 owns it; subsequent iterations
    // do not have one (replay covers the uplink direction; the downlink
    // simply continues from wherever the new server left off).
    let mut first_chunk_for_iter = Some(first_chunk);

    // Final outcome, set once the loop exits.
    let final_result;
    // Set by the strict-active-uplink abort path so the post-loop tail
    // skips runtime-failure reporting (the close is policy-driven, not a
    // transport failure) and force-closes the client socket with RST.
    let mut force_rst_reason: Option<&'static str> = None;
    let mut failure_already_reported = false;

    loop {
        // Idle-watcher activity channel: each data task signals a token
        // after every successful non-keepalive payload transfer. Keepalive
        // frames deliberately do NOT signal activity — they only prove
        // the local WebSocket writer task is alive, not that the upstream
        // server is still reading. A fresh channel per iteration so the
        // watcher's deadline restarts after a successful redial.
        let (activity_tx, activity_rx) = tokio::sync::mpsc::channel::<()>(1);
        let activity_for_uplink = activity_tx.clone();
        let activity_for_downlink = activity_tx.clone();
        drop(activity_tx);

        let writer_arc = Arc::new(Mutex::new(writer));
        let uplink = UplinkPump {
            uplinks: uplinks.clone(),
            name: Arc::clone(&active_name),
            client_read: Arc::clone(&client_read),
            ring: ring.clone(),
            writer: Arc::clone(&writer_arc),
            activity: activity_for_uplink,
            keepalive_interval,
            overflow_policy,
            buffer_cap,
        }
        .run();

        let downlink = DownlinkPump {
            uplinks: uplinks.clone(),
            name: Arc::clone(&active_name),
            active_index,
            client_write: Arc::clone(&client_write),
            client_acked_offset: Arc::clone(&client_acked_offset),
            session_id: Arc::clone(&session_id),
            reader,
            first_chunk: first_chunk_for_iter.take(),
            activity: activity_for_downlink,
        }
        .run();

        let cancel: Pin<Box<dyn Future<Output = &'static str> + Send>> = if strict_active {
            // In strict `active_passive` mode, watch the manager's active
            // pointer and tear the session down as soon as it points at a
            // different uplink. The session cannot migrate to a different
            // egress in-place, and leaving it on a deactivated uplink
            // breaks egress consistency (different source IP / ASN from
            // the new active uplink).
            Box::pin(watch_active_uplink_switch(uplinks.clone(), active_index, strict_global))
        } else {
            Box::pin(std::future::pending::<&'static str>())
        };

        let result = drive_tcp_session_tasks(
            uplink,
            downlink,
            Some(IdleGuard::new(activity_rx, timeouts.socks_upstream_idle)),
            cancel,
            Arc::clone(&target_label),
            timeouts.post_client_eof_downstream,
        )
        .await;

        let current_session_id = (*session_id.lock().await)
            .or_else(|| shared_owf_sid.as_ref().and_then(|c| c.get().copied()));

        // After `drive_tcp_session_tasks` returns, both spawned tasks
        // have either completed or been aborted; their captured locals
        // are dropped (except `writer_arc`, retained so soft-switch migration
        // can retire an OWF stream without sending `OwfFrame::Fin`). To restart
        // the relay we need a fresh transport from `redial_for_mid_session_retry`.
        let (connected, downlink_replay) = match result {
            Ok(DriveExit::Normal) => {
                drop(writer_arc);
                final_result = Ok(());
                break;
            },
            Ok(DriveExit::AbortedOnSwitch(reason)) => {
                // The strict-abort watcher fired because the active uplink moved
                // off this session. When the move was an operator *soft* switch
                // on a cluster group (`shared_resume`), migrate the live session
                // to the new active uplink via group resume instead of tearing
                // it down: retire the live carrier without FIN, redial the new
                // edge with the session's own resume id, replay both directions,
                // and continue the relay on the fresh transport.
                let client_acked_now =
                    client_acked_offset.load(std::sync::atomic::Ordering::Relaxed);
                let migrated = try_soft_switch_migrate(
                    &uplinks,
                    strict_global,
                    lb_snapshot.shared_resume,
                    retry_eligible,
                    active_index,
                    &active_name,
                    &target,
                    ring.as_deref(),
                    consume_timeout,
                    symmetric_replay_enabled,
                    symmetric_replay_max_bytes,
                    client_acked_now,
                    overflow_policy,
                    current_session_id,
                    &writer_arc,
                )
                .await;
                drop(writer_arc);
                if let Some((new_candidate, connected, downlink_replay)) = migrated {
                    debug!(
                        from = %active_name,
                        to = %new_candidate.uplink.name,
                        reason,
                        "soft-switch: migrated live SOCKS TCP session to the new active uplink via group resume"
                    );
                    active_index = new_candidate.index;
                    active_name = Arc::from(new_candidate.uplink.name.as_str());
                    candidate = new_candidate;
                    (connected, downlink_replay)
                } else {
                    // Hard switch, non-cluster group, or the migration redial
                    // failed: fall back to the original strict teardown. Skip
                    // mid-session retry (the point is to free the client to
                    // reconnect through the new active uplink) and signal the
                    // post-loop tail to force-close the client socket with RST.
                    force_rst_reason = Some(reason);
                    final_result = Err(anyhow!(
                        "SOCKS TCP session aborted: active uplink switched away from {active_name} ({reason})"
                    ));
                    break;
                }
            },
            Err(err) => {
                drop(writer_arc);
                let retriable = budget > 0
                    && retry_eligible
                    && crate::error_class::is_upstream_runtime_failure(&err);
                if !retriable {
                    final_result = Err(err);
                    break;
                }
                // We are about to consume one budget unit on a redial
                // attempt. Decrement now so any early-bail path inside
                // the retry block does not loop forever on repeated
                // failures.
                budget -= 1;
                debug!(
                    uplink = %active_name,
                    error = %format!("{err:#}"),
                    budget_remaining = budget,
                    "mid-session transport reset; attempting Ack-Prefix retry"
                );

                // Snapshot the v2 offset BEFORE the redial — this
                // is the count of downstream bytes the SOCKS5 client
                // has observed across the whole session lifetime; the
                // server uses it to compute `replay_from(offset)` on
                // its parked downlink ring.
                let client_acked_now =
                    client_acked_offset.load(std::sync::atomic::Ordering::Relaxed);
                let (connected, downlink_replay) = match try_mid_session_retry(
                    &uplinks,
                    &active_name,
                    &candidate,
                    &target,
                    ring.as_deref(),
                    consume_timeout,
                    symmetric_replay_enabled,
                    symmetric_replay_max_bytes,
                    client_acked_now,
                    overflow_policy,
                    current_session_id,
                )
                .await
                {
                    Ok(result) => {
                        metrics::record_mid_session_retry(
                            "tcp",
                            uplinks.group_name(),
                            &active_name,
                            "success",
                        );
                        debug!(
                            uplink = %active_name,
                            v2_replay_bytes = result.1.as_ref().map(Vec::len),
                            "mid-session retry succeeded; resuming relay on fresh transport"
                        );
                        result
                    },
                    Err(retry_err) => {
                        if let Some((new_candidate, connected, downlink_replay)) =
                            try_cross_uplink_failover_retry(
                                &uplinks,
                                lb_snapshot.shared_resume,
                                strict_active,
                                strict_global,
                                active_index,
                                &active_name,
                                current_wire_index,
                                &target,
                                ring.as_deref(),
                                consume_timeout,
                                symmetric_replay_enabled,
                                symmetric_replay_max_bytes,
                                client_acked_now,
                                overflow_policy,
                                current_session_id,
                                &err,
                                &retry_err,
                            )
                            .await
                        {
                            active_index = new_candidate.index;
                            active_name = Arc::from(new_candidate.uplink.name.as_str());
                            candidate = new_candidate;
                            metrics::record_mid_session_retry(
                                "tcp",
                                uplinks.group_name(),
                                &active_name,
                                "success",
                            );
                            debug!(
                                uplink = %active_name,
                                v2_replay_bytes = downlink_replay.as_ref().map(Vec::len),
                                "cross-uplink mid-session failover succeeded; resuming relay on fresh transport"
                            );
                            (connected, downlink_replay)
                        } else {
                            let is_resume_exhausted = outline_transport::find_typed::<
                                outline_transport::TargetConnectRejected,
                            >(&retry_err)
                            .is_some_and(|r| {
                                matches!(
                                    r.0,
                                    outline_wire::owf::OwfOpenStatus::ResumeTruncated
                                        | outline_wire::owf::OwfOpenStatus::ResumeMiss
                                )
                            });
                            failure_already_reported =
                                lb_snapshot.shared_resume || is_resume_exhausted;
                            warn!(
                                uplink = %active_name,
                                error = %format!("{retry_err:#}"),
                                "mid-session retry failed; propagating original transport error"
                            );
                            final_result = Err(err);
                            break;
                        }
                    },
                };

                (connected, downlink_replay)
            },
        };

        // Both redial paths (soft-switch migration and mid-session retry) end
        // here: the relay continues on the fresh transport.
        let ConnectedTcpUplink {
            writer: new_writer,
            reader: new_reader,
            wire_index: new_wire_index,
            session_id: new_session_id,
            ..
        } = connected;
        writer = new_writer;
        reader = new_reader;
        current_wire_index = new_wire_index;
        // The redial (resume hit, fresh session, or the new edge after a soft
        // switch) minted a new id for this session; a further redial must
        // present *that* one, not the retired one.
        let resolved_new_sid = new_session_id.or_else(|| reader.issued_session_id());
        *session_id.lock().await = resolved_new_sid;
        shared_owf_sid = reader.shared_issued_session();
        // v2 replay payload (when the server emitted one) becomes the next
        // iteration's `first_chunk_for_iter` so the downlink task flushes it
        // to the SOCKS5 client BEFORE pulling fresh upstream bytes — this is
        // what closes the downstream byte-loss gap.
        first_chunk_for_iter = downlink_replay;
    }

    // Strict `active_passive` torn the session down because the active
    // uplink moved off this session — record the abort and force-close
    // the client socket with TCP RST so the client application observes
    // a hard reset and immediately reconnects through the new active
    // uplink. The transport itself was healthy, so do NOT report a
    // runtime failure that would penalise the uplink's probe state.
    if let Some(reason) = force_rst_reason {
        metrics::record_socks_tcp_strict_abort(uplinks.group_name(), &active_name, reason);
        debug!(
            uplink = %active_name,
            reason,
            "aborting SOCKS5 TCP session with RST due to active uplink switch"
        );
        force_client_rst(client_read, client_write);
        return final_result;
    }

    if !failure_already_reported && let Err(ref err) = final_result {
        report_relay_failure(&uplinks, active_index, current_wire_index, err).await;
    }
    final_result
}

/// Surfaces a mid-stream upstream transport failure to the uplink manager so
/// broken transports (e.g. H3 APPLICATION_CLOSE received after session
/// establishment) trigger the H3→H2 downgrade and flush stale warm-standby
/// connections immediately. `wire_index` is the wire that was live when the
/// session died.
async fn report_relay_failure(
    uplinks: &UplinkManager,
    active_index: usize,
    wire_index: u8,
    err: &anyhow::Error,
) {
    if crate::error_class::is_upstream_runtime_failure(err) {
        uplinks
            .report_runtime_failure_for_wire(active_index, TransportKind::Tcp, wire_index, err)
            .await;
    } else if crate::error_class::is_carrier_closed(err) {
        // Server-initiated WS close mid-stream. We do not set a
        // full runtime-failure cooldown to avoid penalising the
        // uplink for normal per-connection lifetime limits, but we
        // clear the activity timestamp so the probe is not skipped
        // on the next cycle.
        uplinks.report_upstream_close(active_index, TransportKind::Tcp).await;
    }
}

/// Watches the manager's active-uplink pointer and resolves with the abort
/// reason once it moves off `pinned_index`. Used as the `cancel` arm of
/// [`drive_tcp_session_tasks`] in strict `active_passive` mode.
///
/// The future never resolves while the active stays at `pinned_index`; if
/// the manager is dropped the future also stops resolving so the data
/// tasks remain the sole authoritative termination signal.
async fn watch_active_uplink_switch(
    uplinks: UplinkManager,
    pinned_index: usize,
    strict_global: bool,
) -> &'static str {
    let mut rx = uplinks.subscribe_active_uplinks();
    loop {
        let snapshot = *rx.borrow_and_update();
        let active = if strict_global { snapshot.global } else { snapshot.tcp };
        if let Some(idx) = active
            && idx != pinned_index
        {
            return "global_switch";
        }
        if rx.changed().await.is_err() {
            // Manager dropped (shutdown / config reload). The data tasks
            // will observe their own errors shortly; don't pre-empt them
            // with a strict-abort label that would skew the metric.
            std::future::pending::<()>().await;
            unreachable!();
        }
    }
}

/// Reunite the client TCP halves and close the socket with TCP RST by
/// setting `SO_LINGER {l_onoff=1, l_linger=0}` and dropping the stream.
/// Skips the RST silently if the halves can't be reclaimed (a data task
/// is somehow still holding an `Arc` clone) — falling back to FIN on the
/// implicit drop is acceptable, the strict-abort metric is still
/// recorded by the caller.
fn force_client_rst(
    client_read: Arc<Mutex<OwnedReadHalf>>,
    client_write: Arc<Mutex<OwnedWriteHalf>>,
) {
    let read_half = match Arc::try_unwrap(client_read) {
        Ok(mutex) => mutex.into_inner(),
        Err(_) => return,
    };
    let write_half = match Arc::try_unwrap(client_write) {
        Ok(mutex) => mutex.into_inner(),
        Err(_) => return,
    };
    let Ok(stream) = read_half.reunite(write_half) else {
        return;
    };
    // Use `socket2::SockRef` to set `SO_LINGER` instead of
    // `TcpStream::set_linger` — the tokio wrapper is deprecated because its
    // contract warns of potential blocking on drop, but with `Duration::ZERO`
    // the kernel emits a RST immediately and never waits for FIN ACK, so
    // dropping is non-blocking. Going through `socket2` documents this
    // intent and avoids the deprecation lint.
    let _ = socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO));
    drop(stream);
}

enum MigrationCandidateCheck {
    Ready(outline_uplink::UplinkCandidate),
    NoCandidate,
    UnsupportedTransport,
}

fn select_migration_candidate(
    candidates: Vec<outline_uplink::UplinkCandidate>,
    target_index: Option<usize>,
    exclude_index: usize,
) -> MigrationCandidateCheck {
    let found = match target_index {
        Some(idx) => candidates.into_iter().find(|c| c.index == idx),
        None => candidates
            .into_iter()
            .find(|c| c.index != exclude_index && supports_mid_session_retry(c.uplink.transport)),
    };
    let Some(candidate) = found else {
        return MigrationCandidateCheck::NoCandidate;
    };
    if !supports_mid_session_retry(candidate.uplink.transport) {
        return MigrationCandidateCheck::UnsupportedTransport;
    }
    MigrationCandidateCheck::Ready(candidate)
}

#[allow(clippy::too_many_arguments)]
async fn try_cross_uplink_redial(
    uplinks: &UplinkManager,
    current_name: &Arc<str>,
    new_candidate: outline_uplink::UplinkCandidate,
    target: &TargetAddr,
    ring: Option<&Mutex<ClientUpstreamRingBuffer>>,
    consume_timeout: Duration,
    symmetric_replay_enabled: bool,
    symmetric_replay_max_bytes: usize,
    client_acked_offset: u64,
    overflow_policy: OverflowPolicy,
    session_id: Option<outline_transport::SessionId>,
) -> anyhow::Result<(outline_uplink::UplinkCandidate, ConnectedTcpUplink, Option<Vec<u8>>)> {
    let new_name: Arc<str> = Arc::from(new_candidate.uplink.name.as_str());
    let (connected, downlink_replay) = try_mid_session_retry(
        uplinks,
        &new_name,
        &new_candidate,
        target,
        ring,
        consume_timeout,
        symmetric_replay_enabled,
        symmetric_replay_max_bytes,
        client_acked_offset,
        overflow_policy,
        session_id,
    )
    .await?;
    // The session moved from one uplink to another — record it as a
    // failover so the dashboard's from→to panel reflects the migration.
    metrics::record_failover("tcp", uplinks.group_name(), current_name, &new_name);
    Ok((new_candidate, connected, downlink_replay))
}

/// Attempts to migrate a live cluster session (`shared_resume`) to an
/// alternative uplink when same-uplink mid-session retry fails (for example,
/// because the active ingress was severed faster than the probe cycle).
#[allow(clippy::too_many_arguments)]
async fn try_cross_uplink_failover_retry(
    uplinks: &UplinkManager,
    shared_resume: bool,
    strict_active: bool,
    strict_global: bool,
    current_index: usize,
    current_name: &Arc<str>,
    current_wire_index: u8,
    target: &TargetAddr,
    ring: Option<&Mutex<ClientUpstreamRingBuffer>>,
    consume_timeout: Duration,
    symmetric_replay_enabled: bool,
    symmetric_replay_max_bytes: usize,
    client_acked_offset: u64,
    overflow_policy: OverflowPolicy,
    session_id: Option<outline_transport::SessionId>,
    original_err: &anyhow::Error,
    retry_err: &anyhow::Error,
) -> Option<(outline_uplink::UplinkCandidate, ConnectedTcpUplink, Option<Vec<u8>>)> {
    if !shared_resume {
        return None;
    }
    if outline_transport::find_typed::<outline_transport::TargetConnectRejected>(retry_err)
        .is_some_and(|r| {
            matches!(
                r.0,
                outline_wire::owf::OwfOpenStatus::ResumeTruncated
                    | outline_wire::owf::OwfOpenStatus::ResumeMiss
            )
        })
    {
        // The server was reachable and definitively answered `ResumeTruncated` (parked
        // upstream closed) or `ResumeMiss` (no parked session anywhere in the cluster):
        // do not penalize the healthy carrier and do not issue a doomed cross-node redial.
        return None;
    }
    let report_err = if crate::error_class::is_upstream_runtime_failure(retry_err) {
        retry_err
    } else {
        original_err
    };
    report_relay_failure(uplinks, current_index, current_wire_index, report_err).await;

    // `tcp_candidates` re-evaluates strict active failover immediately after the
    // failure update and publishes the updated `ActiveUplinksSnapshot`.
    let candidates = uplinks.tcp_candidates(target).await;
    let target_index = if strict_active {
        let idx = uplinks.active_uplinks_snapshot().tcp_for(strict_global)?;
        if idx == current_index {
            return None;
        }
        Some(idx)
    } else {
        None
    };

    let MigrationCandidateCheck::Ready(new_candidate) =
        select_migration_candidate(candidates, target_index, current_index)
    else {
        return None;
    };
    let new_name_log = new_candidate.uplink.name.clone();
    match try_cross_uplink_redial(
        uplinks,
        current_name,
        new_candidate,
        target,
        ring,
        consume_timeout,
        symmetric_replay_enabled,
        symmetric_replay_max_bytes,
        client_acked_offset,
        overflow_policy,
        session_id,
    )
    .await
    {
        Ok(res) => Some(res),
        Err(error) => {
            warn!(
                from = %current_name,
                to = %new_name_log,
                error = %format!("{error:#}"),
                "cross-uplink mid-session failover redial failed"
            );
            None
        },
    }
}

/// Attempts to migrate a strict-mode-aborted session to the group's new active
/// uplink on an operator *soft* switch, instead of tearing it down with RST.
///
/// Returns the new candidate plus the freshly-dialled transport (and any v2
/// downlink replay suffix) on success, or `None` to fall through to the hard
/// RST teardown — when the switch was hard (`soft = false`), the group is not a
/// cluster (`shared_resume` off), mid-session retry is disabled (no ring, so the
/// uplink tail cannot be replayed byte-exact), the new active is not a WS-family
/// uplink (cannot present the group resume id), or the redial/resume failed.
///
/// The migration reuses [`try_mid_session_retry`] against the *new* candidate,
/// presenting **this session's own** `X-Outline-Resume` id (`session_id`): the
/// id is server-minted and carries the cluster shard, so the new edge relays to
/// the home that holds the parked upstream and re-attaches it (Ack-Prefix uplink
/// replay + v2 downlink replay included). The park-before-resume barrier on the
/// server makes that redial race-free. A session with no id (`None`) cannot be
/// migrated byte-exact and falls through to the RST teardown.
#[allow(clippy::too_many_arguments)]
async fn try_soft_switch_migrate(
    uplinks: &UplinkManager,
    strict_global: bool,
    shared_resume: bool,
    retry_eligible: bool,
    current_index: usize,
    current_name: &Arc<str>,
    target: &TargetAddr,
    ring: Option<&Mutex<ClientUpstreamRingBuffer>>,
    consume_timeout: Duration,
    symmetric_replay_enabled: bool,
    symmetric_replay_max_bytes: usize,
    client_acked_offset: u64,
    overflow_policy: OverflowPolicy,
    session_id: Option<outline_transport::SessionId>,
    old_writer: &Mutex<TcpWriter>,
) -> Option<(outline_uplink::UplinkCandidate, ConnectedTcpUplink, Option<Vec<u8>>)> {
    // Byte-exact migration needs the mid-session-retry ring (for the uplink
    // replay) and a shared cluster resume id; without both, RST is the honest
    // fallback rather than a silent mid-stream gap.
    if !shared_resume || !retry_eligible {
        return None;
    }
    let snapshot = uplinks.active_uplinks_snapshot();
    // The gate is the published switch intent, not which mechanism set it: an
    // operator soft switch, a carrier-degraded failover, a loss-driven
    // failover, a probe/runtime failover and a soft re-selection all migrate.
    // Only a switch that means to
    // abandon the session — an operator *hard* switch or hard reselect — tears
    // it down. `shared_resume` was already required above, so the intent's own
    // cluster gate is a no-op here.
    if !snapshot.intent.migrates_live_flows(shared_resume) {
        return None;
    }
    let new_index = snapshot.tcp_for(strict_global)?;
    if new_index == current_index {
        metrics::record_soft_switch(uplinks.group_name(), "same_uplink");
        return None;
    }
    let candidates = uplinks.tcp_candidates(target).await;
    let new_candidate = match select_migration_candidate(candidates, Some(new_index), current_index)
    {
        MigrationCandidateCheck::Ready(c) => c,
        MigrationCandidateCheck::NoCandidate => {
            metrics::record_soft_switch(uplinks.group_name(), "no_candidate");
            return None;
        },
        MigrationCandidateCheck::UnsupportedTransport => {
            metrics::record_soft_switch(uplinks.group_name(), "not_ws_family");
            return None;
        },
    };
    // Retire the live carrier before redialling so an OWF server parks the
    // upstream session without tearing it down via `OwfFrame::Fin`.
    let _ = old_writer.lock().await.retire_for_migration().await;
    let new_name_log = new_candidate.uplink.name.clone();
    match try_cross_uplink_redial(
        uplinks,
        current_name,
        new_candidate,
        target,
        ring,
        consume_timeout,
        symmetric_replay_enabled,
        symmetric_replay_max_bytes,
        client_acked_offset,
        overflow_policy,
        session_id,
    )
    .await
    {
        Ok(res) => {
            metrics::record_soft_switch(uplinks.group_name(), "migrated");
            Some(res)
        },
        Err(error) => {
            metrics::record_soft_switch(uplinks.group_name(), "redial_failed");
            warn!(
                from = %current_name,
                to = %new_name_log,
                error = %format!("{error:#}"),
                "soft-switch migration redial failed; falling back to RST teardown"
            );
            None
        },
    }
}

/// Performs one mid-session retry attempt. Re-dials the same uplink with
/// the Ack-Prefix capability bit set and **this session's own** Session ID
/// (`session_id`, `None` if the server never issued one) as the resume
/// request, validates the server-reported `up_acked` offset, replays the
/// buffered uplink tail starting at that offset, and returns the fresh
/// transport ready for the next relay iteration.
///
/// All non-success paths surface the matching `outcome` value on
/// `outline_ws_uplink_mid_session_retries_total` so the dashboard
/// can attribute each failure to its specific cause without parsing
/// log messages. The success counter is recorded by the caller after
/// this function returns `Ok` so that the metric only fires when the
/// next iteration is actually about to start.
#[allow(clippy::too_many_arguments)]
async fn try_mid_session_retry(
    uplinks: &UplinkManager,
    active_name: &Arc<str>,
    candidate: &outline_uplink::UplinkCandidate,
    target: &TargetAddr,
    ring: Option<&Mutex<ClientUpstreamRingBuffer>>,
    consume_timeout: Duration,
    symmetric_replay_enabled: bool,
    symmetric_replay_max_bytes: usize,
    client_acked_offset: u64,
    overflow_policy: OverflowPolicy,
    session_id: Option<outline_transport::SessionId>,
) -> Result<(ConnectedTcpUplink, Option<Vec<u8>>)> {
    let group_name = uplinks.group_name();

    // In strict `active_passive` mode the active pointer may have moved off
    // our pinned uplink between the original transport error and this retry.
    // Re-dialling the now-deactivated uplink would succeed (the upstream is
    // unaffected by our manager's decision) but the relay's next iteration
    // would be aborted immediately by the strict-abort watcher. Skip the
    // wasted dial and let the caller propagate the original transport
    // error — the watcher path will then close the client socket with RST.
    if uplinks.strict_global_active_uplink() || uplinks.strict_per_uplink_active_uplink() {
        let strict_global = uplinks.strict_global_active_uplink();
        let snapshot = uplinks.active_uplinks_snapshot();
        let active = if strict_global { snapshot.global } else { snapshot.tcp };
        if active != Some(candidate.index) {
            metrics::record_mid_session_retry("tcp", group_name, active_name, "failed_redial");
            return Err(anyhow!(
                "mid-session retry skipped: active uplink moved off pinned uplink {active_name} \
                 (active = {active:?}, pinned = {})",
                candidate.index,
            ));
        }
    }

    // Dial whichever wire the manager currently considers active. When a
    // session originally established on a fallback wire (because primary
    // was unhealthy at the time), retrying against the primary URL would
    // almost always fail and the resulting redial error would surface as
    // a runtime failure on the parent uplink — exactly the false flap the
    // active-wire state machine exists to prevent.
    let wire_index = uplinks.active_wire(candidate.index, TransportKind::Tcp);
    let mut connected = match redial_for_mid_session_retry(
        uplinks,
        candidate,
        target,
        wire_index,
        symmetric_replay_enabled,
        client_acked_offset,
        // This session's own id — never a cached, uplink-wide one.
        session_id,
    )
    .await
    {
        Ok(c) => c,
        Err(e) => {
            metrics::record_mid_session_retry("tcp", group_name, active_name, "failed_redial");
            return Err(e.context("mid-session redial failed"));
        },
    };

    // v1.1 fast path: drive `consume_ack_prefix_with_timeout` BEFORE
    // the relay loop resumes so the orchestrator knows the exact
    // server-acked offset and the replay can be a precise tail
    // (`replay_from(offset)`) instead of the full buffered backlog.
    // Falls back to "replay everything" only when the negotiation
    // collapsed to "off" (server did not echo the capability) — in
    // that case we have no offset to gate the replay against and the
    // server's idempotent receive path is what guarantees byte-exact
    // semantics.
    //
    // `consume_timeout` is sourced from the group's
    // `tcp_mid_session_retry_consume_timeout_secs` knob (default 5s).
    // It bounds how long we wait for a server that negotiated the
    // capability but failed to actually emit the frame; on timeout
    // the new transport is dropped and the original transport error
    // is surfaced to the caller as a `failed_redial` outcome — the
    // redial itself succeeded but the protocol contract did not.
    let server_acked_offset = match connected
        .reader
        .consume_ack_prefix_with_timeout(consume_timeout)
        .await
    {
        Ok(maybe_offset) => maybe_offset,
        Err(e) => {
            metrics::record_mid_session_retry("tcp", group_name, active_name, "failed_redial");
            return Err(e.context(
                "mid-session retry: server negotiated Ack-Prefix but did not emit a valid \
                 control frame within the timeout",
            ));
        },
    };

    let is_owf = matches!(connected.reader, TcpReader::Owf(_));

    // OWF receives `OPEN_OK(RESUME_HIT)` + downlink replay frames before the
    // client may emit uplink replay `DATA`, and closes the stream on
    // `ResumeTruncated` — so consume downlink replay BEFORE sending the ring
    // tail. SS/VLESS keeps its existing order (uplink replay first, then v2
    // downlink replay).
    let downlink_replay_payload = if is_owf {
        Some(
            consume_downlink_replay_step(
                &mut connected.reader,
                group_name,
                active_name,
                consume_timeout,
                symmetric_replay_max_bytes,
                client_acked_offset,
                overflow_policy,
                true,
            )
            .await?,
        )
    } else {
        None
    };

    let replay_bytes = match ring {
        Some(r) => {
            let r_guard = r.lock().await;
            // Prefer the precise offset reported by the server; fall
            // back to `oldest_offset()` only when the server did not
            // echo the capability (legacy server, capability disabled
            // for this session, etc.). The fallback path matches the
            // v1 behaviour: replay the full buffered tail and let
            // the server deduplicate.
            let replay_from_offset = match server_acked_offset {
                Some(offset) => offset,
                None => r_guard.oldest_offset(),
            };
            match r_guard.replay_from(replay_from_offset) {
                Ok(bytes) => bytes,
                Err(ReplayError::OffsetEvicted { .. } | ReplayError::OffsetAhead { .. }) => {
                    metrics::record_mid_session_retry(
                        "tcp",
                        group_name,
                        active_name,
                        "failed_replay",
                    );
                    return Err(anyhow!(
                        "mid-session retry: ring buffer cannot satisfy replay from offset \
                         {replay_from_offset} (server-reported: {server_acked_offset:?})"
                    )
                    .context(outline_transport::TargetConnectRejected(
                        outline_wire::owf::OwfOpenStatus::ResumeTruncated,
                    )));
                },
            }
        },
        None => {
            // retry_eligible was false; should not be reached because the
            // outer caller gates on the same condition. Bail defensively.
            return Err(anyhow!("mid-session retry attempted without an active ring buffer"));
        },
    };

    if !replay_bytes.is_empty()
        && let Err(e) = send_replay_through_writer(&mut connected.writer, &replay_bytes).await
    {
        metrics::record_mid_session_retry("tcp", group_name, active_name, "failed_replay");
        return Err(e.context("mid-session retry: replay send failed"));
    }

    let downlink_replay_payload = match downlink_replay_payload {
        Some(payload) => payload,
        None => {
            consume_downlink_replay_step(
                &mut connected.reader,
                group_name,
                active_name,
                consume_timeout,
                symmetric_replay_max_bytes,
                client_acked_offset,
                overflow_policy,
                false,
            )
            .await?
        },
    };
    if connected.session_id.is_none() {
        connected.session_id = connected.reader.issued_session_id();
    }
    let _ = symmetric_replay_enabled; // currently informational; gated on echo

    Ok((connected, downlink_replay_payload))
}

#[allow(clippy::too_many_arguments)]
async fn consume_downlink_replay_step(
    reader: &mut TcpReader,
    group_name: &str,
    active_name: &Arc<str>,
    consume_timeout: Duration,
    symmetric_replay_max_bytes: usize,
    client_acked_offset: u64,
    overflow_policy: OverflowPolicy,
    close_on_truncated: bool,
) -> Result<Option<Vec<u8>>> {
    match reader
        .consume_downlink_replay_with_timeout(consume_timeout, symmetric_replay_max_bytes)
        .await
    {
        Ok(None) => Ok(None),
        Ok(Some(outline_transport::downlink_replay::DownlinkReplayOutcome::Replay(payload))) => {
            metrics::add_bytes("tcp", "downlink_replay", group_name, active_name, payload.len());
            Ok(if payload.is_empty() { None } else { Some(payload) })
        },
        Ok(Some(outline_transport::downlink_replay::DownlinkReplayOutcome::Truncated)) => {
            metrics::record_mid_session_retry("tcp", group_name, active_name, "downlink_truncated");
            match overflow_policy {
                OverflowPolicy::Hard => Err(anyhow!(
                    "mid-session retry: server signalled REPLAY_TRUNCATED on v2 \
                     downlink replay; tcp_mid_session_retry_overflow_policy = \"hard\" \
                     drops the session"
                )
                .context(outline_transport::TargetConnectRejected(
                    outline_wire::owf::OwfOpenStatus::ResumeTruncated,
                ))),
                OverflowPolicy::Soft => {
                    warn!(
                        uplink = %active_name,
                        client_acked_offset,
                        "v2 downlink replay truncated by server ring; downstream stream has \
                         an irrecoverable gap"
                    );
                    if close_on_truncated {
                        return Err(anyhow!(
                            "mid-session retry: server closed OWF stream with ResumeTruncated"
                        )
                        .context(outline_transport::TargetConnectRejected(
                            outline_wire::owf::OwfOpenStatus::ResumeTruncated,
                        )));
                    }
                    Ok(None)
                },
            }
        },
        Err(e) => {
            metrics::record_mid_session_retry("tcp", group_name, active_name, "failed_redial");
            Err(e.context(
                "mid-session retry: server negotiated v2 Symmetric Downlink Replay but did \
                 not emit a valid frame within the timeout",
            ))
        },
    }
}

/// Sends the buffered uplink tail through the freshly-redialed writer.
/// Wrapped so the metric attribution stays self-contained at one
/// callsite, and so a future change (chunked replay, replay-rate
/// limiting, etc.) only touches one function.
async fn send_replay_through_writer(writer: &mut TcpWriter, replay: &[u8]) -> Result<()> {
    // SHADOWSOCKS_MAX_PAYLOAD is the SS framing limit; the writer
    // already fragments larger chunks internally, but slicing here
    // keeps individual `send_chunk` calls bounded to one AEAD frame
    // and matches the original-send fragmentation pattern so the
    // server sees an identical chunk shape on replay.
    for chunk in replay.chunks(SHADOWSOCKS_MAX_PAYLOAD) {
        writer
            .send_chunk(chunk)
            .await
            .context("mid-session retry: send_chunk failed during replay")?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/pinned_relay.rs"]
mod tests;
