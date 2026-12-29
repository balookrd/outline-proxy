use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};

use anyhow::{Result, anyhow};
use arc_swap::ArcSwap;
use bytes::Bytes;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tracing::debug;

use outline_transport::{is_dropped_oversized_udp_error, payload_integrity_cause};
use outline_uplink::{TransportKind, UplinkManager, UplinkRegistry};
use socks5_proto::TargetAddr;

use super::transport::{
    ActiveUdpTransport, close_active_udp_transport, failover_udp_transport,
    reconcile_global_udp_transport, select_udp_transport,
};

/// Per-association state for one uplink group actively carrying UDP traffic.
///
/// Each `Tunnel(group)` resolution lazily opens a [`GroupUdpContext`] the
/// first time a packet targets that group. The context owns the
/// [`ActiveUdpTransport`] (so each group reconciles / fails over within its
/// own manager) and hands out `Arc<UdpCarrierTransport>` clones to the send path.
#[derive(Clone)]
pub(super) struct GroupUdpContext {
    pub(super) manager: UplinkManager,
    pub(super) active: Arc<ArcSwap<ActiveUdpTransport>>,
    pub(super) group_name: Arc<str>,
    /// Ingress client identity (source IP) for `routing_scope = "per_client"`
    /// affinity. Held for the whole association so both the send path and the
    /// downlink failover task re-select on the same client key. `None` for
    /// other scopes / ingresses that cannot attribute a source.
    pub(super) client: Option<Arc<str>>,
    /// Resume slot private to this association.
    ///
    /// The process-wide SS-UDP cache holds one id per resume scope, so every
    /// concurrent UDP association in the group shared a slot: a reconnecting
    /// association would present whichever id another one happened to park
    /// last, and on a hit the server re-points *that* association's NAT entries
    /// here. A private slot keeps each association's id to itself, and is what
    /// lets a strict repoint re-attach this association's own upstream.
    pub(super) resume_store: outline_transport::UdpResumeStore,
}

impl GroupUdpContext {
    /// Send a pre-wrapped payload through this group's active transport.
    ///
    /// Reconciles global transport state before sending, and falls over to a
    /// replacement uplink on error. All transport-state side effects are
    /// contained here so callers in the dispatch layer stay stateless.
    pub(super) async fn send_packet(
        &self,
        target: Option<&TargetAddr>,
        payload: &[u8],
    ) -> Result<()> {
        reconcile_global_udp_transport(&self.manager, &self.active, target, &self.resume_store)
            .await?;
        let snapshot = self.active.load_full();
        let transport = Arc::clone(&snapshot.transport);
        let active_index = snapshot.index;
        if let Err(error) = transport.send_packet(payload).await {
            if is_dropped_oversized_udp_error(&error) {
                return Ok(());
            }
            let replacement = failover_udp_transport(
                &self.manager,
                &self.active,
                target,
                self.client.as_deref(),
                active_index,
                error,
                &self.resume_store,
            )
            .await?;
            if let Err(error) = replacement.transport.send_packet(payload).await {
                if is_dropped_oversized_udp_error(&error) {
                    return Ok(());
                }
                return Err(error);
            }
            // The replacement carries its own pre-resolved uplink counters.
            replacement.up_counters.record(payload.len());
            // NOTE: do NOT report liveness here. This is the client→upstream
            // (send) direction — writing a datagram into the tunnel does not
            // prove the data path delivers. A degraded server can keep
            // accepting datagrams while dropping every response, so stamping
            // liveness on send let a data-dead uplink clear its UDP death
            // streak forever (same `Close 1013` / "front alive, back dead"
            // class of failure as TCP). Recovery is driven by the UDP probe
            // (and, once it stops failing, the runtime-failure window lapsing)
            // — mirroring the TUN UDP path, which never reported send liveness.
        } else {
            snapshot.up_counters.record(payload.len());
        }
        Ok(())
    }
}

/// A response datagram emitted by some group's downlink task, waiting to be
/// written to the SOCKS5 client. Allows multiple per-group read tasks to
/// share a single writer half without fighting for a mutex.
pub(super) struct UdpResponse {
    pub(super) target: TargetAddr,
    pub(super) payload: Bytes,
    pub(super) group_name: Arc<str>,
    pub(super) uplink_name: Arc<str>,
}

/// Per-association map of group-name → per-group UDP context, plus the
/// downlink tasks spawned for each active group. Owned exclusively by one
/// UDP associate session; not shared with other associations or the global
/// [`UplinkRegistry`].
///
/// Split locks: `map` is an `RwLock` so the hot fast path (group already
/// resolved) takes a read-lock without contending with other senders, and
/// `tasks` is a separate `Mutex` touched only on first-use spawn and on
/// shutdown. The invariant "every entry in `map` has exactly one task in
/// `tasks`" is preserved by always taking the locks in the order
/// `map` (write) → `tasks` when inserting.
pub(super) struct AssocGroupMap {
    map: RwLock<HashMap<String, GroupUdpContext>>,
    tasks: Mutex<JoinSet<()>>,
}

impl AssocGroupMap {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            map: RwLock::new(HashMap::new()),
            tasks: Mutex::new(JoinSet::new()),
        })
    }

    /// Close every group's active transport; abort spawned downlink tasks.
    /// Called once on association shutdown.
    pub(super) async fn shutdown(&self, reason: &'static str) {
        self.tasks.lock().expect("AssocGroupMap tasks poisoned").abort_all();
        let map = std::mem::take(&mut *self.map.write().expect("AssocGroupMap map poisoned"));
        for (_, ctx) in map {
            close_active_udp_transport(&ctx.active, reason).await;
        }
    }
}

/// Get-or-create the group context for `group_name`.
///
/// First caller spawns a dedicated downlink task that reads from the group's
/// transport and pushes responses into `responses`. All subsequent callers
/// reuse the cached context.
///
/// The map insert and task spawn happen under a single lock acquisition so the
/// invariant "every map entry has exactly one downlink task" is never violated,
/// even under concurrent callers for the same group.
pub(super) async fn resolve_group_context(
    registry_groups: &Arc<AssocGroupMap>,
    registry: &UplinkRegistry,
    group_name: &str,
    responses: &mpsc::Sender<UdpResponse>,
    client: Option<&str>,
) -> Result<GroupUdpContext> {
    // Fast path: context already exists. Read-lock keeps concurrent senders
    // for the same (or different) groups from serializing on a single mutex.
    {
        let map = registry_groups.map.read().expect("AssocGroupMap map poisoned");
        if let Some(ctx) = map.get(group_name) {
            return Ok(ctx.clone());
        }
    }

    // Slow path: build a new transport outside any lock (async I/O).
    let manager = registry
        .group_by_name(group_name)
        .ok_or_else(|| anyhow!("uplink group \"{group_name}\" is not configured"))?
        .clone();
    let resume_store = outline_transport::UdpResumeStore::private();
    let initial = select_udp_transport(&manager, None, client, &resume_store).await?;
    let active = Arc::new(ArcSwap::from_pointee(initial));
    let ctx = GroupUdpContext {
        manager: manager.clone(),
        active: Arc::clone(&active),
        group_name: Arc::from(group_name),
        client: client.map(Arc::from),
        resume_store,
    };

    // Insert the context and spawn the downlink task atomically: take the map
    // write-lock first, then the tasks lock under it, so no caller ever sees a
    // map entry without a running task. Locking order is always map → tasks.
    let (result, duplicate_transport) = {
        let mut map = registry_groups.map.write().expect("AssocGroupMap map poisoned");
        if let Some(existing) = map.get(group_name) {
            // Lost the race — another caller inserted while we were building.
            // Return their context; close our duplicate transport after unlock.
            (existing.clone(), Some(active))
        } else {
            map.insert(group_name.to_string(), ctx.clone());
            let task_ctx = ctx.clone();
            let task_responses = responses.clone();
            let group_label = group_name.to_string();
            registry_groups
                .tasks
                .lock()
                .expect("AssocGroupMap tasks poisoned")
                .spawn(async move {
                    if let Err(error) = run_group_downlink(task_ctx, task_responses).await {
                        debug!(
                            group = %group_label,
                            error = %format!("{error:#}"),
                            "UDP group downlink task exited"
                        );
                    }
                });
            (ctx, None)
        }
    };

    if let Some(transport) = duplicate_transport {
        close_active_udp_transport(&transport, "duplicate_group_context").await;
    }
    Ok(result)
}

/// Per-group downlink: reads upstream datagrams from one group's active
/// transport and pushes parsed responses into the shared channel.
///
/// Races `read_packet` against the manager's `active_uplinks` watch so a
/// strict `active_passive` switch wakes the loop immediately — without
/// the wakeup the loop would stay blocked in `read_packet` until the next
/// packet arrived, leaving a one-RTT window where downlink traffic could
/// still surface through the deactivated uplink.
pub(super) async fn run_group_downlink(
    ctx: GroupUdpContext,
    responses: mpsc::Sender<UdpResponse>,
) -> Result<()> {
    let mut active_uplinks_rx = ctx.manager.subscribe_active_uplinks();
    // Skip the initial snapshot — only future changes should wake the loop.
    let _ = active_uplinks_rx.borrow_and_update();
    loop {
        reconcile_global_udp_transport(&ctx.manager, &ctx.active, None, &ctx.resume_store).await?;
        let snapshot = ctx.active.load_full();
        let index = snapshot.index;
        let name = snapshot.uplink_name.clone();
        let transport = Arc::clone(&snapshot.transport);
        drop(snapshot);
        let payload = tokio::select! {
            biased;
            // A new active-uplink snapshot is published — restart the loop
            // iteration so `reconcile_global_udp_transport` can pick up the
            // new selection without waiting for a packet to arrive on the
            // (about to be replaced) transport.
            changed = active_uplinks_rx.changed() => {
                if changed.is_err() {
                    // Manager dropped; let read errors propagate the
                    // shutdown by way of the next loop iteration.
                    return Ok(());
                }
                continue;
            }
            result = transport.read_packet() => match result {
                Ok(payload) => payload,
                Err(error) if payload_integrity_cause(&error).is_some() => {
                    // A datagram that failed AEAD open / was truncated / was
                    // rejected as an SS2022 replay is a per-datagram event on
                    // a connectionless path, not a carrier fault: the next
                    // datagram resynchronises on its own. Failing the
                    // transport over here would migrate every flow of this
                    // association onto another uplink over one corrupt
                    // packet — the same "one bad datagram must not take the
                    // association with it" rule the ingress parser already
                    // follows, applied to the downlink.
                    let cause = payload_integrity_cause(&error)
                        .expect("payload cause matched in the guard above");
                    debug!(
                        uplink = %name,
                        cause,
                        error = %format!("{error:#}"),
                        "dropping corrupt UDP downlink datagram",
                    );
                    ctx.manager.report_payload_integrity_failure(
                        index,
                        TransportKind::Udp,
                        cause,
                        &error,
                    );
                    continue;
                },
                Err(error) => {
                    let replacement = failover_udp_transport(
                        &ctx.manager,
                        &ctx.active,
                        None,
                        ctx.client.as_deref(),
                        index,
                        error,
                        &ctx.resume_store,
                    )
                    .await?;
                    let payload = replacement.transport.read_packet().await?;
                    let (target, consumed) = TargetAddr::from_wire_bytes(&payload)?;
                    if responses
                        .send(UdpResponse {
                            target,
                            payload: payload.slice(consumed..),
                            group_name: Arc::clone(&ctx.group_name),
                            uplink_name: replacement.uplink_name,
                        })
                        .await
                        .is_err()
                    {
                        return Ok(());
                    }
                    continue;
                },
            },
        };
        let (target, consumed) = TargetAddr::from_wire_bytes(&payload)?;
        if responses
            .send(UdpResponse {
                target,
                payload: payload.slice(consumed..),
                group_name: Arc::clone(&ctx.group_name),
                uplink_name: name,
            })
            .await
            .is_err()
        {
            return Ok(());
        }
    }
}
