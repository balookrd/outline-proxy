//! In-memory registry of parked upstream sessions awaiting cross-transport resume.
//!
//! All entries live in process memory; nothing survives a restart. See
//! `docs/SESSION-RESUMPTION.md` for the lifecycle model.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use dashmap::DashMap;
use outline_wire::cluster::{ObfuscationKey, ShardId};
use parking_lot::Mutex;
use tokio::sync::{Notify, watch};
use tracing::{debug, warn};

use crate::metrics::Metrics;

use super::{SessionId, config::ResumptionConfig, parked::Parked};

/// Upper bound on how long a `take_for_resume` waits for an in-flight park to
/// commit before concluding a miss. The park side only holds a reservation
/// across the reader harvest (a cancel-notify plus one task join), which is
/// sub-millisecond in practice; this is a generous ceiling so a wedged or
/// panicking parker can never hang a resume indefinitely.
const RESERVATION_WAIT: Duration = Duration::from_secs(5);

/// Upper bound on how long a park waits for a downlink pump to acknowledge its
/// stop before giving up on the park. Kept well under [`RESERVATION_WAIT`] so a
/// resume waiting on the reservation still sees the park's outcome — committed,
/// or abandoned and so a clean miss — before its own wait runs out, instead of
/// timing out against a wedged parker. The pumps select on the stop signal even
/// while their send waits on a full carrier, so this is a guard, not a path
/// expected to fire.
pub(crate) const PARK_HARVEST_WAIT: Duration = Duration::from_secs(2);

/// This server's cluster identity: the shard it owns and the key that
/// obfuscates it inside minted session ids. `None` when the server is not part
/// of a cluster, in which case ids are plain random. Wired from `[cluster]`
/// config in a later phase; see `docs/CLUSTER.md`.
#[derive(Clone)]
pub(crate) struct ClusterIdentity {
    pub(crate) key: ObfuscationKey,
    pub(crate) shard: ShardId,
}

/// Reason a `take_for_resume` call did not return parked state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResumeMiss {
    /// Nothing is indexed by this Session ID: never minted here, already
    /// consumed, or evicted by a cap.
    Unknown,
    /// An entry was found, but its TTL had already passed. Distinct from
    /// [`Self::Unknown`] because the two say opposite things about where to
    /// look: an expired park means the client *did* present the right id and
    /// merely arrived late (raise the TTL, or find out why the redial is slow),
    /// while an unknown one means the id never reached this registry at all.
    /// Folding them together — as this did before — makes a resume that can
    /// never hit indistinguishable from one that hit the clock by a second.
    Expired,
    /// Entry exists but belongs to a different authenticated user. We
    /// surface this externally as `Unknown` to avoid an existence oracle;
    /// the distinct variant is kept so callers can log a security event.
    OwnerMismatch,
    /// Resumption is disabled by config.
    Disabled,
}

impl ResumeMiss {
    /// Stable label exposed via the `reason` metric dimension. Hides
    /// `OwnerMismatch` behind `unknown` to avoid leaking ID existence — an
    /// exemption `Expired` does not need, since a park that timed out is one
    /// this server minted for the very user now asking about it.
    pub(crate) fn metric_reason(self) -> &'static str {
        match self {
            Self::Unknown | Self::OwnerMismatch => "unknown",
            Self::Expired => "expired",
            Self::Disabled => "disabled",
        }
    }
}

pub(crate) enum ResumeOutcome {
    Hit(Parked),
    /// Resume failed; production callers do not switch on the inner
    /// reason (the only behavioural difference is the metric label,
    /// which is recorded inside `take_for_resume`). Tests do match on
    /// it, hence `dead_code` allow rather than removing the payload.
    #[allow(dead_code)]
    Miss(ResumeMiss),
}

/// What a shape-aware, non-consuming lookup found under a resume id. See
/// [`OrphanRegistry::probe_park`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ParkProbe {
    /// No park and no park in flight.
    Missing,
    /// A park the query admits. `Some` names its shape; `None` is a park still
    /// landing, whose shape is not knowable yet and which is optimistically
    /// admitted.
    Splicable(Option<ParkShape>),
    /// A park of some other shape: one the query does not admit. The caller
    /// must refuse *without* consuming it.
    OtherShape,
}

/// The shape of a parked session, in the terms a v5 relay splices it under.
///
/// A one-to-one mapping onto the `Parked` variants, kept in the resumption
/// module so the registry can answer a shape question without depending on the
/// mesh wire types (`MeshShape` is the wire spelling of the same set).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ParkShape {
    /// A byte-stream park ([`Parked::Tcp`]), SS or VLESS alike.
    Stream,
    /// An SS-UDP park ([`Parked::SsUdpStream`]).
    Datagram,
    /// A single-target VLESS-UDP park ([`Parked::VlessUdpSingle`]).
    VlessUdpSingle,
    /// A VLESS-mux park ([`Parked::VlessMux`]): the whole multiplex, spliced
    /// as one bundle.
    VlessMux,
    /// An OWF TCP stream park ([`Parked::OwfTcp`]).
    OwfTcp,
    /// An OWF multi-target UDP park ([`Parked::OwfUdp`]).
    OwfUdp,
}

/// The shape question a relay asks of a resume id.
///
/// Two forms, because the OPEN behind the question comes in two forms. A
/// Shadowsocks carrier knows exactly which splice it is: it asks
/// [`ParkQuery::Exact`]. A VLESS carrier does not — one path multiplexes TCP,
/// UDP and mux, and the OPEN precedes the client's first frame — so it asks
/// [`ParkQuery::AnyVless`] and the home's ack tells it which shape it found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ParkQuery {
    Exact(ParkShape),
    /// Any shape a VLESS session can park as. Deliberately excludes
    /// [`ParkShape::Datagram`]: an SS-UDP park holds NAT responder slots re-
    /// pointed under SS coding, which a single-target VLESS-UDP session cannot
    /// take over — a byte-stream park crosses protocols, this does not.
    AnyVless,
    /// Any legacy (pre-OWF) SS or VLESS parked shape. Prevents SS/VLESS
    /// resume paths from consuming an OWF park.
    LegacyNonOwf,
}

impl ParkQuery {
    fn admits(self, shape: ParkShape) -> bool {
        match self {
            ParkQuery::Exact(want) => want == shape,
            ParkQuery::AnyVless => {
                matches!(shape, ParkShape::Stream | ParkShape::VlessUdpSingle | ParkShape::VlessMux)
            },
            ParkQuery::LegacyNonOwf => matches!(
                shape,
                ParkShape::Stream
                    | ParkShape::Datagram
                    | ParkShape::VlessUdpSingle
                    | ParkShape::VlessMux
            ),
        }
    }
}

impl ParkShape {
    /// The shape a park splices under.
    fn of(parked: &Parked) -> Self {
        match parked {
            Parked::Tcp(_) => ParkShape::Stream,
            Parked::SsUdpStream(_) => ParkShape::Datagram,
            Parked::VlessUdpSingle(_) => ParkShape::VlessUdpSingle,
            Parked::VlessMux(_) => ParkShape::VlessMux,
            Parked::OwfTcp(_) => ParkShape::OwfTcp,
            Parked::OwfUdp(_) => ParkShape::OwfUdp,
        }
    }
}

/// Internal envelope wrapping a payload with bookkeeping fields.
struct ParkedEntry {
    owner: Arc<str>,
    deadline: Instant,
    parked: Parked,
}

struct LiveOwfEntry {
    owner: Arc<str>,
    shape: ParkShape,
    preempt_tx: watch::Sender<bool>,
}

/// Process-wide registry of parked sessions.
pub(crate) struct OrphanRegistry {
    config: ResumptionConfig,
    by_id: DashMap<SessionId, ParkedEntry>,
    /// Live OWF sessions that have already sent `OPEN_OK` with a minted
    /// `SessionId` and are not yet parked. If the client loses its carrier
    /// (for example H3 UDP) and reconnects with an authenticated owner-matched
    /// `Resume` before the old carrier's idle timeout fires, the server
    /// preempts the live entry into parking immediately instead of returning
    /// `ResumeMiss`.
    live_owf: DashMap<SessionId, LiveOwfEntry>,
    /// Session ids with a park *in flight*: reserved before the parking side
    /// harvests its reader (a step that awaits), and cleared once the entry is
    /// committed to `by_id` or the park is abandoned. A concurrent
    /// [`Self::take_for_resume`] that finds no committed entry but an active
    /// reservation waits on the entry's `Notify` instead of declaring a miss —
    /// this closes the park-miss race where a fast client redial arrived in the
    /// window between the old carrier closing and the park landing.
    reservations: DashMap<SessionId, Arc<Notify>>,
    /// Per-user index for cap enforcement and bulk eviction. The Mutex
    /// scope is narrow and contention is bounded by `orphan_per_user_cap`
    /// (4 by default), so a parking_lot mutex is preferred over a per-key
    /// async lock.
    per_user: DashMap<Arc<str>, Mutex<Vec<SessionId>>>,
    /// This server's cluster identity, or `None` when not clustered. When set,
    /// minted session ids carry this shard (obfuscated); otherwise they are
    /// plain random and byte-compatible with the pre-cluster behaviour.
    cluster: Option<ClusterIdentity>,
    metrics: Arc<Metrics>,
}

impl OrphanRegistry {
    pub(crate) fn new(config: ResumptionConfig, metrics: Arc<Metrics>) -> Self {
        Self {
            config,
            by_id: DashMap::new(),
            live_owf: DashMap::new(),
            reservations: DashMap::new(),
            per_user: DashMap::new(),
            cluster: None,
            metrics,
        }
    }

    /// Attaches this server's cluster identity so minted session ids carry the
    /// shard. Builder-style so existing constructor call sites are unchanged;
    /// wired from `[cluster]` config at startup (see `server::services`).
    pub(crate) fn with_cluster(mut self, key: ObfuscationKey, shard: ShardId) -> Self {
        self.cluster = Some(ClusterIdentity { key, shard });
        self
    }

    /// Convenience constructor for production paths and test fixtures
    /// that want a permanently disabled (no-op) registry. The returned
    /// registry passes through `park()` calls as drops and never holds
    /// any state.
    pub(crate) fn new_disabled(metrics: Arc<Metrics>) -> Self {
        Self::new(ResumptionConfig::defaults_disabled(), metrics)
    }

    pub(crate) fn enabled(&self) -> bool {
        self.config.enabled
    }

    /// This server's cluster identity, if configured. Edge routing uses it to
    /// decode the shard embedded in a resume id and decide local-vs-relay.
    /// `None` when the server is not part of a cluster.
    pub(crate) fn cluster_identity(&self) -> Option<&ClusterIdentity> {
        self.cluster.as_ref()
    }

    /// Whether the v2 Symmetric Downlink Replay protocol is enabled
    /// server-side: requires both the parent feature on and a
    /// non-zero ring capacity. Used by header-parsing + capability
    /// echo paths to gate v2 advertisement. See
    /// `docs/SESSION-RESUMPTION.md` § Symmetric Downlink Replay (v2).
    pub(crate) fn symmetric_replay_enabled(&self) -> bool {
        self.config.symmetric_replay_enabled()
    }

    /// Whether a park exists under `id`, without consuming it and without
    /// knowing the user yet.
    ///
    /// Used for the mesh phase-1 ack: the edge must decide what to echo in its
    /// `101` before it can authenticate the client, so the home answers the
    /// narrower question "is there a session under this id?" and defers the
    /// owner check to phase 2 ([`Self::take_for_resume`]). An in-flight
    /// reservation counts as present — otherwise a fast redial arriving while
    /// the park is still landing would be told "no session" and would lose
    /// continuity, which is the very race `take_for_resume` already waits out.
    ///
    /// Production code asks the shape-aware [`Self::probe_park`] instead; this
    /// stays as the shape-agnostic probe the resumption tests assert park
    /// lifecycle with.
    #[cfg(test)]
    pub(crate) fn has_park(&self, id: SessionId) -> bool {
        self.by_id.contains_key(&id) || self.reservations.contains_key(&id)
    }

    /// What is parked under `id`, in the only terms the mesh phase-1 ack can
    /// act on: nothing, something the `want` splice can serve, or something it
    /// cannot.
    ///
    /// The shape half of the answer is load-bearing, not diagnostic. Phase 2
    /// consumes the park with [`Self::take_for_resume`] *before* the splice
    /// discovers it holds the wrong shape, so a phase 1 that admitted any shape
    /// would destroy the park it then refuses.
    ///
    /// `want` comes from the OPEN. A Shadowsocks carrier names one splice
    /// exactly ([`ParkQuery::Exact`]) — SS-TCP and SS-UDP arrive on different
    /// paths — and everything else is refused. A VLESS carrier cannot name one
    /// at all ([`ParkQuery::AnyVless`]): it multiplexes TCP, UDP and mux onto one
    /// path and the OPEN precedes the client's first frame, so the probe admits
    /// every shape a VLESS session can park as and *reports which one it found*.
    /// The relay hands that back to the edge in its ack, which is what lets the
    /// edge decide — once the command finally arrives — between splicing and
    /// releasing the relay untouched.
    ///
    /// One lookup answers both halves, so the refusal path takes no second lock
    /// and the two outcomes still reach the operator as distinct metric reasons.
    /// That distinction matters: an SS-UDP park under a VLESS resume id, or a
    /// VLESS park under an SS-UDP one, takes the [`ParkProbe::OtherShape`] path,
    /// and folding those into "no such session" would bury a structural
    /// condition in the same series that an expired or never-minted park shows
    /// up in.
    ///
    /// An in-flight reservation counts as `Splicable(None)`, as it did when this
    /// probe was shape-agnostic: the park-miss race it exists to close is
    /// unchanged, and a reservation cannot report a shape — the payload does not
    /// exist yet. That leaves one window where a park of any shape is admitted
    /// here, and what happens next depends on the command the edge then reads.
    /// A command that disagrees with the shape the relay advertised closes the
    /// window: the edge resets the mesh stream strictly before the USER frame
    /// that would trigger phase 2, so the park survives. A command that agrees
    /// does not — the edge legitimately sends the USER frame, and phase 2 may
    /// consume a park that committed as some other shape
    /// (`transport::mesh_relay`'s `framing_mismatch` arm). Losing continuity in
    /// that narrow window is the accepted cost: widening the reservation to
    /// carry a shape would trade it for a worse race — a redial arriving during
    /// a park landing would miss instead of waiting.
    pub(crate) fn probe_park(&self, id: SessionId, want: ParkQuery) -> ParkProbe {
        match self.by_id.get(&id) {
            Some(entry) if entry.deadline > Instant::now() => {
                let shape = ParkShape::of(&entry.parked);
                if want.admits(shape) {
                    ParkProbe::Splicable(Some(shape))
                } else {
                    ParkProbe::OtherShape
                }
            },
            _ if self.reservations.contains_key(&id) => ParkProbe::Splicable(None),
            _ => match self.live_owf.get(&id) {
                Some(live) => {
                    if want.admits(live.shape) {
                        ParkProbe::Splicable(Some(live.shape))
                    } else {
                        ParkProbe::OtherShape
                    }
                },
                None => ParkProbe::Missing,
            },
        }
    }

    /// Registers a live OWF session whose `OPEN_OK` (carrying `id`) has been
    /// sent to the client. Dropped without parking on normal close (`FIN`/`RESET`),
    /// or converted into a [`ParkReservation`] via [`LiveOwfGuard::retire_for_park`]
    /// on carrier loss or owner-matched resume preemption.
    pub(crate) fn register_live_owf(
        &self,
        id: SessionId,
        owner: Arc<str>,
        shape: ParkShape,
    ) -> LiveOwfGuard<'_> {
        let (preempt_tx, preempt_rx) = watch::channel(false);
        if self.enabled() {
            self.live_owf.insert(id, LiveOwfEntry { owner, shape, preempt_tx });
        }
        LiveOwfGuard {
            registry: self,
            id,
            preempt_rx,
            retired: false,
        }
    }

    /// Per-session downlink ring buffer capacity in bytes. `0` means
    /// v2 is off. Used by relay paths that allocate the ring at
    /// session-handshake time.
    #[allow(dead_code)] // wired by phases 4-6 (per-carrier capture+emit).
    pub(crate) fn downlink_buffer_bytes(&self) -> usize {
        self.config.downlink_buffer_bytes
    }

    /// Effective per-session downlink replay ring capacity for OWF TCP sessions.
    /// Enforces a 64 KiB floor whenever resumption is enabled.
    pub(crate) fn effective_owf_downlink_buffer_bytes(&self) -> usize {
        if self.enabled() {
            self.config.downlink_buffer_bytes.max(65_536)
        } else {
            0
        }
    }

    /// Mints a fresh server-issued Session ID without registering anything.
    /// The ID is committed to the registry only when [`Self::park`] is called.
    pub(crate) fn mint_session_id(&self) -> Option<SessionId> {
        if !self.enabled() {
            return None;
        }
        let mut rng = rand::rng();
        Some(match &self.cluster {
            Some(identity) => SessionId::random_with_shard(&mut rng, &identity.key, identity.shard),
            None => SessionId::random(&mut rng),
        })
    }

    /// Mint a fresh unique [`SessionId`] stamped with a specific foreign
    /// `shard` (used when an edge node honours `x-outline-home-affinity` and
    /// relays a brand-new session to the client's pinned home shard).
    #[allow(dead_code)]
    pub(crate) fn mint_session_id_for_shard(
        &self,
        shard: outline_wire::cluster::ShardId,
    ) -> Option<SessionId> {
        if !self.enabled() {
            return None;
        }
        let id = self.cluster.as_ref()?;
        Some(SessionId::random_with_shard(&mut rand::rng(), &id.key, shard))
    }

    /// Reserves `id` for an imminent park, returning an RAII guard the parking
    /// side holds across its reader harvest (which awaits). While the guard is
    /// live, a concurrent [`Self::take_for_resume`] for `id` that finds no
    /// committed entry waits on the reservation rather than missing. Dropping
    /// the guard — whether the park committed or was abandoned — clears the
    /// reservation and wakes any waiters, which then re-check `by_id` (a hit if
    /// the park landed, a miss otherwise).
    ///
    /// A no-op when resumption is disabled (nothing is ever committed, so there
    /// is nothing to race), matching `park`'s early drop.
    pub(crate) fn reserve_park(&self, id: SessionId) -> ParkReservation<'_> {
        if self.enabled() {
            // A duplicate reservation for the same id (e.g. an overlapping
            // teardown) simply shares the slot; the last guard dropped clears
            // it. `entry`+`or_insert` keeps a single Notify per id so waiters
            // and the committing park agree on which channel to signal.
            self.reservations.entry(id).or_insert_with(|| Arc::new(Notify::new()));
        }
        ParkReservation { registry: self, id }
    }

    /// Parks an upstream state. The caller MUST hold a freshly minted
    /// Session ID or one that the client previously received and is reusing.
    pub(crate) fn park(&self, id: SessionId, parked: Parked) {
        if !self.enabled() {
            // Parked payload (sockets, guards) is dropped here, which is
            // exactly the same as the legacy path.
            drop(parked);
            return;
        }
        let kind = parked.kind();
        let owner = match &parked {
            Parked::Tcp(tcp) => Arc::clone(&tcp.owner),
            Parked::VlessUdpSingle(udp) => Arc::clone(&udp.owner),
            Parked::VlessMux(mux) => Arc::clone(&mux.owner),
            Parked::SsUdpStream(stream) => Arc::clone(&stream.owner),
            Parked::OwfTcp(tcp) => Arc::clone(&tcp.owner),
            Parked::OwfUdp(udp) => Arc::clone(udp.owner()),
        };
        let deadline = Instant::now() + self.ttl_for_kind(kind);

        // Per-user cap: evict the oldest of this user's entries if at limit.
        let mut to_drop: Option<ParkedEntry> = None;
        {
            let entry = self
                .per_user
                .entry(Arc::clone(&owner))
                .or_insert_with(|| Mutex::new(Vec::with_capacity(self.config.orphan_per_user_cap)));
            let mut list = entry.lock();
            if list.len() >= self.config.orphan_per_user_cap
                && let Some(oldest) = list.first().copied()
            {
                list.remove(0);
                if let Some((_, evicted)) = self.by_id.remove(&oldest) {
                    self.metrics
                        .record_orphan_evicted(evicted.parked.kind(), "per_user_cap");
                    debug!(?oldest, owner = %owner, "evicted orphan due to per-user cap");
                    to_drop = Some(evicted);
                }
            }
            list.push(id);
        }
        // Drop the evicted payload (sockets etc.) outside the lock.
        drop(to_drop);

        // Global cap: best-effort one-shot eviction by oldest deadline.
        if self.by_id.len() >= self.config.orphan_global_cap
            && let Some(victim) = self.find_oldest_globally()
            && let Some((victim_id, victim_entry)) = self.by_id.remove(&victim)
        {
            if let Some(per_user) = self.per_user.get(&victim_entry.owner) {
                per_user.lock().retain(|x| *x != victim_id);
            }
            self.metrics
                .record_orphan_evicted(victim_entry.parked.kind(), "global_cap");
            debug!(victim = ?victim_id, "evicted orphan due to global cap");
            drop(victim_entry);
        }

        self.by_id.insert(id, ParkedEntry { owner, deadline, parked });
        self.metrics.record_orphan_parked(kind);
        self.refresh_kind_gauge(kind);
    }

    /// Attempts to resume the named session for an authenticated user.
    /// On a hit, the entry is removed from the registry and ownership
    /// of the upstream state transfers to the caller.
    ///
    /// If no committed entry exists but a park is *in flight* for this id (a
    /// reservation from [`Self::reserve_park`]), waits for that park to land or
    /// be abandoned before concluding a miss — otherwise a client redial that
    /// races the park's reader harvest would miss its own still-parking session
    /// and lose the mid-stream bytes. The wait is bounded by [`RESERVATION_WAIT`].
    pub(crate) async fn take_for_resume(
        &self,
        id: SessionId,
        authenticated_user: &str,
    ) -> ResumeOutcome {
        self.take_for_resume_matching(id, authenticated_user, ParkQuery::LegacyNonOwf)
            .await
    }

    /// Attempts to resume the named session for an authenticated user, matching
    /// only parked entries whose [`ParkShape`] is admitted by `query`.
    /// Non-matching shapes are refused as `ResumeMiss::Unknown` without
    /// consuming the parked entry.
    pub(crate) async fn take_for_resume_matching(
        &self,
        id: SessionId,
        authenticated_user: &str,
        query: ParkQuery,
    ) -> ResumeOutcome {
        if !self.enabled() {
            return ResumeOutcome::Miss(ResumeMiss::Disabled);
        }
        // Fast path: a committed entry is already present.
        if let Some(outcome) = self.try_take_committed(id, authenticated_user, query) {
            return outcome;
        }
        // If no park is committed or in flight yet, check whether a live OWF
        // session still holds this id (e.g. a silent H3 UDP loss where the
        // server's QUIC idle timer has not fired yet). Enforce owner and shape
        // BEFORE triggering preemption so an unauthorized/mismatched probe never
        // disrupts the rightful owner's live flow.
        if !self.reservations.contains_key(&id)
            && let Some(live) = self.live_owf.get(&id)
        {
            if live.owner.as_ref() != authenticated_user {
                let rightful_owner = Arc::clone(&live.owner);
                drop(live);
                warn!(
                    attempted_by = %authenticated_user,
                    rightful_owner = %rightful_owner,
                    "resume rejected due to owner mismatch (security event)"
                );
                self.metrics
                    .record_orphan_resume_miss(ResumeMiss::OwnerMismatch.metric_reason());
                return ResumeOutcome::Miss(ResumeMiss::OwnerMismatch);
            }
            if !query.admits(live.shape) {
                drop(live);
                self.metrics
                    .record_orphan_resume_miss(ResumeMiss::Unknown.metric_reason());
                return ResumeOutcome::Miss(ResumeMiss::Unknown);
            }
            // Insert the reservation Notify BEFORE firing preempt so the waiter
            // and the live task's `retire_for_park()` share the same channel.
            self.reservations.entry(id).or_insert_with(|| Arc::new(Notify::new()));
            let _ = live.preempt_tx.send(true);
        }
        // No committed entry yet. If a park is in flight for this id, wait for
        // it before declaring a miss — this is the race fix.
        if let Some(notify) = self.reservations.get(&id).map(|e| Arc::clone(e.value())) {
            // Arm the wait *before* re-checking the reservation, so a
            // `notify_waiters()` fired by the committing/abandoning park between
            // our lookup and our await is not lost (`Notify::notified` only
            // observes wakes registered from this point on).
            let notified = notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.reservations.contains_key(&id) {
                let _ = tokio::time::timeout(RESERVATION_WAIT, notified).await;
            }
        }
        // Final check: the park may have committed during the wait. A committed
        // entry stays in `by_id` until taken, so this never misses a landed park.
        if let Some(outcome) = self.try_take_committed(id, authenticated_user, query) {
            return outcome;
        }
        self.metrics
            .record_orphan_resume_miss(ResumeMiss::Unknown.metric_reason());
        ResumeOutcome::Miss(ResumeMiss::Unknown)
    }

    /// Cancels an owned OWF TCP park without taking or preempting a live session.
    /// Waits only for an existing park reservation, never initiates one.
    pub(crate) async fn cancel_owf_tcp(&self, id: SessionId, owner: &str) -> bool {
        if let Some(notify) = self.reservations.get(&id).map(|entry| Arc::clone(entry.value())) {
            let notified = notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.reservations.contains_key(&id) {
                let _ = tokio::time::timeout(RESERVATION_WAIT, notified).await;
            }
        }
        self.remove_park_if_owned(
            id,
            owner,
            |park| matches!(park, Parked::OwfTcp(_)),
            "cancel_resume",
        )
    }

    /// Removes a parked session on explicit client RESET only when owned by
    /// `authenticated_user`. Returns `true` if an entry was removed.
    pub(crate) fn remove_if_owned(&self, id: SessionId, authenticated_user: &str) -> bool {
        self.remove_park_if_owned(id, authenticated_user, |_| true, "client_reset")
    }

    fn remove_park_if_owned(
        &self,
        id: SessionId,
        authenticated_user: &str,
        matches: impl FnOnce(&Parked) -> bool,
        reason: &'static str,
    ) -> bool {
        if !self.enabled() {
            return false;
        }
        let Some((_, entry)) = self
            .by_id
            .remove_if(&id, |_, e| e.owner.as_ref() == authenticated_user && matches(&e.parked))
        else {
            return false;
        };
        let kind = entry.parked.kind();
        self.detach_from_per_user(&entry.owner, &id);
        self.metrics.record_orphan_evicted(kind, reason);
        self.refresh_kind_gauge(kind);
        drop(entry);
        true
    }

    /// Takes an already-committed entry synchronously. `None` means nothing is
    /// indexed by `id` (the async caller may then wait on an in-flight
    /// reservation); `Some` is a definitive outcome — a hit, a TTL-expired
    /// miss, an owner mismatch, or a shape mismatch. Records the hit / eviction
    /// / mismatch metrics inline; the plain "unknown" miss is left to the caller
    /// so an in-flight park is not counted as a miss before it has had a chance
    /// to land.
    fn try_take_committed(
        &self,
        id: SessionId,
        authenticated_user: &str,
        query: ParkQuery,
    ) -> Option<ResumeOutcome> {
        let entry_ref = self.by_id.get(&id)?;
        if entry_ref.deadline <= Instant::now() {
            drop(entry_ref);
            if let Some((_, entry)) = self.by_id.remove(&id) {
                self.detach_from_per_user(&entry.owner, &id);
                let kind = entry.parked.kind();
                self.metrics.record_orphan_evicted(kind, "ttl_expired");
                self.metrics
                    .record_orphan_resume_miss(ResumeMiss::Expired.metric_reason());
                self.refresh_kind_gauge(kind);
            }
            return Some(ResumeOutcome::Miss(ResumeMiss::Expired));
        }
        if entry_ref.owner.as_ref() != authenticated_user {
            let rightful_owner = Arc::clone(&entry_ref.owner);
            drop(entry_ref);
            warn!(
                attempted_by = %authenticated_user,
                rightful_owner = %rightful_owner,
                "resume rejected due to owner mismatch (security event)"
            );
            self.metrics
                .record_orphan_resume_miss(ResumeMiss::OwnerMismatch.metric_reason());
            return Some(ResumeOutcome::Miss(ResumeMiss::OwnerMismatch));
        }
        if !query.admits(ParkShape::of(&entry_ref.parked)) {
            drop(entry_ref);
            self.metrics
                .record_orphan_resume_miss(ResumeMiss::Unknown.metric_reason());
            return Some(ResumeOutcome::Miss(ResumeMiss::Unknown));
        }
        drop(entry_ref);

        let (_, entry) = self.by_id.remove_if(&id, |_, e| {
            e.owner.as_ref() == authenticated_user && query.admits(ParkShape::of(&e.parked))
        })?;

        self.detach_from_per_user(&entry.owner, &id);
        let kind = entry.parked.kind();
        self.metrics.record_orphan_resume_hit(kind);
        self.refresh_kind_gauge(kind);
        Some(ResumeOutcome::Hit(entry.parked))
    }

    /// Sweeps expired entries. Called by the periodic maintenance task.
    /// Returns the number of entries evicted in this sweep.
    pub(crate) fn sweep_expired(&self) -> usize {
        if !self.enabled() {
            return 0;
        }
        let now = Instant::now();
        let mut expired = Vec::new();
        for entry in self.by_id.iter() {
            if entry.value().deadline <= now {
                expired.push(*entry.key());
            }
        }
        let count = expired.len();
        for id in expired {
            if let Some((_, entry)) = self.by_id.remove(&id) {
                let kind = entry.parked.kind();
                self.detach_from_per_user(&entry.owner, &id);
                self.metrics.record_orphan_evicted(kind, "ttl_expired");
                drop(entry);
            }
        }
        if count > 0 {
            for kind in Parked::all_kinds() {
                self.refresh_kind_gauge(kind);
            }
        }
        count
    }

    fn ttl_for_kind(&self, kind: &'static str) -> Duration {
        match kind {
            "tcp" | "owf_tcp" => self.config.orphan_ttl_tcp,
            _ => self.config.orphan_ttl_udp,
        }
    }

    fn detach_from_per_user(&self, owner: &Arc<str>, id: &SessionId) {
        let empty = if let Some(per_user) = self.per_user.get(owner) {
            let mut ids = per_user.lock();
            ids.retain(|x| x != id);
            ids.is_empty()
        } else {
            false
        };
        if empty {
            self.per_user.remove_if(owner, |_, v| v.lock().is_empty());
        }
    }

    fn refresh_kind_gauge(&self, kind: &'static str) {
        let count = self
            .by_id
            .iter()
            .filter(|entry| entry.value().parked.kind() == kind)
            .count();
        self.metrics.set_orphan_current(kind, count as f64);
        // The v2 downlink ring only lives on TCP entries, but a UDP
        // park can still evict a TCP entry by the global cap — so
        // refresh the bytes gauge unconditionally here, not just when
        // `kind == "tcp"`. Cheap (one O(N) walk) and avoids a separate
        // sampler.
        self.refresh_downlink_buf_gauge();
    }

    /// Walks every parked TCP entry, sums the bytes currently retained
    /// in its v2 downlink ring (if allocated), and publishes the total
    /// on the `outline_ss_orphan_downlink_buf_bytes` gauge. O(N) in the
    /// number of parked TCP sessions and grabs each ring's `parking_lot`
    /// mutex briefly; called from event handlers that are already O(N)
    /// or rarer.
    fn refresh_downlink_buf_gauge(&self) {
        let total: u64 = self
            .by_id
            .iter()
            .filter_map(|entry| match &entry.value().parked {
                Parked::Tcp(tcp) => tcp
                    .downlink_ring
                    .as_ref()
                    .map(|ring| ring.lock().buffered_bytes() as u64),
                Parked::OwfTcp(owf) => Some(owf.downlink_ring.buffered_bytes() as u64),
                _ => None,
            })
            .sum();
        self.metrics.set_orphan_downlink_buf_bytes(total as f64);
    }

    /// Returns the Session ID with the earliest deadline. O(N), but only
    /// called when the global cap has been hit.
    fn find_oldest_globally(&self) -> Option<SessionId> {
        let mut oldest: Option<(SessionId, Instant)> = None;
        for entry in self.by_id.iter() {
            let deadline = entry.value().deadline;
            if oldest.is_none_or(|(_, d)| deadline < d) {
                oldest = Some((*entry.key(), deadline));
            }
        }
        oldest.map(|(id, _)| id)
    }

    /// Total parked count. Test/inspection only.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.by_id.len()
    }
}

/// RAII reservation guard from [`OrphanRegistry::reserve_park`]. The parking
/// side holds it across the reader harvest; dropping it — after a successful
/// `park` or on any abandon path — clears the reservation and wakes any resume
/// waiting on this id, which then re-checks `by_id`.
#[must_use]
pub(crate) struct ParkReservation<'a> {
    registry: &'a OrphanRegistry,
    id: SessionId,
}

impl ParkReservation<'_> {
    /// Commits `parked` under the reserved `SessionId`, then drops the reservation
    /// guard so concurrent waiters wake up and find the committed entry in `by_id`.
    pub(crate) fn commit(self, parked: Parked) {
        self.registry.park(self.id, parked);
    }
}

impl Drop for ParkReservation<'_> {
    fn drop(&mut self) {
        // Clear the reservation and wake every current waiter. Remove *before*
        // notifying so a woken waiter observes `contains_key == false` and does
        // not re-arm. Waiters then re-check `by_id`: a hit if `park` committed
        // before this drop, a miss otherwise. `notify_waiters` leaves no permit,
        // which is correct — once the reservation is gone a later resume takes
        // the committed fast path or waits on a fresh reservation instead.
        //
        // A no-op when the id was never inserted (resumption disabled) or when
        // an overlapping teardown's guard already cleared the shared slot.
        if let Some((_, notify)) = self.registry.reservations.remove(&self.id) {
            notify.notify_waiters();
        }
    }
}

/// RAII guard representing a live OWF session whose `SessionId` has already
/// been sent in `OPEN_OK`. Converts atomically into a [`ParkReservation`] on
/// carrier loss or resume preemption so there is never an unguarded gap between
/// `live_owf` removal and park commitment.
#[must_use]
pub(crate) struct LiveOwfGuard<'a> {
    registry: &'a OrphanRegistry,
    id: SessionId,
    preempt_rx: watch::Receiver<bool>,
    retired: bool,
}

impl<'a> LiveOwfGuard<'a> {
    /// Returns `true` if a matching `Resume` has already requested preemption.
    #[cfg(test)]
    pub(crate) fn is_preempted(&self) -> bool {
        *self.preempt_rx.borrow()
    }

    /// Resolves once a matching owner-authenticated `Resume` requests preemption.
    pub(crate) async fn preempted(&mut self) {
        if *self.preempt_rx.borrow_and_update() {
            return;
        }
        loop {
            if self.preempt_rx.changed().await.is_err() {
                if *self.preempt_rx.borrow() {
                    return;
                }
                std::future::pending::<()>().await;
            }
            if *self.preempt_rx.borrow_and_update() {
                return;
            }
        }
    }

    /// Converts this live registration into a [`ParkReservation`] without
    /// leaving a gap where a concurrent `take_for_resume_matching` could miss.
    pub(crate) fn retire_for_park(mut self) -> ParkReservation<'a> {
        self.retired = true;
        let reservation = self.registry.reserve_park(self.id);
        self.registry.live_owf.remove(&self.id);
        reservation
    }
}

impl Drop for LiveOwfGuard<'_> {
    fn drop(&mut self) {
        if !self.retired {
            self.registry.live_owf.remove(&self.id);
            if *self.preempt_rx.borrow()
                && let Some((_, notify)) = self.registry.reservations.remove(&self.id)
            {
                notify.notify_waiters();
            }
        }
    }
}

#[cfg(test)]
#[path = "tests/registry.rs"]
pub(super) mod tests;
