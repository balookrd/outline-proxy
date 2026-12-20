//! Cross-transport session resumption — client side.
//!
//! Follows the spec at `docs/SESSION-RESUMPTION.md`. The client mints
//! nothing on its own — Session IDs are **server-issued**: the server
//! returns one in the `X-Outline-Session` response header on a
//! successful WebSocket Upgrade, the client stores it, and on the next
//! reconnect (possibly over a different transport) presents it back
//! via `X-Outline-Resume`. On a hit the upstream `TcpStream` is
//! reattached without reopening the connection to the destination.
//!
//! This module is intentionally kept small: the `SessionId` newtype,
//! the resume cache (UDP only — TCP sessions own their ID, see
//! [`ResumeCache`]), and re-exports of the wire vocabulary shared with
//! the server through `outline_wire::resume`. Higher-level plumbing
//! (dial wiring, retry semantics) lives in `outline-uplink` and the
//! client's TCP proxy.
//!
//! See also the lifecycle table in the server spec — this client only
//! ever surfaces `Resume-Capable: 1` (no ID yet) or
//! `Resume: <hex>` (resume request); negotiation of the response side
//! is read straight off the upgrade response.

use std::collections::{HashMap, VecDeque};
use std::sync::OnceLock;

use parking_lot::Mutex;

// The `X-Outline-*` header names and `SessionId` are wire vocabulary shared
// with the server; the single definition lives in `outline_wire::resume`.
pub use outline_wire::resume::{
    ACK_PREFIX_HEADER, DOWN_ACKED_HEADER, HOME_AFFINITY_HEADER, RESUME_CAPABLE_HEADER,
    RESUME_REQUEST_HEADER, SESSION_RESPONSE_HEADER, SYMMETRIC_REPLAY_HEADER, SessionId,
};
use outline_wire::xhttp::apply_udp_datagram_header;

/// Writes the request-side resume negotiation headers. One
/// implementation shared by the h1 upgrade, h2 CONNECT and h3 Extended
/// CONNECT dial paths so the header set cannot drift between carriers:
/// `Resume-Capable` is always advertised; the Session ID, v1/v2
/// capability bits and the v2 down-acked offset follow the gating the
/// orchestrator already applied to
/// [`DialResumeOptions`](crate::dial_plan::DialResumeOptions).
pub(crate) fn apply_resume_request_headers(
    resume: &crate::dial_plan::DialResumeOptions,
    headers: &mut http::HeaderMap,
) {
    outline_wire::resume::ResumeRequestHeaders {
        resume_capable: true,
        resume_request: resume.resume_request,
        home_affinity: resume.home_affinity,
        ack_prefix: resume.ack_prefix_requested,
        symmetric_replay: resume.symmetric_replay_requested,
        down_acked: resume.client_acked_offset,
        udp_datagram: false,
        udp_records: false,
    }
    .write_to(headers);
}

/// Writes the HTTP/3 datagram offer (`x-outline-udp-datagram: 1`) when the
/// dial asks for it. Kept out of [`apply_resume_request_headers`] on purpose:
/// that one is shared by the h1 / h2 carriers too, and the offer must only go
/// out on an HTTP/3 request whose connection can actually carry datagrams. The
/// h3 carrier calls this after checking that.
#[cfg_attr(
    all(not(feature = "h3"), not(test)),
    expect(dead_code, reason = "only the h3 carrier offers HTTP/3 datagrams")
)]
pub(crate) fn apply_udp_datagram_request_header(
    resume: &crate::dial_plan::DialResumeOptions,
    headers: &mut http::HeaderMap,
) {
    if resume.udp_datagram_requested {
        apply_udp_datagram_header(headers);
    }
}

/// Server's response-side echo of the resume negotiation, parsed with
/// identical gating on every dial path.
pub(crate) struct NegotiatedResume {
    /// Session ID the server minted for this session, if any.
    pub(crate) issued_session_id: Option<SessionId>,
    /// v1 negotiation result: we advertised AND the server echoed `1`.
    /// A spurious echo without a matching request is reported as
    /// `false` so the receiver never looks for a control frame the
    /// spec forbids the server from sending.
    pub(crate) ack_prefix_advertised_by_server: bool,
    /// v2 negotiation result: requested, echoed, AND v1 also came back
    /// on — the v2-on-v1 invariant is enforced locally even if a buggy
    /// server echoes v2 alone.
    pub(crate) symmetric_replay_advertised_by_server: bool,
    /// HTTP/3 datagram negotiation result: we offered AND the server echoed
    /// `x-outline-udp-datagram: 1`. A spurious echo is reported as `false`.
    #[cfg_attr(
        all(not(feature = "h3"), not(test)),
        expect(dead_code, reason = "read only by the h3 carrier")
    )]
    pub(crate) udp_datagram_accepted: bool,
}

/// Parses the `X-Outline-*` response headers against what the request
/// advertised.
pub(crate) fn parse_resume_response_echo(
    resume: &crate::dial_plan::DialResumeOptions,
    headers: &http::HeaderMap,
) -> NegotiatedResume {
    let requested = outline_wire::resume::ResumeRequestHeaders {
        ack_prefix: resume.ack_prefix_requested,
        symmetric_replay: resume.symmetric_replay_requested,
        udp_datagram: resume.udp_datagram_requested,
        ..Default::default()
    };
    let echo = outline_wire::resume::ResumeResponseHeaders::parse_echo(headers, &requested);
    NegotiatedResume {
        issued_session_id: echo.session_id,
        ack_prefix_advertised_by_server: echo.ack_prefix,
        symmetric_replay_advertised_by_server: echo.symmetric_replay,
        udp_datagram_accepted: echo.udp_datagram,
    }
}

/// Process-wide cache of the last server-issued [`SessionId`] for a
/// coarse-grained key. Callers read the cached ID before dialing and
/// write the new ID returned in the upgrade response.
///
/// The cache is last-write-wins per key, so it is only sound where one
/// key really does identify one resumable session at a time.
///
/// **TCP does not use this.** A `SessionId` identifies a *session*, and
/// keying it per uplink gave every concurrent TCP session one shared
/// slot: a fresh dial of session B could present the ID parked by
/// session A, and since the server treats the parked target as
/// authoritative on a resume hit (ignoring the target in the new
/// handshake), B would be spliced onto A's destination. The TCP client
/// now carries the ID on the session itself — a fresh dial presents
/// nothing and reads the minted ID off the `TransportStream`
/// (`issued_session_id()`), and only a redial of that same session
/// presents it back.
///
/// The live users are the SS-UDP path — [`global_resume_cache`] keyed
/// `<resume-scope>#udp`, where the key genuinely names a single
/// long-lived datagram session per uplink — and VLESS-UDP via
/// [`global_vless_udp_resume_cache`], keyed per `<resume-scope>#<target>`.
#[derive(Default)]
pub struct ResumeCache {
    inner: Mutex<ResumeCacheInner>,
}

/// Hard cap on cached resume entries. Keys are `<scope>#udp` in the
/// SS-UDP cache — one entry per configured uplink — and
/// `<scope>#<target>` in the VLESS-UDP cache, which is the dynamic one
/// this cap actually bounds. On overflow the oldest-inserted entry is
/// evicted (resume is best-effort, so an evicted entry only costs a
/// missed resume).
const RESUME_CACHE_CAPACITY: usize = 1_024;

/// Cached OWF multi-target UDP resume state: the server-issued `SessionId`
/// together with the session's `default_target` (so subsequent packets with
/// `addr_omitted = true` decode/encode against the right destination after
/// resuming).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwfUdpResumeEntry {
    pub session_id: SessionId,
    pub default_target: socks5_proto::TargetAddr,
}

/// Live entries plus their first-insertion order. The two collections
/// always hold the same key set (`forget` removes from both), so
/// eviction can pop the queue front without staleness checks.
#[derive(Default)]
struct ResumeCacheInner {
    entries: HashMap<String, SessionId>,
    insertion_order: VecDeque<String>,
    owf_entries: HashMap<String, OwfUdpResumeEntry>,
    owf_insertion_order: VecDeque<String>,
}

fn insert_bounded<V>(
    entries: &mut HashMap<String, V>,
    order: &mut VecDeque<String>,
    key: String,
    value: V,
) {
    if !entries.contains_key(&key) {
        while entries.len() >= RESUME_CACHE_CAPACITY {
            let Some(oldest) = order.pop_front() else {
                break;
            };
            entries.remove(&oldest);
        }
        order.push_back(key.clone());
    }
    entries.insert(key, value);
}

impl ResumeCache {
    pub fn new_uninit() -> Self {
        Self {
            inner: Mutex::new(ResumeCacheInner::default()),
        }
    }

    /// Returns the last cached Session ID for `key`, if any.
    pub fn get(&self, key: &str) -> Option<SessionId> {
        self.inner.lock().entries.get(key).copied()
    }

    /// Stores `id` under `key`. Overwrites any previous value. At
    /// capacity, the oldest-inserted key is evicted to make room.
    pub fn store(&self, key: impl Into<String>, id: SessionId) {
        let key = key.into();
        let inner = &mut *self.inner.lock();
        insert_bounded(&mut inner.entries, &mut inner.insertion_order, key, id);
    }

    /// Convenience: stores the issued ID when present, no-op otherwise.
    /// Returned by the WebSocket transports as `Option<SessionId>`.
    pub fn store_if_issued(&self, key: impl Into<String>, issued: Option<SessionId>) {
        if let Some(id) = issued {
            self.store(key, id);
        }
    }

    /// Removes the cached ID for `key`. Useful when the caller learns
    /// the parked session is gone (e.g. server returned a fresh ID
    /// after we presented a now-expired one).
    pub fn forget(&self, key: &str) {
        let inner = &mut *self.inner.lock();
        if inner.entries.remove(key).is_some() {
            inner.insertion_order.retain(|k| k != key);
        }
    }

    /// Returns the last cached OWF UDP resume entry for `key`, if any.
    pub fn load_owf_udp(&self, key: &str) -> Option<OwfUdpResumeEntry> {
        self.inner.lock().owf_entries.get(key).cloned()
    }

    /// Atomically removes and returns the cached OWF UDP resume entry for `key`.
    pub fn take_owf_udp(&self, key: &str) -> Option<OwfUdpResumeEntry> {
        let inner = &mut *self.inner.lock();
        let entry = inner.owf_entries.remove(key)?;
        inner.owf_insertion_order.retain(|k| k != key);
        Some(entry)
    }

    /// Stores an OWF UDP resume entry under `key`, evicting the oldest entry at capacity.
    pub fn store_owf_udp(&self, key: impl Into<String>, entry: OwfUdpResumeEntry) {
        let key = key.into();
        let inner = &mut *self.inner.lock();
        insert_bounded(&mut inner.owf_entries, &mut inner.owf_insertion_order, key, entry);
    }

    /// Restores an OWF UDP resume entry if no newer entry was stored under `key` in the meantime.
    pub fn restore_owf_udp_if_absent(&self, key: impl Into<String>, entry: OwfUdpResumeEntry) {
        let key = key.into();
        let inner = &mut *self.inner.lock();
        if !inner.owf_entries.contains_key(&key) {
            insert_bounded(&mut inner.owf_entries, &mut inner.owf_insertion_order, key, entry);
        }
    }

    /// Removes the cached OWF UDP resume entry for `key`.
    pub fn forget_owf_udp(&self, key: &str) {
        let inner = &mut *self.inner.lock();
        if inner.owf_entries.remove(key).is_some() {
            inner.owf_insertion_order.retain(|k| k != key);
        }
    }

    /// Removes the cached OWF UDP resume entry for `key` only if its stored
    /// `session_id` matches `expected_session_id`.
    pub fn forget_owf_udp_if_id(&self, key: &str, expected_session_id: SessionId) {
        let inner = &mut *self.inner.lock();
        if inner
            .owf_entries
            .get(key)
            .is_some_and(|entry| entry.session_id == expected_session_id)
        {
            inner.owf_entries.remove(key);
            inner.owf_insertion_order.retain(|k| k != key);
        }
    }

    /// Clear every cached resume entry.
    pub fn clear(&self) {
        let mut inner = self.inner.lock();
        inner.entries.clear();
        inner.insertion_order.clear();
        inner.owf_entries.clear();
        inner.owf_insertion_order.clear();
    }

    /// Whether the cache holds no entries. Read in production by
    /// [`UdpResumeStore::holds_any_id`].
    pub fn is_empty(&self) -> bool {
        let inner = self.inner.lock();
        inner.entries.is_empty() && inner.owf_entries.is_empty()
    }

    /// Test/diagnostic accessor. Returns the number of cached entries.
    #[cfg(test)]
    pub fn len(&self) -> usize {
        let inner = self.inner.lock();
        inner.entries.len() + inner.owf_entries.len()
    }
}

/// Returns the process-wide [`ResumeCache`] used by the **SS-UDP** path
/// (key `<resume-scope>#udp`). Initialised on first access; all callers
/// sharing the same `outline-transport` crate instance see the same
/// cache.
///
/// The TCP path deliberately does not read or write this cache — see
/// [`ResumeCache`] for why one slot per uplink is unsound for TCP
/// sessions.
pub fn global_resume_cache() -> &'static ResumeCache {
    static CACHE: OnceLock<ResumeCache> = OnceLock::new();
    CACHE.get_or_init(ResumeCache::default)
}

/// Process-wide cache of the last server-issued [`SessionId`] for each
/// VLESS-UDP `<resume-scope>#<target>` pair.
///
/// Kept separate from [`global_resume_cache`] on purpose: VLESS-UDP fans one
/// uplink out to many per-target sessions, each with its own Session ID, so
/// this key space is far more dynamic than the one-slot-per-uplink SS-UDP
/// cache. Sharing one bounded cache would let a burst of UDP targets evict the
/// long-lived SS-UDP resume ids (and vice versa). Isolating them keeps each
/// transport's `RESUME_CACHE_CAPACITY` budget to itself.
///
/// Durability across mux re-creation is what enables cross-node VLESS-UDP
/// migration: when the active UDP wire moves to another edge, a fresh mux is
/// built for the new edge but this cache still holds each target's parked id.
/// That id carries the session's home shard, so the new edge decodes the shard
/// and relays the datagram carrier to the home, which re-attaches the parked
/// per-target `Arc<UdpSocket>` instead of binding a fresh source port.
pub fn global_vless_udp_resume_cache() -> &'static ResumeCache {
    static CACHE: OnceLock<ResumeCache> = OnceLock::new();
    CACHE.get_or_init(ResumeCache::default)
}

/// Process-wide cache of the last [`OwfUdpResumeEntry`] (`SessionId` +
/// `default_target`) for each OWF UDP `<scope>#owf-udp` key.
pub fn global_owf_udp_resume_cache() -> &'static ResumeCache {
    static CACHE: OnceLock<ResumeCache> = OnceLock::new();
    CACHE.get_or_init(ResumeCache::default)
}

/// Where one datagram carrier keeps the Session IDs the server issues it.
///
/// The process-wide caches above are last-write-wins per key, which is only
/// sound where the key names a single carrier — the condition
/// [`global_resume_cache`] documents. The **TUN** data plane breaks it: it dials
/// one carrier *per flow*, so under [`Self::ProcessWide`] a fresh flow presents
/// the id the previously-closed flow parked. That is not a missed resume, it is
/// a **hit on someone else's session**: for SS-UDP the server re-points the
/// parked flow's NAT entries at the new carrier, and the TUN reader sources the
/// reply from its *own* remote — so one flow's peer traffic reaches the client
/// wearing another flow's address.
///
/// [`Self::Private`] gives one carrier's owner its own slot under the same key
/// strings. A fresh dial then presents nothing (there is nothing of its own to
/// present yet) and a redial of that same carrier presents exactly its own id —
/// the discipline the TCP path already adopted when it moved the Session ID onto
/// the session itself.
#[derive(Clone, Default)]
pub enum UdpResumeStore {
    /// The process-wide caches. Sound only where one carrier really does exist
    /// per scope; kept as the default so a caller that has not been audited
    /// behaves exactly as it did before this type existed.
    #[default]
    ProcessWide,
    /// A slot private to one carrier's owner — one TUN UDP flow, one SOCKS5 UDP
    /// association. Cheap to clone; the clones share the slot, which is what
    /// lets a re-dialled carrier find the id its predecessor was issued.
    Private(std::sync::Arc<ResumeCache>),
}

impl UdpResumeStore {
    /// A fresh private slot. Hold it for as long as the thing that owns the
    /// carrier lives — the id is only useful to a redial of *that* carrier.
    pub fn private() -> Self {
        Self::Private(std::sync::Arc::new(ResumeCache::default()))
    }

    /// Slot for SS-UDP ids (key `<resume-scope>#udp`).
    pub fn ss(&self) -> &ResumeCache {
        match self {
            Self::ProcessWide => global_resume_cache(),
            Self::Private(cache) => cache,
        }
    }

    /// Whether this store holds any Session ID at all.
    ///
    /// `None` for [`Self::ProcessWide`], where the question has no answer worth
    /// acting on: the caches are shared, so "an id is present" says nothing
    /// about whether it belongs to the carrier asking. A [`Self::Private`] slot
    /// holds one carrier's ids and nobody else's, so `Some(true)` there really
    /// does mean "this carrier was issued an id and can present it".
    pub fn holds_any_id(&self) -> Option<bool> {
        match self {
            Self::ProcessWide => None,
            Self::Private(cache) => Some(!cache.is_empty()),
        }
    }

    /// Slot for VLESS-UDP per-target ids (key `<resume-scope>#<target>`).
    ///
    /// Distinct from [`Self::ss`] only under [`Self::ProcessWide`], where the
    /// two key spaces have separate capacity budgets so a burst of UDP targets
    /// cannot evict the long-lived SS-UDP ids. A private store holds one
    /// carrier's ids and the key strings already distinguish them.
    pub fn vless(&self) -> &ResumeCache {
        match self {
            Self::ProcessWide => global_vless_udp_resume_cache(),
            Self::Private(cache) => cache,
        }
    }

    /// Slot for OWF multi-target UDP resume entries (key `cluster:<group>#owf-udp`
    /// or `uplink:<name>#owf-udp`).
    pub fn owf(&self) -> &ResumeCache {
        match self {
            Self::ProcessWide => global_owf_udp_resume_cache(),
            Self::Private(cache) => cache,
        }
    }
}

#[cfg(test)]
#[path = "tests/resumption.rs"]
mod tests;
