//! Axum HTTP/1.1 `packet-up` endpoint (`GET <base>/{stream_id}` + `POST <base>/{stream_id}/{seq}`)
//! for `[[endpoint]] kind = "owf"`.
//!
//! Unlike legacy XHTTP (which accepts `POST /0` before `GET`, tracks `X-Xhttp-Seq` /
//! `X-Outline-*`, and answers 409/410/503), OWF H1 enforces strict `GET`-first session creation
//! bound to `owner_user_id` and routes every unauthenticated, mismatched, duplicate, or
//! capacity-rejected request through [`unmatched_route_response`] without leaking proxy status
//! codes or `x-padding`.

use std::{
    collections::{BTreeMap, VecDeque},
    convert::Infallible,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicI64, Ordering},
    },
    time::{Duration, Instant},
};

use axum::{
    body::Body,
    extract::{ConnectInfo, OriginalUri, Path, Request, State, rejection::PathRejection},
    http::{HeaderValue, Method, StatusCode, Version, header},
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use dashmap::{DashMap, mapref::entry::Entry};
use futures_util::StreamExt;
use http_body_util::StreamBody;
use hyper::body::Frame;
use outline_wire::xhttp::is_valid_session_id;
use parking_lot::Mutex;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc};
use tracing::debug;

use super::super::unmatched_route_response;
use super::super::xhttp::{XhttpRegistryLimits, session_idle_eviction};
use super::OWF_DOWNLINK_CHANNEL_CAPACITY;
use super::auth::{
    apply_owf_response_headers, build_random_accept_marker, extract_authority,
    verify_request_cookie,
};
use super::relay_tcp::{OwfDownlinkSink, OwfUplinkSource, run_owf_session};
use crate::metrics::Protocol;
use crate::server::state::AppState;

const UPLINK_READY_BYTES_CAP: usize = 256 * 1024;
const UPLINK_REORDER_BUFFER_BYTES_CAP: usize = 256 * 1024;
const UPLINK_REORDER_MAX_GAP: u64 = 16;
const UPLINK_WAITING_BYTES_CAP: usize = 4 * 1024 * 1024;
const UPLINK_ROOM_PATIENCE: Duration = Duration::from_secs(10);
const MAX_POST_BYTES: usize = 256 * 1024;
const POST_BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);

type PerIpCounts = DashMap<IpAddr, usize>;

struct PerIpGuard {
    counts: Arc<PerIpCounts>,
    ip: IpAddr,
}

impl Drop for PerIpGuard {
    fn drop(&mut self) {
        let now_zero = match self.counts.get_mut(&self.ip) {
            Some(mut slot) => {
                *slot = slot.saturating_sub(1);
                *slot == 0
            },
            None => false,
        };
        if now_zero {
            self.counts.remove_if(&self.ip, |_, count| *count == 0);
        }
    }
}

pub(in crate::server) enum OwfH1RelayPermit {
    Acquired(Option<OwnedSemaphorePermit>),
    AtCapacity,
}

pub(in crate::server) enum OwfH1CreateOutcome {
    Created(Arc<OwfH1Session>),
    Rejected(&'static str),
}

trait SessionKeyPair {
    fn key_pair(&self) -> (&str, &str);
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct OwfH1SessionKey(Arc<str>, Arc<str>);

impl SessionKeyPair for OwfH1SessionKey {
    fn key_pair(&self) -> (&str, &str) {
        (&self.0, &self.1)
    }
}

struct BorrowedSessionKey<'a>(&'a str, &'a str);

impl SessionKeyPair for BorrowedSessionKey<'_> {
    fn key_pair(&self) -> (&str, &str) {
        (self.0, self.1)
    }
}

impl PartialEq for dyn SessionKeyPair + '_ {
    fn eq(&self, other: &Self) -> bool {
        self.key_pair() == other.key_pair()
    }
}

impl Eq for dyn SessionKeyPair + '_ {}

impl std::hash::Hash for dyn SessionKeyPair + '_ {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.key_pair().hash(state);
    }
}

impl<'a> std::borrow::Borrow<dyn SessionKeyPair + 'a> for OwfH1SessionKey {
    fn borrow(&self) -> &(dyn SessionKeyPair + 'a) {
        self
    }
}

pub(in crate::server) struct OwfH1Registry {
    sessions: DashMap<OwfH1SessionKey, Arc<OwfH1Session>>,
    max_sessions: usize,
    max_sessions_per_ip: usize,
    per_ip: Arc<PerIpCounts>,
    relay_semaphore: Option<Arc<Semaphore>>,
}

impl OwfH1Registry {
    pub(in crate::server) fn with_limits(limits: XhttpRegistryLimits) -> Arc<Self> {
        let relay_semaphore =
            (limits.max_relay_tasks > 0).then(|| Arc::new(Semaphore::new(limits.max_relay_tasks)));
        Arc::new(Self {
            sessions: DashMap::new(),
            max_sessions: limits.max_sessions,
            max_sessions_per_ip: limits.max_sessions_per_ip,
            per_ip: Arc::new(DashMap::new()),
            relay_semaphore,
        })
    }

    pub(in crate::server) fn try_acquire_relay_permit(&self) -> OwfH1RelayPermit {
        match &self.relay_semaphore {
            Some(sem) => match Arc::clone(sem).try_acquire_owned() {
                Ok(permit) => OwfH1RelayPermit::Acquired(Some(permit)),
                Err(_) => OwfH1RelayPermit::AtCapacity,
            },
            None => OwfH1RelayPermit::Acquired(None),
        }
    }

    fn reserve_source_slot(&self, ip: IpAddr) -> Option<Option<PerIpGuard>> {
        if self.max_sessions_per_ip == 0 {
            return Some(None);
        }
        let mut slot = self.per_ip.entry(ip).or_insert(0);
        if *slot >= self.max_sessions_per_ip {
            return None;
        }
        *slot += 1;
        drop(slot);
        Some(Some(PerIpGuard { counts: Arc::clone(&self.per_ip), ip }))
    }

    pub(in crate::server) fn create_session(
        &self,
        base_path: &str,
        stream_id: &str,
        source_ip: IpAddr,
        owner_user_id: Arc<str>,
    ) -> OwfH1CreateOutcome {
        let query: &dyn SessionKeyPair = &BorrowedSessionKey(base_path, stream_id);
        if self.sessions.contains_key(query) {
            return OwfH1CreateOutcome::Rejected("duplicate_session");
        }
        if self.max_sessions > 0 && self.sessions.len() >= self.max_sessions {
            return OwfH1CreateOutcome::Rejected("max_sessions");
        }
        let Some(mut ip_guard) = self.reserve_source_slot(source_ip) else {
            return OwfH1CreateOutcome::Rejected("max_sessions_per_ip");
        };
        let key = OwfH1SessionKey(Arc::from(base_path), Arc::from(stream_id));
        match self.sessions.entry(key) {
            Entry::Occupied(_) => OwfH1CreateOutcome::Rejected("duplicate_session"),
            Entry::Vacant(entry) => {
                let OwfH1SessionKey(bp, sid) = entry.key();
                let session = Arc::new(OwfH1Session::new(
                    Arc::clone(bp),
                    Arc::clone(sid),
                    owner_user_id,
                    ip_guard.take(),
                ));
                entry.insert(Arc::clone(&session));
                OwfH1CreateOutcome::Created(session)
            },
        }
    }

    pub(in crate::server) fn get(
        &self,
        base_path: &str,
        stream_id: &str,
    ) -> Option<Arc<OwfH1Session>> {
        let query: &dyn SessionKeyPair = &BorrowedSessionKey(base_path, stream_id);
        self.sessions.get(query).map(|entry| Arc::clone(entry.value()))
    }

    pub(in crate::server) fn remove_session_if_same(&self, expected: &Arc<OwfH1Session>) -> bool {
        let query: &dyn SessionKeyPair =
            &BorrowedSessionKey(&expected.base_path, &expected.stream_id);
        self.sessions
            .remove_if(query, |_, current| Arc::ptr_eq(current, expected))
            .is_some()
    }

    pub(in crate::server) fn evict_idle(&self) {
        let cutoff = Instant::now() - session_idle_eviction();
        self.sessions.retain(|_, session| {
            if session.is_closed() {
                return false;
            }
            if session.is_evictable(cutoff) {
                session.close();
                return false;
            }
            true
        });
    }
}

struct OwfH1UplinkState {
    expected_seq: u64,
    ready: VecDeque<Bytes>,
    ready_bytes: usize,
    reorder: BTreeMap<u64, Bytes>,
    reorder_bytes: usize,
    waiting_bytes: usize,
    closed: bool,
}

impl OwfH1UplinkState {
    fn promote_parked(&mut self) {
        while let Some(next_len) = self.reorder.get(&self.expected_seq).map(Bytes::len) {
            if !self.ready.is_empty()
                && self.ready_bytes.saturating_add(next_len) > UPLINK_READY_BYTES_CAP
            {
                break;
            }
            let next = self
                .reorder
                .remove(&self.expected_seq)
                .expect("checked present above");
            self.reorder_bytes = self.reorder_bytes.saturating_sub(next_len);
            if !next.is_empty() {
                self.ready_bytes = self.ready_bytes.saturating_add(next_len);
                self.ready.push_back(next);
            }
            self.expected_seq = self.expected_seq.saturating_add(1);
        }
    }
}

#[derive(Debug)]
pub(in crate::server) enum OwfH1IngestError {
    Closed,
    GapTooLarge,
    BufferFull,
    ReadyFull,
}

struct WaitingBytes<'a> {
    session: &'a OwfH1Session,
    len: usize,
}

impl<'a> WaitingBytes<'a> {
    fn hold(session: &'a OwfH1Session, len: usize) -> Option<Self> {
        let mut state = session.uplink.lock();
        if state.waiting_bytes.saturating_add(len) > UPLINK_WAITING_BYTES_CAP {
            return None;
        }
        state.waiting_bytes += len;
        Some(Self { session, len })
    }
}

impl Drop for WaitingBytes<'_> {
    fn drop(&mut self) {
        let mut state = self.session.uplink.lock();
        state.waiting_bytes = state.waiting_bytes.saturating_sub(self.len);
    }
}

pub(in crate::server) struct OwfH1Session {
    base_path: Arc<str>,
    stream_id: Arc<str>,
    owner_user_id: Arc<str>,
    uplink: Mutex<OwfH1UplinkState>,
    uplink_notify: Notify,
    uplink_room_notify: Notify,
    downlink_close_tx: tokio::sync::watch::Sender<bool>,
    closed: AtomicBool,
    last_progress_nanos: AtomicI64,
    created_at: Instant,
    _source_ip_guard: Option<PerIpGuard>,
}

impl OwfH1Session {
    fn new(
        base_path: Arc<str>,
        stream_id: Arc<str>,
        owner_user_id: Arc<str>,
        source_ip_guard: Option<PerIpGuard>,
    ) -> Self {
        Self {
            base_path,
            stream_id,
            owner_user_id,
            uplink: Mutex::new(OwfH1UplinkState {
                expected_seq: 0,
                ready: VecDeque::new(),
                ready_bytes: 0,
                reorder: BTreeMap::new(),
                reorder_bytes: 0,
                waiting_bytes: 0,
                closed: false,
            }),
            uplink_notify: Notify::new(),
            uplink_room_notify: Notify::new(),
            downlink_close_tx: tokio::sync::watch::channel(false).0,
            closed: AtomicBool::new(false),
            last_progress_nanos: AtomicI64::new(0),
            created_at: Instant::now(),
            _source_ip_guard: source_ip_guard,
        }
    }

    pub(in crate::server) fn touch_progress(&self) {
        let elapsed = self.created_at.elapsed().as_nanos();
        let stamp = i64::try_from(elapsed).unwrap_or(i64::MAX);
        self.last_progress_nanos.store(stamp, Ordering::Relaxed);
    }

    pub(in crate::server) fn is_evictable(&self, cutoff: Instant) -> bool {
        let elapsed = self.last_progress_nanos.load(Ordering::Relaxed).max(0) as u64;
        let progress = self.created_at + Duration::from_nanos(elapsed);
        progress < cutoff
    }

    pub(in crate::server) fn subscribe_close(&self) -> tokio::sync::watch::Receiver<bool> {
        self.downlink_close_tx.subscribe()
    }

    pub(in crate::server) fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.uplink.lock().closed = true;
            let _ = self.downlink_close_tx.send(true);
            self.uplink_notify.notify_waiters();
            self.uplink_room_notify.notify_waiters();
        }
    }

    pub(in crate::server) fn close_uplink(&self) {
        let mut state = self.uplink.lock();
        state.closed = true;
        state.ready.clear();
        state.ready_bytes = 0;
        state.reorder.clear();
        state.reorder_bytes = 0;
        drop(state);
        self.uplink_notify.notify_waiters();
        self.uplink_room_notify.notify_waiters();
    }

    pub(in crate::server) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn ingest_uplink(&self, seq: u64, data: Bytes) -> Result<(), OwfH1IngestError> {
        let mut state = self.uplink.lock();
        if state.closed {
            return Err(OwfH1IngestError::Closed);
        }
        if seq < state.expected_seq {
            return Ok(());
        }
        if seq == state.expected_seq {
            let was_empty = state.ready.is_empty();
            if !data.is_empty()
                && !was_empty
                && state.ready_bytes.saturating_add(data.len()) > UPLINK_READY_BYTES_CAP
            {
                return Err(OwfH1IngestError::ReadyFull);
            }
            if !data.is_empty() {
                state.ready_bytes = state.ready_bytes.saturating_add(data.len());
                state.ready.push_back(data);
            }
            state.expected_seq = state.expected_seq.saturating_add(1);
            state.promote_parked();
            let has_ready = !state.ready.is_empty();
            drop(state);
            self.uplink_notify.notify_waiters();
            self.uplink_room_notify.notify_waiters();
            if was_empty && has_ready {
                self.touch_progress();
            }
            return Ok(());
        }
        let gap = seq - state.expected_seq;
        if gap > UPLINK_REORDER_MAX_GAP {
            return Err(OwfH1IngestError::GapTooLarge);
        }
        let new_len = data.len();
        let old_len = state.reorder.get(&seq).map(Bytes::len).unwrap_or(0);
        let new_reorder_bytes = state.reorder_bytes.saturating_sub(old_len).saturating_add(new_len);
        if new_reorder_bytes > UPLINK_REORDER_BUFFER_BYTES_CAP {
            return Err(OwfH1IngestError::BufferFull);
        }
        state.reorder.insert(seq, data);
        state.reorder_bytes = new_reorder_bytes;
        Ok(())
    }

    pub(in crate::server) async fn ingest_uplink_waiting(
        &self,
        seq: u64,
        data: Bytes,
        patience: Duration,
    ) -> Result<(), OwfH1IngestError> {
        let deadline = tokio::time::Instant::now() + patience;
        let mut held = None;
        loop {
            let room = self.uplink_room_notify.notified();
            let err = match self.ingest_uplink(seq, data.clone()) {
                Err(e @ (OwfH1IngestError::BufferFull | OwfH1IngestError::ReadyFull)) => e,
                other => return other,
            };
            if held.is_none() {
                match WaitingBytes::hold(self, data.len()) {
                    Some(guard) => held = Some(guard),
                    None => return Err(err),
                }
            }
            if tokio::time::timeout_at(deadline, room).await.is_err() {
                return Err(err);
            }
        }
    }

    fn pop_uplink_ready(&self) -> Option<Bytes> {
        let mut state = self.uplink.lock();
        let chunk = state.ready.pop_front()?;
        state.ready_bytes = state.ready_bytes.saturating_sub(chunk.len());
        state.promote_parked();
        drop(state);
        self.uplink_room_notify.notify_waiters();
        self.touch_progress();
        Some(chunk)
    }

    fn is_uplink_closed(&self) -> bool {
        self.uplink.lock().closed
    }

    pub(super) async fn next_uplink_chunk(&self) -> Option<Result<Bytes, ()>> {
        loop {
            let notified = self.uplink_notify.notified();
            if self.is_closed() || self.is_uplink_closed() {
                return None;
            }
            if let Some(chunk) = self.pop_uplink_ready() {
                return Some(Ok(chunk));
            }
            if self.is_closed() || self.is_uplink_closed() {
                return None;
            }
            notified.await;
        }
    }
}

#[derive(Clone)]
pub(in crate::server) struct OwfAxumState {
    pub(in crate::server) base_path: Arc<str>,
    pub(in crate::server) registry: Arc<OwfH1Registry>,
    pub(in crate::server) parent: AppState,
}

struct OwfH1GetGuard {
    session: Arc<OwfH1Session>,
    registry: Arc<OwfH1Registry>,
}

impl Drop for OwfH1GetGuard {
    fn drop(&mut self) {
        self.session.close();
        self.registry.remove_session_if_same(&self.session);
    }
}

pub(in crate::server) async fn owf_h1_get_handler(
    State(state): State<OwfAxumState>,
    path_res: Result<Path<String>, PathRejection>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    OriginalUri(uri): OriginalUri,
    request: Request,
) -> Response {
    let Ok(Path(stream_id)) = path_res else {
        return unmatched_route_response(&state.parent, peer_addr, uri, request).await;
    };
    if request.method() != Method::GET {
        state
            .parent
            .services
            .tcp_server
            .metrics
            .record_owf_auth_reject("h1", "method");
        debug!(%peer_addr, carrier = "h1", reason = "method", "OWF H1 GET auth rejected");
        return unmatched_route_response(&state.parent, peer_addr, uri, request).await;
    }
    if request.version() != Version::HTTP_11 {
        state
            .parent
            .services
            .tcp_server
            .metrics
            .record_owf_auth_reject("h1", "version");
        debug!(%peer_addr, carrier = "h1", reason = "version", "OWF H1 GET auth rejected");
        return unmatched_route_response(&state.parent, peer_addr, uri, request).await;
    }
    if !is_valid_session_id(&stream_id) {
        state
            .parent
            .services
            .tcp_server
            .metrics
            .record_owf_auth_reject("h1", "stream_id");
        debug!(%peer_addr, carrier = "h1", reason = "stream_id", "OWF H1 GET auth rejected");
        return unmatched_route_response(&state.parent, peer_addr, uri, request).await;
    }

    let snap = state.parent.routes.load_full();
    let Some(route) = snap.owf.get(state.base_path.as_ref()).cloned() else {
        return unmatched_route_response(&state.parent, peer_addr, uri, request).await;
    };
    let Some(authority) = extract_authority(request.uri(), request.headers()) else {
        state
            .parent
            .services
            .tcp_server
            .metrics
            .record_owf_auth_reject("h1", "authority");
        debug!(%peer_addr, carrier = "h1", reason = "authority", "OWF H1 GET auth rejected");
        return unmatched_route_response(&state.parent, peer_addr, uri, request).await;
    };
    let Some((user, cookie_nonce)) =
        verify_request_cookie(request.headers(), &route, authority, &state.base_path)
    else {
        state
            .parent
            .services
            .tcp_server
            .metrics
            .record_owf_auth_reject("h1", "cookie");
        debug!(%peer_addr, carrier = "h1", reason = "cookie", "OWF H1 GET auth rejected");
        return unmatched_route_response(&state.parent, peer_addr, uri, request).await;
    };
    let user = user.clone();

    let relay_permit = match state.registry.try_acquire_relay_permit() {
        OwfH1RelayPermit::Acquired(permit) => permit,
        OwfH1RelayPermit::AtCapacity => {
            state
                .parent
                .services
                .tcp_server
                .metrics
                .record_xhttp_session_rejected(Protocol::XhttpH1, "max_relay_tasks");
            state
                .parent
                .services
                .tcp_server
                .metrics
                .record_owf_auth_reject("h1", "capacity");
            debug!(%peer_addr, carrier = "h1", reason = "capacity", "OWF H1 GET auth rejected");
            return unmatched_route_response(&state.parent, peer_addr, uri, request).await;
        },
    };

    let session = match state.registry.create_session(
        &state.base_path,
        &stream_id,
        peer_addr.ip(),
        Arc::clone(&user.id),
    ) {
        OwfH1CreateOutcome::Created(session) => session,
        OwfH1CreateOutcome::Rejected(reason) => {
            drop(relay_permit);
            state
                .parent
                .services
                .tcp_server
                .metrics
                .record_xhttp_session_rejected(Protocol::XhttpH1, reason);
            state
                .parent
                .services
                .tcp_server
                .metrics
                .record_owf_auth_reject("h1", "h1_session");
            debug!(
                %peer_addr,
                carrier = "h1",
                reason = "h1_session",
                detail = reason,
                "OWF H1 GET session creation rejected"
            );
            return unmatched_route_response(&state.parent, peer_addr, uri, request).await;
        },
    };

    let marker = build_random_accept_marker(&user.auth_key, &cookie_nonce);
    state.parent.services.tcp_server.metrics.add_owf_frame_bytes(
        "h1",
        "down",
        "pad",
        marker.len() as u64,
    );
    let (tx, rx) = mpsc::channel::<Bytes>(OWF_DOWNLINK_CHANNEL_CAPACITY);
    let get_guard = OwfH1GetGuard {
        session: Arc::clone(&session),
        registry: Arc::clone(&state.registry),
    };
    let close_rx = session.subscribe_close();
    let rx_stream = futures_util::stream::unfold(
        (rx, close_rx, get_guard),
        |(mut rx, mut close_rx, guard)| async move {
            if *close_rx.borrow() {
                return None;
            }
            let chunk = tokio::select! {
                biased;
                _ = close_rx.wait_for(|&closed| closed) => None,
                chunk = rx.recv() => chunk,
            };
            chunk.map(|chunk| (Ok::<_, Infallible>(Frame::data(chunk)), (rx, close_rx, guard)))
        },
    );
    let body_stream =
        futures_util::stream::once(std::future::ready(Ok::<_, Infallible>(Frame::data(marker))))
            .chain(rx_stream);
    let body = Body::new(StreamBody::new(Box::pin(body_stream)));

    let mut response = (StatusCode::OK, body).into_response();
    apply_owf_response_headers(response.headers_mut());

    let uplink = OwfUplinkSource::H1(Arc::clone(&session));
    let session_uplink = Arc::clone(&session);
    let sink = OwfDownlinkSink::H1 { tx, session };
    let services = Arc::clone(&state.parent.services);
    crate::server::topology::spawn_with_carrier(async move {
        let _permit = relay_permit;
        run_owf_session(uplink, sink, services, user, peer_addr, Protocol::XhttpH1, None).await;
        session_uplink.close_uplink();
    });

    response
}

pub(in crate::server) async fn owf_h1_post_handler(
    State(state): State<OwfAxumState>,
    path_res: Result<Path<(String, String)>, PathRejection>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    OriginalUri(uri): OriginalUri,
    request: Request,
) -> Response {
    let Ok(Path((stream_id, seq_str))) = path_res else {
        return unmatched_route_response(&state.parent, peer_addr, uri, request).await;
    };
    if request.method() != Method::POST {
        state
            .parent
            .services
            .tcp_server
            .metrics
            .record_owf_auth_reject("h1", "method");
        debug!(%peer_addr, carrier = "h1", reason = "method", "OWF H1 POST auth rejected");
        return unmatched_route_response(&state.parent, peer_addr, uri, request).await;
    }
    if request.version() != Version::HTTP_11 {
        state
            .parent
            .services
            .tcp_server
            .metrics
            .record_owf_auth_reject("h1", "version");
        debug!(%peer_addr, carrier = "h1", reason = "version", "OWF H1 POST auth rejected");
        return unmatched_route_response(&state.parent, peer_addr, uri, request).await;
    }
    if !is_valid_session_id(&stream_id) {
        state
            .parent
            .services
            .tcp_server
            .metrics
            .record_owf_auth_reject("h1", "stream_id");
        debug!(%peer_addr, carrier = "h1", reason = "stream_id", "OWF H1 POST auth rejected");
        return unmatched_route_response(&state.parent, peer_addr, uri, request).await;
    }
    let Some(seq) = seq_str.parse::<u64>().ok() else {
        state
            .parent
            .services
            .tcp_server
            .metrics
            .record_owf_auth_reject("h1", "stream_id");
        return unmatched_route_response(&state.parent, peer_addr, uri, request).await;
    };

    let snap = state.parent.routes.load_full();
    let Some(route) = snap.owf.get(state.base_path.as_ref()).cloned() else {
        return unmatched_route_response(&state.parent, peer_addr, uri, request).await;
    };
    let Some(authority) = extract_authority(request.uri(), request.headers()) else {
        state
            .parent
            .services
            .tcp_server
            .metrics
            .record_owf_auth_reject("h1", "authority");
        debug!(%peer_addr, carrier = "h1", reason = "authority", "OWF H1 POST auth rejected");
        return unmatched_route_response(&state.parent, peer_addr, uri, request).await;
    };
    let Some((user, _)) =
        verify_request_cookie(request.headers(), &route, authority, &state.base_path)
    else {
        state
            .parent
            .services
            .tcp_server
            .metrics
            .record_owf_auth_reject("h1", "cookie");
        debug!(%peer_addr, carrier = "h1", reason = "cookie", "OWF H1 POST auth rejected");
        return unmatched_route_response(&state.parent, peer_addr, uri, request).await;
    };

    let Some(session) = state.registry.get(&state.base_path, &stream_id) else {
        state
            .parent
            .services
            .tcp_server
            .metrics
            .record_owf_auth_reject("h1", "h1_session");
        debug!(%peer_addr, carrier = "h1", reason = "h1_session", "OWF H1 POST unknown session");
        return unmatched_route_response(&state.parent, peer_addr, uri, request).await;
    };
    if session.is_closed() || session.owner_user_id != user.id {
        state
            .parent
            .services
            .tcp_server
            .metrics
            .record_owf_auth_reject("h1", "h1_session");
        return unmatched_route_response(&state.parent, peer_addr, uri, request).await;
    }

    let (mut parts, body) = request.into_parts();
    let bytes = match tokio::time::timeout(
        POST_BODY_READ_TIMEOUT,
        axum::body::to_bytes(body, MAX_POST_BYTES),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(_)) | Err(_) => {
            session.close();
            state.registry.remove_session_if_same(&session);
            parts.headers.remove(header::CONTENT_LENGTH);
            parts.headers.remove(header::TRANSFER_ENCODING);
            let rebuilt = Request::from_parts(parts, Body::empty());
            return unmatched_route_response(&state.parent, peer_addr, uri, rebuilt).await;
        },
    };

    if let Err(err) = session.ingest_uplink_waiting(seq, bytes, UPLINK_ROOM_PATIENCE).await {
        if !matches!(err, OwfH1IngestError::Closed) {
            session.close();
            state.registry.remove_session_if_same(&session);
        }
        parts.headers.remove(header::CONTENT_LENGTH);
        parts.headers.remove(header::TRANSFER_ENCODING);
        let rebuilt = Request::from_parts(parts, Body::empty());
        return unmatched_route_response(&state.parent, peer_addr, uri, rebuilt).await;
    }

    let mut response = (StatusCode::OK, Body::empty()).into_response();
    response
        .headers_mut()
        .insert(header::SERVER, HeaderValue::from_static("Caddy"));
    response
        .headers_mut()
        .insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    response
}
