//! Unit tests for the bounded [`XhttpRegistry`]: the global `max_sessions` and
//! per-source-IP caps gate creation only (never an existing id), and the
//! relay-task semaphore bounds concurrent `spawn_relay` reservations. Plus the
//! uplink `ready` byte cap and the idle-eviction predicate that reaps a
//! downlink-stalled session even while keepalives keep ticking.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;

use super::{
    RelayPermit, SessionSlot, UPLINK_READY_BYTES_CAP, UPLINK_ROOM_PATIENCE,
    UPLINK_WAITING_BYTES_CAP, UplinkIngestError, XhttpRegistry, XhttpRegistryLimits, XhttpSession,
};

const IP_A: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
const IP_B: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

fn limits(max_sessions: usize, max_relay_tasks: usize) -> XhttpRegistryLimits {
    XhttpRegistryLimits {
        max_sessions,
        max_sessions_per_ip: 0,
        max_relay_tasks,
    }
}

fn limits_per_ip(max_sessions: usize, max_sessions_per_ip: usize) -> XhttpRegistryLimits {
    XhttpRegistryLimits {
        max_sessions,
        max_sessions_per_ip,
        max_relay_tasks: 0,
    }
}

/// Adapts the [`SessionSlot`] result to the `Option<(session, created)>` shape
/// the cap tests want; `None` on any rejection.
fn create(registry: &XhttpRegistry, id: &str, ip: IpAddr) -> Option<(Arc<XhttpSession>, bool)> {
    match registry.get_or_create(id, ip, None, None) {
        SessionSlot::Ready { session, created } => Some((session, created)),
        SessionSlot::Rejected(_) => None,
    }
}

#[test]
fn session_cap_rejects_new_but_serves_existing() {
    let registry = XhttpRegistry::with_limits(limits(2, 0));

    // Two fresh ids fill the registry to the cap.
    let (_a, created_a) = create(&registry, "id-aaaa", IP_A).expect("first fits");
    assert!(created_a, "first id is newly created");
    let (_b, created_b) = create(&registry, "id-bbbb", IP_A).expect("second fits");
    assert!(created_b, "second id is newly created");

    // A third *new* id is rejected — and left uninserted — with the global reason.
    match registry.get_or_create("id-cccc", IP_A, None, None) {
        SessionSlot::Rejected(reason) => assert_eq!(reason, "max_sessions"),
        SessionSlot::Ready { .. } => panic!("new id past the cap must be rejected"),
    }
    assert!(
        registry.get("id-cccc").is_none(),
        "rejected id must not be inserted into the registry"
    );

    // An already-live id is still served while the registry is full: the cap
    // gates creation only, so a resume / repeat request never 503s.
    let (_a_again, created_again) =
        create(&registry, "id-aaaa", IP_A).expect("existing id is served when full");
    assert!(!created_again, "existing id reports created = false");

    // Freeing a slot lets a new id in again.
    registry.remove("id-aaaa");
    let (_c, created_c) = create(&registry, "id-cccc", IP_A).expect("slot freed, new id fits");
    assert!(created_c, "new id created after a slot was freed");
}

#[test]
fn zero_session_cap_is_unbounded() {
    let registry = XhttpRegistry::with_limits(limits(0, 0));
    for i in 0..1_000 {
        let id = format!("id-{i:04}");
        assert!(
            create(&registry, &id, IP_A).is_some(),
            "unbounded registry admits every fresh id"
        );
    }
}

#[test]
fn per_source_ip_cap_rejects_new_but_serves_existing() {
    // Global unbounded, per-source-IP share of 2.
    let registry = XhttpRegistry::with_limits(limits_per_ip(0, 2));

    // Two sessions from IP_A fill its share.
    assert!(create(&registry, "a1", IP_A).expect("first fits").1, "a1 created");
    assert!(create(&registry, "a2", IP_A).expect("second fits").1, "a2 created");

    // A third fresh id from IP_A is rejected with the per-source reason and left
    // uninserted.
    match registry.get_or_create("a3", IP_A, None, None) {
        SessionSlot::Rejected(reason) => assert_eq!(reason, "max_sessions_per_ip"),
        SessionSlot::Ready { .. } => panic!("IP_A past its per-source share must be rejected"),
    }
    assert!(registry.get("a3").is_none(), "rejected id must not be inserted");

    // A different source IP has its own share, unaffected by IP_A.
    assert!(create(&registry, "b1", IP_B).expect("other IP fits").1, "b1 created");

    // An already-live id from IP_A is still served while it is at its share —
    // the per-source cap gates creation only.
    let (_a1, created_again) = create(&registry, "a1", IP_A).expect("existing id served when full");
    assert!(!created_again, "existing id served regardless of the per-source cap");
}

#[test]
fn per_source_ip_slot_released_on_session_drop() {
    // Per-source share of 1.
    let registry = XhttpRegistry::with_limits(limits_per_ip(0, 1));
    let (session, _) = create(&registry, "a1", IP_A).expect("first fits");

    // At the share: a second fresh id from IP_A is refused.
    assert!(create(&registry, "a2", IP_A).is_none(), "IP_A is at its share of 1");

    // Dropping the last `Arc<XhttpSession>` (after the registry lets go)
    // releases the per-source slot — no manual decrement on the teardown path.
    registry.remove("a1");
    drop(session);
    assert!(
        create(&registry, "a2", IP_A).expect("slot freed").1,
        "the per-source slot frees once the session drops"
    );
}

#[test]
fn zero_per_source_ip_cap_is_unbounded() {
    // Both caps disabled: one IP can hold arbitrarily many sessions.
    let registry = XhttpRegistry::with_limits(limits_per_ip(0, 0));
    for i in 0..1_000 {
        let id = format!("id-{i:04}");
        assert!(
            create(&registry, &id, IP_A).is_some(),
            "disabled per-source cap admits every id from one IP"
        );
    }
}

#[test]
fn relay_semaphore_bounds_concurrent_permits() {
    let registry = XhttpRegistry::with_limits(limits(0, 2));

    let p1 = registry.try_acquire_relay_permit();
    let p2 = registry.try_acquire_relay_permit();
    assert!(matches!(p1, RelayPermit::Acquired(Some(_))), "first permit reserved");
    assert!(matches!(p2, RelayPermit::Acquired(Some(_))), "second permit reserved");

    // Both slots held → the third reservation is refused.
    assert!(
        matches!(registry.try_acquire_relay_permit(), RelayPermit::AtCapacity),
        "third reservation past the ceiling is refused"
    );

    // Releasing one permit frees a slot for the next reservation.
    drop(p1);
    assert!(
        matches!(registry.try_acquire_relay_permit(), RelayPermit::Acquired(Some(_))),
        "a freed slot admits a new reservation"
    );
    drop(p2);
}

#[test]
fn zero_relay_cap_never_blocks() {
    let registry = XhttpRegistry::with_limits(limits(0, 0));
    // No semaphore configured → every reservation succeeds with no permit.
    for _ in 0..1_000 {
        assert!(
            matches!(registry.try_acquire_relay_permit(), RelayPermit::Acquired(None)),
            "unbounded relay cap always admits with no permit"
        );
    }
}

/// 64 KiB — a quarter of `UPLINK_READY_BYTES_CAP`, so four frames fill the
/// queue exactly and the fifth crosses the cap.
const CHUNK_BYTES: usize = 64 * 1024;

fn ready_bytes(session: &XhttpSession) -> usize {
    session.uplink.lock().ready_bytes
}

/// Packet-up path: a relay that stops draining must not let a client grow the
/// in-order `ready` queue past its byte cap. Once full, further in-order POSTs
/// are refused with `ReadyFull` (HTTP 503) instead of buffering unbounded, and
/// the refusal is idempotent — the seq is not consumed, so a retry after the
/// relay frees room succeeds.
#[test]
fn packet_up_ready_rejects_when_full_and_stays_bounded() {
    let session = XhttpSession::new(Arc::from("test-session"), None, None, None);
    let chunk = Bytes::from(vec![0u8; CHUNK_BYTES]);

    // Simulate a stuck relay (nothing ever calls `pop_uplink_ready`) while a
    // valid client keeps POSTing in-order packets.
    let mut accepted = 0u64;
    loop {
        match session.ingest_uplink(accepted, chunk.clone()) {
            Ok(()) => {
                accepted += 1;
                assert!(accepted < 1_000, "ready grew without ever hitting the cap");
            },
            Err(UplinkIngestError::ReadyFull) => break,
            Err(other) => panic!("unexpected uplink error: {other:?}"),
        }
    }

    // The queue is bounded regardless of how long the client kept POSTing.
    assert!(
        ready_bytes(&session) <= UPLINK_READY_BYTES_CAP,
        "ready must stay within the byte cap"
    );
    // `accepted` is the stalled seq: it was refused, so `expected_seq` did not
    // advance past it. Draining one frame frees room, and the retry now fits.
    assert!(session.pop_uplink_ready().is_some(), "a drain must yield the head frame");
    assert!(
        session.ingest_uplink(accepted, chunk.clone()).is_ok(),
        "the refused seq is retryable once the relay frees room"
    );
}

/// A frame parked ahead of a full `ready` must reach the relay once `ready`
/// drains. Promotion used to run only when the expected seq was ingested; a
/// parked expected seq had already been answered, so it never came again and
/// the session stalled for good (the client then saw 503 for every later seq).
#[test]
fn packet_up_parked_frames_follow_a_drained_ready() {
    let session = XhttpSession::new(Arc::from("test-session"), None, None, None);
    let chunk = Bytes::from(vec![0u8; CHUNK_BYTES]);
    let fill = (UPLINK_READY_BYTES_CAP / CHUNK_BYTES) as u64;

    // Seqs 1..=fill arrive before seq 0 and are parked.
    for seq in 1..=fill {
        session.ingest_uplink(seq, chunk.clone()).expect("parked");
    }
    // Seq 0 fills `ready` with the parked run up to the cap; the last parked
    // frame (the new expected seq) no longer fits and stays parked.
    session.ingest_uplink(0, chunk.clone()).expect("in order");
    assert_eq!(ready_bytes(&session), UPLINK_READY_BYTES_CAP);

    // The relay drains everything; every accepted byte must come out.
    let mut drained = 0u64;
    while session.pop_uplink_ready().is_some() {
        drained += 1;
        assert!(drained <= fill + 1, "drained more frames than were sent");
    }
    assert_eq!(drained, fill + 1, "the frame parked behind the full queue was lost");
    // And the stream continues at the next seq.
    session.ingest_uplink(fill + 1, chunk).expect("next in-order seq");
    assert!(session.pop_uplink_ready().is_some());
}

/// A packet-up POST that does not fit a full `ready` is held, not refused:
/// answering 503 made the client back off and re-send, and that backoff set the
/// upload rate. The held POST lands as soon as the relay drains a frame.
#[tokio::test]
async fn packet_up_holds_a_post_until_the_relay_frees_room() {
    let session = Arc::new(XhttpSession::new(Arc::from("test-session"), None, None, None));
    let chunk = Bytes::from(vec![0u8; CHUNK_BYTES]);
    let fill = (UPLINK_READY_BYTES_CAP / CHUNK_BYTES) as u64;
    for seq in 0..fill {
        session.ingest_uplink(seq, chunk.clone()).expect("fits under the cap");
    }

    let held = tokio::spawn({
        let session = Arc::clone(&session);
        let chunk = chunk.clone();
        async move { session.ingest_uplink_waiting(fill, chunk, UPLINK_ROOM_PATIENCE).await }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!held.is_finished(), "the POST is held while ready is full");

    assert!(session.pop_uplink_ready().is_some());
    tokio::time::timeout(Duration::from_secs(1), held)
        .await
        .expect("a drain must release the held POST")
        .expect("join the POST task")
        .expect("the held POST lands");
}

/// A POST ahead of the expected seq that finds `reorder` full is held too, and
/// lands once a drain promotes parked frames and so frees reorder room.
#[tokio::test]
async fn packet_up_holds_a_post_ahead_until_reorder_frees_room() {
    let session = Arc::new(XhttpSession::new(Arc::from("test-session"), None, None, None));
    let chunk = Bytes::from(vec![0u8; CHUNK_BYTES]);
    let fill = (UPLINK_READY_BYTES_CAP / CHUNK_BYTES) as u64;
    // `ready` holds seqs 0..fill; seqs fill+1..=2*fill fill `reorder`, with
    // the expected seq `fill` still missing.
    for seq in (0..fill).chain(fill + 1..=fill * 2) {
        session
            .ingest_uplink(seq, chunk.clone())
            .expect("fits ready or reorder");
    }
    let ahead = fill * 2 + 1;
    assert!(matches!(
        session.ingest_uplink(ahead, chunk.clone()),
        Err(UplinkIngestError::BufferFull)
    ));

    let hold = |seq: u64| {
        let session = Arc::clone(&session);
        let chunk = chunk.clone();
        tokio::spawn(async move {
            session.ingest_uplink_waiting(seq, chunk, UPLINK_ROOM_PATIENCE).await
        })
    };
    let head = hold(fill);
    let ahead = hold(ahead);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!head.is_finished() && !ahead.is_finished(), "both POSTs are held");

    // One drained frame makes room for the head only.
    assert!(session.pop_uplink_ready().is_some());
    tokio::time::timeout(Duration::from_secs(1), head)
        .await
        .expect("a drain must release the held head")
        .expect("join the POST task")
        .expect("the head lands");
    assert!(!ahead.is_finished(), "reorder is still full");

    // The next drain promotes a parked frame, which frees reorder room.
    assert!(session.pop_uplink_ready().is_some());
    tokio::time::timeout(Duration::from_secs(1), ahead)
        .await
        .expect("promotion must release the held POST")
        .expect("join the POST task")
        .expect("the held POST is parked");
}

/// A relay that stays stuck still surfaces as a retryable 503 once the
/// patience runs out, and the seq is not consumed.
#[tokio::test(start_paused = true)]
async fn packet_up_gives_up_a_held_post_on_a_stuck_relay() {
    let session = XhttpSession::new(Arc::from("test-session"), None, None, None);
    let chunk = Bytes::from(vec![0u8; CHUNK_BYTES]);
    let fill = (UPLINK_READY_BYTES_CAP / CHUNK_BYTES) as u64;
    for seq in 0..fill {
        session.ingest_uplink(seq, chunk.clone()).expect("fits under the cap");
    }

    let start = tokio::time::Instant::now();
    let result = session.ingest_uplink_waiting(fill, chunk, UPLINK_ROOM_PATIENCE).await;
    assert!(matches!(result, Err(UplinkIngestError::ReadyFull)), "{result:?}");
    assert_eq!(start.elapsed(), UPLINK_ROOM_PATIENCE);
}

/// A POST held for room is released by `close()` at once, not when the
/// patience runs out, and reports `Closed` (paused time: were the wake-up
/// missing, the patience timer would fire first and `ReadyFull` come back).
#[tokio::test(start_paused = true)]
async fn close_releases_a_held_post_at_once() {
    let session = Arc::new(XhttpSession::new(Arc::from("test-session"), None, None, None));
    let chunk = Bytes::from(vec![0u8; CHUNK_BYTES]);
    let fill = (UPLINK_READY_BYTES_CAP / CHUNK_BYTES) as u64;
    for seq in 0..fill {
        session.ingest_uplink(seq, chunk.clone()).expect("fits under the cap");
    }

    let start = tokio::time::Instant::now();
    let held = tokio::spawn({
        let session = Arc::clone(&session);
        let chunk = chunk.clone();
        async move { session.ingest_uplink_waiting(fill, chunk, UPLINK_ROOM_PATIENCE).await }
    });
    tokio::task::yield_now().await;
    assert!(!held.is_finished(), "the POST is held while ready is full");

    session.close();
    let result = held.await.expect("join the held POST");
    assert!(matches!(result, Err(UplinkIngestError::Closed)), "{result:?}");
    assert!(start.elapsed() < UPLINK_ROOM_PATIENCE, "close must not wait out the patience");
}

/// Held bodies are capped per session: a POST that would pass the cap is
/// refused at once instead of pinning more memory in a waiting handler.
#[tokio::test(start_paused = true)]
async fn packet_up_refuses_at_once_past_the_held_bytes_cap() {
    let session = XhttpSession::new(Arc::from("test-session"), None, None, None);
    session
        .ingest_uplink(0, Bytes::from(vec![0u8; CHUNK_BYTES]))
        .expect("first frame");
    let huge = Bytes::from(vec![0u8; UPLINK_WAITING_BYTES_CAP + 1]);

    let start = tokio::time::Instant::now();
    let result = session.ingest_uplink_waiting(1, huge, UPLINK_ROOM_PATIENCE).await;
    assert!(matches!(result, Err(UplinkIngestError::ReadyFull)), "{result:?}");
    assert_eq!(start.elapsed(), Duration::ZERO, "refused without waiting");
}

/// Stream-up path: the pump feeds `ingest_uplink_inorder`, which must *park*
/// (not error, not grow the queue) once `ready` is full, so the h2/h3 flow
/// control window stops draining and the client is throttled. The parked push
/// completes as soon as the relay drains a frame.
#[tokio::test]
async fn stream_up_pump_parks_when_ready_full_until_drained() {
    let session = Arc::new(XhttpSession::new(Arc::from("test-session"), None, None, None));
    let chunk = Bytes::from(vec![0u8; CHUNK_BYTES]);

    // Fill `ready` to exactly the cap (empty-queue admits the first frame, the
    // rest fit up to the cap).
    for _ in 0..(UPLINK_READY_BYTES_CAP / CHUNK_BYTES) {
        session
            .ingest_uplink_inorder(chunk.clone())
            .await
            .expect("fits under the cap");
    }
    assert_eq!(ready_bytes(&session), UPLINK_READY_BYTES_CAP, "ready filled to the cap");

    // The next push must park: `ready` is full and non-empty.
    let parked = tokio::spawn({
        let session = Arc::clone(&session);
        let chunk = chunk.clone();
        async move { session.ingest_uplink_inorder(chunk).await }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !parked.is_finished(),
        "the pump must park while ready is full, applying back-pressure instead of growing the queue"
    );
    assert!(
        ready_bytes(&session) <= UPLINK_READY_BYTES_CAP,
        "parked push must not grow ready"
    );

    // The relay drains one frame → room frees → the parked push wakes and
    // completes, and the queue is still bounded.
    assert!(session.pop_uplink_ready().is_some(), "drain yields the head frame");
    tokio::time::timeout(Duration::from_secs(1), parked)
        .await
        .expect("parked push must wake within the timeout after a drain")
        .expect("join the push task")
        .expect("the woken push must succeed");
    assert!(ready_bytes(&session) <= UPLINK_READY_BYTES_CAP, "ready stays within the cap");
}

/// Closing the session must wake a parked `ingest_uplink_inorder` so a stuck
/// pump does not leak its task; the woken push observes the close and returns
/// `Closed` rather than hanging forever.
#[tokio::test]
async fn close_wakes_parked_uplink_producer() {
    let session = Arc::new(XhttpSession::new(Arc::from("test-session"), None, None, None));
    let chunk = Bytes::from(vec![0u8; CHUNK_BYTES]);
    for _ in 0..(UPLINK_READY_BYTES_CAP / CHUNK_BYTES) {
        session
            .ingest_uplink_inorder(chunk.clone())
            .await
            .expect("fits under the cap");
    }

    let parked = tokio::spawn({
        let session = Arc::clone(&session);
        let chunk = chunk.clone();
        async move { session.ingest_uplink_inorder(chunk).await }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!parked.is_finished(), "push parks while ready is full");

    session.close();
    let result = tokio::time::timeout(Duration::from_secs(1), parked)
        .await
        .expect("close must wake the parked push")
        .expect("join the push task");
    assert!(
        matches!(result, Err(UplinkIngestError::Closed)),
        "a push woken by close must report Closed, got {result:?}"
    );
}

/// A downlink-stalled session — bytes queued for a GET consumer that never
/// reads — must age out through the `progress` clock even while the relay's
/// keepalive keeps ticking. Otherwise a stuck client rides keepalives past idle
/// eviction and pins its ring until the process dies.
#[tokio::test]
async fn stalled_downlink_evicted_despite_fresh_keepalive() {
    let session = XhttpSession::new(Arc::from("stuck"), None, None, None);
    // Relay produced downlink bytes; the GET consumer never drains them, so
    // `progress` is stamped here and then goes stale.
    session
        .push_downlink(Bytes::from_static(b"queued"))
        .await
        .expect("first push fits");

    // A keepalive lands ~40 ms later — newer than the cutoff below, i.e. fresh.
    tokio::time::sleep(Duration::from_millis(40)).await;
    session.touch_keepalive();

    // Cutoff sits between the (stale) progress stamp and the (fresh) keepalive:
    // the stall clause still fires because no drain advanced `progress`.
    let cutoff = Instant::now() - Duration::from_millis(20);
    assert!(
        session.is_evictable(cutoff),
        "a downlink-stalled session must be evictable even with a fresh keepalive"
    );
}

/// A session whose UDP rides HTTP/3 datagrams queues nothing in the ring, so a
/// client that vanished without a FIN would live forever on the relay's
/// keepalive. Once it has sent datagrams, uplink silence for the whole window
/// evicts it despite a fresh keepalive.
#[tokio::test]
async fn silent_datagram_session_evicted_despite_fresh_keepalive() {
    let session = XhttpSession::new(Arc::from("silent"), None, None, None);
    session.datagram_anchor().note_uplink();
    tokio::time::sleep(Duration::from_millis(40)).await;
    session.touch_keepalive();
    let cutoff = Instant::now() - Duration::from_millis(20);
    assert!(session.is_evictable(cutoff));
}

/// The same session stays while its uplink datagrams keep coming.
#[tokio::test]
async fn datagram_session_with_recent_uplink_is_kept() {
    let session = XhttpSession::new(Arc::from("talking"), None, None, None);
    tokio::time::sleep(Duration::from_millis(40)).await;
    session.datagram_anchor().note_uplink();
    session.touch_keepalive();
    let cutoff = Instant::now() - Duration::from_millis(20);
    assert!(!session.is_evictable(cutoff));
}

/// A genuinely quiet-but-live session — GET attached, nothing pending in either
/// direction — is kept alive by its keepalive and must NOT be evicted.
#[tokio::test]
async fn quiet_session_kept_alive_by_keepalive() {
    let session = XhttpSession::new(Arc::from("quiet"), None, None, None);
    assert_eq!(session.try_attach_get(), super::AttachOutcome::Ok);
    tokio::time::sleep(Duration::from_millis(40)).await;
    session.touch_keepalive();

    // Cutoff just before the keepalive stamp: liveness is fresh and nothing is
    // pending, so the session survives.
    let cutoff = Instant::now() - Duration::from_millis(20);
    assert!(
        !session.is_evictable(cutoff),
        "a quiet keepalive-fresh session with GET attached must survive"
    );
}

/// After the GET stream detaches (for example when h2/h3 keepalive drops a dead
/// client), a quiet session keeps one grace window for reconnect and then ages
/// out even while the relay's keepalive keeps ticking.
#[tokio::test]
async fn detached_get_session_evicted_despite_fresh_keepalive() {
    let session = XhttpSession::new(Arc::from("detached"), None, None, None);
    assert_eq!(session.try_attach_get(), super::AttachOutcome::Ok);
    tokio::time::sleep(Duration::from_millis(40)).await;
    session.touch_keepalive();
    session.detach_get();

    // Immediately after detach the reconnect window is still open.
    let grace_cutoff = Instant::now() - Duration::from_millis(20);
    assert!(
        !session.is_evictable(grace_cutoff),
        "a freshly detached GET must keep a reconnect window"
    );

    tokio::time::sleep(Duration::from_millis(40)).await;
    session.touch_keepalive();
    let cutoff = Instant::now() - Duration::from_millis(20);
    assert!(
        session.is_evictable(cutoff),
        "a detached GET session must be evicted once its window passes, even with fresh keepalive"
    );
}

/// A session created by POST whose GET never attached must not be pinned open
/// forever by relay keepalives.
#[tokio::test]
async fn never_attached_get_session_evicted_despite_fresh_keepalive() {
    let session = XhttpSession::new(Arc::from("no-get"), None, None, None);
    tokio::time::sleep(Duration::from_millis(40)).await;
    session.touch_keepalive();
    let cutoff = Instant::now() - Duration::from_millis(20);
    assert!(
        session.is_evictable(cutoff),
        "a session without an attached GET must age out despite fresh keepalive"
    );
}

/// With neither real progress nor a keepalive within the window, an abandoned
/// empty session is still reaped (the historical fully-idle behaviour).
#[tokio::test]
async fn fully_idle_session_is_evicted() {
    let session = XhttpSession::new(Arc::from("idle"), None, None, None);
    tokio::time::sleep(Duration::from_millis(40)).await;
    let cutoff = Instant::now() - Duration::from_millis(20);
    assert!(session.is_evictable(cutoff), "an abandoned empty session ages out");
}

/// UDP over HTTP/3 datagrams bypasses the rings, so it never stamps `progress`
/// itself: uplink datagrams must keep the session live for the janitor, while
/// downlink datagrams alone must not (they prove nothing about the client).
#[tokio::test]
async fn uplink_datagrams_count_as_progress_downlink_ones_do_not() {
    let session = XhttpSession::new(Arc::from("datagrams"), None, None, None);
    tokio::time::sleep(Duration::from_millis(40)).await;
    let cutoff = Instant::now() - Duration::from_millis(20);

    session.datagram_anchor().downlink_activity().note_send();
    assert!(session.is_evictable(cutoff), "downlink datagrams alone are not progress");
    session.datagram_anchor().note_uplink();
    assert!(!session.is_evictable(cutoff), "an uplink datagram is progress");
    // The predicate has no side effect: the same answer twice.
    assert!(!session.is_evictable(cutoff));

    // Uplink datagrams stopped: the session ages out again.
    tokio::time::sleep(Duration::from_millis(40)).await;
    let cutoff = Instant::now() - Duration::from_millis(20);
    assert!(session.is_evictable(cutoff), "a session whose datagrams stopped ages out");
}

#[tokio::test]
async fn oversized_downlink_chunk_is_drained_in_order_within_the_cap() {
    let session = Arc::new(XhttpSession::new(Arc::from("large-downlink"), None, None, None));
    let payload = Bytes::from(
        (0..super::DOWNLINK_BUFFER_BYTES_CAP + 257)
            .map(|index| (index % 251) as u8)
            .collect::<Vec<_>>(),
    );
    let producer = tokio::spawn({
        let session = Arc::clone(&session);
        let payload = payload.clone();
        async move { session.push_downlink(payload).await }
    });
    let mut drained = Vec::new();
    tokio::time::timeout(Duration::from_secs(1), async {
        while drained.iter().map(Bytes::len).sum::<usize>() < payload.len() {
            assert!(session.downlink_pending_bytes() <= super::DOWNLINK_BUFFER_BYTES_CAP);
            session.drain_downlink(&mut drained);
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("an oversized chunk must make progress");
    producer.await.expect("producer task").expect("push succeeds");
    let actual: Vec<u8> = drained.iter().flat_map(|chunk| chunk.iter().copied()).collect();
    assert_eq!(actual, payload);
}
