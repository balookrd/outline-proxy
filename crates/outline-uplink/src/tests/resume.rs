//! TCP session resumption is owned by the **session**, not by the uplink.
//!
//! A `SessionId` is server-minted and, on a resume hit, makes the server
//! re-attach the upstream parked under that id — ignoring the target in the new
//! handshake ("the parked target is authoritative"). So an id may only ever be
//! presented back by the session it was issued to. It used to live in a
//! process-global cache keyed `<resume-scope>#tcp` — one slot per uplink,
//! last-write-wins — which every fresh TCP dial read: with two concurrent
//! sessions on one uplink, session B's fresh dial could present session A's id
//! and, if A was parked (exactly what a dying carrier does), get spliced onto
//! A's destination.
//!
//! These tests pin the two halves of the invariant: a fresh dial presents no id
//! at all, and a redial presents the id of the redialing session — never
//! whatever happens to be cached for the uplink.

use std::sync::Arc;

use url::Url;

use outline_transport::{SessionId, global_resume_cache};
use outline_wire::resume::{
    ACK_PREFIX_HEADER, RESUME_CAPABLE_HEADER, RESUME_REQUEST_HEADER, SYMMETRIC_REPLAY_HEADER,
};

use crate::types::{TransportKind, UplinkCandidate, UplinkManager};

use super::xhttp_mock::{MockXhttpOpts, next_captured_get, spawn_xhttp_mock};
use super::{lb, make_uplink, probe_disabled};

/// Spawn the XHTTP/H1 mock in the shape the resume tests need: it captures the
/// anchor GET's request headers and mints `minted` session ids, one per GET.
async fn spawn_resume_server(minted: Vec<SessionId>) -> (Url, crate::tests::xhttp_mock::MockXhttp) {
    let mock = spawn_xhttp_mock(MockXhttpOpts {
        minted,
        stale_first: 0,
        close_first_after: None,
    })
    .await;
    (mock.url.clone(), mock)
}

/// A fresh TCP dial is a **new session**: it advertises `Resume-Capable` but
/// presents no `X-Outline-Resume` id — not even when the process-global cache
/// holds a parked id for this very uplink (which is what another concurrent
/// session on the same uplink would have left behind). Regression guard for the
/// wrong-site splice: presenting a foreign id on a resume hit re-attaches that
/// session's upstream, and the server ignores the target we just sent.
#[tokio::test]
async fn fresh_tcp_dial_presents_no_resume_id() {
    let minted = SessionId::from_bytes([0x11; 16]);
    let (url, mut mock) = spawn_resume_server(vec![minted]).await;

    // Another session's id, parked in the global cache under this uplink's TCP
    // key. The pre-fix dial path read exactly this slot.
    let decoy = SessionId::from_bytes([0xAA; 16]);
    let uplink = make_uplink("fresh-dial-uplink", url.as_str());
    global_resume_cache().store("fresh-dial-uplink#tcp", decoy);

    let manager =
        UplinkManager::new_for_test("test", vec![uplink.clone()], probe_disabled(), lb()).unwrap();
    let candidate = UplinkCandidate { index: 0, uplink: uplink.into() };

    let ws = manager
        .connect_tcp_ws_fresh(&candidate, "test")
        .await
        .expect("fresh dial must succeed against the mock server");

    let request = next_captured_get(&mut mock.captured).await;
    let headers = request.headers;
    assert_eq!(
        headers.get(RESUME_CAPABLE_HEADER).and_then(|v| v.to_str().ok()),
        Some("1"),
        "a fresh dial still advertises resume capability so the server mints an id",
    );
    assert!(
        headers.get(RESUME_REQUEST_HEADER).is_none(),
        "a fresh dial must present NO resume id, got {:?}",
        headers.get(RESUME_REQUEST_HEADER),
    );

    // The id the server minted rides on the stream — that is how the session
    // that ends up owning this carrier learns its own id.
    assert_eq!(
        ws.issued_session_id(),
        Some(minted),
        "the minted id must be readable off the TransportStream",
    );
    // ...and the TCP path neither reads nor writes the global cache, so the
    // decoy slot is left exactly as it was (no last-write-wins clobber).
    assert_eq!(
        global_resume_cache().get("fresh-dial-uplink#tcp"),
        Some(decoy),
        "the TCP dial path must not write the process-global resume cache",
    );

    global_resume_cache().forget("fresh-dial-uplink#tcp");
    let _ = mock.shutdown.send(());
    mock.task.abort();
}

/// Every dial that starts a **new session** must advertise v1 + v2, because on
/// the server side that advertisement is what allocates the session's downlink
/// replay ring — and a ring that is only asked for at migration time is empty
/// exactly when it is needed.
///
/// The warm-standby refill is such a dial: its stream is handed to the next
/// session that asks for a carrier, so a pooled connection dialed without the
/// capabilities produces a session the server never gives a ring to.
#[tokio::test]
async fn tcp_standby_refill_advertises_the_replay_capabilities() {
    let (url, mut mock) = spawn_resume_server(vec![SessionId::from_bytes([0x66; 16])]).await;

    let uplink = make_uplink("standby-refill-uplink", url.as_str());
    let mut config = lb();
    config.warm_standby_tcp = 1;
    config.warm_standby_udp = 0;
    let manager =
        UplinkManager::new_for_test("test", vec![uplink], probe_disabled(), config).unwrap();

    manager.maintain_pool(0, TransportKind::Tcp).await;

    let request = next_captured_get(&mut mock.captured).await;
    let headers = request.headers;
    assert!(
        headers.get(RESUME_REQUEST_HEADER).is_none(),
        "a pooled carrier belongs to no session yet, so it must present no id, got {:?}",
        headers.get(RESUME_REQUEST_HEADER),
    );
    assert_eq!(
        headers.get(ACK_PREFIX_HEADER).and_then(|v| v.to_str().ok()),
        Some("1"),
        "v2 is gated on v1 server-side, so the pool's dial must advertise both",
    );
    assert_eq!(
        headers.get(SYMMETRIC_REPLAY_HEADER).and_then(|v| v.to_str().ok()),
        Some("1"),
        "without this the server allocates no downlink ring and the session's first migration \
         is answered REPLAY_TRUNCATED",
    );

    let _ = mock.shutdown.send(());
    mock.task.abort();
}

/// The same invariant for the SOCKS brand-new-session path, which reaches the
/// dialer through the *redial* helper with `None` — the wire-handover shape
/// minus the id. What decides whether a dial may advertise is whether it
/// presents an id, not which helper it came through.
#[tokio::test]
async fn a_dial_presenting_no_id_advertises_the_replay_capabilities() {
    let (url, mut mock) = spawn_resume_server(vec![SessionId::from_bytes([0x77; 16])]).await;

    let uplink = make_uplink("idless-dial-uplink", url.as_str());
    let manager =
        UplinkManager::new_for_test("test", vec![uplink.clone()], probe_disabled(), lb()).unwrap();
    let candidate = UplinkCandidate { index: 0, uplink: uplink.into() };

    manager
        .connect_tcp_ws_redial(&candidate, "test", None)
        .await
        .expect("an id-less redial must succeed against the mock server");

    let request = next_captured_get(&mut mock.captured).await;
    let headers = request.headers;
    assert!(
        headers.get(RESUME_REQUEST_HEADER).is_none(),
        "the dial presented no id — that is the premise of this test",
    );
    assert_eq!(
        headers.get(ACK_PREFIX_HEADER).and_then(|v| v.to_str().ok()),
        Some("1"),
        "a dial with no id starts a new session, and a new session needs a ring",
    );
    assert_eq!(
        headers.get(SYMMETRIC_REPLAY_HEADER).and_then(|v| v.to_str().ok()),
        Some("1"),
        "a dial with no id starts a new session, and a new session needs a ring",
    );

    let _ = mock.shutdown.send(());
    mock.task.abort();
}

/// A redial presents the id **the redialing session** was issued, even when a
/// different id is cached for the uplink. This is the mid-session-retry /
/// soft-switch path: the id is threaded in explicitly by the session that owns
/// it, and the shared cache is never consulted.
#[tokio::test]
async fn wire_handover_redial_presents_the_id_without_asking_for_replay() {
    let re_minted = SessionId::from_bytes([0x44; 16]);
    let (url, mut mock) = spawn_resume_server(vec![re_minted]).await;

    let our_session = SessionId::from_bytes([0x55; 16]);
    let uplink = make_uplink("handover-uplink", url.as_str());

    let manager =
        UplinkManager::new_for_test("test", vec![uplink.clone()], probe_disabled(), lb()).unwrap();
    let candidate = UplinkCandidate { index: 0, uplink: uplink.into() };

    let ws = manager
        .connect_tcp_ws_redial(&candidate, "test", Some(our_session))
        .await
        .expect("wire-handover redial must succeed against the mock server");

    let request = next_captured_get(&mut mock.captured).await;
    let headers = request.headers;
    assert_eq!(
        headers.get(RESUME_REQUEST_HEADER).and_then(|v| v.to_str().ok()),
        Some(our_session.to_hex().as_str()),
        "a wire handover must present this session's own id so a parked upstream is re-attached",
    );
    // A handover has no ring buffer, so it must not ask the server for replay
    // control frames it would be unable to honour.
    assert!(
        headers.get(ACK_PREFIX_HEADER).is_none(),
        "a wire handover must not advertise Ack-Prefix: it owns no replay ring",
    );
    assert_eq!(ws.issued_session_id(), Some(re_minted));

    let _ = mock.shutdown.send(());
    mock.task.abort();
}

#[tokio::test]
async fn redial_presents_the_sessions_own_id_not_a_cached_one() {
    let re_minted = SessionId::from_bytes([0x22; 16]);
    let (url, mut mock) = spawn_resume_server(vec![re_minted]).await;

    // What the *other* session parked under this uplink's key — the pre-fix
    // code would have presented this.
    let other_session = SessionId::from_bytes([0xBB; 16]);
    // What *our* session was issued on the carrier that just died.
    let our_session = SessionId::from_bytes([0x33; 16]);
    let uplink = make_uplink("redial-uplink", url.as_str());
    global_resume_cache().store("redial-uplink#tcp", other_session);

    let manager =
        UplinkManager::new_for_test("test", vec![uplink.clone()], probe_disabled(), lb()).unwrap();
    let candidate = UplinkCandidate { index: 0, uplink: uplink.into() };

    let ws = manager
        .connect_tcp_ws_redial_with_ack_prefix(&candidate, "test", Some(our_session))
        .await
        .expect("redial must succeed against the mock server");

    let request = next_captured_get(&mut mock.captured).await;
    let headers = request.headers;
    assert_eq!(
        headers.get(RESUME_REQUEST_HEADER).and_then(|v| v.to_str().ok()),
        Some(our_session.to_hex().as_str()),
        "the redial must present the redialing session's own id",
    );
    assert_ne!(
        headers.get(RESUME_REQUEST_HEADER).and_then(|v| v.to_str().ok()),
        Some(other_session.to_hex().as_str()),
        "the redial must never present another session's cached id",
    );
    // The resume hit mints a new id; the session must carry *that* one into any
    // further redial.
    assert_eq!(ws.issued_session_id(), Some(re_minted));

    global_resume_cache().forget("redial-uplink#tcp");
    let _ = mock.shutdown.send(());
    mock.task.abort();
}

/// A session that never received an id (server without resumption, direct
/// socket, …) redials with `None` — and presents nothing, rather than falling
/// back to whatever the uplink's cache slot holds.
#[tokio::test]
async fn redial_without_a_session_id_presents_nothing() {
    let (url, mut mock) = spawn_resume_server(Vec::new()).await;

    let decoy = SessionId::from_bytes([0xCC; 16]);
    let uplink = make_uplink("idless-redial-uplink", url.as_str());
    global_resume_cache().store("idless-redial-uplink#tcp", decoy);

    let manager =
        UplinkManager::new_for_test("test", vec![uplink.clone()], probe_disabled(), lb()).unwrap();
    let candidate = UplinkCandidate { index: 0, uplink: uplink.into() };

    let _ws = manager
        .connect_tcp_ws_redial_with_symmetric_replay(&candidate, "test", None, 4096)
        .await
        .expect("redial must succeed against the mock server");

    let request = next_captured_get(&mut mock.captured).await;
    let headers = request.headers;
    assert!(
        headers.get(RESUME_REQUEST_HEADER).is_none(),
        "a session with no id of its own must present none, got {:?}",
        headers.get(RESUME_REQUEST_HEADER),
    );

    global_resume_cache().forget("idless-redial-uplink#tcp");
    let _ = mock.shutdown.send(());
    mock.task.abort();
}

/// Two concurrent sessions on the same uplink each get their own id off their
/// own stream — there is no single slot for them to overwrite.
#[tokio::test]
async fn concurrent_fresh_dials_own_distinct_ids() {
    let first = SessionId::from_bytes([0x44; 16]);
    let second = SessionId::from_bytes([0x55; 16]);
    let (url, mut mock) = spawn_resume_server(vec![first, second]).await;

    let uplink = make_uplink("concurrent-uplink", url.as_str());
    let manager =
        UplinkManager::new_for_test("test", vec![uplink.clone()], probe_disabled(), lb()).unwrap();
    let candidate = Arc::new(UplinkCandidate { index: 0, uplink: uplink.into() });

    // Sequential dials, but they model two independent sessions: the second
    // must not inherit the first one's id.
    let session_a = manager
        .connect_tcp_ws_fresh(&candidate, "test")
        .await
        .expect("session A dial must succeed");
    let headers_a = next_captured_get(&mut mock.captured).await.headers;
    let session_b = manager
        .connect_tcp_ws_fresh(&candidate, "test")
        .await
        .expect("session B dial must succeed");
    let headers_b = next_captured_get(&mut mock.captured).await.headers;

    assert!(
        headers_a.get(RESUME_REQUEST_HEADER).is_none()
            && headers_b.get(RESUME_REQUEST_HEADER).is_none(),
        "neither fresh dial may present a resume id",
    );
    assert_eq!(session_a.issued_session_id(), Some(first));
    assert_eq!(
        session_b.issued_session_id(),
        Some(second),
        "session B owns the id minted for B, not the one minted for A",
    );

    let _ = mock.shutdown.send(());
    mock.task.abort();
}
