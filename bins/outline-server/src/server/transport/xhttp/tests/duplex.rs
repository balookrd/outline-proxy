use super::*;

use std::sync::Arc;
use std::time::{Duration, Instant};

/// The relay's keepalive tick reaches the XHTTP carrier as `XhttpMsg::Noop`.
/// It must bump the keepalive clock so the registry janitor spares a
/// quiet-but-live UDP datagram relay — an eviction the client observes as a
/// spurious `ws closed`. It maps to `touch_keepalive`, not `touch_progress`:
/// a keepalive keeps a *healthy quiet* session alive but does not, on its own,
/// rescue a downlink-stalled one (that distinction is covered by the
/// `is_evictable` tests in `tests/mod.rs`).
#[test]
fn xhttp_has_no_wire_pong_liveness() {
    assert!(
        !XhttpDuplex::has_pong_liveness(),
        "XHTTP keepalive is an out-of-band touch and cannot satisfy a pong deadline"
    );
}

#[tokio::test]
async fn noop_keepalive_spares_quiet_session() {
    let session = Arc::new(XhttpSession::new(Arc::from("test-session"), None, None, None));
    assert_eq!(session.try_attach_get(), super::super::AttachOutcome::Ok);

    // Let real wall-clock advance so a cutoff can sit strictly between
    // session creation and the keepalive touch. `touch_keepalive`/`is_evictable`
    // read `std::time::Instant`, which tokio's (unpaused) clock does move under
    // a short real sleep.
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Never touched, nothing pending: liveness == creation (~40 ms ago), older
    // than a 20-ms-ago cutoff → evictable.
    let cutoff_before = Instant::now() - Duration::from_millis(20);
    assert!(
        session.is_evictable(cutoff_before),
        "a never-touched empty session should be evictable past the cutoff"
    );

    let duplex = XhttpDuplex {
        session: Arc::clone(&session),
        udp_records: false,
    };
    let (_reader, mut writer) = duplex.split_io();
    XhttpDuplex::send(&mut writer, XhttpMsg::Noop)
        .await
        .expect("Noop keepalive send must succeed");

    // Keepalive stamped ~now, still nothing pending → no longer evictable. This
    // is what keeps the janitor off a live relay during a lull between datagrams.
    let cutoff_after = Instant::now() - Duration::from_millis(20);
    assert!(
        !session.is_evictable(cutoff_after),
        "Noop keepalive must spare a quiet-but-live session from eviction"
    );
}

/// A `Close` on the XHTTP carrier still tears the session down — the
/// keepalive change must not blunt the close path.
#[tokio::test]
async fn close_still_closes_session() {
    let session = Arc::new(XhttpSession::new(Arc::from("test-session"), None, None, None));
    let duplex = XhttpDuplex {
        session: Arc::clone(&session),
        udp_records: false,
    };
    let (_reader, mut writer) = duplex.split_io();

    XhttpDuplex::send(&mut writer, XhttpMsg::Close).await.unwrap();
    assert!(session.is_closed(), "Close must close the session");
}

/// The XHTTP carrier is a byte stream: an uplink chunk is an arbitrary slice
/// of it, so two datagrams can arrive glued together and one can arrive split
/// in half. With record framing negotiated, `recv` must hand the relay back
/// exactly the datagrams the client framed — anything else feeds a spliced
/// buffer into the per-packet AEAD decrypt.
#[tokio::test]
async fn recv_recovers_datagram_boundaries_from_arbitrary_chunks() {
    use outline_wire::udp_records::encode_record_into;

    let mut wire = Vec::new();
    for payload in [b"first datagram".as_slice(), b"second".as_slice(), b"third".as_slice()] {
        encode_record_into(payload, &mut wire).expect("test payloads fit a record");
    }

    let session = Arc::new(XhttpSession::new(Arc::from("test-session"), None, None, None));
    // Chunk 1 holds datagram one plus the head of datagram two; chunk 2 the
    // rest of two and the head of three; chunk 3 the tail.
    let cuts = [20usize, 30usize];
    session
        .ingest_uplink_inorder(Bytes::copy_from_slice(&wire[..cuts[0]]))
        .await
        .unwrap();
    session
        .ingest_uplink_inorder(Bytes::copy_from_slice(&wire[cuts[0]..cuts[1]]))
        .await
        .unwrap();
    session
        .ingest_uplink_inorder(Bytes::copy_from_slice(&wire[cuts[1]..]))
        .await
        .unwrap();
    session.close_uplink();

    let duplex = XhttpDuplex::with_udp_records(Arc::clone(&session), true);
    let (mut reader, _writer) = duplex.split_io();

    let mut received = Vec::new();
    while let Some(msg) = XhttpDuplex::recv(&mut reader).await.expect("uplink read") {
        match XhttpDuplex::classify(msg) {
            SessionFrame::Binary(data) => received.push(data.to_vec()),
            other => panic!("expected binary frames, got {:?}", std::mem::discriminant(&other)),
        }
    }

    assert_eq!(
        received,
        vec![b"first datagram".to_vec(), b"second".to_vec(), b"third".to_vec()],
    );
}

/// Downlink half: every datagram the relay writes goes on the wire as its own
/// length-prefixed record, so the client can recover the boundary from a body
/// chunk that carries several of them.
#[tokio::test]
async fn send_frames_each_downlink_datagram() {
    use outline_wire::udp_records::encode_record_into;

    let session = Arc::new(XhttpSession::new(Arc::from("test-session"), None, None, None));
    let duplex = XhttpDuplex::with_udp_records(Arc::clone(&session), true);
    let (_reader, mut writer) = duplex.split_io();

    XhttpDuplex::send(&mut writer, XhttpMsg::Binary(Bytes::from_static(b"alpha")))
        .await
        .unwrap();
    XhttpDuplex::send(&mut writer, XhttpMsg::Binary(Bytes::from_static(b"bravo")))
        .await
        .unwrap();

    let mut drained: Vec<Bytes> = Vec::new();
    session.drain_downlink(&mut drained);
    let on_wire: Vec<u8> = drained.iter().flat_map(|chunk| chunk.to_vec()).collect();

    let mut expected = Vec::new();
    encode_record_into(b"alpha", &mut expected).unwrap();
    encode_record_into(b"bravo", &mut expected).unwrap();
    assert_eq!(on_wire, expected);
}

/// A session that did not negotiate framing (an older client, or any non
/// SS-UDP path) keeps the historical wire byte-for-byte.
#[tokio::test]
async fn unnegotiated_session_keeps_the_plain_wire() {
    let session = Arc::new(XhttpSession::new(Arc::from("test-session"), None, None, None));
    session
        .ingest_uplink_inorder(Bytes::from_static(b"raw chunk"))
        .await
        .unwrap();
    session.close_uplink();

    let duplex = XhttpDuplex {
        session: Arc::clone(&session),
        udp_records: false,
    };
    let (mut reader, mut writer) = duplex.split_io();

    match XhttpDuplex::recv(&mut reader)
        .await
        .unwrap()
        .map(XhttpDuplex::classify)
    {
        Some(SessionFrame::Binary(data)) => assert_eq!(data.to_vec(), b"raw chunk".to_vec()),
        _ => panic!("expected the chunk to pass through unframed"),
    }

    XhttpDuplex::send(&mut writer, XhttpMsg::Binary(Bytes::from_static(b"alpha")))
        .await
        .unwrap();
    let mut drained: Vec<Bytes> = Vec::new();
    session.drain_downlink(&mut drained);
    assert_eq!(drained, vec![Bytes::from_static(b"alpha")]);
}

/// A download-only XHTTP session (no uplink frames after setup) must stay alive
/// as long as the GET consumer drains downlink chunks, because `drain_downlink`
/// refreshes the progress clock used by `is_evictable`.
#[tokio::test]
async fn download_only_session_stays_alive_without_uplink_frames() {
    let session = Arc::new(XhttpSession::new(Arc::from("download-only"), None, None, None));
    tokio::time::sleep(Duration::from_millis(40)).await;

    let duplex = XhttpDuplex {
        session: Arc::clone(&session),
        udp_records: false,
    };
    let (_reader, mut writer) = duplex.split_io();
    XhttpDuplex::send(&mut writer, XhttpMsg::Binary(Bytes::from_static(b"chunk-1")))
        .await
        .expect("downlink push must succeed");

    let mut drained: Vec<Bytes> = Vec::new();
    session.drain_downlink(&mut drained);
    assert_eq!(drained, vec![Bytes::from_static(b"chunk-1")]);

    let cutoff = Instant::now() - Duration::from_millis(20);
    assert!(
        !session.is_evictable(cutoff),
        "actively draining download-only session must not be evicted without uplink frames"
    );
}
