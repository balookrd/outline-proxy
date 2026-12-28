//! Warm-standby pool behaviour: refill discriminator (combined-SS) and refill
//! scheduling on acquisition.
//!
//! On a combined-SS uplink one URL carries both the TCP and UDP legs, told
//! apart by a hidden discriminator in the `/{token}` segment. The warm-standby
//! refill is generic over the pool's transport, so it MUST dial each pool's leg
//! with the matching discriminator: a UDP standby stream dialed with the TCP
//! token lands on the server's SS-TCP relay, and
//! `acquire_udp_standby_or_connect` later reuses it for a datagram session —
//! every packet then feeds the TCP decryptor and no echo returns (combined-SS
//! UDP looks dead while VLESS-UDP, which has no standby pool, keeps working).

use std::sync::atomic::Ordering;
use std::time::Duration;

use url::Url;

use outline_wire::xhttp::{SsPathKind, decode_kind};

use crate::config::{TransportMode, UplinkConfig};
use crate::types::{TransportKind, UplinkCandidate, UplinkManager};

#[cfg(target_os = "linux")]
use super::xhttp_mock::spawn_xhttp_h2_mock;
use super::xhttp_mock::{MockXhttpOpts, next_captured_get, spawn_xhttp_mock};
use super::{lb, make_uplink, probe_disabled};

/// A combined-SS-over-XHTTP uplink whose single `ss_xhttp_url` carries both legs.
fn combined_ss_xhttp_uplink(ss_url: Url) -> UplinkConfig {
    UplinkConfig {
        // Combined mode: `is_combined_ss()` keys off `ss_xhttp_url`, and both
        // `tcp_dial_url()` / `udp_dial_url()` resolve to it. Null the split
        // fields so nothing but the combined URL is dialable.
        ss_xhttp_url: Some(ss_url),
        ss_mode: Some(TransportMode::XhttpH1),
        owf_secret: None,
        owf_url: None,
        owf_mode: TransportMode::XhttpH3,
        owf_cookie_name: String::new(),
        ..make_uplink("combined", "http://unused.example/base")
    }
}

/// The UDP warm-standby refill on a combined-SS uplink must dial the **UDP**
/// leg. Before the fix the refill hard-coded `SsPathKind::Tcp` for every pool,
/// so this token decoded to `Tcp` and the pooled "UDP" stream was really a
/// TCP-leg connection.
#[tokio::test]
async fn combined_ss_udp_standby_refill_dials_udp_leg() {
    let mut mock = spawn_xhttp_mock(MockXhttpOpts::default()).await;

    let mut config = lb();
    config.warm_standby_udp = 1;
    config.warm_standby_tcp = 0;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![combined_ss_xhttp_uplink(mock.url.clone())],
        probe_disabled(),
        config,
    )
    .unwrap();

    manager.maintain_pool(0, TransportKind::Udp).await;

    let request = next_captured_get(&mut mock.captured).await;
    let token = request
        .path
        .rsplit('/')
        .next()
        .expect("combined XHTTP path carries a /{token} segment");
    assert_eq!(
        decode_kind(token),
        SsPathKind::Udp,
        "UDP standby refill must dial the combined-SS UDP leg, got path {:?}",
        request.path,
    );

    let _ = mock.shutdown.send(());
    mock.task.abort();
}

/// The warm-standby refill dial must register a loss probe like every sibling
/// dial site (`connect_tcp_ws_fresh_internal`,
/// `acquire_udp_standby_or_connect_with_store`, and the VLESS-UDP sites). This
/// pool is the majority producer of user carriers, so skipping it here silently
/// thins the dataset the whole carrier-loss feature exists to collect.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn refill_registers_a_carrier_loss_probe() {
    let mock = spawn_xhttp_h2_mock(MockXhttpOpts::default()).await;

    let mut config = lb();
    config.warm_standby_tcp = 1;
    config.warm_standby_udp = 0;
    let mut uplink = make_uplink("standby", mock.url.as_str());
    uplink.tcp_mode = TransportMode::XhttpH2;
    let manager =
        UplinkManager::new_for_test("test", vec![uplink], probe_disabled(), config).unwrap();

    manager.maintain_pool(0, TransportKind::Tcp).await;

    assert_eq!(
        manager.inner.carrier_loss[0].lock().len(),
        1,
        "the pooled dial must register its carrier's loss probe",
    );

    let _ = mock.shutdown.send(());
    mock.task.abort();
}

/// Sibling check that the TCP pool still dials the TCP leg — guards against a
/// fix that flips the discriminator the wrong way.
#[tokio::test]
async fn combined_ss_tcp_standby_refill_dials_tcp_leg() {
    let mut mock = spawn_xhttp_mock(MockXhttpOpts::default()).await;

    let mut config = lb();
    config.warm_standby_tcp = 1;
    config.warm_standby_udp = 0;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![combined_ss_xhttp_uplink(mock.url.clone())],
        probe_disabled(),
        config,
    )
    .unwrap();

    manager.maintain_pool(0, TransportKind::Tcp).await;

    let request = next_captured_get(&mut mock.captured).await;
    let token = request
        .path
        .rsplit('/')
        .next()
        .expect("combined XHTTP path carries a /{token} segment");
    assert_eq!(
        decode_kind(token),
        SsPathKind::Tcp,
        "TCP standby refill must dial the combined-SS TCP leg, got path {:?}",
        request.path,
    );

    let _ = mock.shutdown.send(());
    mock.task.abort();
}

#[tokio::test]
async fn tcp_standby_validation_replaces_a_closed_idle_xhttp_connection() {
    let mut mock = spawn_xhttp_mock(MockXhttpOpts {
        close_first_after: Some(Duration::from_millis(50)),
        ..MockXhttpOpts::default()
    })
    .await;

    let mut config = lb();
    config.warm_standby_tcp = 1;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![make_uplink("tcp-standby", mock.url.as_str())],
        probe_disabled(),
        config,
    )
    .unwrap();

    manager.maintain_pool(0, TransportKind::Tcp).await;
    let _ = next_captured_get(&mut mock.captured).await;
    assert_eq!(mock.accepted.load(Ordering::SeqCst), 1);

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            manager.maintain_pool(0, TransportKind::Tcp).await;
            let snapshot = manager.snapshot().await;
            if mock.accepted.load(Ordering::SeqCst) >= 2
                && snapshot.uplinks[0].standby_tcp_ready == 1
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("TCP XHTTP standby should be replaced after the server closes its idle GET");

    let _ = mock.shutdown.send(());
    mock.task.abort();
}

#[tokio::test]
async fn udp_standby_validation_replaces_a_closed_idle_xhttp_connection() {
    let mut mock = spawn_xhttp_mock(MockXhttpOpts {
        close_first_after: Some(Duration::from_millis(50)),
        ..MockXhttpOpts::default()
    })
    .await;

    let mut config = lb();
    config.warm_standby_udp = 1;
    let manager = UplinkManager::new_for_test(
        "test",
        vec![make_uplink("udp-standby", mock.url.as_str())],
        probe_disabled(),
        config,
    )
    .unwrap();

    manager.maintain_pool(0, TransportKind::Udp).await;
    let _ = next_captured_get(&mut mock.captured).await;
    assert_eq!(mock.accepted.load(Ordering::SeqCst), 1);

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            manager.maintain_pool(0, TransportKind::Udp).await;
            let snapshot = manager.snapshot().await;
            if mock.accepted.load(Ordering::SeqCst) >= 2
                && snapshot.uplinks[0].standby_udp_ready == 1
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("UDP XHTTP standby should be replaced after the server closes its idle GET");

    let _ = mock.shutdown.send(());
    mock.task.abort();
}

/// Taking from a pool whose head entries went stale must schedule exactly ONE
/// refill, and that refill must restore the pool to `desired`.
///
/// The take path used to spawn a refill task per `pop_front()`, so walking past
/// K stale entries fired K+1 tasks — each resolving a standby context (a status
/// read) and bouncing off the refill mutex with nothing to do, because the first
/// task had already refilled the pool. The single refill has to cover every slot
/// the walk drained, not just the entry handed to the caller.
#[tokio::test]
async fn stale_pool_entries_schedule_a_single_refill() {
    const DESIRED: usize = 3;
    const STALE: usize = 2;

    let mock = spawn_xhttp_mock(MockXhttpOpts {
        minted: Vec::new(),
        stale_first: STALE,
        close_first_after: None,
    })
    .await;

    let mut config = lb();
    config.warm_standby_tcp = DESIRED;
    config.warm_standby_udp = 0;
    let uplink = make_uplink("standby", mock.url.as_str());
    let manager =
        UplinkManager::new_for_test("test", vec![uplink.clone()], probe_disabled(), config)
            .unwrap();

    // Fill the pool: the first STALE entries land dead (server hung up), the
    // rest are live.
    manager.maintain_pool(0, TransportKind::Tcp).await;
    assert_eq!(manager.inner.standby_pools[0].tcp.len_hint(), DESIRED);
    // Let the server's empty-body completion reach the pooled streams so the
    // peek sees them ended.
    tokio::time::sleep(Duration::from_millis(200)).await;

    let candidate = UplinkCandidate { index: 0, uplink: uplink.into() };
    let taken = manager.try_take_tcp_standby(&candidate, 0).await;
    assert!(
        taken.is_some(),
        "the take must walk past the {STALE} stale entries and hand out the live one",
    );

    assert_eq!(
        manager.inner.standby_pools[0]
            .refill_gate(TransportKind::Tcp)
            .spawned(),
        1,
        "one take must schedule one refill, however many stale entries it discarded",
    );

    // The single refill covers every drained slot, so the pool converges back to
    // `desired` (the taken stream is not returned to the pool).
    let refilled = tokio::time::timeout(Duration::from_secs(5), async {
        while manager.inner.standby_pools[0].tcp.len_hint() < DESIRED {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        refilled.is_ok(),
        "the refill must restore the pool to {DESIRED}, got {}",
        manager.inner.standby_pools[0].tcp.len_hint(),
    );
    assert_eq!(
        manager.inner.standby_pools[0]
            .refill_gate(TransportKind::Tcp)
            .spawned(),
        1,
        "refilling must not schedule further refills",
    );
    // Staging dialed DESIRED, the refill re-dialed the drained slots.
    assert_eq!(mock.accepted.load(Ordering::SeqCst), 2 * DESIRED);

    let _ = mock.shutdown.send(());
    mock.task.abort();
}
