use super::{H3ConnectionKey, choose_slot};
use crate::fingerprint_profile::{TlsFingerprint, dial_tls_family, with_dial_fingerprint};
use crate::shared_cache::should_reuse_connection;

const MIN: u8 = 4;
const CAP: u64 = 32;
const TLS: TlsFingerprint = TlsFingerprint::Chromium;

#[test]
fn h3_shared_connection_key_distinguishes_server_name_port_fwmark_and_dscp() {
    let none = crate::SocketMark::default();
    let base = H3ConnectionKey::with_slot("example.com", 443, none, false, 0, TLS);

    assert_eq!(base, H3ConnectionKey::with_slot("example.com", 443, none, false, 0, TLS));
    assert_ne!(base, H3ConnectionKey::with_slot("example.net", 443, none, false, 0, TLS));
    assert_ne!(
        base,
        H3ConnectionKey::with_slot(
            "example.com",
            443,
            crate::SocketMark::with_fwmark(Some(100)),
            false,
            0,
            TLS
        )
    );
    let dscp_59 = H3ConnectionKey::with_slot(
        "example.com",
        443,
        crate::SocketMark::with_dscp(Some(59)),
        false,
        0,
        TLS,
    );
    let dscp_40 = H3ConnectionKey::with_slot(
        "example.com",
        443,
        crate::SocketMark::with_dscp(Some(40)),
        false,
        0,
        TLS,
    );
    assert_ne!(base, dscp_59);
    assert_ne!(dscp_59, dscp_40);
    assert_ne!(base.pool(), dscp_59.pool());
    assert_ne!(dscp_59.pool(), dscp_40.pool());
    assert_ne!(base, H3ConnectionKey::with_slot("example.com", 8443, none, false, 0, TLS));
}

/// A carrier dialed with UDP GSO must not serve a dial that asked to stay off
/// it (and vice versa): the two sockets send differently.
#[test]
fn h3_shared_connection_key_distinguishes_disable_udp_gso() {
    let mark = crate::SocketMark::with_fwmark(Some(18));
    let base = H3ConnectionKey::with_slot("example.com", 443, mark, false, 0, TLS);
    let no_gso = H3ConnectionKey::with_slot("example.com", 443, mark, true, 0, TLS);
    assert_ne!(base, no_gso);
    assert_ne!(base.pool(), no_gso.pool(), "GSO and no-GSO carriers are separate pools");
}

#[tokio::test]
async fn client_endpoint_without_udp_gso_binds() {
    let bind: std::net::SocketAddr = "127.0.0.1:0".parse().unwrap();
    let endpoint = super::client_endpoint(
        bind,
        crate::SocketMark::default(),
        true,
        outline_metrics::H3_ENDPOINT_KIND_WS,
    )
    .expect("endpoint without GSO");
    assert_eq!(endpoint.local_addr().expect("local addr").ip(), bind.ip());
}

#[test]
fn h3_connection_key_distinguishes_carrier_slots() {
    // Distinct carrier slots must hash/compare unequal so each occupies its own
    // registry entry — that independence is what bounds the reconnect blast
    // radius when one carrier collapses.
    let none = crate::SocketMark::default();
    let slot0 = H3ConnectionKey::with_slot("example.com", 443, none, false, 0, TLS);
    let slot1 = H3ConnectionKey::with_slot("example.com", 443, none, false, 1, TLS);
    assert_ne!(slot0, slot1);
    assert_eq!(slot0, H3ConnectionKey::with_slot("example.com", 443, none, false, 0, TLS));
}

#[test]
fn choose_slot_grows_to_min_carriers_for_isolation() {
    // Below the MIN floor the picker opens a fresh empty slot rather than
    // packing onto an existing carrier — that is what isolates a long-lived SSE
    // from the bulk of the traffic on a lightly-loaded host.
    assert_eq!(choose_slot(&[None, None, None, None], MIN, CAP), 0);
    assert_eq!(choose_slot(&[Some(1), None, None, None], MIN, CAP), 1);
    assert_eq!(choose_slot(&[Some(1), Some(1), None, None], MIN, CAP), 2);
    // Even a nearly-idle carrier (active 0) does not stop the floor from growing.
    assert_eq!(choose_slot(&[Some(0), Some(0), Some(0), None, None], MIN, CAP), 3);
}

#[test]
fn choose_slot_packs_least_loaded_once_at_floor() {
    // At the floor the picker balances load; ties resolve to the lowest slot.
    assert_eq!(choose_slot(&[Some(2), Some(2), Some(2), Some(2)], MIN, CAP), 0);
    assert_eq!(choose_slot(&[Some(3), Some(1), Some(2), Some(2)], MIN, CAP), 1);
}

#[test]
fn choose_slot_grows_when_all_carriers_at_cap() {
    // Floor met and every populated carrier saturated → open a new carrier.
    let loads = [Some(CAP), Some(CAP), Some(CAP), Some(CAP), None, None];
    assert_eq!(choose_slot(&loads, MIN, CAP), 4);
}

#[test]
fn choose_slot_soft_overflows_when_pool_full() {
    // Every slot populated and at/over CAP (MAX carriers reached) → soft-overflow
    // onto the least-loaded carrier overall; ties resolve to the lowest slot.
    let loads = [Some(CAP + 1), Some(CAP), Some(CAP + 2), Some(CAP)];
    assert_eq!(choose_slot(&loads, MIN, CAP), 1);
}

#[test]
fn probe_sources_do_not_reuse_shared_h3_connections() {
    assert!(should_reuse_connection("socks_tcp"));
    assert!(should_reuse_connection("standby_udp"));
    assert!(!should_reuse_connection("probe_ws"));
    assert!(!should_reuse_connection("probe_http"));
}

#[tokio::test]
async fn fresh_dials_bind_distinct_local_ports() {
    // Every fresh H3 dial must leave from its own UDP socket so a NAT
    // translation stuck on a previous source port can never pin new dials
    // to a dead path (a router that re-created its port-forward keeps the
    // old UDP mapping alive as long as packets keep flowing through it).
    let bind: std::net::SocketAddr = "0.0.0.0:0".parse().unwrap();
    let none = crate::SocketMark::default();
    let a = super::client_endpoint(bind, none, false, outline_metrics::H3_ENDPOINT_KIND_WS)
        .expect("first endpoint");
    let b = super::client_endpoint(bind, none, false, outline_metrics::H3_ENDPOINT_KIND_WS)
        .expect("second endpoint");
    let port_a = a.local_addr().expect("local addr a").port();
    let port_b = b.local_addr().expect("local addr b").port();
    assert_ne!(port_a, port_b, "two fresh dials must not share a local UDP port");
}

#[test]
fn h3_connection_key_distinguishes_browser_families() {
    let none = crate::SocketMark::default();
    let key = |tls| H3ConnectionKey::with_slot("example.com", 443, none, false, 0, tls);
    assert_ne!(key(TlsFingerprint::Chromium), key(TlsFingerprint::Firefox));
    assert_ne!(key(TlsFingerprint::Firefox), key(TlsFingerprint::Safari));
    assert_eq!(key(TlsFingerprint::Firefox), key(TlsFingerprint::Firefox));
}

#[test]
fn h3_pool_groups_slots_of_one_family_and_separates_families() {
    let none = crate::SocketMark::default();
    let key = |slot, tls| H3ConnectionKey::with_slot("example.com", 443, none, false, slot, tls);
    // Slots of one family are one pool (reaper census, slot loads).
    assert_eq!(key(0, TlsFingerprint::Firefox).pool(), key(3, TlsFingerprint::Firefox).pool());
    // Another family is another pool: it cannot count towards or evict the
    // first family's warm floor.
    assert_ne!(key(0, TlsFingerprint::Firefox).pool(), key(0, TlsFingerprint::Chromium).pool());
}

#[tokio::test]
async fn dial_family_defaults_to_chromium_and_follows_the_pinned_one() {
    // No profile: the Chromium hello is what is sent, so it is the Chromium key.
    assert_eq!(dial_tls_family(), TlsFingerprint::Chromium);
    with_dial_fingerprint(None, async {
        assert_eq!(dial_tls_family(), TlsFingerprint::Chromium);
    })
    .await;
    with_dial_fingerprint(Some(TlsFingerprint::Chromium), async {
        assert_eq!(dial_tls_family(), TlsFingerprint::Chromium);
    })
    .await;
    with_dial_fingerprint(Some(TlsFingerprint::Safari), async {
        assert_eq!(dial_tls_family(), TlsFingerprint::Safari);
    })
    .await;
}

#[test]
fn h3_carrier_max_age_is_jittered_within_bounds() {
    let mut seen = std::collections::HashSet::new();
    for _ in 0..64 {
        let d = crate::quic::sample_h3_carrier_max_age();
        assert!(
            d >= crate::quic::H3_CARRIER_MAX_AGE_MIN && d <= crate::quic::H3_CARRIER_MAX_AGE_MAX,
            "sampled max age {d:?} out of bounds",
        );
        seen.insert(d);
    }
    assert!(
        seen.len() > 1,
        "sampled max ages must be jittered so sibling slots do not expire in unison"
    );
}
