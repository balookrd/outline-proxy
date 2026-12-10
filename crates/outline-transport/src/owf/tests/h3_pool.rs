use super::{OWF_H3_CARRIER_CAP, OWF_H3_CARRIER_MAX, OWF_H3_CARRIER_MIN, OwfH3Key};
use crate::fingerprint_profile::TlsFingerprint;
use crate::h3::choose_slot;

fn loads(open: &[u64]) -> Vec<Option<u64>> {
    let mut slots: Vec<Option<u64>> = open.iter().copied().map(Some).collect();
    slots.resize(OWF_H3_CARRIER_MAX as usize, None);
    slots
}

fn pick(open: &[u64]) -> u8 {
    choose_slot(&loads(open), OWF_H3_CARRIER_MIN, OWF_H3_CARRIER_CAP)
}

#[test]
fn owf_h3_pool_spreads_to_min_then_packs_until_cap() {
    assert_eq!(pick(&[]), 0);
    assert_eq!(pick(&[1]), 1);
    assert_eq!(pick(&[5, 3]), 1);
    assert_eq!(pick(&[OWF_H3_CARRIER_CAP, OWF_H3_CARRIER_CAP]), 2);
}

#[test]
fn owf_h3_keys_isolate_browser_family_and_dscp() {
    let none = crate::SocketMark::default();
    let k1 = OwfH3Key::new("example.com", 443, none, false, 0, TlsFingerprint::Chromium);
    let k2 = OwfH3Key::new("example.com", 443, none, false, 0, TlsFingerprint::Firefox);
    let k3 = OwfH3Key::new(
        "example.com",
        443,
        crate::SocketMark::with_dscp(Some(46)),
        false,
        0,
        TlsFingerprint::Chromium,
    );
    assert_ne!(k1, k2);
    assert_ne!(k1, k3);
    assert_ne!(k1.pool(), k3.pool());
}
