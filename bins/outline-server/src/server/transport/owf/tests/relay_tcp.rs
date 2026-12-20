use std::collections::HashSet;

use super::{BULK_DOWNLINK_CAP_MAX, BULK_DOWNLINK_CAP_MIN, new_server_shaper, split_bulk_downlink};
use crate::metrics::Protocol;
use crate::server::transport::carrier_padding::draw_in;

#[test]
fn server_shaper_enabled_for_h3_h2_h1_with_covers() {
    for proto in [Protocol::XhttpH3, Protocol::XhttpH2, Protocol::XhttpH1] {
        let mut saw_cover = false;
        for _ in 0..100 {
            let mut shaper = new_server_shaper(proto)
                .unwrap_or_else(|| panic!("expected EarlyShaper for {proto:?}"));
            let plan = shaper.plan(3200, &mut draw_in(&mut rand::rng()));
            assert!(plan.pieces.len() >= 2, "{proto:?} must split 3200-byte server flight");
            if !plan.covers.is_empty() {
                saw_cover = true;
            }
        }
        assert!(saw_cover, "{proto:?} server shaper must emit lead-in covers");
    }
}

#[test]
fn split_bulk_downlink_randomizes_cap_below_16kib() {
    let payload: Vec<u8> = (0..16_384).map(|i| (i % 251) as u8).collect();
    let mut first_lens = HashSet::new();
    for _ in 0..32 {
        let parts = split_bulk_downlink(&payload);
        assert!(parts.len() >= 2, "16 KiB bulk chunk must split below 15360 B ceiling");
        assert!(
            (BULK_DOWNLINK_CAP_MIN..=BULK_DOWNLINK_CAP_MAX).contains(&parts[0].len()),
            "first slice len {} out of [{BULK_DOWNLINK_CAP_MIN}..={BULK_DOWNLINK_CAP_MAX}]",
            parts[0].len()
        );
        for part in &parts {
            assert!(part.len() <= BULK_DOWNLINK_CAP_MAX);
        }
        let reassembled: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
        assert_eq!(reassembled, payload);
        first_lens.insert(parts[0].len());
    }
    assert!(first_lens.len() > 1, "bulk downlink ceiling must vary randomly across chunks");

    // Small chunks (<= 8192 B) stay intact as a single slice.
    let small = vec![0x42; BULK_DOWNLINK_CAP_MIN];
    let small_parts = split_bulk_downlink(&small);
    assert_eq!(small_parts.len(), 1);
    assert_eq!(small_parts[0], small.as_slice());
}
