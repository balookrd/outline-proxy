use std::net::{Ipv4Addr, Ipv6Addr};

use bytes::Bytes;
use proptest::prelude::*;

use crate::TargetAddr;
use crate::owf::datagram::{
    OwfDatagramDecodeError, OwfDatagramEncodeError, OwfDecodedDatagram, decode_owf_h3_datagram,
    decode_owf_h3_datagram_body, encode_owf_h3_datagram, owf_h3_datagram_overhead,
};

#[test]
fn owf_h3_datagram_overhead_is_2_to_3_bytes_without_addr_or_pad() {
    assert_eq!(owf_h3_datagram_overhead(0, None, (0, 0)), 2);
    assert_eq!(owf_h3_datagram_overhead(64, None, (0, 0)), 3);

    let mut out = Vec::new();
    encode_owf_h3_datagram(0, None, &[0xaa; 1250], (0, 0), usize::MAX, &mut out).unwrap();
    assert_eq!(out.len(), 1252);

    out.clear();
    encode_owf_h3_datagram(64, None, &[0xbb; 1250], (0, 0), usize::MAX, &mut out).unwrap();
    assert_eq!(out.len(), 1253);

    let v4 = TargetAddr::IpV4(Ipv4Addr::new(1, 1, 1, 1), 53);
    let v6 = TargetAddr::IpV6(Ipv6Addr::LOCALHOST, 5353);
    assert_eq!(owf_h3_datagram_overhead(0, Some(&v4), (0, 0)), 2 + 7);
    assert_eq!(owf_h3_datagram_overhead(0, Some(&v6), (0, 0)), 2 + 19);
    assert_eq!(owf_h3_datagram_overhead(0, None, (0, 16)), 2 + 1 + 16);
}

#[test]
fn owf_h3_datagram_roundtrip_with_ipv4_ipv6_and_clamped_pad() {
    let payload = b"hello-udp";

    // No target, pad clamped cleanly when max_datagram_size leaves room for 0 pad bytes
    // overhead without pad = 2, payload = 9 -> 11 bytes exact
    let mut exact = Vec::new();
    encode_owf_h3_datagram(1, None, payload, (10, 20), 11, &mut exact).unwrap();
    assert_eq!(exact.len(), 11);
    let dec = decode_owf_h3_datagram(&exact).unwrap();
    assert_eq!(
        dec,
        OwfDecodedDatagram {
            quarter_stream_id: 1,
            target: None,
            payload: Bytes::from_static(payload),
        }
    );

    // IPv4 target with padding clamped partially
    let v4 = TargetAddr::IpV4(Ipv4Addr::new(8, 8, 8, 8), 53);
    let mut with_v4 = Vec::new();
    encode_owf_h3_datagram(7, Some(&v4), payload, (12, 12), 25, &mut with_v4).unwrap();
    // Base without pad: qsid(1) + flags(1) + v4(7) + payload(9) = 18;
    // max=25 leaves 7 bytes total for pad header + pad -> varint(1) + 6 bytes pad = 25.
    assert_eq!(with_v4.len(), 25);
    let dec_v4 = decode_owf_h3_datagram(&with_v4).unwrap();
    assert_eq!(dec_v4.quarter_stream_id, 7);
    assert_eq!(dec_v4.target, Some(v4));
    assert_eq!(dec_v4.payload.as_ref(), payload);

    // IPv6 target with non-zero padding
    let v6 = TargetAddr::IpV6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888), 443);
    let mut with_v6 = Vec::new();
    encode_owf_h3_datagram(16384, Some(&v6), payload, (8, 8), 1200, &mut with_v6).unwrap();
    let dec_v6 = decode_owf_h3_datagram(&with_v6).unwrap();
    assert_eq!(dec_v6.quarter_stream_id, 16384);
    assert_eq!(dec_v6.target, Some(v6));
    assert_eq!(dec_v6.payload.as_ref(), payload);

    // Fits base without pad, cannot fit even 1 byte of pad + pad_len varint -> omit HAS_PAD
    let mut tight = Vec::new();
    encode_owf_h3_datagram(0, None, payload, (4, 4), 12, &mut tight).unwrap();
    assert_eq!(tight.len(), 11);
    assert_eq!(tight[1] & 0x02, 0);
    let dec_tight = decode_owf_h3_datagram(&tight).unwrap();
    assert_eq!(dec_tight.payload.as_ref(), payload);

    // Stripped quarter_stream_id path (DatagramDemux body)
    let dec_body =
        decode_owf_h3_datagram_body(1, bytes::Bytes::copy_from_slice(&exact[1..])).unwrap();
    assert_eq!(dec_body, dec);
}

#[test]
fn owf_h3_datagram_rejects_domain_target_reserved_flags_and_truncated_input() {
    let domain = TargetAddr::Domain("example.com".to_string(), 53);
    let mut out = Vec::new();
    let err = encode_owf_h3_datagram(0, Some(&domain), b"x", (0, 0), 1200, &mut out).unwrap_err();
    assert_eq!(err, OwfDatagramEncodeError::DomainTargetNotAllowed);

    // Over max_datagram_size for mandatory part
    let err_too_large =
        encode_owf_h3_datagram(0, None, &[1, 2, 3, 4], (0, 0), 5, &mut out).unwrap_err();
    assert_eq!(err_too_large, OwfDatagramEncodeError::ExceedsMaxDatagramSize);

    // Reserved flags bit set (0x04)
    assert_eq!(
        decode_owf_h3_datagram(&[0x00, 0x04, 0xaa]),
        Err(OwfDatagramDecodeError::ProtocolViolation("reserved dgram_flags bits"))
    );

    // Domain ATYP (0x03) inside HAS_ADDR on wire
    let mut domain_wire = vec![0x00, 0x01, 0x03, 0x03, b'a', b'.', b'b', 0x00, 0x35];
    assert_eq!(
        decode_owf_h3_datagram(&domain_wire),
        Err(OwfDatagramDecodeError::ProtocolViolation(
            "domain target not allowed in datagram"
        ))
    );
    domain_wire.truncate(2);
    assert!(matches!(
        decode_owf_h3_datagram(&domain_wire),
        Err(OwfDatagramDecodeError::Truncated)
    ));

    // Empty / truncated
    assert!(matches!(decode_owf_h3_datagram(&[]), Err(OwfDatagramDecodeError::Truncated)));
    assert!(matches!(
        decode_owf_h3_datagram(&[0x00]),
        Err(OwfDatagramDecodeError::Truncated)
    ));

    // Truncated pad
    assert!(matches!(
        decode_owf_h3_datagram(&[0x00, 0x02, 0x05, 0xaa]),
        Err(OwfDatagramDecodeError::Truncated)
    ));
}

#[test]
fn owf_h3_datagram_rejects_zero_pad_with_has_pad_and_non_canonical_varint() {
    // DGRAM_FLAG_HAS_PAD (0x02) with pad_len = 0 must be rejected.
    assert_eq!(
        decode_owf_h3_datagram(&[0x00, 0x02, 0x00, 0xaa]),
        Err(OwfDatagramDecodeError::ProtocolViolation("HAS_PAD with zero pad_len"))
    );

    // Non-canonical 2-byte varint for quarter_stream_id = 0 (0x40, 0x00) must be rejected.
    assert!(matches!(
        decode_owf_h3_datagram(&[0x40, 0x00, 0x00, 0xaa]),
        Err(OwfDatagramDecodeError::ProtocolViolation(_))
    ));

    // Non-canonical 4-byte varint for pad_len = 1 (0x80, 0x00, 0x00, 0x01) must be rejected.
    assert!(matches!(
        decode_owf_h3_datagram(&[0x00, 0x02, 0x80, 0x00, 0x00, 0x01, 0xaa, 0xbb]),
        Err(OwfDatagramDecodeError::ProtocolViolation(_))
    ));
}

#[test]
fn decode_owf_h3_datagram_body_is_zero_copy_slice() {
    use bytes::Bytes;

    let mut out = Vec::new();
    let v4 = TargetAddr::IpV4(Ipv4Addr::new(198, 51, 100, 7), 443);
    encode_owf_h3_datagram(1, Some(&v4), b"zero-copy-payload", (4, 8), 1200, &mut out).unwrap();
    let raw = Bytes::copy_from_slice(&out[1..]);
    let raw_start = raw.as_ptr() as usize;
    let raw_end = raw_start + raw.len();

    let dec = super::super::datagram::decode_owf_h3_datagram_body(1, raw.clone()).unwrap();
    assert_eq!(dec.payload.as_ref(), b"zero-copy-payload");
    let p_start = dec.payload.as_ptr() as usize;
    let p_end = p_start + dec.payload.len();
    assert!(
        p_start >= raw_start && p_end <= raw_end,
        "decoded payload must alias original Bytes buffer without copying"
    );
}

#[test]
fn encode_owf_h3_datagram_bytes_roundtrips_with_deterministic_rng() {
    use rand::{SeedableRng, rngs::StdRng};

    let mut rng = StdRng::seed_from_u64(42);
    let target = TargetAddr::IpV6(Ipv6Addr::LOCALHOST, 5353);
    let encoded = super::super::datagram::encode_owf_h3_datagram_bytes(
        3,
        Some(&target),
        b"hello-h3",
        (2, 10),
        1200,
        &mut rng,
    )
    .unwrap();
    let decoded = decode_owf_h3_datagram(&encoded).unwrap();
    assert_eq!(decoded.quarter_stream_id, 3);
    assert_eq!(decoded.target, Some(target));
    assert_eq!(decoded.payload.as_ref(), b"hello-h3");
}

proptest! {
    #[test]
    fn proptest_owf_h3_datagram_never_panics_on_arbitrary_bytes(data in prop::collection::vec(any::<u8>(), 0..512)) {
        let _ = decode_owf_h3_datagram(&data);
    }
}

#[test]
fn clamp_pad_len_with_huge_room_does_not_overflow_or_exceed_max_varint() {
    use rand::{SeedableRng, rngs::StdRng};

    let mut rng = StdRng::seed_from_u64(1);
    let encoded = super::super::datagram::encode_owf_h3_datagram_bytes(
        1,
        None,
        b"x",
        (0, 8),
        usize::MAX,
        &mut rng,
    )
    .unwrap();
    let decoded = decode_owf_h3_datagram(&encoded).unwrap();
    assert_eq!(decoded.payload.as_ref(), b"x");
}

#[test]
fn owf_h3_datagram_overhead_handles_inverted_and_huge_ranges() {
    use crate::owf::owf_h3_datagram_overhead;

    let normal = owf_h3_datagram_overhead(1, None, (0, 16));
    let inverted = owf_h3_datagram_overhead(1, None, (16, 0));
    assert_eq!(inverted, normal);

    let huge = owf_h3_datagram_overhead(1, None, (0, usize::MAX));
    assert_eq!(huge, usize::MAX);
}
