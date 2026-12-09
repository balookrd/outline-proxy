use std::net::{Ipv4Addr, Ipv6Addr};

use bytes::{Bytes, BytesMut};
use proptest::prelude::*;

use crate::owf::{
    H2_DATA_PAYLOAD_MAX, MAX_FRAME_LEN, MAX_PRE_OPEN_PAD_BYTES, OWF_VERSION, OwfDecodeError,
    OwfFrame, OwfFrameEncoder, OwfOpenMode, OwfOpenOk, OwfOpenStatus, OwfResetCode, OwfResumeHit,
    OwfStreamDecoder, encode_frame_into,
};
use crate::resume::SessionId;
use crate::target::TargetAddr;

fn arb_target_addr() -> impl Strategy<Value = TargetAddr> {
    prop_oneof![
        (any::<[u8; 4]>(), any::<u16>())
            .prop_map(|(ip, port)| TargetAddr::IpV4(Ipv4Addr::from(ip), port)),
        (any::<[u8; 16]>(), any::<u16>())
            .prop_map(|(ip, port)| TargetAddr::IpV6(Ipv6Addr::from(ip), port)),
        ("[a-z0-9]{1,24}\\.[a-z]{2,6}", any::<u16>())
            .prop_map(|(host, port)| TargetAddr::Domain(host, port)),
    ]
}

fn arb_session_id() -> impl Strategy<Value = SessionId> {
    any::<[u8; 16]>().prop_map(SessionId::from_bytes)
}

fn arb_open_mode() -> impl Strategy<Value = OwfOpenMode> {
    prop_oneof![
        (
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
            arb_target_addr(),
            prop::option::of(arb_session_id()),
        )
            .prop_map(|(is_udp, resume_capable, dgram_capable, target, home_affinity)| {
                OwfOpenMode::Fresh {
                    is_udp,
                    resume_capable,
                    dgram_capable: is_udp && dgram_capable,
                    target,
                    home_affinity,
                }
            }),
        (any::<bool>(), any::<bool>(), arb_session_id(), 0u64..=1_000_000_000).prop_map(
            |(is_udp, dgram_capable, session_id, down_acked)| OwfOpenMode::Resume {
                is_udp,
                dgram_capable: is_udp && dgram_capable,
                session_id,
                down_acked: if is_udp { 0 } else { down_acked },
            }
        ),
    ]
}

fn arb_open_ok() -> impl Strategy<Value = OwfOpenOk> {
    let statuses = prop_oneof![
        Just(OwfOpenStatus::Ok),
        Just(OwfOpenStatus::ConnectRefused),
        Just(OwfOpenStatus::ConnectTimeout),
        Just(OwfOpenStatus::DnsNxdomain),
        Just(OwfOpenStatus::TargetDeniedOrUnreachable),
        Just(OwfOpenStatus::ResumeMiss),
        Just(OwfOpenStatus::UnsupportedVersion),
        Just(OwfOpenStatus::ResumeTruncated),
    ];
    (
        statuses,
        prop::option::of(arb_session_id()),
        prop::option::of(prop_oneof![
            (0u64..=1_000_000_000, 0u64..=1_000_000_000)
                .prop_map(|(up_acked, replay_len)| OwfResumeHit::Tcp { up_acked, replay_len }),
            Just(OwfResumeHit::Udp),
        ]),
        any::<bool>(),
    )
        .prop_map(|(status, issued_session, resume_hit, dgram_ok)| {
            if status != OwfOpenStatus::Ok {
                OwfOpenOk {
                    status,
                    issued_session: None,
                    resume_hit: None,
                    dgram_ok: false,
                }
            } else {
                OwfOpenOk {
                    status,
                    issued_session,
                    resume_hit,
                    dgram_ok,
                }
            }
        })
}

fn decode_with_chunks(
    decoder: &mut OwfStreamDecoder,
    wire: &[u8],
    chunk_sizes: &[usize],
) -> Result<Vec<OwfFrame>, OwfDecodeError> {
    let mut buf = BytesMut::new();
    let mut out = Vec::new();
    let mut offset = 0usize;
    let mut chunk_iter = chunk_sizes.iter().copied().cycle();

    while offset < wire.len() {
        let step = chunk_iter.next().unwrap_or(1).max(1);
        let end = (offset + step).min(wire.len());
        buf.extend_from_slice(&wire[offset..end]);
        offset = end;
        while let Some(frame) = decoder.decode(&mut buf)? {
            out.push(frame);
        }
    }
    assert!(buf.is_empty());
    Ok(out)
}

proptest! {
    #[test]
    fn proptest_roundtrip_all_owf_frames(
        open in arb_open_mode(),
        open_ok in arb_open_ok(),
        data_len in 1usize..=MAX_FRAME_LEN,
        pad_len in 0usize..=MAX_FRAME_LEN,
        udp_target in prop::option::of(arb_target_addr()),
        udp_payload in prop::collection::vec(any::<u8>(), 0..=1400),
        reset_code in prop_oneof![
            Just(OwfResetCode::Abort),
            Just(OwfResetCode::ProtocolError),
            Just(OwfResetCode::UpstreamReset),
            Just(OwfResetCode::ResourceLimit),
        ],
        chunk_sizes in prop::collection::vec(1usize..=64, 1..=16),
    ) {
        let data_frame = OwfFrame::Data(Bytes::from(vec![0x5a; data_len]));
        let pad_frame = OwfFrame::Pad(pad_len);
        let udp_frame = OwfFrame::Udp {
            target: udp_target,
            payload: Bytes::from(udp_payload),
        };
        let reset_frame = OwfFrame::Reset(reset_code);

        // Stream starting with OPEN
        let frames_c2s = vec![
            OwfFrame::Open(open),
            data_frame.clone(),
            pad_frame.clone(),
            udp_frame.clone(),
            OwfFrame::Fin,
            reset_frame.clone(),
        ];
        let mut wire = BytesMut::new();
        for f in &frames_c2s {
            encode_frame_into(f, &mut wire);
        }
        let mut dec = OwfStreamDecoder::new();
        let decoded = decode_with_chunks(&mut dec, &wire, &chunk_sizes).unwrap();
        prop_assert_eq!(decoded, frames_c2s);

        // Stream starting with OPEN_OK
        let frames_s2c = vec![
            OwfFrame::OpenOk(open_ok),
            data_frame,
            pad_frame,
            udp_frame,
            OwfFrame::Fin,
            reset_frame,
        ];
        let mut wire_s2c = BytesMut::new();
        for f in &frames_s2c {
            encode_frame_into(f, &mut wire_s2c);
        }
        let mut dec_s2c = OwfStreamDecoder::new();
        let decoded_s2c = decode_with_chunks(&mut dec_s2c, &wire_s2c, &chunk_sizes).unwrap();
        prop_assert_eq!(decoded_s2c, frames_s2c);
    }
}

#[test]
fn decoder_enforces_max_frame_len_and_pre_open_pad_budget() {
    // Frame with len = 16_384 (> MAX_FRAME_LEN = 16_383) must fail immediately.
    // 4-byte QUIC varint for 16_384 is 0x8000_4000.
    let mut dec = OwfStreamDecoder::new();
    let mut buf = BytesMut::from(&[0x00, 0x80, 0x00, 0x40, 0x00][..]);
    assert!(matches!(dec.decode(&mut buf), Err(OwfDecodeError::ProtocolViolation(_))));

    // Pre-open PAD budget: 16_384 allowed across frames, > 16_384 rejected.
    let mut dec = OwfStreamDecoder::new();
    let mut ok_pad = BytesMut::new();
    encode_frame_into(&OwfFrame::Pad(MAX_FRAME_LEN), &mut ok_pad);
    encode_frame_into(&OwfFrame::Pad(MAX_PRE_OPEN_PAD_BYTES - MAX_FRAME_LEN), &mut ok_pad);
    assert_eq!(dec.decode(&mut ok_pad).unwrap(), Some(OwfFrame::Pad(MAX_FRAME_LEN)));
    assert_eq!(
        dec.decode(&mut ok_pad).unwrap(),
        Some(OwfFrame::Pad(MAX_PRE_OPEN_PAD_BYTES - MAX_FRAME_LEN))
    );

    let mut extra_pad = BytesMut::new();
    encode_frame_into(&OwfFrame::Pad(1), &mut extra_pad);
    assert!(matches!(dec.decode(&mut extra_pad), Err(OwfDecodeError::ProtocolViolation(_))));

    // Empty DATA is rejected.
    let mut dec = OwfStreamDecoder::new();
    let mut open_wire = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: false,
            dgram_capable: false,
            target: TargetAddr::Domain("example.com".into(), 443),
            home_affinity: None,
        }),
        &mut open_wire,
    );
    assert!(dec.decode(&mut open_wire).unwrap().is_some());

    let mut empty_data = BytesMut::from(&[0x00, 0x00][..]);
    assert!(matches!(dec.decode(&mut empty_data), Err(OwfDecodeError::ProtocolViolation(_))));

    // Unsupported OPEN version yields UnsupportedVersion error.
    let mut dec = OwfStreamDecoder::new();
    let mut bad_open = BytesMut::from(&[0x02, 0x02, OWF_VERSION + 1, 0x00][..]);
    assert!(
        matches!(dec.decode(&mut bad_open), Err(OwfDecodeError::UnsupportedVersion(v)) if v == OWF_VERSION + 1)
    );
}

#[test]
fn h2_record_packer_caps_every_record_at_h2_data_payload_max() {
    let open = OwfFrame::Open(OwfOpenMode::Fresh {
        is_udp: false,
        resume_capable: true,
        dgram_capable: false,
        target: TargetAddr::Domain("example.com".into(), 443),
        home_affinity: None,
    });
    let big_data = vec![0x77; 40_000];
    let records = OwfFrameEncoder::pack_h2_record(Some(&open), &big_data, 128);
    assert!(records.len() >= 3);
    for rec in &records {
        assert!(
            rec.len() <= H2_DATA_PAYLOAD_MAX,
            "record len {} > {}",
            rec.len(),
            H2_DATA_PAYLOAD_MAX
        );
    }

    let mut combined = BytesMut::new();
    for rec in records {
        combined.extend_from_slice(&rec);
    }
    let mut dec = OwfStreamDecoder::new();
    let mut reassembled = Vec::new();
    let mut saw_open = false;
    while let Some(frame) = dec.decode(&mut combined).unwrap() {
        match frame {
            OwfFrame::Open(_) => saw_open = true,
            OwfFrame::Data(chunk) => reassembled.extend_from_slice(&chunk),
            OwfFrame::Pad(_) => {},
            other => panic!("unexpected frame: {other:?}"),
        }
    }
    assert!(saw_open);
    assert_eq!(reassembled, big_data);
}

#[test]
fn decoder_rejects_data_udp_and_second_fin_after_fin() {
    let open = OwfFrame::Open(OwfOpenMode::Fresh {
        is_udp: true,
        resume_capable: false,
        dgram_capable: false,
        target: TargetAddr::Domain("example.com".into(), 443),
        home_affinity: None,
    });

    // After OPEN + FIN, PAD and RESET remain allowed.
    let mut wire = BytesMut::new();
    encode_frame_into(&open, &mut wire);
    encode_frame_into(&OwfFrame::Fin, &mut wire);
    encode_frame_into(&OwfFrame::Pad(8), &mut wire);
    encode_frame_into(&OwfFrame::Reset(OwfResetCode::Abort), &mut wire);

    let mut dec = OwfStreamDecoder::new();
    assert!(matches!(dec.decode(&mut wire).unwrap(), Some(OwfFrame::Open(_))));
    assert_eq!(dec.decode(&mut wire).unwrap(), Some(OwfFrame::Fin));
    assert_eq!(dec.decode(&mut wire).unwrap(), Some(OwfFrame::Pad(8)));
    assert_eq!(dec.decode(&mut wire).unwrap(), Some(OwfFrame::Reset(OwfResetCode::Abort)));
    assert!(wire.is_empty());

    // DATA after FIN is rejected.
    let mut after_fin = BytesMut::new();
    encode_frame_into(&open, &mut after_fin);
    encode_frame_into(&OwfFrame::Fin, &mut after_fin);
    encode_frame_into(&OwfFrame::Data(Bytes::from_static(b"late")), &mut after_fin);
    let mut dec = OwfStreamDecoder::new();
    assert!(dec.decode(&mut after_fin).unwrap().is_some());
    assert_eq!(dec.decode(&mut after_fin).unwrap(), Some(OwfFrame::Fin));
    assert!(matches!(dec.decode(&mut after_fin), Err(OwfDecodeError::ProtocolViolation(_))));

    // UDP after FIN is rejected.
    let mut after_fin = BytesMut::new();
    encode_frame_into(&open, &mut after_fin);
    encode_frame_into(&OwfFrame::Fin, &mut after_fin);
    encode_frame_into(
        &OwfFrame::Udp {
            target: None,
            payload: Bytes::from_static(b"pkt"),
        },
        &mut after_fin,
    );
    let mut dec = OwfStreamDecoder::new();
    assert!(dec.decode(&mut after_fin).unwrap().is_some());
    assert_eq!(dec.decode(&mut after_fin).unwrap(), Some(OwfFrame::Fin));
    assert!(matches!(dec.decode(&mut after_fin), Err(OwfDecodeError::ProtocolViolation(_))));

    // Second FIN after FIN is rejected.
    let mut after_fin = BytesMut::new();
    encode_frame_into(&open, &mut after_fin);
    encode_frame_into(&OwfFrame::Fin, &mut after_fin);
    encode_frame_into(&OwfFrame::Fin, &mut after_fin);
    let mut dec = OwfStreamDecoder::new();
    assert!(dec.decode(&mut after_fin).unwrap().is_some());
    assert_eq!(dec.decode(&mut after_fin).unwrap(), Some(OwfFrame::Fin));
    assert!(matches!(dec.decode(&mut after_fin), Err(OwfDecodeError::ProtocolViolation(_))));
}

#[test]
fn pad_frame_payload_is_random_not_all_zeros() {
    let mut buf = BytesMut::new();
    encode_frame_into(&OwfFrame::Pad(64), &mut buf);
    // 1 byte type + 2 bytes varint(64) + 64 bytes body = 67 bytes.
    assert_eq!(buf.len(), 67);
    let payload = &buf[3..];
    assert!(payload.iter().any(|&b| b != 0), "PAD payload must be random, not all zeros");
}
