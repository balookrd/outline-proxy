use std::net::{Ipv4Addr, Ipv6Addr};

use bytes::{Bytes, BytesMut};
use proptest::prelude::*;

use crate::owf::{
    H2_DATA_PAYLOAD_MAX, MAX_FRAME_LEN, MAX_PRE_OPEN_PAD_BYTES, OWF_VERSION, OwfDecodeError,
    OwfDeviceId, OwfDeviceIdParseError, OwfFrame, OwfFrameEncoder, OwfOpenMode, OwfOpenOk,
    OwfOpenStatus, OwfResetCode, OwfResumeHit, OwfStreamDecoder, try_encode_frame_into,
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

fn arb_device_id() -> impl Strategy<Value = OwfDeviceId> {
    any::<[u8; 8]>().prop_map(OwfDeviceId)
}

fn arb_open_mode() -> impl Strategy<Value = OwfOpenMode> {
    prop_oneof![
        (
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
            arb_target_addr(),
            prop::option::of(arb_session_id()),
            prop::option::of(arb_device_id()),
        )
            .prop_map(
                |(is_udp, resume_capable, dgram_capable, target, home_affinity, device_id)| {
                    OwfOpenMode::Fresh {
                        is_udp,
                        resume_capable,
                        dgram_capable: is_udp && dgram_capable,
                        target,
                        home_affinity,
                        device_id,
                    }
                }
            ),
        (
            any::<bool>(),
            any::<bool>(),
            arb_session_id(),
            0u64..=1_000_000_000,
            prop::option::of(arb_device_id()),
        )
            .prop_map(|(is_udp, dgram_capable, session_id, down_acked, device_id)| {
                OwfOpenMode::Resume {
                    is_udp,
                    dgram_capable: is_udp && dgram_capable,
                    session_id,
                    down_acked: if is_udp { 0 } else { down_acked },
                    device_id,
                }
            }),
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
            let is_reset = matches!(frame, OwfFrame::Reset(_));
            out.push(frame);
            if is_reset {
                break;
            }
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
        pad_len in 1usize..=MAX_FRAME_LEN,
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

        // TCP stream starting with OPEN and OPEN_OK
        let open_tcp = match open.clone() {
            OwfOpenMode::Fresh { target, home_affinity, device_id, .. } => OwfOpenMode::Fresh {
                is_udp: false,
                resume_capable: false,
                dgram_capable: false,
                target,
                home_affinity,
                device_id,
            },
            OwfOpenMode::Resume { session_id, down_acked, device_id, .. } => OwfOpenMode::Resume {
                is_udp: false,
                dgram_capable: false,
                session_id,
                down_acked,
                device_id,
            },
            OwfOpenMode::CancelResume { .. } | OwfOpenMode::Diagnostics(_) => unreachable!("traffic OPEN generator"),
        };
        let frames_c2s_tcp = vec![
            OwfFrame::Open(open_tcp),
            data_frame.clone(),
            pad_frame.clone(),
            OwfFrame::Fin,
            reset_frame.clone(),
        ];
        let mut wire = BytesMut::new();
        for f in &frames_c2s_tcp {
            try_encode_frame_into(f, &mut wire).unwrap();
        }
        let mut dec = OwfStreamDecoder::new();
        let decoded = decode_with_chunks(&mut dec, &wire, &chunk_sizes).unwrap();
        prop_assert_eq!(decoded, frames_c2s_tcp);

        let mut open_ok_tcp = open_ok.clone();
        open_ok_tcp.dgram_ok = false;
        if matches!(open_ok_tcp.resume_hit, Some(OwfResumeHit::Udp)) {
            open_ok_tcp.resume_hit = Some(OwfResumeHit::Tcp { up_acked: 0, replay_len: 0 });
        }
        let frames_s2c_tcp = vec![
            OwfFrame::OpenOk(open_ok_tcp),
            data_frame,
            pad_frame.clone(),
            OwfFrame::Fin,
            reset_frame.clone(),
        ];
        wire.clear();
        for f in &frames_s2c_tcp {
            try_encode_frame_into(f, &mut wire).unwrap();
        }
        let mut dec = OwfStreamDecoder::new_for_response(false);
        let decoded = decode_with_chunks(&mut dec, &wire, &chunk_sizes).unwrap();
        prop_assert_eq!(decoded, frames_s2c_tcp);

        // UDP stream starting with OPEN and OPEN_OK
        let open_udp = match open {
            OwfOpenMode::Fresh {
                resume_capable,
                dgram_capable,
                target,
                home_affinity,
                device_id,
                ..
            } => OwfOpenMode::Fresh {
                is_udp: true,
                resume_capable,
                dgram_capable,
                target,
                home_affinity,
                device_id,
            },
            OwfOpenMode::Resume { dgram_capable, session_id, device_id, .. } => {
                OwfOpenMode::Resume {
                    is_udp: true,
                    dgram_capable,
                    session_id,
                    down_acked: 0,
                    device_id,
                }
            },
            OwfOpenMode::CancelResume { .. } | OwfOpenMode::Diagnostics(_) => unreachable!("traffic OPEN generator"),
        };
        let frames_c2s_udp = vec![
            OwfFrame::Open(open_udp),
            udp_frame.clone(),
            pad_frame.clone(),
            OwfFrame::Fin,
            reset_frame.clone(),
        ];
        wire.clear();
        for f in &frames_c2s_udp {
            try_encode_frame_into(f, &mut wire).unwrap();
        }
        let mut dec = OwfStreamDecoder::new();
        let decoded = decode_with_chunks(&mut dec, &wire, &chunk_sizes).unwrap();
        prop_assert_eq!(decoded, frames_c2s_udp);

        let mut open_ok_udp = open_ok;
        if matches!(open_ok_udp.resume_hit, Some(OwfResumeHit::Tcp { .. })) {
            open_ok_udp.resume_hit = Some(OwfResumeHit::Udp);
        }
        let frames_s2c_udp = vec![
            OwfFrame::OpenOk(open_ok_udp),
            udp_frame,
            pad_frame,
            OwfFrame::Fin,
            reset_frame,
        ];
        let mut wire_s2c = BytesMut::new();
        for f in &frames_s2c_udp {
            try_encode_frame_into(f, &mut wire_s2c).unwrap();
        }
        let mut dec_s2c = OwfStreamDecoder::new_for_response(true);
        let decoded_s2c = decode_with_chunks(&mut dec_s2c, &wire_s2c, &chunk_sizes).unwrap();
        prop_assert_eq!(decoded_s2c, frames_s2c_udp);
    }
}

#[test]
fn decoder_enforces_max_frame_len_and_pre_open_pad_budget() {
    // Frame with len = 16_384 (> MAX_FRAME_LEN = 16_383) must fail immediately.
    // 4-byte QUIC varint for 16_384 is 0x8000_4000.
    let mut dec = OwfStreamDecoder::new();
    let mut buf = BytesMut::from(&[0x00, 0x80, 0x00, 0x40, 0x00][..]);
    assert!(matches!(dec.decode(&mut buf), Err(OwfDecodeError::ProtocolViolation(_))));

    // Pre-open PAD budget: 16_384 total bytes (headers + bodies) allowed, > 16_384 rejected.
    let mut dec = OwfStreamDecoder::new();
    let mut ok_pad = BytesMut::new();
    try_encode_frame_into(&OwfFrame::Pad(MAX_PRE_OPEN_PAD_BYTES - 6), &mut ok_pad).unwrap();
    try_encode_frame_into(&OwfFrame::Pad(1), &mut ok_pad).unwrap();
    assert_eq!(
        dec.decode(&mut ok_pad).unwrap(),
        Some(OwfFrame::Pad(MAX_PRE_OPEN_PAD_BYTES - 6))
    );
    assert_eq!(dec.decode(&mut ok_pad).unwrap(), Some(OwfFrame::Pad(1)));

    let mut extra_pad = BytesMut::new();
    try_encode_frame_into(&OwfFrame::Pad(1), &mut extra_pad).unwrap();
    assert!(matches!(dec.decode(&mut extra_pad), Err(OwfDecodeError::ProtocolViolation(_))));

    // Empty DATA is rejected.
    let mut dec = OwfStreamDecoder::new();
    let mut open_wire = BytesMut::new();
    try_encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: false,
            dgram_capable: false,
            target: TargetAddr::Domain("example.com".into(), 443),
            home_affinity: None,
            device_id: None,
        }),
        &mut open_wire,
    )
    .unwrap();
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
        device_id: None,
    });
    let big_data = vec![0x77; 40_000];
    let records = OwfFrameEncoder::pack_h2_record(Some(&open), &big_data, 128).unwrap();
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
        device_id: None,
    });

    // After OPEN + FIN, PAD and RESET remain allowed.
    let mut wire = BytesMut::new();
    try_encode_frame_into(&open, &mut wire).unwrap();
    try_encode_frame_into(&OwfFrame::Fin, &mut wire).unwrap();
    try_encode_frame_into(&OwfFrame::Pad(8), &mut wire).unwrap();
    try_encode_frame_into(&OwfFrame::Reset(OwfResetCode::Abort), &mut wire).unwrap();

    let mut dec = OwfStreamDecoder::new();
    assert!(matches!(dec.decode(&mut wire).unwrap(), Some(OwfFrame::Open(_))));
    assert_eq!(dec.decode(&mut wire).unwrap(), Some(OwfFrame::Fin));
    assert_eq!(dec.decode(&mut wire).unwrap(), Some(OwfFrame::Pad(8)));
    assert_eq!(dec.decode(&mut wire).unwrap(), Some(OwfFrame::Reset(OwfResetCode::Abort)));
    assert!(wire.is_empty());

    // DATA after FIN is rejected (on a TCP stream).
    let open_tcp = OwfFrame::Open(OwfOpenMode::Fresh {
        is_udp: false,
        resume_capable: false,
        dgram_capable: false,
        target: TargetAddr::Domain("example.com".into(), 443),
        home_affinity: None,
        device_id: None,
    });
    let mut after_fin = BytesMut::new();
    try_encode_frame_into(&open_tcp, &mut after_fin).unwrap();
    try_encode_frame_into(&OwfFrame::Fin, &mut after_fin).unwrap();
    try_encode_frame_into(&OwfFrame::Data(Bytes::from_static(b"late")), &mut after_fin).unwrap();
    let mut dec = OwfStreamDecoder::new();
    assert!(dec.decode(&mut after_fin).unwrap().is_some());
    assert_eq!(dec.decode(&mut after_fin).unwrap(), Some(OwfFrame::Fin));
    assert!(matches!(dec.decode(&mut after_fin), Err(OwfDecodeError::ProtocolViolation(_))));

    // UDP after FIN is rejected.
    let mut after_fin = BytesMut::new();
    try_encode_frame_into(&open, &mut after_fin).unwrap();
    try_encode_frame_into(&OwfFrame::Fin, &mut after_fin).unwrap();
    try_encode_frame_into(
        &OwfFrame::Udp {
            target: None,
            payload: Bytes::from_static(b"pkt"),
        },
        &mut after_fin,
    )
    .unwrap();
    let mut dec = OwfStreamDecoder::new();
    assert!(dec.decode(&mut after_fin).unwrap().is_some());
    assert_eq!(dec.decode(&mut after_fin).unwrap(), Some(OwfFrame::Fin));
    assert!(matches!(dec.decode(&mut after_fin), Err(OwfDecodeError::ProtocolViolation(_))));

    // Second FIN after FIN is rejected.
    let mut after_fin = BytesMut::new();
    try_encode_frame_into(&open, &mut after_fin).unwrap();
    try_encode_frame_into(&OwfFrame::Fin, &mut after_fin).unwrap();
    try_encode_frame_into(&OwfFrame::Fin, &mut after_fin).unwrap();
    let mut dec = OwfStreamDecoder::new();
    assert!(dec.decode(&mut after_fin).unwrap().is_some());
    assert_eq!(dec.decode(&mut after_fin).unwrap(), Some(OwfFrame::Fin));
    assert!(matches!(dec.decode(&mut after_fin), Err(OwfDecodeError::ProtocolViolation(_))));
}

#[test]
fn pad_frame_payload_is_random_not_all_zeros() {
    let mut buf = BytesMut::new();
    try_encode_frame_into(&OwfFrame::Pad(64), &mut buf).unwrap();
    // 1 byte type + 2 bytes varint(64) + 64 bytes body = 67 bytes.
    assert_eq!(buf.len(), 67);
    let payload = &buf[3..];
    assert!(payload.iter().any(|&b| b != 0), "PAD payload must be random, not all zeros");
}

#[test]
fn decoder_rejects_data_on_udp_stream_and_udp_on_tcp_stream() {
    // Request side: OPEN(is_udp=false) rejects UDP frame
    let open_tcp = OwfFrame::Open(OwfOpenMode::Fresh {
        is_udp: false,
        resume_capable: false,
        dgram_capable: false,
        target: TargetAddr::Domain("example.com".into(), 443),
        home_affinity: None,
        device_id: None,
    });
    let mut wire = BytesMut::new();
    try_encode_frame_into(&open_tcp, &mut wire).unwrap();
    try_encode_frame_into(
        &OwfFrame::Udp {
            target: None,
            payload: Bytes::from_static(b"pkt"),
        },
        &mut wire,
    )
    .unwrap();
    let mut dec = OwfStreamDecoder::new();
    assert!(matches!(dec.decode(&mut wire).unwrap(), Some(OwfFrame::Open(_))));
    assert!(matches!(dec.decode(&mut wire), Err(OwfDecodeError::ProtocolViolation(_))));

    // Request side: OPEN(is_udp=true) rejects DATA frame
    let open_udp = OwfFrame::Open(OwfOpenMode::Fresh {
        is_udp: true,
        resume_capable: false,
        dgram_capable: false,
        target: TargetAddr::IpV4(std::net::Ipv4Addr::LOCALHOST, 53),
        home_affinity: None,
        device_id: None,
    });
    wire.clear();
    try_encode_frame_into(&open_udp, &mut wire).unwrap();
    try_encode_frame_into(&OwfFrame::Data(Bytes::from_static(b"tcp-data")), &mut wire).unwrap();
    let mut dec = OwfStreamDecoder::new();
    assert!(matches!(dec.decode(&mut wire).unwrap(), Some(OwfFrame::Open(_))));
    assert!(matches!(dec.decode(&mut wire), Err(OwfDecodeError::ProtocolViolation(_))));

    // Response side: new_for_response(true) rejects DATA frame, new_for_response(false) rejects UDP
    let open_ok = OwfFrame::OpenOk(OwfOpenOk {
        status: OwfOpenStatus::Ok,
        issued_session: None,
        resume_hit: None,
        dgram_ok: false,
    });
    wire.clear();
    try_encode_frame_into(&open_ok, &mut wire).unwrap();
    try_encode_frame_into(&OwfFrame::Data(Bytes::from_static(b"bad")), &mut wire).unwrap();
    let mut dec_resp_udp = OwfStreamDecoder::new_for_response(true);
    assert!(matches!(dec_resp_udp.decode(&mut wire).unwrap(), Some(OwfFrame::OpenOk(_))));
    assert!(matches!(
        dec_resp_udp.decode(&mut wire),
        Err(OwfDecodeError::ProtocolViolation(_))
    ));

    wire.clear();
    try_encode_frame_into(&open_ok, &mut wire).unwrap();
    try_encode_frame_into(
        &OwfFrame::Udp {
            target: None,
            payload: Bytes::from_static(b"bad"),
        },
        &mut wire,
    )
    .unwrap();
    let mut dec_resp_tcp = OwfStreamDecoder::new_for_response(false);
    assert!(matches!(dec_resp_tcp.decode(&mut wire).unwrap(), Some(OwfFrame::OpenOk(_))));
    assert!(matches!(
        dec_resp_tcp.decode(&mut wire),
        Err(OwfDecodeError::ProtocolViolation(_))
    ));
}

#[test]
fn udp_frame_body_len_and_pack_h2_frames_respect_limits() {
    use crate::owf::frames::udp_frame_body_len;

    let v4 = TargetAddr::IpV4(std::net::Ipv4Addr::new(1, 1, 1, 1), 53);
    assert_eq!(udp_frame_body_len(None, 10), 1 + 10);
    assert_eq!(udp_frame_body_len(Some(&v4), 10), 1 + 7 + 10);

    let open_ok = OwfFrame::OpenOk(OwfOpenOk {
        status: OwfOpenStatus::Ok,
        issued_session: None,
        resume_hit: None,
        dgram_ok: false,
    });
    let f1 = OwfFrame::Udp {
        target: None,
        payload: Bytes::from_static(&[1u8; 40]),
    };
    let f2 = OwfFrame::Udp {
        target: Some(v4),
        payload: Bytes::from_static(&[2u8; 50]),
    };
    let records =
        OwfFrameEncoder::pack_h2_frames(&[open_ok, f1.clone(), f2.clone()], 96, 8).unwrap();
    assert!(!records.is_empty());

    let mut dec = OwfStreamDecoder::new_for_response(true);
    let mut decoded = Vec::new();
    for rec in &records {
        assert!(rec.len() <= 96 || records.len() == 1);
        let mut buf = BytesMut::from(rec.as_ref());
        while let Some(frame) = dec.decode(&mut buf).unwrap() {
            if !matches!(frame, OwfFrame::Pad(_) | OwfFrame::OpenOk(_)) {
                decoded.push(frame);
            }
        }
        assert!(buf.is_empty());
    }
    assert_eq!(decoded, vec![f1, f2]);
    assert!(matches!(decoded[0], OwfFrame::Udp { .. }));
    assert!(matches!(decoded[1], OwfFrame::Udp { .. }));
}

#[test]
fn pack_h2_frames_splits_max_sized_udp_frame_within_h2_data_payload_max() {
    // 1 byte addr_flag + 16_380 bytes payload = 16_381 <= MAX_FRAME_LEN (16_383),
    // but the encoded TLV frame is 16_384 bytes (> H2_DATA_PAYLOAD_MAX = 16_375).
    let payload = Bytes::from(vec![0xab; 16_380]);
    let frame = OwfFrame::Udp { target: None, payload: payload.clone() };
    let records =
        OwfFrameEncoder::pack_h2_frames(std::slice::from_ref(&frame), H2_DATA_PAYLOAD_MAX, 64)
            .unwrap();
    assert!(records.len() >= 2, "oversized TLV must split across >= 2 H2 records");
    for (idx, rec) in records.iter().enumerate() {
        assert!(
            rec.len() <= H2_DATA_PAYLOAD_MAX,
            "record[{idx}] len {} exceeds H2_DATA_PAYLOAD_MAX {}",
            rec.len(),
            H2_DATA_PAYLOAD_MAX
        );
    }

    let mut dec = OwfStreamDecoder::new_for_response(true);
    let mut open_ok_buf = BytesMut::new();
    try_encode_frame_into(
        &OwfFrame::OpenOk(OwfOpenOk {
            status: OwfOpenStatus::Ok,
            issued_session: None,
            resume_hit: None,
            dgram_ok: false,
        }),
        &mut open_ok_buf,
    )
    .unwrap();
    assert!(matches!(dec.decode(&mut open_ok_buf).unwrap(), Some(OwfFrame::OpenOk(_))));

    let mut buf = BytesMut::new();
    let mut decoded = Vec::new();
    for rec in records {
        buf.extend_from_slice(&rec);
        while let Some(f) = dec.decode(&mut buf).unwrap() {
            if !matches!(f, OwfFrame::Pad(_)) {
                decoded.push(f);
            }
        }
    }
    assert!(buf.is_empty());
    assert_eq!(decoded, vec![frame]);
}

#[test]
fn response_decoder_rejects_resume_hit_mismatching_stream_is_udp() {
    let mut udp_hit_buf = BytesMut::new();
    try_encode_frame_into(
        &OwfFrame::OpenOk(OwfOpenOk {
            status: OwfOpenStatus::Ok,
            issued_session: None,
            resume_hit: Some(OwfResumeHit::Udp),
            dgram_ok: false,
        }),
        &mut udp_hit_buf,
    )
    .unwrap();
    let mut tcp_dec = OwfStreamDecoder::new_for_response(false);
    assert!(matches!(
        tcp_dec.decode(&mut udp_hit_buf),
        Err(OwfDecodeError::ProtocolViolation(_))
    ));

    let mut tcp_hit_buf = BytesMut::new();
    try_encode_frame_into(
        &OwfFrame::OpenOk(OwfOpenOk {
            status: OwfOpenStatus::Ok,
            issued_session: None,
            resume_hit: Some(OwfResumeHit::Tcp { up_acked: 10, replay_len: 0 }),
            dgram_ok: false,
        }),
        &mut tcp_hit_buf,
    )
    .unwrap();
    let mut udp_dec = OwfStreamDecoder::new_for_response(true);
    assert!(matches!(
        udp_dec.decode(&mut tcp_hit_buf),
        Err(OwfDecodeError::ProtocolViolation(_))
    ));
}

#[test]
fn decoder_rejects_empty_pad_and_counts_header_in_pre_open_budget() {
    let mut dec = OwfStreamDecoder::new();
    let mut buf = BytesMut::from(&[0x01u8, 0x00][..]);
    let err = dec
        .decode(&mut buf)
        .expect_err("empty PAD [0x01, 0x00] must be rejected");
    assert!(matches!(err, OwfDecodeError::ProtocolViolation(_)));

    // 17 small PAD frames (<= 16_384 total bytes, > MAX_PRE_OPEN_PAD_FRAMES = 16) must fail.
    let mut dec2 = OwfStreamDecoder::new();
    let mut flood = BytesMut::new();
    for _ in 0..17 {
        flood.extend_from_slice(&[0x01, 0x01, 0xaa]);
    }
    let rejected;
    loop {
        match dec2.decode(&mut flood) {
            Ok(Some(OwfFrame::Pad(_))) => continue,
            Err(OwfDecodeError::ProtocolViolation(_)) => {
                rejected = true;
                break;
            },
            other => panic!("unexpected decode result during pre-open PAD flood: {other:?}"),
        }
    }
    assert!(rejected);

    // Pre-open budget must charge header_len + body_len.
    let mut dec3 = OwfStreamDecoder::new();
    let mut exact = BytesMut::new();
    for _ in 0..4 {
        try_encode_frame_into(&OwfFrame::Pad(4095), &mut exact).unwrap();
    }
    // 4 * (3 + 4095) = 16_392 > 16_384 -> 4th frame must trip pre-open budget.
    let mut err_budget = false;
    while let Ok(Some(_)) = dec3.decode(&mut exact) {}
    if dec3.decode(&mut exact).is_err() {
        err_budget = true;
    }
    assert!(err_budget);
}

#[test]
fn try_encode_frame_rejects_oversize_domain_udp_without_panicking() {
    let long_domain = format!("{}.example", "a".repeat(260));
    let frame = OwfFrame::Udp {
        target: Some(TargetAddr::Domain(long_domain, 443)),
        payload: Bytes::from_static(b"hi"),
    };
    let mut out = BytesMut::new();
    assert!(try_encode_frame_into(&frame, &mut out).is_err());
}

#[test]
fn decoder_enforces_role_poisoning_flag_consistency_and_canonical_varints() {
    // 1. new_for_request() must reject OPEN_OK.
    let mut req_dec = OwfStreamDecoder::new_for_request();
    let mut open_ok_buf = BytesMut::new();
    try_encode_frame_into(
        &OwfFrame::OpenOk(OwfOpenOk {
            status: OwfOpenStatus::Ok,
            issued_session: None,
            resume_hit: None,
            dgram_ok: false,
        }),
        &mut open_ok_buf,
    )
    .unwrap();
    assert!(matches!(
        req_dec.decode(&mut open_ok_buf),
        Err(OwfDecodeError::ProtocolViolation(_))
    ));
    // Poisoned after error: even valid DATA/PAD fails.
    let mut pad_buf = BytesMut::from(&[0x01u8, 0x01, 0x00][..]);
    assert!(matches!(
        req_dec.decode(&mut pad_buf),
        Err(OwfDecodeError::ProtocolViolation(_))
    ));

    // 2. new_for_response() must reject OPEN.
    let mut resp_dec = OwfStreamDecoder::new_for_response(false);
    let mut open_buf = BytesMut::new();
    try_encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: false,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, 80),
            home_affinity: None,
            device_id: None,
        }),
        &mut open_buf,
    )
    .unwrap();
    assert!(matches!(
        resp_dec.decode(&mut open_buf),
        Err(OwfDecodeError::ProtocolViolation(_))
    ));

    // 3. Poisoned after RESET.
    let mut reset_dec = OwfStreamDecoder::new_for_request();
    let mut reset_and_open = BytesMut::new();
    try_encode_frame_into(&OwfFrame::Reset(OwfResetCode::Abort), &mut reset_and_open).unwrap();
    try_encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: false,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, 80),
            home_affinity: None,
            device_id: None,
        }),
        &mut reset_and_open,
    )
    .unwrap();
    assert!(matches!(
        reset_dec.decode(&mut reset_and_open),
        Ok(Some(OwfFrame::Reset(OwfResetCode::Abort)))
    ));
    assert!(matches!(
        reset_dec.decode(&mut reset_and_open),
        Err(OwfDecodeError::ProtocolViolation(_))
    ));

    // 4. OPEN_OK_FLAG_DGRAM_OK (0x04) must be rejected on TCP response decoder.
    let mut tcp_dgram_ok_dec = OwfStreamDecoder::new_for_response(false);
    let mut dgram_ok_buf = BytesMut::new();
    try_encode_frame_into(
        &OwfFrame::OpenOk(OwfOpenOk {
            status: OwfOpenStatus::Ok,
            issued_session: None,
            resume_hit: None,
            dgram_ok: true,
        }),
        &mut dgram_ok_buf,
    )
    .unwrap();
    assert!(matches!(
        tcp_dgram_ok_dec.decode(&mut dgram_ok_buf),
        Err(OwfDecodeError::ProtocolViolation(_))
    ));

    // 5. OPEN with both HAS_RESUME (0x04) and RESUME_CAPABLE (0x02) must be rejected.
    let mut dec_resume_flags = OwfStreamDecoder::new_for_request();
    let mut raw_open = BytesMut::new();
    // FRAME_OPEN (0x02), varint len = 19: ver=1, flags=0x06 (RESUME_CAPABLE | HAS_RESUME), 16B sid, 1B down_acked=0
    raw_open.extend_from_slice(&[0x02, 19, 0x01, 0x06]);
    raw_open.extend_from_slice(&[0x11; 16]);
    raw_open.extend_from_slice(&[0x00]);
    assert!(matches!(
        dec_resume_flags.decode(&mut raw_open),
        Err(OwfDecodeError::ProtocolViolation(_))
    ));

    // 6. Non-canonical 4-byte varint for value <= 16_383 (e.g. len = 1 encoded as 0x80000001) must be rejected.
    let mut dec_noncanon = OwfStreamDecoder::new_for_request();
    let mut noncanon_pad = BytesMut::from(&[0x01u8, 0x80, 0x00, 0x00, 0x01, 0xaa][..]);
    assert!(matches!(
        dec_noncanon.decode(&mut noncanon_pad),
        Err(OwfDecodeError::ProtocolViolation(_))
    ));
}

#[test]
fn encode_data_frame_into_matches_owf_frame_data() {
    let payload = b"fast-path-owf-data-chunk";
    let mut direct = BytesMut::new();
    super::super::frames::encode_data_frame_into(payload, &mut direct).unwrap();

    let mut via_enum = BytesMut::new();
    try_encode_frame_into(&OwfFrame::Data(Bytes::from_static(payload)), &mut via_enum).unwrap();
    assert_eq!(direct, via_enum);
}

#[test]
fn pack_h2_record_preallocates_single_buffer_for_typical_chunk() {
    let payload = vec![0x5a; 4096];
    let recs = OwfFrameEncoder::pack_h2_record(None, &payload, 32).unwrap();
    assert_eq!(recs.len(), 1);
    assert!(recs[0].len() <= H2_DATA_PAYLOAD_MAX);
    // Capacity should fit the packed record without huge slack or multi-chunk split.
    assert!(recs[0].capacity() >= recs[0].len());
}

#[test]
fn try_encode_frame_into_rejects_dgram_capable_without_udp_and_varint_overflow() {
    let mut out = BytesMut::new();
    let bad_fresh = OwfFrame::Open(OwfOpenMode::Fresh {
        is_udp: false,
        resume_capable: true,
        dgram_capable: true,
        target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, 80),
        home_affinity: None,
        device_id: None,
    });
    assert!(try_encode_frame_into(&bad_fresh, &mut out).is_err());

    let bad_resume = OwfFrame::Open(OwfOpenMode::Resume {
        is_udp: false,
        dgram_capable: true,
        session_id: SessionId::from_bytes([1; 16]),
        down_acked: 0,
        device_id: None,
    });
    assert!(try_encode_frame_into(&bad_resume, &mut out).is_err());

    let over_varint = OwfFrame::Open(OwfOpenMode::Resume {
        is_udp: false,
        dgram_capable: false,
        session_id: SessionId::from_bytes([1; 16]),
        down_acked: crate::varint::MAX_VARINT + 1,
        device_id: None,
    });
    assert!(try_encode_frame_into(&over_varint, &mut out).is_err());

    let over_open_ok = OwfFrame::OpenOk(OwfOpenOk {
        status: OwfOpenStatus::Ok,
        issued_session: None,
        resume_hit: Some(OwfResumeHit::Tcp {
            up_acked: crate::varint::MAX_VARINT + 1,
            replay_len: 0,
        }),
        dgram_ok: false,
    });
    assert!(try_encode_frame_into(&over_open_ok, &mut out).is_err());
}

#[test]
fn decoder_enforces_max_after_fin_pad_frames_and_mesh_after_open_and_non_canonical_open_varints() {
    // 1. More than MAX_AFTER_FIN_PAD_FRAMES (4) PAD frames after FIN must fail.
    let mut dec = OwfStreamDecoder::new_for_request();
    let mut buf = BytesMut::new();
    try_encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: false,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, 80),
            home_affinity: None,
            device_id: None,
        }),
        &mut buf,
    )
    .unwrap();
    try_encode_frame_into(&OwfFrame::Fin, &mut buf).unwrap();
    for _ in 0..(super::super::MAX_AFTER_FIN_PAD_FRAMES + 1) {
        try_encode_frame_into(&OwfFrame::Pad(1), &mut buf).unwrap();
    }
    assert!(matches!(dec.decode(&mut buf).unwrap(), Some(OwfFrame::Open(_))));
    assert_eq!(dec.decode(&mut buf).unwrap(), Some(OwfFrame::Fin));
    for _ in 0..super::super::MAX_AFTER_FIN_PAD_FRAMES {
        assert_eq!(dec.decode(&mut buf).unwrap(), Some(OwfFrame::Pad(1)));
    }
    assert!(matches!(dec.decode(&mut buf), Err(OwfDecodeError::ProtocolViolation(_))));

    // 2. MeshAfterOpen rejects duplicate OPEN and allows Data/Fin.
    let mut mesh_dec = OwfStreamDecoder::new_after_open(false);
    let mut mbuf = BytesMut::new();
    try_encode_frame_into(&OwfFrame::Data(Bytes::from_static(b"ok")), &mut mbuf).unwrap();
    assert_eq!(
        mesh_dec.decode(&mut mbuf).unwrap(),
        Some(OwfFrame::Data(Bytes::from_static(b"ok")))
    );
    try_encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: false,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, 80),
            home_affinity: None,
            device_id: None,
        }),
        &mut mbuf,
    )
    .unwrap();
    assert!(matches!(mesh_dec.decode(&mut mbuf), Err(OwfDecodeError::ProtocolViolation(_))));

    // 3. Non-canonical varint in OPEN(Resume down_acked) must be rejected.
    let mut req_dec = OwfStreamDecoder::new_for_request();
    let mut noncanon_open = BytesMut::new();
    // FRAME_OPEN (0x02), body_len = 20 (1 byte version + 1 byte flags + 16 bytes sid + 2 byte non-canonical varint 0x4001)
    noncanon_open.extend_from_slice(&[0x02, 20, super::super::OWF_VERSION, 0x04]);
    noncanon_open.extend_from_slice(&[0x11; 16]);
    noncanon_open.extend_from_slice(&[0x40, 0x01]);
    assert!(matches!(
        req_dec.decode(&mut noncanon_open),
        Err(OwfDecodeError::ProtocolViolation(_))
    ));
}

#[test]
fn device_id_hex_round_trip_and_validation() {
    let raw = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
    let id = OwfDeviceId(raw);
    assert_eq!(id.to_hex(), "0123456789abcdef");
    assert_eq!(id.to_string(), "0123456789abcdef");
    assert_eq!(OwfDeviceId::from_hex("0123456789abcdef").unwrap(), id);
    assert_eq!(OwfDeviceId::from_hex("0123456789ABCDEF").unwrap(), id);
    assert_eq!("0123456789AbCdEf".parse::<OwfDeviceId>().unwrap(), id);

    assert_eq!(OwfDeviceId::from_hex(""), Err(OwfDeviceIdParseError));
    assert_eq!(OwfDeviceId::from_hex("0123456789abcde"), Err(OwfDeviceIdParseError));
    assert_eq!(OwfDeviceId::from_hex("0123456789abcdef00"), Err(OwfDeviceIdParseError));
    assert_eq!(OwfDeviceId::from_hex("0123456789abcdeg"), Err(OwfDeviceIdParseError));
}

#[test]
fn open_fresh_and_resume_device_id_round_trip_and_truncated_error() {
    let dev = OwfDeviceId([0xde, 0xad, 0xbe, 0xef, 0x01, 0x23, 0x45, 0x67]);
    let sid = SessionId::from_bytes([0x42; 16]);
    let affinity = SessionId::from_bytes([0x99; 16]);

    let cases = vec![
        OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: true,
            dgram_capable: false,
            target: TargetAddr::Domain("example.com".into(), 443),
            home_affinity: Some(affinity),
            device_id: Some(dev),
        },
        OwfOpenMode::Fresh {
            is_udp: true,
            resume_capable: true,
            dgram_capable: true,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, 53),
            home_affinity: None,
            device_id: None,
        },
        OwfOpenMode::Resume {
            is_udp: false,
            dgram_capable: false,
            session_id: sid,
            down_acked: 1234,
            device_id: Some(dev),
        },
        OwfOpenMode::Resume {
            is_udp: true,
            dgram_capable: true,
            session_id: sid,
            down_acked: 0,
            device_id: Some(dev),
        },
    ];

    for mode in cases {
        assert_eq!(
            mode.device_id(),
            match &mode {
                OwfOpenMode::Fresh { device_id, .. } | OwfOpenMode::Resume { device_id, .. } =>
                    *device_id,
                OwfOpenMode::CancelResume { .. } | OwfOpenMode::Diagnostics(_) => None,
            }
        );
        let mut wire = BytesMut::new();
        try_encode_frame_into(&OwfFrame::Open(mode.clone()), &mut wire).unwrap();

        // Verify flag bit 0x20 is set iff device_id is Some.
        // TLV header: 1 byte type (0x02) + 1 byte len (all test bodies <= 127 bytes) -> body[0] = ver, body[1] = flags.
        let flags = wire[3];
        assert_eq!(flags & 0x20 != 0, mode.device_id().is_some());

        let mut dec = OwfStreamDecoder::new_for_request();
        let decoded = dec.decode(&mut wire).unwrap();
        assert_eq!(decoded, Some(OwfFrame::Open(mode.clone())));
        assert!(wire.is_empty());

        // Truncate the 8-byte device_id tail when present and verify decode error.
        if mode.device_id().is_some() {
            let mut truncated_wire = BytesMut::new();
            try_encode_frame_into(&OwfFrame::Open(mode), &mut truncated_wire).unwrap();
            // Shorten both the encoded body length (1-byte varint at index 1) and the buffer by 1 byte.
            assert!(truncated_wire[1] < 0x40);
            truncated_wire[1] -= 1;
            truncated_wire.truncate(truncated_wire.len() - 1);
            let mut dec = OwfStreamDecoder::new_for_request();
            assert!(matches!(
                dec.decode(&mut truncated_wire),
                Err(OwfDecodeError::ProtocolViolation("truncated OPEN device_id"))
            ));
        }
    }

    // Diagnostics OPEN cannot be combined with any other flag.
    for bad_flag in [0xa0u8, 0xc0u8, 0x81u8] {
        let mut bad_open = BytesMut::from(&[0x02, 0x02, OWF_VERSION, bad_flag][..]);
        let mut dec = OwfStreamDecoder::new_for_request();
        assert!(matches!(
            dec.decode(&mut bad_open),
            Err(OwfDecodeError::ProtocolViolation("conflicting diagnostics OPEN flags"))
        ));
    }
}

#[test]
fn owf_decoder_rejects_invalid_non_pad_headers_before_body_arrives() {
    // Helper: open a request decoder into AfterOpen state.
    let open_request_decoder = || {
        let mut dec = OwfStreamDecoder::new_for_request();
        let mut wire = BytesMut::new();
        try_encode_frame_into(
            &OwfFrame::Open(OwfOpenMode::Fresh {
                target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, 443),
                resume_capable: false,
                home_affinity: None,
                device_id: None,
                is_udp: false,
                dgram_capable: false,
            }),
            &mut wire,
        )
        .unwrap();
        assert!(matches!(dec.decode(&mut wire), Ok(Some(OwfFrame::Open(_)))));
        dec
    };

    // 1. FRAME_FIN (0x04) with non-zero length (100) — only header bytes, no body.
    let mut dec = open_request_decoder();
    let mut fin_hdr = BytesMut::from(&[0x04, 0x40, 0x64][..]);
    assert!(
        matches!(dec.decode(&mut fin_hdr), Err(OwfDecodeError::ProtocolViolation(_))),
        "non-empty FIN header must be rejected before waiting for body"
    );

    // 2. FRAME_RESET (0x05) with length != 1 (50) — only header bytes, no body.
    let mut dec = open_request_decoder();
    let mut reset_hdr = BytesMut::from(&[0x05, 0x32][..]);
    assert!(
        matches!(dec.decode(&mut reset_hdr), Err(OwfDecodeError::ProtocolViolation(_))),
        "invalid RESET header length must be rejected before waiting for body"
    );

    // 3. Duplicate FRAME_OPEN (0x02) in AfterOpen with body_len = 100 — header only.
    let mut dec = open_request_decoder();
    let mut dup_open_hdr = BytesMut::from(&[0x02, 0x40, 0x64][..]);
    assert!(
        matches!(dec.decode(&mut dup_open_hdr), Err(OwfDecodeError::ProtocolViolation(_))),
        "duplicate OPEN header must be rejected before waiting for body"
    );

    // 4. FRAME_DATA (0x00) in AfterFin with body_len = 100 — header only.
    let mut dec = open_request_decoder();
    let mut fin = BytesMut::new();
    try_encode_frame_into(&OwfFrame::Fin, &mut fin).unwrap();
    assert!(matches!(dec.decode(&mut fin), Ok(Some(OwfFrame::Fin))));
    let mut data_hdr = BytesMut::from(&[0x00, 0x40, 0x64][..]);
    assert!(
        matches!(dec.decode(&mut data_hdr), Err(OwfDecodeError::ProtocolViolation(_))),
        "DATA header after FIN must be rejected before waiting for body"
    );
}

#[test]
fn cancel_resume_open_roundtrips_and_rejects_flags_or_extra_data() {
    let frame = OwfFrame::Open(OwfOpenMode::CancelResume {
        session_id: SessionId::from_bytes([7; 16]),
    });
    let mut bytes = BytesMut::new();
    try_encode_frame_into(&frame, &mut bytes).unwrap();
    let mut valid = bytes.clone();
    assert_eq!(OwfStreamDecoder::new_for_request().decode(&mut valid).unwrap(), Some(frame));
    let mut conflicting = bytes.clone();
    conflicting[3] |= 0x04; // HAS_RESUME
    assert!(OwfStreamDecoder::new_for_request().decode(&mut conflicting).is_err());
    bytes[1] += 1; // One-byte TLV length.
    bytes.extend_from_slice(&[0]);
    assert!(OwfStreamDecoder::new_for_request().decode(&mut bytes).is_err());
}

#[test]
fn diagnostics_open_accepts_bounded_authenticated_batch() {
    // OPEN: version, diagnostics flag, batch id, count, two event codes.
    let mut wire = BytesMut::from(&[0x02, 0x15, OWF_VERSION, 0x80][..]);
    wire.extend_from_slice(&[7; 16]);
    wire.extend_from_slice(&[2, 1, 2]);
    assert!(matches!(
        OwfStreamDecoder::new_for_request().decode(&mut wire),
        Ok(Some(OwfFrame::Open(_)))
    ));
}

#[test]
fn diagnostics_accepts_timestamped_events_and_rejects_truncated_timestamps() {
    let mut wire = BytesMut::from(&[0x02, 0x1d, OWF_VERSION, 0x80][..]);
    wire.extend_from_slice(&[7; 16]);
    wire.extend_from_slice(&[2, 1, 2]);
    wire.extend_from_slice(&1_800_000_000u32.to_be_bytes());
    wire.extend_from_slice(&1_800_000_001u32.to_be_bytes());
    assert!(matches!(
        OwfStreamDecoder::new_for_request().decode(&mut wire),
        Ok(Some(OwfFrame::Open(OwfOpenMode::Diagnostics(_))))
    ));
    let mut truncated = BytesMut::from(&[0x02, 0x1c, OWF_VERSION, 0x80][..]);
    truncated.extend_from_slice(&[7; 16]);
    truncated.extend_from_slice(&[2, 1, 2]);
    truncated.extend_from_slice(&[0; 7]);
    assert!(OwfStreamDecoder::new_for_request().decode(&mut truncated).is_err());
}

#[test]
fn diagnostics_accepts_bounded_ss_and_vless_failure_stages() {
    use crate::owf::diagnostics::DiagnosticBatch;
    assert!(
        DiagnosticBatch::from_labels(
            [1; 16],
            &[("ss_ws_h3", "timeout"), ("vless_xhttp_h2", "runtime")]
        )
        .is_some()
    );
    assert!(DiagnosticBatch::from_labels([1; 16], &[("ss_ws_h3", "arbitrary text")]).is_none());
}
