use std::collections::HashSet;

use bytes::BytesMut;
use futures_util::poll;
use outline_wire::early_shape::{EarlyShaper, ShapeDirection};
use outline_wire::owf::{
    OwfFrame, OwfOpenOk, OwfOpenStatus, OwfResetCode, OwfStreamDecoder, try_encode_frame_into,
};
use tokio::sync::mpsc;

use super::{
    BULK_DOWNLINK_CAP_MAX, BULK_DOWNLINK_CAP_MIN, OwfDownlinkSink, OwfUplinkDecodeStep,
    OwfUplinkTarget, drain_owf_tcp_uplink_frames, new_server_shaper, send_downlink_data,
    send_open_ok_with_optional_data, split_bulk_downlink,
};
use crate::metrics::{Metrics, Protocol};
use crate::server::tests::sample_config;
use crate::server::transport::carrier_padding::draw_in;

#[tokio::test]
async fn interrupted_downlink_distinguishes_cover_from_open_ok() {
    let open_ok = OwfOpenOk {
        status: OwfOpenStatus::Ok,
        issued_session: None,
        resume_hit: None,
        dgram_ok: false,
    };
    let payload = vec![0x42; 12_000];
    for stop_after_open_ok in [false, true] {
        let metrics = Metrics::new(&sample_config("127.0.0.1:0".parse().unwrap()));
        let (tx, mut rx) = mpsc::channel(1);
        let mut sink = OwfDownlinkSink::H2(tx);
        let mut shaper =
            Some(EarlyShaper::new(ShapeDirection::ServerToClient, true, &mut |_, hi| hi));
        let send = send_open_ok_with_optional_data(
            &mut sink,
            &mut shaper,
            &open_ok,
            &payload,
            (&metrics, "h2"),
        );
        tokio::pin!(send);
        let mut decoder = OwfStreamDecoder::new_for_response(false);

        assert!(poll!(&mut send).is_pending());
        if stop_after_open_ok {
            loop {
                let mut record = BytesMut::from(rx.try_recv().unwrap().as_ref());
                if matches!(decoder.decode(&mut record).unwrap(), Some(OwfFrame::OpenOk(_))) {
                    break;
                }
                assert!(poll!(&mut send).is_pending());
            }
            rx.close();
        } else {
            rx.close();
            let mut record = BytesMut::from(rx.try_recv().unwrap().as_ref());
            let Some(OwfFrame::Pad(pad)) = decoder.decode(&mut record).unwrap() else {
                panic!("expected a cover record");
            };
            assert_cover_metrics(&metrics, pad);
        }
        assert_eq!(send.await, Err(stop_after_open_ok));
    }
}

#[tokio::test]
async fn cover_telemetry_counts_only_records_sent_before_an_error() {
    let metrics = Metrics::new(&sample_config("127.0.0.1:0".parse().unwrap()));
    let (tx, mut rx) = mpsc::channel(1);
    let mut sink = OwfDownlinkSink::H2(tx);
    let mut shaper = Some(EarlyShaper::new(ShapeDirection::ServerToClient, true, &mut |_, hi| hi));
    let data = [0x42; 3200];
    let send = send_downlink_data(&mut sink, &mut shaper, &data, (&metrics, "h2"));
    tokio::pin!(send);
    assert!(poll!(&mut send).is_pending());
    rx.close();
    let mut record = BytesMut::from(rx.try_recv().unwrap().as_ref());
    let Some(OwfFrame::Pad(pad)) =
        OwfStreamDecoder::new_for_response(false).decode(&mut record).unwrap()
    else {
        panic!("expected a cover record");
    };
    assert!(record.is_empty());
    assert_eq!(send.await, Err(()));
    assert_cover_metrics(&metrics, pad);
}

fn assert_cover_metrics(metrics: &Metrics, pad: usize) {
    let rendered = metrics.render_prometheus();
    assert!(rendered.contains(&format!(
        "outline_ss_owf_frame_bytes_total{{carrier=\"h2\",direction=\"down\",kind=\"cover\"}} {pad}\n"
    )), "cover bytes from the accepted record must survive the subsequent send error");
    assert!(
        rendered.contains(
            "outline_ss_owf_record_size_bytes_count{carrier=\"h2\",direction=\"down\"} 1\n"
        )
    );
}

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

#[derive(Default)]
struct RecordingUplinkTarget {
    write_data_calls: usize,
    shutdown_target_calls: usize,
    resets: Vec<OwfResetCode>,
}

impl OwfUplinkTarget for RecordingUplinkTarget {
    async fn write_data(&mut self, _data: &[u8]) -> Result<(), ()> {
        self.write_data_calls += 1;
        Ok(())
    }

    async fn shutdown_target(&mut self) {
        self.shutdown_target_calls += 1;
    }

    async fn send_reset(&mut self, code: OwfResetCode) {
        self.resets.push(code);
    }
}

#[tokio::test]
async fn client_reset_frame_is_classified_as_client_reset() {
    let mut decoder = OwfStreamDecoder::new();
    let mut uplink_buf = BytesMut::new();
    try_encode_frame_into(&OwfFrame::Reset(OwfResetCode::Abort), &mut uplink_buf).unwrap();
    let mut client_fin_received = false;
    let mut up_acked = 0;
    let mut target = RecordingUplinkTarget::default();

    let step = drain_owf_tcp_uplink_frames(
        &mut decoder,
        &mut uplink_buf,
        &mut client_fin_received,
        &mut up_acked,
        false,
        &mut target,
    )
    .await;

    assert!(matches!(step, OwfUplinkDecodeStep::ClientReset));
    assert!(
        target.resets.is_empty(),
        "client RESET must not trigger a server RESET: {:?}",
        target.resets
    );
    assert_eq!(target.write_data_calls, 0);
    assert_eq!(target.shutdown_target_calls, 0);
}

#[tokio::test]
async fn protocol_error_frame_still_returns_aborted_or_reset() {
    let mut decoder = OwfStreamDecoder::new();
    let mut uplink_buf = BytesMut::from(&[0xff, 0x00][..]);
    let mut client_fin_received = false;
    let mut up_acked = 0;
    let mut target = RecordingUplinkTarget::default();

    let step = drain_owf_tcp_uplink_frames(
        &mut decoder,
        &mut uplink_buf,
        &mut client_fin_received,
        &mut up_acked,
        false,
        &mut target,
    )
    .await;

    assert!(matches!(step, OwfUplinkDecodeStep::AbortedOrReset));
    assert_eq!(target.resets, vec![OwfResetCode::ProtocolError]);
    assert_eq!(target.write_data_calls, 0);
    assert_eq!(target.shutdown_target_calls, 0);
}

#[tokio::test]
async fn initial_open_reports_decoder_reason() {
    let mut source = super::OwfUplinkSource::H2(axum::body::Body::empty().into_data_stream());
    let mut buffer = BytesMut::from(&[0xff, 0x00][..]);
    let mut decoder = OwfStreamDecoder::new_for_request();
    let result = super::read_initial_open(&mut source, &mut buffer, &mut decoder).await;
    assert!(matches!(
        result,
        Err(super::InitialOpenError::ProtocolError {
            mode: None,
            stage: "initial_open",
            reason: "unknown frame type",
        })
    ));
}

#[tokio::test]
async fn reset_before_open_is_classified_as_client_reset() {
    let mut source = super::OwfUplinkSource::H2(axum::body::Body::empty().into_data_stream());
    let mut buffer = BytesMut::new();
    try_encode_frame_into(&OwfFrame::Reset(OwfResetCode::Abort), &mut buffer).unwrap();
    let mut decoder = OwfStreamDecoder::new_for_request();
    let result = super::read_initial_open(&mut source, &mut buffer, &mut decoder).await;
    assert!(
        matches!(result, Err(super::InitialOpenError::ClientReset)),
        "client Reset before OPEN must be classified as ClientReset"
    );
}

#[tokio::test]
async fn empty_uplink_before_open_stays_silent_eof() {
    let mut source = super::OwfUplinkSource::H2(axum::body::Body::empty().into_data_stream());
    let mut buffer = BytesMut::new();
    let mut decoder = OwfStreamDecoder::new_for_request();
    let result = super::read_initial_open(&mut source, &mut buffer, &mut decoder).await;
    assert!(matches!(result, Err(super::InitialOpenError::SilentEof)));
}
