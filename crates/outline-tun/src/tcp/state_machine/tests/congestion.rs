use std::time::Instant;

use super::*;
use crate::tcp::TCP_FLAG_ACK;
use crate::tcp::tests::tcp_flow_state_for_tests;

fn four_byte_segment(sequence_number: u32) -> ServerSegment {
    let now = Instant::now();
    ServerSegment {
        sequence_number,
        acknowledgement_number: 500,
        flags: TCP_FLAG_ACK,
        payload: b"DATA".to_vec().into(),
        last_sent: now,
        first_sent: now,
        retransmits: 0,
        rto_retransmits: 0,
        fast_retransmit_epoch: 0,
        delivered_snapshot: 0,
        delivered_at_snapshot: now,
        first_tx_snapshot: now,
        app_limited: false,
    }
}

/// Three queued 4-byte segments (1000..1012) with the running accounting
/// derived by the production rebuild, then a deliberate skew: the counters are
/// left holding one segment instead of three, as a future accounting site that
/// forgot to charge its push would leave them.
async fn state_with_a_pipe_that_under_reports() -> TcpFlowState {
    let mut state = tcp_flow_state_for_tests().await;
    state.last_client_ack = 1000;
    state.server_seq = 1012;
    for index in 0..3u32 {
        state
            .unacked_server_segments
            .push_back(four_byte_segment(1000 + index * 4));
    }
    rebuild_unacked_accounting(&mut state);
    assert_eq!((state.pipe_bytes, state.pipe_segments), (12, 3), "rebuild seeds the truth");

    state.pipe_bytes = 4;
    state.pipe_segments = 1;
    state
}

/// The cumulative-ACK pop loop discharges each un-SACKed segment from the
/// running pipe counters. Should a future accounting site ever leave those
/// counters short of what the queue holds, a release build (no overflow checks)
/// wraps `pipe_bytes` to ~2^64 instead of faulting — and every later
/// `congestion_window_remaining` is then `cap.saturating_sub(pipe)` == 0, i.e. a
/// silently wedged downlink. Clamp at zero so a drift degrades into a stale
/// count that the next SACK/rebuild corrects, never into a stalled flow.
#[tokio::test]
async fn a_cumulative_ack_past_a_drifted_pipe_clamps_the_counters_at_zero() {
    let mut state = state_with_a_pipe_that_under_reports().await;

    process_server_ack(&mut state, 1012, &[]);

    assert_eq!(state.pipe_bytes, 0, "pipe_bytes must clamp, not wrap past zero");
    assert_eq!(state.pipe_segments, 0, "pipe_segments must clamp, not wrap past zero");
}

/// The consequence the clamp exists for: with the queue drained, the flush path
/// must see room to send again. An underflowed `pipe_bytes` leaves
/// `congestion_window_remaining` pinned at 0 forever on a loss-free bulk
/// transfer — nothing rebuilds the scoreboard, so the stall never lifts.
#[tokio::test]
async fn a_drifted_pipe_does_not_wedge_the_congestion_window_once_the_queue_drains() {
    let mut state = state_with_a_pipe_that_under_reports().await;

    process_server_ack(&mut state, 1012, &[]);

    assert!(state.unacked_server_segments.is_empty(), "the ACK covers every queued segment");
    assert!(
        congestion_window_remaining(&state) > 0,
        "an empty pipe must leave the initial window free to send"
    );
}

/// Regression: once a SACK-capable client closes the lost hole, its normal
/// cumulative ACKs advancing toward `fast_recovery_end` carry no SACK blocks.
/// Falling back to Reno on each partial ACK retransmitted the entire in-flight
/// tail (100+ KB), triggering a D-SACK storm on the wire.
#[tokio::test]
async fn sack_partial_ack_without_holes_does_not_retransmit_in_flight_tail() {
    let mut state = tcp_flow_state_for_tests().await;
    state.client_sack_permitted = true;
    state.last_client_ack = 1000;
    state.server_seq = 1016;
    state.fast_recovery_end = Some(1016);
    state.recovery_epoch = 1;
    for index in 0..4u32 {
        state
            .unacked_server_segments
            .push_back(four_byte_segment(1000 + index * 4));
    }
    rebuild_unacked_accounting(&mut state);

    let effect = process_server_ack(&mut state, 1004, &[]);

    assert_eq!(effect.bytes_acked, 4);
    assert!(
        !effect.retransmit_now,
        "partial ACK with empty SACK scoreboard must not retransmit in-flight tail"
    );
    assert!(fast_retransmit_index(&state).is_none());
}

/// Regression: RFC 2883 D-SACK packets report a duplicate below `cum_ack`
/// with no SACK blocks above `cum_ack`. Counting them as dup-ACKs turns any
/// spurious retransmit into a self-sustaining fast-retransmit loop.
#[tokio::test]
async fn pure_dsack_does_not_increment_dupack_or_trigger_fast_recovery() {
    let mut state = tcp_flow_state_for_tests().await;
    state.client_sack_permitted = true;
    state.last_client_ack = 1012;
    state.server_seq = 1020;
    for index in 0..2u32 {
        state
            .unacked_server_segments
            .push_back(four_byte_segment(1012 + index * 4));
    }
    rebuild_unacked_accounting(&mut state);

    for _ in 0..5 {
        let effect = process_server_ack(&mut state, 1012, &[(1000, 1004)]);
        assert!(!effect.retransmit_now, "pure D-SACK must not trigger fast retransmit");
    }

    assert_eq!(state.duplicate_ack_count, 0, "pure D-SACK must not count as dup-ACK");
    assert!(state.fast_recovery_end.is_none(), "pure D-SACK must not enter fast recovery");
}

/// Regression: before `trim_sack_scoreboard` runs at the end of
/// `process_server_ack`, a stale scoreboard range below the new cumulative ACK
/// wrapped `end.wrapping_sub(last_client_ack)` to ~u32::MAX in
/// `highest_sacked_end`, overshadowing real SACK blocks above the ACK.
#[tokio::test]
async fn highest_sacked_end_ignores_stale_blocks_below_cumulative_ack() {
    let mut state = tcp_flow_state_for_tests().await;
    state.client_sack_permitted = true;
    state.last_client_ack = 1000;
    state.server_seq = 1016;
    state.fast_recovery_end = Some(1016);
    state.recovery_epoch = 1;
    state.sack_scoreboard =
        vec![SequenceRange { start: 1000, end: 1004 }, SequenceRange { start: 1012, end: 1016 }];
    for index in 0..4u32 {
        state
            .unacked_server_segments
            .push_back(four_byte_segment(1000 + index * 4));
    }
    rebuild_unacked_accounting(&mut state);

    // Cumulative ACK jumps to 1008 (past stale 1000..1004), leaving hole 1008..1012
    // below real SACK block 1012..1016.
    let effect = process_server_ack(&mut state, 1008, &[(1012, 1016)]);

    assert_eq!(effect.bytes_acked, 8);
    assert!(
        effect.retransmit_now,
        "hole 1008..1012 below real SACK 1012..1016 must still be detected"
    );
    assert_eq!(fast_retransmit_index(&state), Some(0));
}
