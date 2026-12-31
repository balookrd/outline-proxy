use std::io;

use crate::carrier_frame::CarrierError;

use super::{WriterStop, classify_send_failure};

/// `PeerClosed` is the debug-and-count branch, `Failed` the `warn!` one — see
/// `report_send_failure`.
#[track_caller]
fn assert_quiet(error: CarrierError) {
    assert_eq!(
        classify_send_failure(&error),
        WriterStop::PeerClosed,
        "`{error}` is an ordinary carrier close and must not warn"
    );
}

#[track_caller]
fn assert_warns(error: CarrierError) {
    assert_eq!(
        classify_send_failure(&error),
        WriterStop::Failed,
        "`{error}` is a genuine write failure and must stay visible"
    );
}

/// The line that made up 92 % of all client warnings: a bridged carrier error
/// maps an orderly close into `Io(io::Error::other(text))`, so a perfectly
/// normal `Connection closed` arrives as an opaque string. It must classify as
/// an ordinary close, not as a write failure.
#[test]
fn bridged_connection_closed_does_not_warn() {
    assert_quiet(CarrierError::Io(io::Error::other("Connection closed")));
    assert_quiet(CarrierError::Io(io::Error::other("Connection closed: 1000 (bye)")));
}

/// Typed closes need no string matching.
#[test]
fn typed_closes_do_not_warn() {
    assert_quiet(CarrierError::Closed);
    assert_quiet(CarrierError::SendAfterClosing);
}

/// A peer that hung up mid-write surfaces as an ordinary io error; those kinds
/// are a close, not a fault.
#[test]
fn peer_hangup_io_kinds_do_not_warn() {
    for kind in
        [io::ErrorKind::BrokenPipe, io::ErrorKind::NotConnected, io::ErrorKind::UnexpectedEof]
    {
        assert_quiet(CarrierError::Io(io::Error::new(kind, "gone")));
    }
}

/// The whole point of the classification is that real failures keep their
/// `warn!`. A reset carrier and an opaque non-close string are genuine and must
/// not be demoted.
#[test]
fn genuine_write_failures_still_warn() {
    assert_warns(CarrierError::Io(io::Error::new(
        io::ErrorKind::ConnectionReset,
        "connection reset by peer",
    )));
    assert_warns(CarrierError::message("protocol violation"));
    // A QUIC-level stream reset bridged through the H3 adapter is a carrier
    // fault, not an orderly close.
    assert_warns(CarrierError::Io(io::Error::other("Stream was reset by peer")));
}
