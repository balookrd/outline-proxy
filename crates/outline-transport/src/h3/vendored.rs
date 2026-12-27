// Gate module for the locally patched vendored crate `vendor/h3` — client side.
// Every API whose shape or behaviour exists only in the patched copy is reached
// through here, so a rebase of the vendored crate onto a new upstream starts at
// this file plus its server-side twin
// (`bins/outline-server/src/server/h3/vendored.rs`). The patches themselves are
// documented in the root PATCHES.md.
//
// After the WebSocket carriers were removed, the remaining patched surface is
// the HTTP/3 request-stream plumbing the XHTTP/OWF carriers drive directly:
//   - `finish_send_side_without_grease` (fix-h3-poll-write) — FIN a stream's
//     send side without the GREASE frame that would trip h3-quinn's misuse
//     guard once a write has failed;
//   - `request_quarter_stream_id` — the stream's quarter id (RFC 9297 datagram
//     prefix).

use bytes::Bytes;
use h3::client::RequestStream as H3RequestStream;

/// Client-role h3 request stream (the h3 side of one request).
pub(crate) type H3RequestStreamHandle = H3RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

/// Client h3 builder. HTTP/3 DATAGRAM (RFC 9297) is announced in SETTINGS only
/// when `enable_datagram` is set: the dial offers datagrams (profile that
/// advertises a datagram frame size and `[quic] udp_datagrams` on).
pub(crate) fn h3_client_builder(enable_datagram: bool) -> h3::client::Builder {
    let mut builder = h3::client::builder();
    builder.enable_datagram(enable_datagram);
    builder
}

/// FIN the send side of a request stream **without** emitting the GREASE frame.
///
/// The ordinary `RequestStream::finish()` sends GREASE first while
/// `send_grease_frame` is still set, and that is another `send_data`. h3-quinn
/// clears its internal `writing` slot only on the success path, so once a write
/// has failed the slot stays occupied and that second `send_data` trips
/// h3-quinn's misuse guard (`InternalError`). h3 escalates that to a
/// *connection-level* `H3_INTERNAL_ERROR`, which tears down every stream
/// multiplexed on the shared QUIC carrier rather than just the broken one.
///
/// `poll_quic_finish` is the patched entry point that drives the QUIC FIN
/// directly, bypassing `send_data` — the only safe way to close a stream whose
/// send side has already failed.
pub(crate) async fn finish_send_side_without_grease<S>(
    stream: &mut H3RequestStream<S, Bytes>,
) -> Result<(), h3::error::StreamError>
where
    S: h3::quic::SendStream<Bytes>,
{
    std::future::poll_fn(|cx| stream.poll_quic_finish(cx)).await
}

/// Quarter stream id of a request stream (`stream_id >> 2`): the prefix of
/// every HTTP/3 datagram bound to it (RFC 9297).
pub(crate) fn request_quarter_stream_id(stream: &H3RequestStreamHandle) -> u64 {
    stream.id().index()
}
