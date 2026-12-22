// Gate module for the locally patched vendored crates (`vendor/h3`,
// `vendor/sockudo-ws`, `vendor/quinn-proto`) — server side.  Every API whose shape or behaviour
// exists only in the patched copies is reached through here, so a rebase of
// the vendored crates onto a new upstream starts at this file plus its
// client-side twin (`crates/outline-transport/src/h3/vendored.rs`).  The
// patches themselves are documented in the root PATCHES.md.
//
// Patched surface funneled through this module:
//   - `WebSocketServer::into_parts` — removed upstream, restored by
//     `sockudo-ws-1.7.5.patch` for the accept loop in `server::h3`.
//   - the `h3::ext::Protocol` request extension — upstream h3 0.0.8 never
//     parses `:protocol = websocket`, so the extension shows up on CONNECT
//     requests only because of the RFC 9220 part of `h3-0.0.8.patch`.
//   - `Stream::from_h3_server` + `WebSocketStream::from_raw` — the write
//     path of the resulting stream relies on the fix-h3-poll-write patch
//     pair (h3 `queue_send`/`poll_drain`/`queue_grease`/`poll_quic_finish`
//     driven by sockudo's `write_queued`/`shutdown_started` state machines).
//   - `MtuDiscoveryConfig::first_probe` — added by the mtud-first-probe part
//     of `quinn-proto-0.11.19.patch` for `[server.h3].mtu_first_probe`.
//   - the transport-parameter options of `quinn-proto-0.11.19.patch`
//     (`transport_parameter_order`, `advertise_min_ack_delay`, `max_ack_delay_ms`,
//     `advertised_active_connection_id_limit`, `advertised_max_datagram_frame_size`)
//     that give the listener the transport parameters of a quic-go (Caddy) server.
//
// The type re-exports below are plain upstream API, funneled anyway so the
// rest of the server never names the vendored crates directly (CI-enforced
// for sockudo-ws; server tests are exempt — they impersonate the client).

use bytes::Bytes;

pub(in crate::server) type H3RequestStream<S = h3_quinn::BidiStream<Bytes>> =
    h3::server::RequestStream<S, Bytes>;
pub(in crate::server) type H3SendStream = h3_quinn::SendStream<Bytes>;
pub(in crate::server) type H3RecvStream = h3_quinn::RecvStream;

/// Splits an HTTP/3 request stream into independent send and receive halves.
pub(in crate::server) fn split_h3_request_stream(
    stream: H3RequestStream,
) -> (H3RequestStream<H3SendStream>, H3RequestStream<H3RecvStream>) {
    stream.split()
}

pub(in crate::server) use sockudo_ws::{
    Config as H3WebSocketConfig, Error as H3WsError,
    ExtendedConnectRequest as H3ExtendedConnectRequest, Http3 as H3Transport, Message as H3Message,
    SplitReader as H3SplitReader, SplitWriter as H3SplitWriter, Stream as H3Stream,
    WebSocketServer as H3WebSocketServer, WebSocketStream as H3WebSocketStream,
    build_extended_connect_error, build_extended_connect_response,
    error::CloseReason as H3CloseReason,
};

/// Receives WebSocket control frames without changing automatic replies.
pub(in crate::server) async fn recv_h3_websocket(
    reader: &mut H3SplitReader<H3Stream<H3Transport>>,
) -> Option<Result<H3Message, H3WsError>> {
    reader.next_with_control_frames().await
}

/// quic-go `http3.Server` default `MaxHeaderBytes` (16 KiB = 16384).
pub(super) const QUIC_GO_H3_MAX_FIELD_SECTION_SIZE: u64 = 16_384;

/// Server h3 builder shaped like a Caddy (quic-go) server:
/// - No GREASE settings parameter (quic-go sends none)
/// - `MAX_FIELD_SECTION_SIZE = 16384` (0x06)
/// - `H3_DATAGRAM = 1` (0x33) only when `udp_datagrams` is on
/// - `ENABLE_CONNECT_PROTOCOL = 1` (0x08) for RFC 9220 Extended CONNECT
pub(in crate::server) fn h3_server_builder(udp_datagrams: bool) -> h3::server::Builder {
    let mut builder = h3::server::builder();
    builder
        .send_grease(false)
        .max_field_section_size(QUIC_GO_H3_MAX_FIELD_SECTION_SIZE)
        .enable_datagram(udp_datagrams)
        .enable_extended_connect(true);
    builder
}

/// The write order of a quic-go server's transport parameters (`Marshal` in
/// `internal/wire/transport_parameters.go`). `0x1b` is the slot of the GREASE
/// parameter in the patched quinn-proto; quic-go writes its GREASE first.
pub(super) const QUIC_GO_TP_ORDER: [u64; 18] = [
    0x1b, 0x05, 0x06, 0x07, 0x04, 0x08, 0x09, 0x01, 0x03, 0x0b, 0x0a, 0x0c, 0x02, 0x00, 0x0e, 0x0f,
    0x10, 0x20,
];

/// quic-go `ackhandler.MaxAckDelay` (25 ms) plus its 1 ms timer granularity.
pub(super) const QUIC_GO_MAX_ACK_DELAY_MS: u32 = 26;

/// quic-go `protocol.MaxActiveConnectionIDs`.
pub(super) const QUIC_GO_ACTIVE_CONNECTION_ID_LIMIT: u32 = 4;

/// quic-go `wire.MaxDatagramSize`: its `max_datagram_frame_size` when
/// datagrams are on.
pub(super) const QUIC_GO_MAX_DATAGRAM_FRAME_SIZE: u32 = 16_383;

/// Transport parameters of the public HTTP/3 listener shaped like a quic-go
/// (Caddy) server: quic-go's order, no `min_ack_delay`, `max_ack_delay` 26 ms,
/// `active_connection_id_limit` 4, and `max_datagram_frame_size` 16383 only
/// with `udp_datagrams` (without it the peer may not send datagrams at all).
/// The GREASE parameter stays on: quic-go sends one too. `grease_quic_bit` is
/// an `EndpointConfig` option and is turned off where the endpoint is built.
pub(super) fn apply_quic_go_transport_parameters(
    transport: &mut quinn::TransportConfig,
    udp_datagrams: bool,
    datagram_buffer_bytes: usize,
) {
    let order = QUIC_GO_TP_ORDER
        .iter()
        .map(|id| quinn::VarInt::from_u64(*id).expect("TP id fits a varint"))
        .collect();
    transport
        .transport_parameter_order(quinn_proto::TransportParameterOrder::Fixed(order))
        .advertise_min_ack_delay(false)
        .max_ack_delay_ms(QUIC_GO_MAX_ACK_DELAY_MS)
        .advertised_active_connection_id_limit(Some(quinn::VarInt::from_u32(
            QUIC_GO_ACTIVE_CONNECTION_ID_LIMIT,
        )));
    if udp_datagrams {
        transport
            // Local only: room for datagrams the demultiplexer has not read
            // yet. The peer sees `advertised_max_datagram_frame_size`.
            .datagram_receive_buffer_size(Some(datagram_buffer_bytes))
            .datagram_send_buffer_size(datagram_buffer_bytes)
            .advertised_max_datagram_frame_size(Some(quinn::VarInt::from_u32(
                QUIC_GO_MAX_DATAGRAM_FRAME_SIZE,
            )));
    } else {
        transport.datagram_receive_buffer_size(None);
    }
}

/// First DPLPMTUD probe size after the handshake (patched quinn-proto);
/// `None` keeps upstream's binary search from the start.
pub(super) fn set_mtu_first_probe(mtu: &mut quinn::MtuDiscoveryConfig, first_probe: Option<u16>) {
    mtu.first_probe(first_probe);
}

/// Server-role h3 CONNECT request stream (the h3 side of one WebSocket).
pub(in crate::server) type H3ServerRequestStream =
    h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

/// Quarter stream id of a request stream (`stream_id >> 2`): the prefix of
/// every HTTP/3 datagram bound to it (RFC 9297).
pub(in crate::server) fn request_quarter_stream_id(stream: &H3ServerRequestStream) -> u64 {
    stream.id().index()
}

/// FIN the send side of a request stream **without** emitting the GREASE frame.
///
/// The ordinary `RequestStream::finish()` sends GREASE first while
/// `send_grease_frame` is still set, and that is another `send_data`. h3-quinn
/// clears its internal `writing` slot only on the success path, so once a write
/// has failed the slot stays occupied and that second `send_data` trips
/// h3-quinn's misuse guard (`InternalError`). h3 escalates that to a
/// *connection-level* `H3_INTERNAL_ERROR`, which tears down every stream
/// multiplexed on the shared QUIC connection rather than just the broken one.
///
/// `poll_quic_finish` is the patched entry point that drives the QUIC FIN
/// directly, bypassing `send_data` — the only safe way to close a stream whose
/// send side has already failed.
pub(in crate::server) async fn finish_send_side_without_grease<S>(
    stream: &mut h3::server::RequestStream<S, Bytes>,
) -> Result<(), h3::error::StreamError>
where
    S: h3::quic::SendStream<Bytes>,
{
    std::future::poll_fn(|cx| stream.poll_quic_finish(cx)).await
}

pub(in crate::server) fn h3_ws_server_from_endpoint(
    endpoint: quinn::Endpoint,
    ws_config: H3WebSocketConfig,
) -> H3WebSocketServer<H3Transport> {
    H3WebSocketServer::<H3Transport>::from_endpoint(endpoint, ws_config)
}

pub(in crate::server) fn h3_ws_server_into_parts(
    server: H3WebSocketServer<H3Transport>,
) -> (quinn::Endpoint, H3WebSocketConfig) {
    server.into_parts()
}

/// Wraps an accepted h3 CONNECT request stream into a server-role sockudo
/// WebSocket.
pub(in crate::server) fn server_ws_stream(
    stream: H3ServerRequestStream,
    ws_config: H3WebSocketConfig,
) -> H3WebSocketStream<H3Stream<H3Transport>> {
    let h3_stream = H3Stream::<H3Transport>::from_h3_server(stream);
    H3WebSocketStream::from_raw(h3_stream, sockudo_ws::Role::Server, ws_config)
}

/// Extracts the RFC 9220 `:protocol` pseudo-header value from an Extended
/// CONNECT request, parsed into the extensions by the patched h3.
pub(in crate::server) fn request_websocket_protocol(
    request: &axum::http::Request<()>,
) -> Option<String> {
    request
        .extensions()
        .get::<h3::ext::Protocol>()
        .map(|protocol: &h3::ext::Protocol| protocol.as_str().to_owned())
}
