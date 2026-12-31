# Local patches

Single source of truth for the local patches applied to the vendored crates.
*Русская версия: [PATCHES.ru.md](PATCHES.ru.md).*

The monorepo vendors and patches six upstream crates: `h3` for HTTP/3 request
stream handling and settings, plus `h3-quinn`, `quinn-proto`, `quinn-udp`,
`rustls` and `hyper` so the client's QUIC transport parameters, socket DSCP
cmsgs, TLS ClientHello and HTTP/1.1 header case match the configured profile
and OS routing policy. The patched copies live in `vendor/h3`,
`vendor/h3-quinn`, `vendor/quinn-proto`, `vendor/quinn-udp`, `vendor/rustls`
and `vendor/hyper`, wired in through `[patch.crates-io]` in the
root `Cargo.toml` (and `android/rust/Cargo.toml`). The `.patch` files in the
repository root are review and maintenance artifacts; builds use the vendored
copies.

Regenerated against:

- `h3` — crates.io `h3 0.0.8`.
- `h3-quinn` — crates.io `h3-quinn 0.0.10`.
- `quinn-proto` — crates.io `quinn-proto 0.11.19`.
- `quinn-udp` — crates.io `quinn-udp 0.5.16`.
- `rustls` — crates.io `rustls 0.23.46`.
- `hyper` — crates.io `hyper 1.12.0`.

## Patch artifacts

| File | Covers |
|------|--------|
| [`h3-0.0.8.patch`](h3-0.0.8.patch) | all `vendor/h3` deviations from upstream `h3 0.0.8` |
| [`h3-quinn-0.0.10.patch`](h3-quinn-0.0.10.patch) | all `vendor/h3-quinn` deviations from upstream `h3-quinn 0.0.10` (`src/` only) |
| [`quinn-proto-0.11.19.patch`](quinn-proto-0.11.19.patch) | all `vendor/quinn-proto` deviations from upstream `quinn-proto 0.11.19` (`src/` and `Cargo.toml`) |
| [`quinn-udp-0.5.16.patch`](quinn-udp-0.5.16.patch) | all `vendor/quinn-udp` deviations from upstream `quinn-udp 0.5.16` (`src/` and `Cargo.toml`) |
| [`rustls-0.23.46.patch`](rustls-0.23.46.patch) | all `vendor/rustls` deviations from upstream `rustls 0.23.46` (`src/` and `Cargo.toml`) |
| [`hyper-1.12.0.patch`](hyper-1.12.0.patch) | all `vendor/hyper` deviations from upstream `hyper 1.12.0` (`src/` only) |

## Gate modules

All production code reaches the patched API surface through five gate
modules (client h3, server h3, client QUIC, client rustls, client hyper):

- [`crates/outline-transport/src/h3/vendored.rs`](crates/outline-transport/src/h3/vendored.rs) — client
  (request-stream finalization after write errors and RFC 9297 quarter stream ids).
- [`bins/outline-server/src/server/h3/vendored.rs`](bins/outline-server/src/server/h3/vendored.rs) — server
  (request-stream splitting/finalization and patched `quinn-proto`
  `MtuDiscoveryConfig::first_probe` for `[server.h3].mtu_first_probe`,
  `TransportConfig::server_handshake_datagram_size` for the 1200-byte
  server-handshake datagram cap).
- [`crates/outline-transport/src/quic/vendored.rs`](crates/outline-transport/src/quic/vendored.rs) — client, patched
  `quinn-proto` (`TransportConfig::initial_stream_receive_window`, the browser-shaped
  transport-parameter options, `TransportConfig::initial_crypto_layout`,
  `TransportConfig::fixed_spin_bit`, `MtuDiscoveryConfig::first_probe` /
  `first_probe_caps` and `PathStats::plpmtud_settled`).
- [`crates/outline-transport/src/tls_vendored.rs`](crates/outline-transport/src/tls_vendored.rs) — client, patched
  `rustls` (`ClientConfig::client_hello_shape` with `ClientHelloShape` /
  `ExtensionOrder`, `kx_group::SECP521R1`, and `apply_tls_hello_profile`, which
  turns a browser TLS hello profile — QUIC or TCP — into a `ClientHelloShape`).
- [`crates/outline-transport/src/hyper_vendored.rs`](crates/outline-transport/src/hyper_vendored.rs) — client, patched
  `hyper` (`ext::HeaderCaseMap`: `header_case_map` builds the browser's HTTP/1.1
  spelling of every header via `request_headers::h1_wire_name`, and
  `set_h1_header_case` attaches it to an `xhttp_h1` request — nothing without a
  profile).

When rebasing the vendored crates onto a new upstream, start (and ideally
end) at these gate files. The `feature matrix + monorepo invariants` job in
`.github/workflows/ci.yml` greps `bins/*/src` and `crates/*/src` and fails when
a patched API appears outside its gate. Paths containing `/tests/` are exempt:
test modules impersonate the client side on purpose.

| CI step | Matched names | Allowed only in |
|---|---|---|
| `invariant — patched quinn-proto API only behind the gate module` | `initial_stream_receive_window`, the browser-shaped transport-parameter setters (`.advertise_min_ack_delay(`, `.version_information(`, `.transport_parameter_order(`, …), `.initial_crypto_layout(`, `.fixed_spin_bit(`, `.server_handshake_datagram_size(`, `.first_probe(`, `.first_probe_caps(`, `plpmtud_settled` | `crates/outline-transport/src/quic/vendored.rs`, `bins/outline-server/src/server/h3/vendored.rs` |
| `invariant — patched rustls API only behind the gate module` | `client_hello_shape`, `ClientHelloShape`, `ExtensionOrder`, `kx_group::SECP521R1` | `crates/outline-transport/src/tls_vendored.rs` |
| `invariant — patched hyper API only behind the gate module` | `HeaderCaseMap`, `hyper::ext::*` (also scans `android/rust/src`) | `crates/outline-transport/src/hyper_vendored.rs` |

## h3 (0.0.8)

Logical changes carried by `h3-0.0.8.patch`:

1. RFC 9220 WebSocket (`src/ext.rs`, `src/lib.rs`) — retained from the former
   WebSocket carrier and currently unused by production code. Keep this patch
   and its upstream rebase recipe until a separate review decides whether to
   remove it.
2. `fix-h3-poll-write` (`src/connection.rs`, `src/client/stream.rs`,
   `src/server/stream.rs`) — adds `queue_send` / `poll_drain` /
   `queue_grease` / `poll_quic_finish` so `AsyncWrite::poll_write` and
   `poll_shutdown` no longer recreate the `send_data` future on every poll.
   The old code double-wrote when the QUIC send buffer was full; h3-quinn
   reports that as `H3_INTERNAL_ERROR`, which closes the entire QUIC
   connection and kills every multiplexed session on it.
3. Vendoring trim (`Cargo.toml`) — dev-dependencies removed so the
   workspace does not pull them.
4. `caddy-settings` (`src/config.rs`, `src/proto/frame.rs`, `src/server/builder.rs`) —
   emulates HTTP/3 SETTINGS of Caddy (quic-go): omits empty WebTransport parameters
   (0x2b, 0x2c) and `H3_DATAGRAM` (0x33) when datagrams are disabled, orders parameters as
   `0x06 (MAX_FIELD_SECTION_SIZE)` -> `0x33 (H3_DATAGRAM)` -> `0x08 (ENABLE_CONNECT_PROTOCOL)`,
   and adds `build_settings_entries` for inspection.

## quinn-proto (0.11.19)

Baseline — crates.io `quinn-proto 0.11.19`. Logical changes carried by
`quinn-proto-0.11.19.patch`:

1. `advertised-stream-window` (`src/config/transport.rs`,
   `src/transport_parameters.rs`, `src/connection/mod.rs`,
   `src/connection/streams/{state,mod,recv}.rs`) — new
   `TransportConfig::initial_stream_receive_window(Option<VarInt>)`. This value
   goes into the `initial_max_stream_data_*` transport parameters and is the
   initial credit of every receive stream (including the receive half of locally
   opened bidi streams); `stream_receive_window` stays the window a stream is
   widened to when the application first polls it (`MAX_STREAM_DATA` is queued
   even if no bytes were read yet). This
   lets the H3 client advertise a browser's window in the Initial (visible to
   passive DPI) while operating with a larger one (later `MAX_STREAM_DATA`
   frames are encrypted). `None` (the default) keeps upstream behaviour; the
   server does not use the patch. `max_stream_data` computes the difference with
   `saturating_sub`, so a runtime window smaller than the advertised one cannot
   panic.
2. `browser-shaped-transport-parameters` (`src/config/transport.rs`,
   `src/transport_parameters.rs`) — `TransportConfig` options the H3 client needs
   so the transport parameters in the Initial match a browser's:
   `advertise_min_ack_delay`, `send_grease_transport_parameter`,
   `advertise_max_idle_timeout` (the local idle timer keeps working),
   `advertise_max_udp_payload_size`, `advertised_max_datagram_frame_size`,
   `version_information` (RFC 9368: v1 as chosen version, `other_versions` from fixed
   versions and per-connection GREASE slots, optionally permuted) and
   `extra_transport_parameters` (raw `(id, value)` pairs woven into random positions
   of the shared shuffled order). Limits: `extra_transport_parameters` takes at most
   2 parameters (the 3rd of the 3 slots is reserved for `version_information`) and
   values of at most 16 bytes; the setter panics otherwise. It also asserts that no
   extra id collides with an id quinn writes itself
   (`TransportParameterId::SUPPORTED`) or with `version_information` (0x11).
   `advertised_max_datagram_frame_size` must not exceed `datagram_receive_buffer_size`.
   `version_information` is client-only (chosen version is always QUIC v1).
   Defaults match upstream, and with the defaults the rng is consumed in the same
   order as upstream (the extras and `version_information` draw from it only when
   set), so the server, which does not use these options, is unaffected.
3. `browser-order-and-firefox` (`src/config/transport.rs`,
   `src/transport_parameters.rs`, `src/cid_queue.rs`, `src/connection/mod.rs`,
   `src/connection/streams/{state,mod,recv}.rs`, `src/lib.rs`) — options for the
   Safari and Firefox profiles:
   `transport_parameter_order` (`Shuffled` / `Fixed` / `Rotated`; in `Rotated` only
   the regular parameters are rotated), `initial_stream_receive_windows`
   (per-direction initial credit by stream class, with the pools of freed `Recv`
   split by class too), `advertised_active_connection_id_limit` (the remote CID ring
   buffer holds 8 entries; the limit is checked against the advertised value capped
   at 8, default 5; more than 8 active CIDs from the peer end in
   `CONNECTION_ID_LIMIT_ERROR`) and `max_ack_delay_ms` (advertised and also the
   local ACK timer). All defaults are upstream's, the rng is consumed in the
   default mode exactly as upstream, and the server does not use the options.
4. `mtud-first-probe` (`src/config/transport.rs`, `src/connection/mtud.rs`,
   `src/connection/stats.rs`, `src/connection/mod.rs`) — new
   `MtuDiscoveryConfig::first_probe(Option<u16>)`: the first search probes that size first.
   Unless `first_probe_caps(false)` is set, its outcome caps the connection: if it is
   acknowledged the search ends and the size caps later searches; if it is rejected (all
   retransmits lost) the regular binary search runs below it and `first_probe - 1` caps
   later searches. Only the first probe's outcome sets the ceiling, losses of other probes
   never do, and a black hole before it resolves leaves no ceiling. On a path reset or
   migration the first probe is re-armed and the ceiling cleared (it is per path).
   `PathStats::plpmtud_settled` reports that no search is running, including after a black
   hole, so it does not mean the search succeeded. A first probe above the search's upper
   bound (`upper_bound`, also limited by the peer's `max_udp_payload_size`) is lowered to it
   when the search starts; the setter itself only caps the value at 65527. `None` (the
   default) keeps upstream behaviour.
   `MtuDiscoveryConfig::first_probe_caps(false)` turns the first probe into a seed: an
   acknowledged seed does not end the search (it continues upward from it and always tries
   the upper bound if it is above it, even closer than `minimum_change`), and a rejected one
   searches below it as usual. When that seeded search ends having rejected any probe (the
   seed included), its final upper bound, one below the smallest rejected size, caps later
   searches; one that rejected nothing sets no ceiling. Without that cap, a seed confirmed
   just below the upper bound re-probed the bound and lost it on every `interval` re-search
   for the connection's whole life.
   Users: the H3 client takes the size from its path MTU cache, a live entry as a capping
   first probe and an expired one (up to 30 days old) as a seed, so the re-check finds an
   unchanged or grown path without the ladder; the server uses only
   `[server.h3].mtu_first_probe`, always capping.
5. `initial-crypto-layout` (`src/config/{transport,mod}.rs`, `src/lib.rs`,
   `src/connection/initial_crypto.rs`, `src/connection/mod.rs`) — new
   `TransportConfig::initial_crypto_layout(InitialCryptoLayout)`: how a client lays its
   ClientHello out in CRYPTO frames across its Initials. `Contiguous` (the default) is
   upstream. `Chaos` (Chrome) and `SniSlice` (Firefox) split the hello evenly over the
   Initials it needs, the first Initial carrying both ends of the hello and the next ones
   one contiguous range: `SniSlice` cuts in the middle of the SNI host name and puts the
   part after the cut first (neqo; with an SNI past the middle, all of the part after the
   cut and the end of the head), `Chaos` cuts the head at a random 40-100 bytes and then,
   per packet, adds up to 10 CRYPTO splits and 10 PINGs, shuffles the frames and spreads
   PADDING between them (QUICHE). Companion `TransportConfig::initial_datagram_size(u16)`
   (default 1200, clamped between 1200 and `path.current_mtu()`) sets the target client
   Initial UDP payload size (1250 for Chrome on the primary IPv4 attempt, 1252 for Firefox,
   1200 for Safari and IPv6). The client's hedged dial uses 1200-byte Initials on its fresh
   source port after 800 ms if the primary handshake has not completed. This lets paths
   that drop larger client datagrams complete the handshake. A planned packet carries
   only its own frames and is padded to that target size, so nothing is
   coalesced behind it. The plan is made
   only for a complete ClientHello sent from offset 0; its frames sit in
   `pending.crypto`, so losses are resent as usual, and a packet that does not find its
   frames at the queue front or lacks room drops the plan for the upstream loop. The
   room is checked for the whole laid-out packet (frames, splits, PINGs, PADDING) before
   anything is written, so the padding never cuts a written frame off. Discarding the
   Initial space (also on a Retry) drops the plan, and the hello re-queued after a Retry
   is planned afresh. Servers ignore the option. Tests:
   `src/connection/tests/initial_crypto.rs` (planner, matches the Firefox capture),
   `src/tests/initial_crypto.rs` (handshake with and without Retry, the hello laid out
   again after a Retry, Initial size); they need the upstream dev-dependencies (see 8).
6. `stream-chunk-limit` (`src/connection/assembler.rs`,
   `src/connection/streams/recv.rs`) — the most distinct spans a receive stream may
   buffer now follows the stream credit open to the peer (from the read offset to the
   last `MAX_STREAM_DATA` sent): one span per 1280 bytes of that window, never fewer
   than upstream's 1024. Upstream 0.11.19 closes the connection with `INTERNAL_ERROR` "too
   many gaps in stream buffer" once more than 1024 spans survive compaction, a bound
   sized for its default 1.25 MB window. The H3 client grants 8 MiB and the server's
   `medium` / `large` profiles 4 / 16 MiB; while the read offset waits for a lost
   packet, a lossy path fills such a window with more than 1024 gaps, and the receiver
   killed the whole connection (on the fleet: an edge node from one exit node, about three
   connections a day, up to 184 streams each). The per-span overhead keeps the same
   share of the window as upstream, the compaction trigger stays at twice the limit,
   and CRYPTO streams keep 1024. Tests: `assembler::test::chunk_limit_scales_with_open_window`,
   `gapped_stream_within_large_window_is_accepted`,
   `bounded_chunks_under_low_over_allocation_large_window`,
   `streams::recv::tests::gaps_are_bounded_by_the_open_window` (fails with "too many
   gaps" without the patch); they need the upstream dev-dependencies (see 8).
7. `fixed-spin-bit` (`src/config/transport.rs`,
   `src/connection/packet_builder.rs`) — new
   `TransportConfig::fixed_spin_bit(Option<bool>)`. With `Some(v)` every short-header
   packet carries `v` in the spin bit; `None` (the default) keeps upstream behaviour.
   Upstream offers two modes: a working latency spin bit on 7 connections of 8
   (`allow_spin(true)`), or an independent random bit per packet (`allow_spin(false)`).
   Chromium does neither: quiche sends `spin_bit_enabled_ && next_spin_bit`, the bit is
   enabled only by `QuicConfig::set_enable_spin_bit` together with the
   `quic_enable_spin_bit` flag, both default to off and Chromium sets neither, so its
   spin bit is always 0. The bit sits outside header protection and is visible to every
   on-path observer, so the H3 client's Chromium profile needs the constant. The spin
   state is still tracked from incoming packets; only the value written is overridden,
   and the random draw is skipped. Test (in `outline-transport`, through a UDP relay that
   records the first byte of each client datagram):
   `quic::tp_profile::tests::chromium_profile_sends_a_zero_spin_bit`.
8. Vendoring trim (`Cargo.toml`) — dev-dependencies removed (upstream
   `rcgen` with default `ring` would violate the aws-lc-rs invariant).
9. `caddy-grease-id` (`src/transport_parameters.rs`) — in `generate_reserved_id`, random
   value $N$ for the GREASE parameter ID (`31 * N + 27`) is drawn from a single random byte
   `0..=255`, exactly matching quic-go (Caddy). Consequently, the varint ID fits in 1 or 2
   bytes (`27..=7932`) instead of 8 bytes in upstream quinn-proto.
10. `caddy-version-negotiation` (`src/endpoint.rs`) — when sending a Version Negotiation
    packet (in response to an Initial packet carrying an unsupported version), a random
    reserved version of the form `0x?a?a?a?a` (RFC 9000 §15) is dynamically generated
    (`(rng.random::<u32>() & 0xf0f0_f0f0) | 0x0a0a_0a0a`) and inserted at a random position
    in the supported version list, matching quic-go (Caddy). This eliminates Quinn's
    static signature (`0x0a1a_2a3a` at index 0). Test:
    `server::h3::tests::version_negotiation_greases_reserved_version_and_randomizes_position`.

11. `caddy-server-handshake-datagrams` (`src/config/transport.rs`, `src/connection/mod.rs`)
    — the public HTTP/3 listener caps UDP payloads at 1200 bytes during the server-side
    handshake via `TransportConfig::server_handshake_datagram_size`. The setting is applied
    through the server vendored gate. It leaves the path MTU, MTU discovery, and the cluster
    endpoint configuration unchanged.

Conformance check: apply the patch to a clean copy of crates.io 0.11.19 and
compare `diff -r src/` — byte-identical.

Rebased from 0.11.15 to 0.11.19 for the RustSec fixes of 0.11.17–0.11.18 (remote
panics on zero-length STREAM frames, peer `min_ack_delay` and datagram accounting;
unbounded CID-retirement, reassembly and DATAGRAM growth). Upstream moved to
`rand` 0.10 in between, so the patched code names the traits `rand::Rng` (formerly
`RngCore`) and `rand::RngExt` (formerly `Rng`); behaviour is unchanged. Upstream
0.11.19 also rejects a transport parameter whose parsed length differs from its
declared one; the patch's GREASE, `version_information` and extra parameters
already write consistent lengths.

## rustls (0.23.46)

Baseline — crates.io `rustls 0.23.46`. Changes carried by
`rustls-0.23.46.patch`:

1. `client-hello-shape` (`src/client/client_conn.rs`, `src/client/builder.rs`,
   `src/client/hs.rs`, `src/client/common.rs`, `src/client/tls13.rs`,
   `src/client/ech.rs`, `src/msgs/handshake.rs`, `src/lib.rs`) — new
   `ClientConfig::client_hello_shape: Option<Arc<ClientHelloShape>>` (default
   `None`, set in `builder.rs`; `ClientHelloShape` and `ExtensionOrder` are
   re-exported from `rustls::client`). The H3 client uses it so the ClientHello in
   the QUIC Initial matches a browser's (JA4 included), and the TCP carriers, the
   certificate check and the HTTPS probe use it for the TCP ClientHello. Fields:
   - `omit_extended_master_secret`, `omit_ec_point_formats`,
     `omit_status_request` — do not send extensions 23 / 11 / 5;
   - `extra_extensions: Vec<(u16, Vec<u8>)>` — extensions written verbatim, ordered
     like the built-in ones; an entry with a built-in type replaces rustls' encoding,
     `pre_shared_key` entries are ignored, and the types are recorded as sent (a
     server echoing them is not an unsolicited extension). Types are not
     de-duplicated and must not collide with the GREASE values; with real
     (non-GREASE) ECH a type the inner hello compresses would be written twice —
     none of our profiles does either;
   - `grease` — BoringSSL-style RFC 8701 GREASE: random `0x?A?A` values drawn once
     per connection (after all upstream randomness, kept across a
     HelloRetryRequest), first in `cipher_suites`, `supported_groups` and
     `supported_versions`, a first `key_share` entry with the one-byte key `00`
     (dropped after an HRR that names a group), and two distinct GREASE extensions,
     the first empty, the last carrying `00` (only `pre_shared_key` follows it);
   - `extension_order: ExtensionOrder` — `Upstream` (rustls' shuffle, then ECH,
     then `pre_shared_key`), `ShuffledWithEch` (ECH shuffled with the rest,
     `pre_shared_key` last) or `Fixed(Vec<u16>)` (the listed types first, types not
     sent skipped, the rest in upstream order — so unlisted ECH comes after every
     other extension, followed only by the trailing GREASE extension, if enabled,
     and `pre_shared_key`; the GREASE extensions are first and last regardless of the
     list). The order is kept for the ClientHello after an HRR;
   - `extra_key_share_groups: Vec<NamedGroup>` — extra `key_share` entries after the
     built-in ones (groups without TLS 1.3 support or already offered are skipped).
     The client keeps their private keys, and when the ServerHello selects one of
     these groups the key exchange completes with it instead of failing
     (`tls13.rs`); an HRR is rejected as illegal if it asks for a group already
     offered this way. After an HRR without a group they are sent again, after one
     naming a group they are dropped;
   - `ech_grease_payload_lengths: Vec<u16>` — `payload` length (AEAD tag included)
     of a GREASE `encrypted_client_hello` (`ech.rs`): empty keeps rustls' sizing,
     one value is used as is, several are picked from uniformly per connection
     (rejection sampling on the config's `SecureRandom`, after the HPKE key pair
     and before the random payload). Real ECH is not affected;
   - `wire_cipher_suites: Vec<CipherSuite>` — exactly the `cipher_suites` on the
     wire, after the GREASE suite when `grease` is set, without the renegotiation
     SCSV. Empty (default): rustls' own list. Only the advertised list changes: the
     suites rustls can negotiate stay the provider's, so a ServerHello selecting a
     listed suite the provider lacks (CBC, RSA key exchange, 3DES) fails the
     handshake with an error. The list must contain every provider suite the config
     should be able to negotiate — `outline-transport` checks that, the patch does
     not;
   - `advertise_tls12: bool` — add `0303` after `0304` to the wire
     `supported_versions` even for a TLS 1.3-only config. Only the extension
     changes; suite filtering, SCSV, `extended_master_secret`, tickets and the
     ServerHello version check still follow the config's real versions, so a server
     answering TLS 1.2 fails the handshake. Not neutral for QUIC: it ignores QUIC's
     ban on TLS 1.2 and would put `0303` into a QUIC hello, so QUIC profiles keep it
     `false`. Default `false`;
   - `grease_signature_algorithms: bool` — with `grease`, a separate GREASE value
     (`0x?A?A`, its own random byte, kept across an HRR) goes first in
     `signature_algorithms`. Ignored without `grease`; the schemes accepted from the
     server are still the verifier's. Default `false`;
   - `alps: Vec<(Vec<u8>, Vec<u8>)>` — client side of ALPS (`application_settings`,
     new codepoint 17613) as `(ALPN protocol, client settings)` pairs. Non-empty:
     the hello carries 17613 listing, in ALPN order, the offered ALPN protocols that
     have an entry (none offered: no extension); it is encoded like a raw extension,
     so it takes part in `extension_order` the same way and the hello is byte-for-byte
     what the former raw 17613 entry produced. It is not recorded as sent: a 17613 in
     the ServerHello stays unsolicited, and in EncryptedExtensions (`tls13.rs`) it is
     accepted only when the negotiated ALPN protocol is in the list — otherwise, or
     without ALPN, the handshake fails (`unsupported_extension`,
     `UnsolicitedEncryptedExtension`). An accepted answer queues the protocol's
     settings (`ClientConnectionData`), and the client sends them, before its
     Certificate / Finished, as a handshake message `EncryptedExtensions` (type 8)
     holding only `application_settings`; it is part of the transcript, so the client
     Finished and the resumption secret cover it, while the application traffic
     secrets (transcript up to the server Finished) do not. Not sent when early data
     was accepted (as in BoringSSL). QUIC needs nothing extra: the message rides the
     Handshake-epoch CRYPTO data like the rest of the flight. The server's settings
     are not kept. An `extra_extensions` entry of type 17613 overrides the field
     (written verbatim, recorded as sent, no client settings, and the server's ALPS answer
     is then not answered, so a server waiting for them aborts — the Google front-end
     abort). Each settings value must fit the u16 length fields (at most 65531 bytes;
     `outline-transport` asserts it). Chrome carries its HTTP/2 SETTINGS in the client
     ALPS data; ours is empty, so the encrypted second-flight record is a few bytes
     shorter than Chrome's. Default empty.

   The four newest fields default to empty / `false`, and with those defaults a
   `Some(shape)` ClientHello and handshake are structurally identical to what they
   were before them (the QUIC profiles are unchanged on the wire; with `grease` the
   RNG stream gains one byte for the signature-algorithm GREASE value, which shifts
   the random bytes drawn after it). With `None`, the ClientHello,
   the ServerHello / HelloRetryRequest / EncryptedExtensions handling and the order in
   which randomness is drawn are byte-for-byte upstream; the server (`outline-server`) and the cluster mesh
   never set the option; every client TLS dial (TCP and QUIC carriers, the certificate check,
   the HTTPS data-path probe) does.
2. secp521r1 (`src/crypto/aws_lc_rs/mod.rs`, `src/crypto/ring/kx.rs`) — new
   `rustls::crypto::aws_lc_rs::kx_group::SECP521R1` (ECDH P-521 via aws-lc-rs,
   offered by Safari and Firefox). It lives in a small module in
   `aws_lc_rs/mod.rs` because `ring/kx.rs` is shared with the *ring* provider,
   which lacks P-521; that file only makes `KxGroup`, its fields and
   `uncompressed_point` `pub(crate)`. The group is in neither `DEFAULT_KX_GROUPS`
   nor `ALL_KX_GROUPS`, so the defaults do not change.
3. Vendoring trim (`Cargo.toml`) — dev-dependencies removed, together with
   the `[[example]]` and `[[bench]]` targets (their sources, `Cargo.lock`,
   README and `.clippy.toml` are not vendored), the same way as for
   `quinn-proto`. `build.rs` is verbatim upstream.
4. caddy-server-emulation (`src/msgs/handshake.rs`, `src/server/tls13.rs`,
   `src/server/server_conn.rs`, `src/server/builder.rs`, `src/common_state.rs`,
   `src/msgs/fragmenter.rs`) — Caddy server emulation (Go 1.26 `crypto/tls`):
   - TLS 1.3 ServerHello and HelloRetryRequest extensions order:
     `supported_versions` (0x002b) -> `key_share` (0x0033) -> `pre_shared_key` (0x0029).
     Upstream rustls encoded `key_share` before `supported_versions`;
   - TCP TLS 1.3 servers preserve encrypted handshake message boundaries when
     emitting records. QUIC keeps its existing CRYPTO flight layout;
   - TLS 1.3 NewSessionTicket: emit exactly 1 ticket (`send_tls13_tickets = 1`
     by default instead of 2), empty `ticket_nonce` (0 bytes instead of 32 random bytes,
     matching Go single-ticket), and ticket lifetime `stateful_lifetime = 604800`
     seconds (7 days, matching Go `ticketLifetime`);
   - Dynamic record sizing: for `Side::Server` (`ServerConfig::dynamic_record_sizing = true`
     by default), application data records are limited to 1186 plaintext bytes (~1208
     wire bytes including TLS record header and AEAD tag, fitting within TCP MSS for
     IPv6 MTU 1280) for the first 128 KiB of data sent over the connection, after which
     record size scales up to 16 KiB (matching Go `crypto/tls` `maxPayloadSizeForWrite`
     and `recordSizeBoostThreshold`).

The rustls `brotli` / `zlib` features stay off: with them the server, which shares
the vendored crate, would gain certificate compressors and start compressing its
certificate. The client's certificate decompressors live in `outline-transport`
(`brotli-decompressor`, `flate2`, `ruzstd`), always built in now that the TCP dials
use them too.

Conformance check: apply the patch to a clean copy of crates.io 0.23.46 (the
retained file set) and compare with `diff -r` — empty.

Rebased from 0.23.40 to 0.23.46 for the RustSec fixes of 0.23.45–0.23.46
(classical-key-exchange downgrade through an unauthenticated ServerHello,
handshake messages accepted across encryption levels, secrets in `Debug`, ECH and
brotli issues). Upstream changes that meet the patch:

- `ClientHelloDetails::offered_cipher_suites`: the client now rejects a ServerHello
  whose suite it did not offer. It records `chp_payload.cipher_suites`, i.e. after the
  shape replaced them (`wire_cipher_suites`, GREASE), so a server picking an advertised
  suite the provider lacks still fails, now with `SelectedUnofferedCipherSuite`.
- The RFC 9149 `ticket_request` option (`ClientConfig::send_ticket_request`) is off by
  default and not set by the client, so no hello changes.
- `supports_version` takes the protocol into account, so a QUIC hello never advertises
  TLS 1.2; the QUIC configs are TLS 1.3 only anyway.
- The aws-lc-rs provider verifies ML-DSA-44/65/87 now. Every client dial advertises
  its profile's `signature_algorithms` verbatim, so client dials do not change; the
  server's cluster-mesh client (`server/cluster/mesh/tls.rs`) is unshaped and now
  offers ML-DSA too. Chrome's ML-DSA schemes are now verifiable rather than
  advertised only.

## hyper (1.12.0)

Baseline — crates.io `hyper 1.12.0`. The vendored copy is verbatim upstream
(`Cargo.toml`, `Cargo.toml.orig`, `LICENSE`, `src/`; no vendoring trim — hyper's
dev-dependencies are not resolved for a non-member path crate). Changes carried by
`hyper-1.12.0.patch`:

1. `public-header-case-map` (`src/ext/mod.rs`) — visibility only:
   `hyper::ext::HeaderCaseMap` becomes `pub` (its field stays private), and so do
   its existing `default()` (an empty map) and `append(name, orig: Bytes)`; both
   gain the doc comments `#![deny(missing_docs)]` requires. No behaviour changes:
   hyper's HTTP/1.1 client already writes each header name from a `HeaderCaseMap`
   request extension when one is present (the n-th spelling of a name with its
   n-th value, names without a spelling as before), it could not be built
   outside the crate. `xhttp_h1` uses it to write header names in the browser's
   case — Chrome's `sec-ch-ua*` lowercase, every other name canonical — which
   hyper's only public option, `title_case_headers` (every name Title-Case), cannot
   do. The server crates never build the map, so their wire is unchanged.

Conformance check: apply the patch to a clean copy of crates.io 1.12.0 (the
retained file set) and compare with `diff -r` — empty.

## quinn-udp (0.5.16)

Baseline — crates.io `quinn-udp 0.5.16`. Retained files: `Cargo.toml`,
`Cargo.toml.orig`, `LICENSE-APACHE`, `LICENSE-MIT`, `build.rs`, `src/`
(`tests/`, `benches/`, and `Cargo.lock` omitted). Public API is unchanged
(behaviour-only patch; no separate gate module is needed).

Changes carried by `quinn-udp-0.5.16.patch`:

- `vendoring-trim` (`Cargo.toml`) — strips `[[test]]`, `[[bench]]`,
  `[dev-dependencies.criterion]`, and `[dev-dependencies.tokio]` (a path crate
  outside workspace members does not resolve dev-dependencies).
- `preserve-socket-dscp` (`src/unix.rs`) — upstream `prepare_msg` unconditionally
  pushes `IPPROTO_IP / IP_TOS` and `IPPROTO_IPV6 / IPV6_TCLASS` cmsgs holding
  only the 2-bit per-packet ECN value, which overrides and zeroes the upper 6
  DSCP bits configured on the socket via `setsockopt`. `UdpSocketState::new`
  reads `getsockopt` (`IP_TOS` / `IPV6_TCLASS`, including best-effort `IP_TOS`
  on dual-stack sockets with fallback to `dscp_v6`) once at wrap time, masks
  with `0xfc`, and stores `(dscp_v4, dscp_v6)`; all four `send()` call sites
  pass them to `prepare_msg`, which emits `(dscp_v4 as c_int) | ecn` and
  `(dscp_v6 as c_int) | ecn`. When no DSCP is configured (`0`), outgoing packets
  stay byte-identical to upstream (`0 | ecn`); ECN bits (`0x03`) are never
  clobbered. `src/windows.rs` is untouched (DSCP is rejected at socket/config
  level on non-Unix).

Conformance check: apply `quinn-udp-0.5.16.patch` to a clean copy of crates.io
`0.5.16` (retained file set) and compare with `diff -r` — empty.

## h3-quinn (0.0.10)

Baseline — crates.io `h3-quinn 0.0.10`. Retained files: `Cargo.toml`, `LICENSE`,
`README.md`, `src/` (`Cargo.lock` omitted). Public API is unchanged
(behaviour-only patch; no separate gate module is needed).

Changes carried by `h3-quinn-0.0.10.patch`:

- `safe-stop-sending-and-recv-id` (`src/lib.rs`) — upstream
  `RecvStream::poll_data()` moves the inner `quinn::RecvStream` out of
  `self.stream` (leaving `None`) into `self.read_chunk_fut` for the duration of
  any `Poll::Pending` read. If `stop_sending()` or `recv_id()` is called while
  a read is `Pending` (for example after `timeout_at` cancels `recv_data()`, or
  when `h3::FrameStream` polls ahead to `Pending` after buffered bytes),
  upstream panics on `self.stream.as_mut().unwrap()` /
  `self.stream.as_ref().unwrap()`. The patch packs the 62-bit stream ID and a
  `RECV_STOPPED_BIT` flag into `id_and_stopped: u64` in `RecvStream::new()` for
  `recv_id()`, and in `stop_sending()` when `self.stream` is `None` sets
  `RECV_STOPPED_BIT` and replaces `self.read_chunk_fut` with an idle future,
  dropping the inner `quinn::RecvStream` so `quinn` issues `STOP_SENDING`
  cleanly; subsequent `poll_data()` returns `Poll::Ready(Ok(None))` instead of
  hitting `unreachable!()`.

Conformance check: apply `h3-quinn-0.0.10.patch` to a clean copy of crates.io
`0.0.10` (retained file set) and compare with `diff -r` — empty.

## Regenerating

To rebuild the patch artifacts after changing vendored source:

- `h3` — diff the vendored copy against a clean upstream checkout: take a
  fresh `h3 0.0.8` from crates.io (for example through a throwaway git
  baseline), then run `git diff vendor/h3` over the changed files.
- `h3-quinn` / `quinn-proto` / `quinn-udp` / `rustls` / `hyper` — unpack the clean crate from crates.io into a fresh
  throwaway git repository (keeping only the vendored file set), commit it, copy the
  vendored files over it and take `git diff` as the patch; check by applying it with
  `patch -p1` to another clean copy and comparing with `diff -r` (empty).

A `cargo update` that moves `hyper` past 1.12.0 in either lockfile (root or
`android/rust`) leaves the patch as `[[patch.unused]]` and the build then fails with
E0603 (private `HeaderCaseMap`); re-vendor the new version with the patch instead.
The same happens to `quinn-proto` when `cargo update` moves `quinn` to a release that
requires a newer `quinn-proto` than the vendored one (quinn 0.11.12 already needs
`^0.11.18`): either hold `quinn` back with `cargo update -p quinn --precise` or
re-vendor `quinn-proto`.

Do not raise the upstream versions or drop `[patch.crates-io]` without a
deliberate reason: XHTTP/OWF depend on the H3 and QUIC patches, and `xhttp_h1`
depends on the hyper patch for browser header case.

## Security advisories

A plain `cargo audit` skips packages without a `source` in the lockfile, so it
never checks the vendored crates: they are path dependencies. That is how
quinn-proto 0.11.15 and rustls 0.23.40 stayed six and five RustSec advisories
behind unnoticed. [`scripts/audit-vendored.sh`](scripts/audit-vendored.sh) audits a
copy of each lockfile (root and `android/rust`) in which the `[patch.crates-io]`
crates are marked as crates.io packages of the same version, so their advisories
are reported like any other. The
[`RustSec audit`](.github/workflows/rustsec.yml) workflow runs it on every push to
`main`, on pull requests and weekly; it fails only on vulnerabilities, not on
warnings such as unmaintained crates. A failing run is the signal to rebase the
vendored crate onto the fixed upstream release (see Regenerating). Locally:
`scripts/audit-vendored.sh` (needs `cargo install cargo-audit`).
