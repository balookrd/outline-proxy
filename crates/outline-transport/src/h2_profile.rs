//! Browser-shaped HTTP/2 surface of the TCP carriers (`xhttp_h2`).
//!
//! A passive observer of an h2 connection (after TLS termination, or a DPI
//! that fingerprints the cleartext-equivalent shape, the "Akamai" h2
//! fingerprint) sees the client SETTINGS (ids, order, values), the
//! connection-level WINDOW_UPDATE right after them, and the order of the
//! request headers. Stock `hyper`/`h2` advertises its own values
//! (`2:0, 4:2097152, 5:16384, 6:16384`, connection window 5 MiB), which no
//! browser sends. This module shapes what `hyper::client::conn::http2::Builder`
//! lets us shape, per browser family of the dial's fingerprint profile
//! ([`crate::fingerprint_profile::current_dial_fingerprint`], `None` ⇒
//! Chromium, exactly like the TLS ClientHello):
//!
//! * SETTINGS values ([`h2_shape`], applied by [`apply_h2_shape`]);
//! * the connection window (hence the connection WINDOW_UPDATE increment).
//!
//! The regular request headers (set, order, values per request kind) are
//! laid out by `crate::request_headers`, shared with HTTP/1.1 and HTTP/3.
//!
//! What stays different from the browsers (needs a vendored `h2`, which the
//! owner declined):
//! * `h2` writes SETTINGS in id order 1,2,3,4,5,6 — Safari's `4` before `3`
//!   cannot be reproduced, and SETTINGS `9` (NO_RFC7540_PRIORITIES, Safari)
//!   is not supported at all;
//! * `hyper` always sends `MAX_HEADER_LIST_SIZE` (6): Firefox and Safari omit
//!   it, we send hyper's default 16384 for them;
//! * pseudo-header order is always `m,s,a,p` (Chrome `m,a,s,p`, Firefox
//!   `m,p,a,s`, Safari `m,s,p,a`), no priority flag on HEADERS, and the first
//!   request stream is 1 (Firefox opens with 3);
//! * SETTINGS_INITIAL_WINDOW_SIZE (4) and the connection WINDOW_UPDATE are
//!   deliberately NOT browser values: they are the per-carrier defaults
//!   ([`carrier_windows`], the pre-series `xhttp_h2` 2 MiB / 5 MiB values).
//!   h2 windows are visible only to the TLS terminator (our server), not to an
//!   on-path DPI;
//! * windows an operator sets in `[h2]` override the carrier defaults.

use std::sync::OnceLock;
use std::time::Duration;

use hyper::client::conn::http2;

use crate::fingerprint_profile::TlsFingerprint;

/// SETTINGS one browser family advertises on an HTTP/2 connection, except
/// the initial stream window and the connection window (see
/// [`carrier_windows`]). `None` means "do not send this SETTINGS id" — except
/// `max_header_list_size`, where `None` means hyper's default (16384), since
/// hyper always sends id 6.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct H2Shape {
    /// SETTINGS_HEADER_TABLE_SIZE (1).
    pub(crate) header_table_size: Option<u32>,
    /// SETTINGS_MAX_FRAME_SIZE (5).
    pub(crate) max_frame_size: Option<u32>,
    /// SETTINGS_MAX_HEADER_LIST_SIZE (6); `None` = hyper's default 16384
    /// (hyper cannot omit it).
    pub(crate) max_header_list_size: Option<u32>,
    /// SETTINGS_MAX_CONCURRENT_STREAMS (3).
    pub(crate) max_concurrent_streams: Option<u32>,
}

/// `(initial stream window, connection window)` of the XHTTP carrier, for
/// every browser family. These are the values the carrier advertised before
/// the browser shaping (`xhttp_h2` hyper's 2 MiB / 5 MiB; the connection
/// WINDOW_UPDATE is the window minus 65535). Deliberately NOT the browsers'
/// windows — see [`h2_shape`].
pub(crate) const fn carrier_windows() -> (u32, u32) {
    (2_097_152, 5_242_880)
}

/// HTTP/2 shape for the browser family `fp` (`None` ⇒ Chromium, the same
/// default the TLS ClientHello uses). Values measured 2026-10-30 against
/// Chrome 156, Firefox 159 and Apple URLSession (macOS 27):
///
/// | family   | SETTINGS on the wire, besides id 4 (ours) |
/// |----------|-------------------------------------------|
/// | Chromium | `1:65536, 2:0, 6:262144`                  |
/// | Firefox  | `1:65536, 2:0, 5:16384, 6:16384`          |
/// | Safari   | `2:0, 3:100, 6:16384`                     |
///
/// Chromium matches Chrome exactly apart from the windows. Firefox deviates
/// in `6:16384` (hyper always sends it; Firefox omits it). Safari deviates in
/// order (`3` before `4`, Safari sends `4` first), in `6:16384` (Safari omits
/// it) and in the missing `9:1` (unsupported by `h2`). `2:0` is hyper's own
/// (push off).
///
/// Windows are NOT browser-shaped (owner decision): SETTINGS_INITIAL_WINDOW_SIZE
/// (4) and the connection WINDOW_UPDATE come from [`carrier_windows`]. They are
/// visible only to the TLS terminator (our server on the fleet), not to an
/// on-path DPI, and browser windows cost throughput.
pub(crate) fn h2_shape(fp: Option<TlsFingerprint>) -> H2Shape {
    match fp.unwrap_or(TlsFingerprint::Chromium) {
        TlsFingerprint::Chromium => H2Shape {
            header_table_size: Some(65_536),
            max_frame_size: None,
            max_header_list_size: Some(262_144),
            max_concurrent_streams: None,
        },
        TlsFingerprint::Firefox => H2Shape {
            header_table_size: Some(65_536),
            max_frame_size: Some(16_384),
            max_header_list_size: None,
            max_concurrent_streams: None,
        },
        TlsFingerprint::Safari => H2Shape {
            header_table_size: None,
            max_frame_size: None,
            max_header_list_size: None,
            max_concurrent_streams: Some(100),
        },
    }
}

/// Windows the operator set in `[h2]`, as `(stream, connection)`; each
/// overrides the carrier's default window independently. `(None, None)` =
/// carrier defaults.
pub(crate) type OperatorWindows = (Option<u32>, Option<u32>);

/// Configure `builder` with `shape` and the carrier's default windows,
/// letting the operator's `[h2]` windows win. Also pins `adaptive_window(false)`
/// (hyper's default, made explicit): with BDP probing on, hyper would
/// advertise the RFC 65535 windows instead of the configured ones.
pub(crate) fn apply_h2_shape<E: Clone>(
    builder: &mut http2::Builder<E>,
    shape: &H2Shape,
    operator: OperatorWindows,
) {
    let (default_stream, default_connection) = carrier_windows();
    let (stream, connection) = operator;
    builder
        .adaptive_window(false)
        .initial_stream_window_size(stream.unwrap_or(default_stream))
        .initial_connection_window_size(connection.unwrap_or(default_connection))
        .header_table_size(shape.header_table_size)
        // `None` clears hyper's default `Some(16384)`, so id 5 is not sent.
        .max_frame_size(shape.max_frame_size)
        .max_concurrent_streams(shape.max_concurrent_streams);
    if let Some(size) = shape.max_header_list_size {
        builder.max_header_list_size(size);
    }
}

// ── Operator windows ([h2]) ───────────────────────────────────────────────────

static H2_OPERATOR_STREAM_WINDOW: OnceLock<Option<u32>> = OnceLock::new();
static H2_OPERATOR_CONNECTION_WINDOW: OnceLock<Option<u32>> = OnceLock::new();

/// Wire the `[h2]` window overrides from config. `None` keeps the value of
/// the carrier's default ([`carrier_windows`]); `Some` overrides it on the
/// HTTP/2 carrier (`xhttp_h2`). First call wins; must run before the first
/// outbound h2 connection.
pub fn init_h2_window_sizes(stream: Option<u32>, connection: Option<u32>) {
    H2_OPERATOR_STREAM_WINDOW.get_or_init(|| stream);
    H2_OPERATOR_CONNECTION_WINDOW.get_or_init(|| connection);
}

/// The `[h2]` window overrides wired by [`init_h2_window_sizes`].
pub(crate) fn operator_windows() -> OperatorWindows {
    (
        H2_OPERATOR_STREAM_WINDOW.get().copied().flatten(),
        H2_OPERATOR_CONNECTION_WINDOW.get().copied().flatten(),
    )
}

/// Configure a fresh client `builder` for the current dial: the shape of the
/// dial-scoped browser family, the carrier's default windows and the
/// operator's `[h2]` windows.
pub(crate) fn apply_dial_h2_shape<E: Clone>(builder: &mut http2::Builder<E>) {
    let shape = h2_shape(crate::fingerprint_profile::current_dial_fingerprint());
    apply_h2_shape(builder, &shape, operator_windows());
}

// ── Keepalive ─────────────────────────────────────────────────────────────────

static H2_KEEPALIVE_INTERVAL: OnceLock<Duration> = OnceLock::new();
static H2_KEEPALIVE_TIMEOUT: OnceLock<Duration> = OnceLock::new();

/// Initialise H2 keepalive interval and timeout from config. Must be called before
/// the first outbound H2 connection is opened.
pub fn init_h2_keepalive(interval: Duration, timeout: Duration) {
    H2_KEEPALIVE_INTERVAL.get_or_init(|| interval);
    H2_KEEPALIVE_TIMEOUT.get_or_init(|| timeout);
}

pub(crate) fn h2_keepalive_interval() -> Duration {
    *H2_KEEPALIVE_INTERVAL.get_or_init(|| Duration::from_secs(10))
}

pub(crate) fn h2_keepalive_timeout() -> Duration {
    *H2_KEEPALIVE_TIMEOUT.get_or_init(|| Duration::from_secs(10))
}

#[cfg(test)]
#[path = "tests/h2_profile.rs"]
mod tests;
