//! Single-layer OWF (`Outline Wire Format`) framing, cookie authentication, and
//! accept-tag verification shared between `outline-server` and `outline-client`.

pub mod cookie;
pub mod datagram;
pub mod diagnostics;
pub mod frames;

pub use crate::padding_frames::H2_DATA_PAYLOAD_MAX;
pub use cookie::{
    AcceptMarkerCheck, MAX_COOKIE_CANDIDATES, OwfAuthKey, OwfKeyError, OwfSecret,
    RESERVED_ROOT_AUTH_COOKIE_NAME, build_accept_marker_frame, compute_accept_tag,
    encode_cookie_token, is_valid_cookie_name, normalize_authority, verify_accept_marker_prefix,
    verify_cookie_headers,
};
pub use datagram::{
    DGRAM_FLAG_HAS_ADDR, DGRAM_FLAG_HAS_PAD, OwfDatagramDecodeError, OwfDatagramEncodeError,
    OwfDecodedDatagram, decode_owf_h3_datagram, decode_owf_h3_datagram_body,
    encode_owf_h3_datagram, encode_owf_h3_datagram_bytes, owf_h3_datagram_overhead,
};
pub use frames::{
    OwfDecodeError, OwfDeviceId, OwfDeviceIdParseError, OwfEncodeError, OwfFrame, OwfFrameEncoder,
    OwfOpenMode, OwfOpenOk, OwfOpenStatus, OwfResetCode, OwfResumeHit, OwfStreamDecoder,
    encode_data_frame_into, encode_udp_frame_into, try_encode_frame_into, udp_frame_body_len,
};

/// Current OWF wire protocol version.
pub const OWF_VERSION: u8 = 0x01;

/// Default HTTP cookie name carrying the authenticated OWF token.
pub const DEFAULT_COOKIE_NAME: &str = "sid";

/// Client-side cookie token rotation interval in seconds.
pub const COOKIE_ROTATE_BUCKET_SECS: u64 = 120;

/// Maximum accepted clock skew between client and server cookie timestamps.
pub const COOKIE_MAX_SKEW_SECS: i64 = 300;

/// Minimum `PAD` body length for the server-to-client accept marker (`accept_tag`).
pub const ACCEPT_MARKER_MIN_LEN: usize = 16;

/// Maximum `PAD` body length for the server-to-client accept marker (1-byte varint).
pub const ACCEPT_MARKER_MAX_LEN: usize = 63;

/// Length in bytes of the keyed BLAKE3 `accept_tag` prefix.
pub const ACCEPT_TAG_LEN: usize = 16;

/// Maximum payload length of a single OWF TLV frame (`2^14 - 1`, 2-byte varint).
pub const MAX_FRAME_LEN: usize = 16_383;

/// Maximum total `PAD` bytes (including TLV headers) allowed before `OPEN` / `OPEN_OK`.
pub const MAX_PRE_OPEN_PAD_BYTES: usize = 16_384;

/// Maximum number of `PAD` frames allowed before `OPEN` / `OPEN_OK`.
pub const MAX_PRE_OPEN_PAD_FRAMES: usize = 16;

/// Maximum number of `PAD` frames allowed after `FIN`.
pub const MAX_AFTER_FIN_PAD_FRAMES: usize = 4;

#[cfg(test)]
mod tests;
