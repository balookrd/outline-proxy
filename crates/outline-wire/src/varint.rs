//! RFC 9000 §16 variable-length integer helpers shared across wire codecs.

use bytes::{BufMut, BytesMut};

/// Maximum integer representable by a QUIC variable-length integer (`2^62 - 1`).
pub const MAX_VARINT: u64 = (1 << 62) - 1;

/// Encoded byte length of `v` as an RFC 9000 §16 variable-length integer.
#[inline]
pub const fn varint_len(v: u64) -> usize {
    match v {
        0..=63 => 1,
        64..=16_383 => 2,
        16_384..=1_073_741_823 => 4,
        _ => 8,
    }
}

/// Appends `v` encoded as an RFC 9000 §16 variable-length integer to `out`,
/// returning `false` if `v > MAX_VARINT`.
#[inline]
pub fn try_encode_varint(v: u64, out: &mut BytesMut) -> bool {
    if v > MAX_VARINT {
        return false;
    }
    match varint_len(v) {
        1 => out.put_u8(v as u8),
        2 => out.put_u16(0x4000 | v as u16),
        4 => out.put_u32(0x8000_0000 | v as u32),
        _ => out.put_u64(0xc000_0000_0000_0000 | v),
    }
    true
}

/// Appends `v` encoded as an RFC 9000 §16 variable-length integer to `out`.
#[inline]
pub fn encode_varint(v: u64, out: &mut BytesMut) {
    let ok = try_encode_varint(v, out);
    debug_assert!(ok, "varint range");
}

/// Decodes an RFC 9000 §16 variable-length integer from the start of `buf`.
///
/// Returns `None` if `buf` does not yet contain the full integer.
#[inline]
pub fn decode_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let &first = buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut val = u64::from(first & 0x3f);
    for &b in &buf[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Some((val, len))
}

/// Decodes a canonical RFC 9000 §16 variable-length integer from the start of `buf`,
/// rejecting overlong encodings (e.g. a 4-byte encoding for a value that fits in 1 or 2 bytes).
#[inline]
pub fn decode_canonical_varint(buf: &[u8]) -> Option<Result<(u64, usize), &'static str>> {
    let (val, len) = decode_varint(buf)?;
    if len != varint_len(val) {
        return Some(Err("non-canonical varint encoding"));
    }
    Some(Ok((val, len)))
}
