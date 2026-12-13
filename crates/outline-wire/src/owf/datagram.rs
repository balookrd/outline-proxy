//! RFC 9297 HTTP/3 `DATAGRAM` codec for OWF multi-target UDP sessions.
//!
//! Wire layout (§4 of the OWF specification):
//! `quarter_stream_id: quic_varint || dgram_flags: u8 || [pad_len: quic_varint] || [TargetAddr] || payload || [pad]`
//!
//! - `dgram_flags & 0x01` (`HAS_ADDR`): `TargetAddr` (IPv4 `0x01` or IPv6 `0x04` only; domain targets
//!   are rejected on both encode and decode).
//! - `dgram_flags & 0x02` (`HAS_PAD`): `pad_len` varint precedes `[TargetAddr]` and `pad_len` random
//!   bytes follow `payload`. Omitted when `pad_len == 0` (including after clamping to
//!   `max_datagram_size`).
//! - `dgram_flags & 0xfc`: reserved, must be zero.

use std::net::{Ipv4Addr, Ipv6Addr};

use bytes::{BufMut, Bytes, BytesMut};
use thiserror::Error;

use crate::target::{SOCKS_ATYP_DOMAIN, SOCKS_ATYP_IPV4, SOCKS_ATYP_IPV6, TargetAddr};
use crate::varint::{decode_canonical_varint, encode_varint, varint_len};

/// `dgram_flags` bit indicating that a [`TargetAddr`] follows `[pad_len]`.
pub const DGRAM_FLAG_HAS_ADDR: u8 = 0x01;
/// `dgram_flags` bit indicating that a `pad_len` varint and trailing random padding are present.
pub const DGRAM_FLAG_HAS_PAD: u8 = 0x02;
const DGRAM_FLAG_RESERVED_MASK: u8 = 0xfc;

/// Error returned when encoding an OWF HTTP/3 datagram.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum OwfDatagramEncodeError {
    #[error("domain TargetAddr is not allowed in OWF HTTP/3 datagrams")]
    DomainTargetNotAllowed,
    #[error("OWF HTTP/3 datagram exceeds max_datagram_size")]
    ExceedsMaxDatagramSize,
}

/// Error returned when decoding an OWF HTTP/3 datagram.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum OwfDatagramDecodeError {
    #[error("truncated OWF HTTP/3 datagram")]
    Truncated,
    #[error("OWF HTTP/3 datagram protocol violation: {0}")]
    ProtocolViolation(&'static str),
}

/// Decoded OWF HTTP/3 datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwfDecodedDatagram {
    pub quarter_stream_id: u64,
    pub target: Option<TargetAddr>,
    pub payload: Bytes,
}

fn target_wire_len(target: Option<&TargetAddr>) -> Result<usize, OwfDatagramEncodeError> {
    match target {
        None => Ok(0),
        Some(TargetAddr::IpV4(..)) => Ok(7),
        Some(TargetAddr::IpV6(..)) => Ok(19),
        Some(TargetAddr::Domain(..)) => Err(OwfDatagramEncodeError::DomainTargetNotAllowed),
    }
}

/// Computes the OWF HTTP/3 datagram encapsulation overhead in bytes (including `quarter_stream_id`,
/// `dgram_flags`, optional `TargetAddr`, and worst-case padding from `pad_range`).
pub fn owf_h3_datagram_overhead(
    quarter_stream_id: u64,
    target: Option<&TargetAddr>,
    pad_range: (usize, usize),
) -> usize {
    let addr_len = match target {
        None => 0,
        Some(TargetAddr::IpV4(..)) => 7,
        Some(TargetAddr::IpV6(..)) => 19,
        Some(TargetAddr::Domain(..)) => 0,
    };
    let max_pad = pad_range.0.max(pad_range.1);
    let pad_overhead = if max_pad > 0 {
        varint_len(max_pad as u64).saturating_add(max_pad)
    } else {
        0
    };
    varint_len(quarter_stream_id)
        .saturating_add(1)
        .saturating_add(addr_len)
        .saturating_add(pad_overhead)
}

fn clamp_pad_len(requested: usize, room: usize) -> usize {
    if requested == 0 || room < 2 {
        return 0;
    }
    let mut n = requested.min(room - 1).min(crate::varint::MAX_VARINT as usize);
    while n > 0 {
        if varint_len(n as u64).checked_add(n).is_some_and(|total| total <= room) {
            return n;
        }
        n -= 1;
    }
    0
}

fn sample_pad_len<R: rand::Rng + ?Sized>(pad_range: (usize, usize), rng: &mut R) -> usize {
    let (lo, hi) = pad_range;
    if hi <= lo {
        lo
    } else {
        rand::RngExt::random_range(rng, lo..=hi)
    }
}

fn put_random_bytes<R: rand::Rng + ?Sized>(out: &mut BytesMut, mut len: usize, rng: &mut R) {
    let mut tmp = [0u8; 64];
    while len > 0 {
        let chunk = len.min(tmp.len());
        rng.fill_bytes(&mut tmp[..chunk]);
        out.put_slice(&tmp[..chunk]);
        len -= chunk;
    }
}

/// Encodes an OWF HTTP/3 datagram into a single preallocated [`Bytes`] buffer using `rng`,
/// clamping trailing random padding to `max_datagram_size` and omitting `HAS_PAD` when effective padding is zero.
pub fn encode_owf_h3_datagram_bytes<R: rand::Rng + ?Sized>(
    quarter_stream_id: u64,
    target: Option<&TargetAddr>,
    payload: &[u8],
    pad_range: (usize, usize),
    max_datagram_size: usize,
    rng: &mut R,
) -> Result<Bytes, OwfDatagramEncodeError> {
    let addr_len = target_wire_len(target)?;
    let base_len = varint_len(quarter_stream_id)
        .saturating_add(1)
        .saturating_add(addr_len)
        .saturating_add(payload.len());
    if base_len > max_datagram_size {
        return Err(OwfDatagramEncodeError::ExceedsMaxDatagramSize);
    }

    let room = max_datagram_size - base_len;
    let pad_len = clamp_pad_len(sample_pad_len(pad_range, rng), room);

    let mut flags = 0u8;
    if target.is_some() {
        flags |= DGRAM_FLAG_HAS_ADDR;
    }
    if pad_len > 0 {
        flags |= DGRAM_FLAG_HAS_PAD;
    }

    let total_len = base_len
        + if pad_len > 0 {
            varint_len(pad_len as u64) + pad_len
        } else {
            0
        };
    let mut tmp = BytesMut::with_capacity(total_len);
    if !crate::varint::try_encode_varint(quarter_stream_id, &mut tmp) {
        return Err(OwfDatagramEncodeError::ExceedsMaxDatagramSize);
    }
    tmp.put_u8(flags);
    if pad_len > 0 {
        encode_varint(pad_len as u64, &mut tmp);
    }
    if let Some(addr) = target {
        match addr {
            TargetAddr::IpV4(ip, port) => {
                tmp.put_u8(SOCKS_ATYP_IPV4);
                tmp.put_slice(&ip.octets());
                tmp.put_u16(*port);
            },
            TargetAddr::IpV6(ip, port) => {
                tmp.put_u8(SOCKS_ATYP_IPV6);
                tmp.put_slice(&ip.octets());
                tmp.put_u16(*port);
            },
            TargetAddr::Domain(..) => return Err(OwfDatagramEncodeError::DomainTargetNotAllowed),
        }
    }
    tmp.put_slice(payload);
    if pad_len > 0 {
        put_random_bytes(&mut tmp, pad_len, rng);
    }
    Ok(tmp.freeze())
}

/// Encodes an OWF HTTP/3 datagram into `out`, clamping trailing random padding to
/// `max_datagram_size` and omitting `HAS_PAD` when effective padding is zero.
pub fn encode_owf_h3_datagram(
    quarter_stream_id: u64,
    target: Option<&TargetAddr>,
    payload: &[u8],
    pad_range: (usize, usize),
    max_datagram_size: usize,
    out: &mut Vec<u8>,
) -> Result<(), OwfDatagramEncodeError> {
    let mut rng = rand::rng();
    let encoded = encode_owf_h3_datagram_bytes(
        quarter_stream_id,
        target,
        payload,
        pad_range,
        max_datagram_size,
        &mut rng,
    )?;
    out.extend_from_slice(&encoded);
    Ok(())
}

/// Decodes an OWF HTTP/3 datagram from `raw` (including leading `quarter_stream_id` varint).
pub fn decode_owf_h3_datagram(raw: &[u8]) -> Result<OwfDecodedDatagram, OwfDatagramDecodeError> {
    let (quarter_stream_id, qlen) = decode_canonical_varint(raw)
        .ok_or(OwfDatagramDecodeError::Truncated)?
        .map_err(OwfDatagramDecodeError::ProtocolViolation)?;
    decode_owf_h3_datagram_body(quarter_stream_id, Bytes::copy_from_slice(&raw[qlen..]))
}

/// Decodes an OWF HTTP/3 datagram body after `DatagramDemux` has stripped `quarter_stream_id`,
/// slicing `payload` zero-copy out of `raw`.
pub fn decode_owf_h3_datagram_body(
    quarter_stream_id: u64,
    raw: Bytes,
) -> Result<OwfDecodedDatagram, OwfDatagramDecodeError> {
    let mut pos = 0usize;

    let &flags = raw.get(pos).ok_or(OwfDatagramDecodeError::Truncated)?;
    pos += 1;

    if flags & DGRAM_FLAG_RESERVED_MASK != 0 {
        return Err(OwfDatagramDecodeError::ProtocolViolation("reserved dgram_flags bits"));
    }

    let pad_len = if flags & DGRAM_FLAG_HAS_PAD != 0 {
        let (n, plen) = decode_canonical_varint(&raw[pos..])
            .ok_or(OwfDatagramDecodeError::Truncated)?
            .map_err(OwfDatagramDecodeError::ProtocolViolation)?;
        pos += plen;
        let pad_len = usize::try_from(n)
            .map_err(|_| OwfDatagramDecodeError::ProtocolViolation("pad_len overflow"))?;
        if pad_len == 0 {
            return Err(OwfDatagramDecodeError::ProtocolViolation("HAS_PAD with zero pad_len"));
        }
        pad_len
    } else {
        0
    };

    let target = if flags & DGRAM_FLAG_HAS_ADDR != 0 {
        let &atyp = raw.get(pos).ok_or(OwfDatagramDecodeError::Truncated)?;
        pos += 1;
        match atyp {
            SOCKS_ATYP_IPV4 => {
                if raw.len().saturating_sub(pos) < 6 {
                    return Err(OwfDatagramDecodeError::Truncated);
                }
                let ip = Ipv4Addr::new(raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]);
                let port = u16::from_be_bytes([raw[pos + 4], raw[pos + 5]]);
                pos += 6;
                Some(TargetAddr::IpV4(ip, port))
            },
            SOCKS_ATYP_IPV6 => {
                if raw.len().saturating_sub(pos) < 18 {
                    return Err(OwfDatagramDecodeError::Truncated);
                }
                let octets: [u8; 16] =
                    raw[pos..pos + 16].try_into().expect("checked 16 bytes for IPv6");
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([raw[pos + 16], raw[pos + 17]]);
                pos += 18;
                Some(TargetAddr::IpV6(ip, port))
            },
            SOCKS_ATYP_DOMAIN => {
                return Err(OwfDatagramDecodeError::ProtocolViolation(
                    "domain target not allowed in datagram",
                ));
            },
            _ => {
                return Err(OwfDatagramDecodeError::ProtocolViolation(
                    "unsupported address type in datagram",
                ));
            },
        }
    } else {
        None
    };

    if raw.len().saturating_sub(pos) < pad_len {
        return Err(OwfDatagramDecodeError::Truncated);
    }
    let payload = raw.slice(pos..raw.len() - pad_len);

    Ok(OwfDecodedDatagram { quarter_stream_id, target, payload })
}
