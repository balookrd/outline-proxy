use bytes::{Buf, BufMut, Bytes, BytesMut};
use thiserror::Error;

use crate::padding_frames::even_piece_lens;
use crate::resume::SessionId;
use crate::target::{TargetAddr, TargetAddrError};
use crate::varint::{decode_canonical_varint, encode_varint, try_encode_varint, varint_len};

use super::{
    H2_DATA_PAYLOAD_MAX, MAX_AFTER_FIN_PAD_FRAMES, MAX_FRAME_LEN, MAX_PRE_OPEN_PAD_BYTES,
    MAX_PRE_OPEN_PAD_FRAMES, OWF_VERSION,
};

const FRAME_DATA: u8 = 0x00;
pub(super) const FRAME_PAD: u8 = 0x01;
const FRAME_OPEN: u8 = 0x02;
const FRAME_OPEN_OK: u8 = 0x03;
const FRAME_FIN: u8 = 0x04;
const FRAME_RESET: u8 = 0x05;
const FRAME_UDP: u8 = 0x06;

const OPEN_FLAG_IS_UDP: u8 = 0x01;
const OPEN_FLAG_RESUME_CAPABLE: u8 = 0x02;
const OPEN_FLAG_HAS_RESUME: u8 = 0x04;
const OPEN_FLAG_HAS_HOME_AFFINITY: u8 = 0x08;
const OPEN_FLAG_DGRAM_CAPABLE: u8 = 0x10;
const OPEN_FLAG_HAS_DEVICE_ID: u8 = 0x20;
const OPEN_FLAG_CANCEL_RESUME: u8 = 0x40;
const OPEN_FLAG_DIAGNOSTICS: u8 = 0x80;

/// Opaque 8-byte client device identifier transmitted inside OWF `OPEN` frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OwfDeviceId(pub [u8; 8]);

/// Error returned by [`OwfDeviceId::from_hex`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("invalid OWF device_id hex: expected 16 hex characters")]
pub struct OwfDeviceIdParseError;

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

impl OwfDeviceId {
    /// Returns the raw 8-byte identifier.
    pub fn as_bytes(&self) -> &[u8; 8] {
        &self.0
    }

    /// Encodes the identifier as 16 lowercase hexadecimal characters.
    pub fn to_hex(&self) -> String {
        use std::fmt::Write;
        let mut out = String::with_capacity(16);
        for b in self.0 {
            let _ = write!(out, "{b:02x}");
        }
        out
    }

    /// Parses 16 hexadecimal characters (case-insensitive) into an [`OwfDeviceId`].
    pub fn from_hex(s: &str) -> Result<Self, OwfDeviceIdParseError> {
        let bytes = s.as_bytes();
        if bytes.len() != 16 {
            return Err(OwfDeviceIdParseError);
        }
        let mut out = [0u8; 8];
        for (i, &[hi_b, lo_b]) in bytes.as_chunks::<2>().0.iter().enumerate() {
            let hi = hex_nibble(hi_b).ok_or(OwfDeviceIdParseError)?;
            let lo = hex_nibble(lo_b).ok_or(OwfDeviceIdParseError)?;
            out[i] = (hi << 4) | lo;
        }
        Ok(Self(out))
    }
}

impl std::fmt::Display for OwfDeviceId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl std::str::FromStr for OwfDeviceId {
    type Err = OwfDeviceIdParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

const OPEN_OK_FLAG_SESSION_ISSUED: u8 = 0x01;
const OPEN_OK_FLAG_RESUME_HIT: u8 = 0x02;
const OPEN_OK_FLAG_DGRAM_OK: u8 = 0x04;
const OPEN_OK_FLAGS_RESERVED_MASK: u8 = 0xf8;

const UDP_ADDR_OMITTED: u8 = 0x00;
const UDP_ADDR_PRESENT: u8 = 0x01;

/// `OPEN` (`0x02`, client-to-server) mode and parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwfOpenMode {
    Fresh {
        is_udp: bool,
        resume_capable: bool,
        dgram_capable: bool,
        target: TargetAddr,
        home_affinity: Option<SessionId>,
        device_id: Option<OwfDeviceId>,
    },
    Resume {
        is_udp: bool,
        dgram_capable: bool,
        session_id: SessionId,
        down_acked: u64,
        device_id: Option<OwfDeviceId>,
    },
    CancelResume {
        session_id: SessionId,
    },
    Diagnostics(super::diagnostics::DiagnosticBatch),
}

impl OwfOpenMode {
    /// Returns the optional client device identifier carried in this `OPEN` frame.
    pub fn device_id(&self) -> Option<OwfDeviceId> {
        match self {
            Self::Fresh { device_id, .. } | Self::Resume { device_id, .. } => *device_id,
            Self::CancelResume { .. } | Self::Diagnostics(_) => None,
        }
    }
}

/// `OPEN_OK` (`0x03`, server-to-client) status byte.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwfOpenStatus {
    Ok = 0x00,
    ConnectRefused = 0x01,
    ConnectTimeout = 0x02,
    DnsNxdomain = 0x03,
    TargetDeniedOrUnreachable = 0x04,
    ResumeMiss = 0x05,
    UnsupportedVersion = 0x06,
    ResumeTruncated = 0x07,
}

impl OwfOpenStatus {
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x00 => Some(Self::Ok),
            0x01 => Some(Self::ConnectRefused),
            0x02 => Some(Self::ConnectTimeout),
            0x03 => Some(Self::DnsNxdomain),
            0x04 => Some(Self::TargetDeniedOrUnreachable),
            0x05 => Some(Self::ResumeMiss),
            0x06 => Some(Self::UnsupportedVersion),
            0x07 => Some(Self::ResumeTruncated),
            _ => None,
        }
    }
}

/// Optional resume-hit details inside `OPEN_OK`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwfResumeHit {
    Tcp { up_acked: u64, replay_len: u64 },
    Udp,
}

/// `OPEN_OK` (`0x03`, server-to-client) payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwfOpenOk {
    pub status: OwfOpenStatus,
    pub issued_session: Option<SessionId>,
    pub resume_hit: Option<OwfResumeHit>,
    pub dgram_ok: bool,
}

/// `RESET` (`0x05`) reason code.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwfResetCode {
    Abort = 0x00,
    ProtocolError = 0x01,
    UpstreamReset = 0x02,
    ResourceLimit = 0x03,
}

impl OwfResetCode {
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x00 => Some(Self::Abort),
            0x01 => Some(Self::ProtocolError),
            0x02 => Some(Self::UpstreamReset),
            0x03 => Some(Self::ResourceLimit),
            _ => None,
        }
    }
}

/// Single-layer OWF TLV frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwfFrame {
    Data(Bytes),
    Pad(usize),
    Open(OwfOpenMode),
    OpenOk(OwfOpenOk),
    Fin,
    Reset(OwfResetCode),
    Udp {
        target: Option<TargetAddr>,
        payload: Bytes,
    },
}

/// Errors produced by [`OwfStreamDecoder`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum OwfDecodeError {
    #[error("unsupported OWF version: {0:#x}")]
    UnsupportedVersion(u8),
    #[error("OWF protocol violation: {0}")]
    ProtocolViolation(&'static str),
    #[error("invalid target address: {0}")]
    TargetAddr(#[from] TargetAddrError),
}

/// Errors produced by [`try_encode_frame_into`] and [`OwfFrameEncoder`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum OwfEncodeError {
    #[error("invalid DATA frame length {0} (must be 1..={MAX_FRAME_LEN})")]
    InvalidDataLength(usize),
    #[error("empty PAD frame is not allowed")]
    EmptyPadFrame,
    #[error("PAD length {0} exceeds MAX_FRAME_LEN ({MAX_FRAME_LEN})")]
    PadExceedsMaxFrameLen(usize),
    #[error("UDP frame body length {0} exceeds MAX_FRAME_LEN ({MAX_FRAME_LEN})")]
    UdpExceedsMaxFrameLen(usize),
    #[error("OPEN frame body length {0} exceeds MAX_FRAME_LEN ({MAX_FRAME_LEN})")]
    OpenExceedsMaxFrameLen(usize),
    #[error("OPEN_OK frame body length {0} exceeds MAX_FRAME_LEN ({MAX_FRAME_LEN})")]
    OpenOkExceedsMaxFrameLen(usize),
    #[error(
        "accept marker extra_pad length {0} exceeds {max} bytes",
        max = super::ACCEPT_MARKER_MAX_LEN - super::ACCEPT_TAG_LEN
    )]
    AcceptMarkerPadTooLong(usize),
    #[error("invalid target address: {0}")]
    TargetAddr(#[from] TargetAddrError),
    #[error("DGRAM_CAPABLE requires IS_UDP")]
    DgramCapableRequiresUdp,
    #[error("varint value {0} exceeds MAX_VARINT")]
    VarintOutOfRange(u64),
    #[error("packed H2 record exceeds H2_DATA_PAYLOAD_MAX ({0} > {H2_DATA_PAYLOAD_MAX})")]
    H2RecordTooLarge(usize),
}

fn encode_tlv(frame_type: u8, body: &[u8], out: &mut BytesMut) {
    debug_assert!(body.len() <= MAX_FRAME_LEN);
    out.reserve(1 + varint_len(body.len() as u64) + body.len());
    out.put_u8(frame_type);
    encode_varint(body.len() as u64, out);
    out.put_slice(body);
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

fn encode_pad_into<R: rand::Rng + ?Sized>(
    len: usize,
    out: &mut BytesMut,
    rng: &mut R,
) -> Result<(), OwfEncodeError> {
    if len == 0 {
        return Err(OwfEncodeError::EmptyPadFrame);
    }
    if len > MAX_FRAME_LEN {
        return Err(OwfEncodeError::PadExceedsMaxFrameLen(len));
    }
    out.reserve(1 + varint_len(len as u64) + len);
    out.put_u8(FRAME_PAD);
    encode_varint(len as u64, out);
    put_random_bytes(out, len, rng);
    Ok(())
}

/// Encodes a single `DATA` frame directly into `out` without allocating an intermediate [`Bytes`] buffer.
pub fn encode_data_frame_into(data: &[u8], out: &mut BytesMut) -> Result<(), OwfEncodeError> {
    if data.is_empty() || data.len() > MAX_FRAME_LEN {
        return Err(OwfEncodeError::InvalidDataLength(data.len()));
    }
    encode_tlv(FRAME_DATA, data, out);
    Ok(())
}

/// Encodes a single `UDP` frame directly into `out` without allocating an intermediate body buffer.
pub fn encode_udp_frame_into(
    target: Option<&TargetAddr>,
    payload: &[u8],
    out: &mut BytesMut,
) -> Result<(), OwfEncodeError> {
    let addr_len = match target {
        None => 0,
        Some(addr) => addr.wire_len()?,
    };
    let body_len = 1usize.saturating_add(addr_len).saturating_add(payload.len());
    if body_len > MAX_FRAME_LEN {
        return Err(OwfEncodeError::UdpExceedsMaxFrameLen(body_len));
    }
    out.reserve(1 + varint_len(body_len as u64) + body_len);
    out.put_u8(FRAME_UDP);
    encode_varint(body_len as u64, out);
    match target {
        None => out.put_u8(UDP_ADDR_OMITTED),
        Some(addr) => {
            out.put_u8(UDP_ADDR_PRESENT);
            match addr {
                TargetAddr::IpV4(ip, port) => {
                    out.put_u8(crate::target::SOCKS_ATYP_IPV4);
                    out.put_slice(&ip.octets());
                    out.put_u16(*port);
                },
                TargetAddr::IpV6(ip, port) => {
                    out.put_u8(crate::target::SOCKS_ATYP_IPV6);
                    out.put_slice(&ip.octets());
                    out.put_u16(*port);
                },
                TargetAddr::Domain(d, port) => {
                    out.put_u8(crate::target::SOCKS_ATYP_DOMAIN);
                    out.put_u8(d.len() as u8);
                    out.put_slice(d.as_bytes());
                    out.put_u16(*port);
                },
            }
        },
    }
    out.put_slice(payload);
    Ok(())
}

/// Encodes `frame` into `out` in `type || quic_varint(len) || body` format.
pub fn try_encode_frame_into(frame: &OwfFrame, out: &mut BytesMut) -> Result<(), OwfEncodeError> {
    match frame {
        OwfFrame::Data(data) => encode_data_frame_into(data, out)?,
        OwfFrame::Pad(len) => {
            let mut rng = rand::rng();
            encode_pad_into(*len, out, &mut rng)?;
        },
        OwfFrame::Open(mode) => {
            let mut body = BytesMut::with_capacity(64);
            body.put_u8(OWF_VERSION);
            match mode {
                OwfOpenMode::Fresh {
                    is_udp,
                    resume_capable,
                    dgram_capable,
                    target,
                    home_affinity,
                    device_id,
                } => {
                    let mut flags = 0u8;
                    if *is_udp {
                        flags |= OPEN_FLAG_IS_UDP;
                    }
                    if *resume_capable {
                        flags |= OPEN_FLAG_RESUME_CAPABLE;
                    }
                    if home_affinity.is_some() {
                        flags |= OPEN_FLAG_HAS_HOME_AFFINITY;
                    }
                    if *dgram_capable {
                        if !*is_udp {
                            return Err(OwfEncodeError::DgramCapableRequiresUdp);
                        }
                        flags |= OPEN_FLAG_DGRAM_CAPABLE;
                    }
                    if device_id.is_some() {
                        flags |= OPEN_FLAG_HAS_DEVICE_ID;
                    }
                    body.put_u8(flags);
                    target.encode_wire_into(&mut body)?;
                    if let Some(affinity) = home_affinity {
                        body.put_slice(affinity.as_bytes());
                    }
                    if let Some(id) = device_id {
                        body.put_slice(&id.0);
                    }
                },
                OwfOpenMode::Resume {
                    is_udp,
                    dgram_capable,
                    session_id,
                    down_acked,
                    device_id,
                } => {
                    let mut flags = OPEN_FLAG_HAS_RESUME;
                    if *is_udp {
                        flags |= OPEN_FLAG_IS_UDP;
                    }
                    if *dgram_capable {
                        if !*is_udp {
                            return Err(OwfEncodeError::DgramCapableRequiresUdp);
                        }
                        flags |= OPEN_FLAG_DGRAM_CAPABLE;
                    }
                    if device_id.is_some() {
                        flags |= OPEN_FLAG_HAS_DEVICE_ID;
                    }
                    body.put_u8(flags);
                    body.put_slice(session_id.as_bytes());
                    if !*is_udp && !try_encode_varint(*down_acked, &mut body) {
                        return Err(OwfEncodeError::VarintOutOfRange(*down_acked));
                    }
                    if let Some(id) = device_id {
                        body.put_slice(&id.0);
                    }
                },
                OwfOpenMode::Diagnostics(batch) => {
                    body.put_u8(OPEN_FLAG_DIAGNOSTICS);
                    batch.encode(&mut body);
                },
                OwfOpenMode::CancelResume { session_id } => {
                    body.put_u8(OPEN_FLAG_CANCEL_RESUME);
                    body.put_slice(session_id.as_bytes());
                },
            }
            if body.len() > MAX_FRAME_LEN {
                return Err(OwfEncodeError::OpenExceedsMaxFrameLen(body.len()));
            }
            encode_tlv(FRAME_OPEN, &body, out);
        },
        OwfFrame::OpenOk(ok) => {
            let mut body = BytesMut::with_capacity(36);
            body.put_u8(ok.status as u8);
            if ok.status != OwfOpenStatus::Ok {
                body.put_u8(0);
            } else {
                let mut flags = 0u8;
                if ok.issued_session.is_some() {
                    flags |= OPEN_OK_FLAG_SESSION_ISSUED;
                }
                if ok.resume_hit.is_some() {
                    flags |= OPEN_OK_FLAG_RESUME_HIT;
                }
                if ok.dgram_ok {
                    flags |= OPEN_OK_FLAG_DGRAM_OK;
                }
                body.put_u8(flags);
                if let Some(sid) = &ok.issued_session {
                    body.put_slice(sid.as_bytes());
                }
                if let Some(hit) = &ok.resume_hit {
                    match hit {
                        OwfResumeHit::Tcp { up_acked, replay_len } => {
                            if !try_encode_varint(*up_acked, &mut body) {
                                return Err(OwfEncodeError::VarintOutOfRange(*up_acked));
                            }
                            if !try_encode_varint(*replay_len, &mut body) {
                                return Err(OwfEncodeError::VarintOutOfRange(*replay_len));
                            }
                        },
                        OwfResumeHit::Udp => {},
                    }
                }
            }
            if body.len() > MAX_FRAME_LEN {
                return Err(OwfEncodeError::OpenOkExceedsMaxFrameLen(body.len()));
            }
            encode_tlv(FRAME_OPEN_OK, &body, out);
        },
        OwfFrame::Fin => {
            out.reserve(2);
            out.put_u8(FRAME_FIN);
            out.put_u8(0x00);
        },
        OwfFrame::Reset(code) => {
            out.reserve(3);
            out.put_u8(FRAME_RESET);
            out.put_u8(0x01);
            out.put_u8(*code as u8);
        },
        OwfFrame::Udp { target, payload } => {
            encode_udp_frame_into(target.as_ref(), payload, out)?;
        },
    }
    Ok(())
}

fn calc_trailing_pad_len(avail: usize, pad_len: usize) -> usize {
    if pad_len == 0 || avail < 2 {
        return 0;
    }
    let cap_no_hdr = avail - 2;
    let hdr = if cap_no_hdr <= 63 { 2 } else { 3 };
    if avail > hdr {
        pad_len.min(avail - hdr).min(MAX_FRAME_LEN)
    } else {
        0
    }
}

/// Helper for packing OWF frames into HTTP/2 `DATA` records capped at [`H2_DATA_PAYLOAD_MAX`].
pub struct OwfFrameEncoder;

impl OwfFrameEncoder {
    /// Packs optional `prefix` (`OPEN` / `OPEN_OK`), `data`, and trailing `PAD`
    /// into buffers whose lengths each stay at or below [`H2_DATA_PAYLOAD_MAX`].
    pub fn pack_h2_record(
        prefix: Option<&OwfFrame>,
        data: &[u8],
        pad_len: usize,
    ) -> Result<Vec<BytesMut>, OwfEncodeError> {
        let mut rng = rand::rng();
        Self::pack_h2_record_with_rng(prefix, data, pad_len, &mut rng)
    }

    /// Variant of [`Self::pack_h2_record`] accepting an explicit `rng` for deterministic testing.
    pub fn pack_h2_record_with_rng<R: rand::Rng + ?Sized>(
        prefix: Option<&OwfFrame>,
        data: &[u8],
        pad_len: usize,
        rng: &mut R,
    ) -> Result<Vec<BytesMut>, OwfEncodeError> {
        // 3 bytes is the maximum TLV header size (1 byte type + 2 byte varint).
        const MAX_DATA_CHUNK: usize = H2_DATA_PAYLOAD_MAX - 3;

        let mut records = Vec::new();
        let initial_cap = if prefix.is_none() && !data.is_empty() && data.len() <= MAX_DATA_CHUNK {
            let hdr = 1 + varint_len(data.len() as u64);
            let data_total = hdr + data.len();
            let eff_pad =
                calc_trailing_pad_len(H2_DATA_PAYLOAD_MAX.saturating_sub(data_total), pad_len);
            let pad_total = if eff_pad > 0 {
                1 + varint_len(eff_pad as u64) + eff_pad
            } else {
                0
            };
            data_total + pad_total
        } else {
            0
        };
        let mut cur = if initial_cap > 0 {
            BytesMut::with_capacity(initial_cap)
        } else {
            BytesMut::new()
        };

        if let Some(p) = prefix {
            try_encode_frame_into(p, &mut cur)?;
            if cur.len() > H2_DATA_PAYLOAD_MAX {
                return Err(OwfEncodeError::H2RecordTooLarge(cur.len()));
            }
        }

        if !data.is_empty() {
            let mut offset = 0usize;
            if !cur.is_empty() {
                let avail = H2_DATA_PAYLOAD_MAX.saturating_sub(cur.len());
                if avail >= 4 {
                    let max_first = avail - 3;
                    if data.len() <= max_first {
                        encode_data_frame_into(data, &mut cur)?;
                        offset = data.len();
                    } else if avail >= 256 {
                        encode_data_frame_into(&data[..max_first], &mut cur)?;
                        offset = max_first;
                    }
                }
                if offset < data.len() {
                    records.push(cur);
                    cur = BytesMut::new();
                }
            }

            if offset < data.len() {
                let remaining = &data[offset..];
                let mut rem_off = 0usize;
                for piece_len in even_piece_lens(remaining.len(), MAX_DATA_CHUNK) {
                    if !cur.is_empty() {
                        records.push(cur);
                        cur = BytesMut::new();
                    }
                    let hdr = 1 + varint_len(piece_len as u64);
                    let extra_pad = if rem_off + piece_len == remaining.len() {
                        let avail = H2_DATA_PAYLOAD_MAX.saturating_sub(hdr + piece_len);
                        let eff = calc_trailing_pad_len(avail, pad_len);
                        if eff > 0 { 1 + varint_len(eff as u64) + eff } else { 0 }
                    } else {
                        0
                    };
                    if cur.capacity() < hdr + piece_len + extra_pad {
                        cur.reserve(hdr + piece_len + extra_pad);
                    }
                    encode_data_frame_into(&remaining[rem_off..rem_off + piece_len], &mut cur)?;
                    rem_off += piece_len;
                }
            }
        }

        let eff_pad = calc_trailing_pad_len(H2_DATA_PAYLOAD_MAX.saturating_sub(cur.len()), pad_len);
        if eff_pad > 0 {
            encode_pad_into(eff_pad, &mut cur, rng)?;
        }

        if !cur.is_empty() {
            records.push(cur);
        }
        Ok(records)
    }

    /// Packs an arbitrary slice of OWF frames (such as `UDP` / `OpenOk` / `Fin`) into records
    /// capped at `max_record_bytes`, appending optional trailing `PAD` to the final record when space allows.
    pub fn pack_h2_frames(
        frames: &[OwfFrame],
        max_record_bytes: usize,
        pad_len: usize,
    ) -> Result<Vec<BytesMut>, OwfEncodeError> {
        let mut rng = rand::rng();
        Self::pack_h2_frames_with_rng(frames, max_record_bytes, pad_len, &mut rng)
    }

    /// Variant of [`Self::pack_h2_frames`] accepting an explicit `rng`.
    pub fn pack_h2_frames_with_rng<R: rand::Rng + ?Sized>(
        frames: &[OwfFrame],
        max_record_bytes: usize,
        pad_len: usize,
        rng: &mut R,
    ) -> Result<Vec<BytesMut>, OwfEncodeError> {
        let max_record_bytes = max_record_bytes.max(1);
        let mut records = Vec::new();
        let mut cur = BytesMut::new();

        for frame in frames {
            if matches!(frame, OwfFrame::Pad(0)) {
                continue;
            }
            let start = cur.len();
            match frame {
                OwfFrame::Pad(len) => encode_pad_into(*len, &mut cur, rng)?,
                _ => try_encode_frame_into(frame, &mut cur)?,
            }
            let encoded_len = cur.len() - start;
            if encoded_len <= max_record_bytes {
                if start > 0 && cur.len() > max_record_bytes {
                    let overflow = cur.split_off(start);
                    records.push(cur);
                    cur = overflow;
                }
            } else {
                let mut oversized = cur.split_off(start);
                if !cur.is_empty() {
                    records.push(cur);
                    cur = BytesMut::new();
                }
                let mut pieces = even_piece_lens(oversized.len(), max_record_bytes).peekable();
                while let Some(piece_len) = pieces.next() {
                    let chunk = oversized.split_to(piece_len);
                    if pieces.peek().is_some() {
                        records.push(chunk);
                    } else {
                        cur = chunk;
                    }
                }
            }
        }

        let eff_pad = calc_trailing_pad_len(max_record_bytes.saturating_sub(cur.len()), pad_len);
        if eff_pad > 0 {
            encode_pad_into(eff_pad, &mut cur, rng)?;
        }

        if !cur.is_empty() {
            records.push(cur);
        }
        Ok(records)
    }
}

/// Returns the encoded body length (without the outer TLV header) of a `FRAME_UDP` frame.
pub fn udp_frame_body_len(target: Option<&TargetAddr>, payload_len: usize) -> usize {
    let addr_len = match target {
        None => 0,
        Some(TargetAddr::IpV4(..)) => 7,
        Some(TargetAddr::IpV6(..)) => 19,
        Some(TargetAddr::Domain(d, _)) => 1 + 1 + d.len() + 2,
    };
    1usize.saturating_add(addr_len).saturating_add(payload_len)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecoderRole {
    Request,
    Response,
    MeshAfterOpen,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecoderPhase {
    BeforeOpen {
        pre_open_pad_bytes: usize,
        pre_open_pad_frames: usize,
    },
    AfterOpen,
    AfterFin {
        pad_frames: usize,
    },
    Poisoned,
}

/// Streaming TLV decoder for OWF bodies.
#[derive(Debug, Clone)]
pub struct OwfStreamDecoder {
    role: DecoderRole,
    phase: DecoderPhase,
    stream_is_udp: Option<bool>,
}

impl Default for OwfStreamDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl OwfStreamDecoder {
    pub const fn new() -> Self {
        Self::new_for_request()
    }

    /// Creates a request-side decoder expecting `OPEN` (and rejecting `OPEN_OK`).
    pub const fn new_for_request() -> Self {
        Self {
            role: DecoderRole::Request,
            phase: DecoderPhase::BeforeOpen {
                pre_open_pad_bytes: 0,
                pre_open_pad_frames: 0,
            },
            stream_is_udp: None,
        }
    }

    /// Creates a response-side decoder expecting `OPEN_OK` (and rejecting `OPEN`).
    pub const fn new_for_response(is_udp: bool) -> Self {
        Self {
            role: DecoderRole::Response,
            phase: DecoderPhase::BeforeOpen {
                pre_open_pad_bytes: 0,
                pre_open_pad_frames: 0,
            },
            stream_is_udp: Some(is_udp),
        }
    }

    /// Creates a decoder already in the `AfterOpen` phase for pre-opened mesh streams
    /// carrying raw post-OPEN OWF frames (`Data`, `Fin`, `Reset`, `Udp`) without an `OPEN` header.
    pub const fn new_after_open(is_udp: bool) -> Self {
        Self {
            role: DecoderRole::MeshAfterOpen,
            phase: DecoderPhase::AfterOpen,
            stream_is_udp: Some(is_udp),
        }
    }

    pub fn decode(&mut self, buf: &mut BytesMut) -> Result<Option<OwfFrame>, OwfDecodeError> {
        if matches!(self.phase, DecoderPhase::Poisoned) {
            return Err(OwfDecodeError::ProtocolViolation("decoder poisoned after error or RESET"));
        }
        let res = self.decode_inner(buf);
        match &res {
            Err(_) | Ok(Some(OwfFrame::Reset(_))) => {
                self.phase = DecoderPhase::Poisoned;
            },
            _ => {},
        }
        res
    }

    fn decode_inner(&mut self, buf: &mut BytesMut) -> Result<Option<OwfFrame>, OwfDecodeError> {
        if buf.is_empty() {
            return Ok(None);
        }
        let frame_type = buf[0];
        if frame_type > FRAME_UDP {
            return Err(OwfDecodeError::ProtocolViolation("unknown frame type"));
        }
        let Some((len_u64, varint_bytes)) = decode_canonical_varint(&buf[1..])
            .transpose()
            .map_err(OwfDecodeError::ProtocolViolation)?
        else {
            return Ok(None);
        };
        if len_u64 > MAX_FRAME_LEN as u64 {
            return Err(OwfDecodeError::ProtocolViolation("frame length exceeds MAX_FRAME_LEN"));
        }
        let body_len = len_u64 as usize;
        if frame_type == FRAME_DATA && body_len == 0 {
            return Err(OwfDecodeError::ProtocolViolation("empty DATA frame"));
        }
        if frame_type == FRAME_PAD && body_len == 0 {
            return Err(OwfDecodeError::ProtocolViolation("empty PAD frame"));
        }
        let header_len = 1 + varint_bytes;
        if frame_type == FRAME_PAD {
            match self.phase {
                DecoderPhase::BeforeOpen { pre_open_pad_bytes, pre_open_pad_frames } => {
                    if pre_open_pad_frames + 1 > MAX_PRE_OPEN_PAD_FRAMES {
                        return Err(OwfDecodeError::ProtocolViolation(
                            "pre-open PAD frame limit exceeded",
                        ));
                    }
                    if pre_open_pad_bytes + header_len + body_len > MAX_PRE_OPEN_PAD_BYTES {
                        return Err(OwfDecodeError::ProtocolViolation(
                            "pre-open PAD budget exceeded",
                        ));
                    }
                },
                DecoderPhase::AfterFin { pad_frames } => {
                    if pad_frames + 1 > MAX_AFTER_FIN_PAD_FRAMES {
                        return Err(OwfDecodeError::ProtocolViolation(
                            "post-fin PAD frame limit exceeded",
                        ));
                    }
                },
                DecoderPhase::AfterOpen => {},
                DecoderPhase::Poisoned => unreachable!("checked in decode()"),
            }
        } else {
            self.validate_non_pad_header(frame_type, body_len)?;
        }

        if buf.len() < header_len + body_len {
            return Ok(None);
        }
        if frame_type == FRAME_PAD {
            buf.advance(header_len + body_len);
            match &mut self.phase {
                DecoderPhase::BeforeOpen { pre_open_pad_bytes, pre_open_pad_frames } => {
                    *pre_open_pad_bytes += header_len + body_len;
                    *pre_open_pad_frames += 1;
                },
                DecoderPhase::AfterFin { pad_frames } => {
                    *pad_frames += 1;
                },
                DecoderPhase::AfterOpen => {},
                DecoderPhase::Poisoned => unreachable!("checked in decode()"),
            }
            return Ok(Some(OwfFrame::Pad(body_len)));
        }
        buf.advance(header_len);
        let body = buf.split_to(body_len).freeze();

        match frame_type {
            FRAME_PAD => unreachable!("handled above"),
            FRAME_OPEN => {
                if self.role != DecoderRole::Request {
                    return Err(OwfDecodeError::ProtocolViolation(
                        "OPEN not allowed for this decoder role",
                    ));
                }
                match self.phase {
                    DecoderPhase::BeforeOpen { .. } => {},
                    DecoderPhase::AfterOpen => {
                        return Err(OwfDecodeError::ProtocolViolation("duplicate OPEN frame"));
                    },
                    DecoderPhase::AfterFin { .. } => {
                        return Err(OwfDecodeError::ProtocolViolation(
                            "frame not allowed after FIN",
                        ));
                    },
                    DecoderPhase::Poisoned => unreachable!("checked in decode()"),
                }
                let open = decode_open(&body)?;
                self.stream_is_udp = Some(matches!(
                    open,
                    OwfOpenMode::Fresh { is_udp: true, .. }
                        | OwfOpenMode::Resume { is_udp: true, .. }
                ));
                self.phase = DecoderPhase::AfterOpen;
                Ok(Some(OwfFrame::Open(open)))
            },
            FRAME_OPEN_OK => {
                if self.role != DecoderRole::Response {
                    return Err(OwfDecodeError::ProtocolViolation(
                        "OPEN_OK not allowed for this decoder role",
                    ));
                }
                match self.phase {
                    DecoderPhase::BeforeOpen { .. } => {},
                    DecoderPhase::AfterOpen => {
                        return Err(OwfDecodeError::ProtocolViolation("duplicate OPEN_OK frame"));
                    },
                    DecoderPhase::AfterFin { .. } => {
                        return Err(OwfDecodeError::ProtocolViolation(
                            "frame not allowed after FIN",
                        ));
                    },
                    DecoderPhase::Poisoned => unreachable!("checked in decode()"),
                }
                let open_ok = decode_open_ok(&body, self.stream_is_udp)?;
                self.phase = DecoderPhase::AfterOpen;
                Ok(Some(OwfFrame::OpenOk(open_ok)))
            },
            FRAME_RESET => {
                if body.len() != 1 {
                    return Err(OwfDecodeError::ProtocolViolation("invalid RESET length"));
                }
                let code = OwfResetCode::from_byte(body[0])
                    .ok_or(OwfDecodeError::ProtocolViolation("unknown RESET code"))?;
                Ok(Some(OwfFrame::Reset(code)))
            },
            FRAME_DATA => {
                match self.phase {
                    DecoderPhase::BeforeOpen { .. } => {
                        return Err(OwfDecodeError::ProtocolViolation("DATA before OPEN"));
                    },
                    DecoderPhase::AfterOpen => {},
                    DecoderPhase::AfterFin { .. } => {
                        return Err(OwfDecodeError::ProtocolViolation(
                            "frame not allowed after FIN",
                        ));
                    },
                    DecoderPhase::Poisoned => unreachable!("checked in decode()"),
                }
                if self.stream_is_udp == Some(true) {
                    return Err(OwfDecodeError::ProtocolViolation("DATA frame on UDP stream"));
                }
                Ok(Some(OwfFrame::Data(body)))
            },
            FRAME_FIN => {
                match self.phase {
                    DecoderPhase::BeforeOpen { .. } => {
                        return Err(OwfDecodeError::ProtocolViolation("FIN before OPEN"));
                    },
                    DecoderPhase::AfterOpen => {},
                    DecoderPhase::AfterFin { .. } => {
                        return Err(OwfDecodeError::ProtocolViolation(
                            "frame not allowed after FIN",
                        ));
                    },
                    DecoderPhase::Poisoned => unreachable!("checked in decode()"),
                }
                if !body.is_empty() {
                    return Err(OwfDecodeError::ProtocolViolation("non-empty FIN frame"));
                }
                self.phase = DecoderPhase::AfterFin { pad_frames: 0 };
                Ok(Some(OwfFrame::Fin))
            },
            FRAME_UDP => {
                match self.phase {
                    DecoderPhase::BeforeOpen { .. } => {
                        return Err(OwfDecodeError::ProtocolViolation("UDP before OPEN"));
                    },
                    DecoderPhase::AfterOpen => {},
                    DecoderPhase::AfterFin { .. } => {
                        return Err(OwfDecodeError::ProtocolViolation(
                            "frame not allowed after FIN",
                        ));
                    },
                    DecoderPhase::Poisoned => unreachable!("checked in decode()"),
                }
                if self.stream_is_udp == Some(false) {
                    return Err(OwfDecodeError::ProtocolViolation("UDP frame on TCP stream"));
                }
                decode_udp(body).map(Some)
            },
            _ => unreachable!("checked frame_type <= FRAME_UDP"),
        }
    }

    /// Rejects malformed or out-of-phase non-PAD TLV headers immediately on the
    /// length/type prefix, before buffering up to `MAX_FRAME_LEN` bytes.
    fn validate_non_pad_header(
        &self,
        frame_type: u8,
        body_len: usize,
    ) -> Result<(), OwfDecodeError> {
        match frame_type {
            FRAME_OPEN => {
                if self.role != DecoderRole::Request {
                    return Err(OwfDecodeError::ProtocolViolation(
                        "OPEN not allowed for this decoder role",
                    ));
                }
                match self.phase {
                    DecoderPhase::BeforeOpen { .. } => {},
                    DecoderPhase::AfterOpen => {
                        return Err(OwfDecodeError::ProtocolViolation("duplicate OPEN frame"));
                    },
                    DecoderPhase::AfterFin { .. } => {
                        return Err(OwfDecodeError::ProtocolViolation(
                            "frame not allowed after FIN",
                        ));
                    },
                    DecoderPhase::Poisoned => unreachable!("checked in decode()"),
                }
                if body_len == 0 {
                    return Err(OwfDecodeError::ProtocolViolation("truncated OPEN"));
                }
            },
            FRAME_OPEN_OK => {
                if self.role != DecoderRole::Response {
                    return Err(OwfDecodeError::ProtocolViolation(
                        "OPEN_OK not allowed for this decoder role",
                    ));
                }
                match self.phase {
                    DecoderPhase::BeforeOpen { .. } => {},
                    DecoderPhase::AfterOpen => {
                        return Err(OwfDecodeError::ProtocolViolation("duplicate OPEN_OK frame"));
                    },
                    DecoderPhase::AfterFin { .. } => {
                        return Err(OwfDecodeError::ProtocolViolation(
                            "frame not allowed after FIN",
                        ));
                    },
                    DecoderPhase::Poisoned => unreachable!("checked in decode()"),
                }
                if body_len == 0 {
                    return Err(OwfDecodeError::ProtocolViolation("truncated OPEN_OK"));
                }
            },
            FRAME_RESET => {
                if body_len != 1 {
                    return Err(OwfDecodeError::ProtocolViolation("invalid RESET length"));
                }
            },
            FRAME_DATA => {
                match self.phase {
                    DecoderPhase::BeforeOpen { .. } => {
                        return Err(OwfDecodeError::ProtocolViolation("DATA before OPEN"));
                    },
                    DecoderPhase::AfterOpen => {},
                    DecoderPhase::AfterFin { .. } => {
                        return Err(OwfDecodeError::ProtocolViolation(
                            "frame not allowed after FIN",
                        ));
                    },
                    DecoderPhase::Poisoned => unreachable!("checked in decode()"),
                }
                if self.stream_is_udp == Some(true) {
                    return Err(OwfDecodeError::ProtocolViolation("DATA frame on UDP stream"));
                }
            },
            FRAME_FIN => {
                match self.phase {
                    DecoderPhase::BeforeOpen { .. } => {
                        return Err(OwfDecodeError::ProtocolViolation("FIN before OPEN"));
                    },
                    DecoderPhase::AfterOpen => {},
                    DecoderPhase::AfterFin { .. } => {
                        return Err(OwfDecodeError::ProtocolViolation(
                            "frame not allowed after FIN",
                        ));
                    },
                    DecoderPhase::Poisoned => unreachable!("checked in decode()"),
                }
                if body_len != 0 {
                    return Err(OwfDecodeError::ProtocolViolation("non-empty FIN frame"));
                }
            },
            FRAME_UDP => {
                match self.phase {
                    DecoderPhase::BeforeOpen { .. } => {
                        return Err(OwfDecodeError::ProtocolViolation("UDP before OPEN"));
                    },
                    DecoderPhase::AfterOpen => {},
                    DecoderPhase::AfterFin { .. } => {
                        return Err(OwfDecodeError::ProtocolViolation(
                            "frame not allowed after FIN",
                        ));
                    },
                    DecoderPhase::Poisoned => unreachable!("checked in decode()"),
                }
                if self.stream_is_udp == Some(false) {
                    return Err(OwfDecodeError::ProtocolViolation("UDP frame on TCP stream"));
                }
                if body_len == 0 {
                    return Err(OwfDecodeError::ProtocolViolation("truncated UDP frame"));
                }
            },
            _ => unreachable!("checked frame_type <= FRAME_UDP"),
        }
        Ok(())
    }
}

fn read_session_id(slice: &[u8], pos: &mut usize) -> Result<SessionId, OwfDecodeError> {
    if slice.len().saturating_sub(*pos) < 16 {
        return Err(OwfDecodeError::ProtocolViolation("truncated session_id"));
    }
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&slice[*pos..*pos + 16]);
    *pos += 16;
    Ok(SessionId::from_bytes(bytes))
}

fn read_device_id(slice: &[u8], pos: &mut usize) -> Result<OwfDeviceId, OwfDecodeError> {
    if slice.len().saturating_sub(*pos) < 8 {
        return Err(OwfDecodeError::ProtocolViolation("truncated OPEN device_id"));
    }
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&slice[*pos..*pos + 8]);
    *pos += 8;
    Ok(OwfDeviceId(bytes))
}

fn decode_open(body: &[u8]) -> Result<OwfOpenMode, OwfDecodeError> {
    if body.len() < 2 {
        return Err(OwfDecodeError::ProtocolViolation("truncated OPEN header"));
    }
    let ver = body[0];
    if ver != OWF_VERSION {
        return Err(OwfDecodeError::UnsupportedVersion(ver));
    }
    let flags = body[1];
    if flags & OPEN_FLAG_DIAGNOSTICS != 0 {
        if flags != OPEN_FLAG_DIAGNOSTICS {
            return Err(OwfDecodeError::ProtocolViolation("conflicting diagnostics OPEN flags"));
        }
        return super::diagnostics::DiagnosticBatch::decode(&body[2..])
            .map(OwfOpenMode::Diagnostics)
            .ok_or(OwfDecodeError::ProtocolViolation("invalid diagnostics batch"));
    }
    if flags & OPEN_FLAG_CANCEL_RESUME != 0 {
        if flags != OPEN_FLAG_CANCEL_RESUME {
            return Err(OwfDecodeError::ProtocolViolation(
                "CANCEL_RESUME cannot carry other OPEN flags",
            ));
        }
        let mut pos = 2;
        let session_id = read_session_id(body, &mut pos)?;
        if pos != body.len() {
            return Err(OwfDecodeError::ProtocolViolation("trailing bytes in CANCEL_RESUME"));
        }
        return Ok(OwfOpenMode::CancelResume { session_id });
    }
    let is_udp = flags & OPEN_FLAG_IS_UDP != 0;
    let resume_capable = flags & OPEN_FLAG_RESUME_CAPABLE != 0;
    let has_resume = flags & OPEN_FLAG_HAS_RESUME != 0;
    let has_home_affinity = flags & OPEN_FLAG_HAS_HOME_AFFINITY != 0;
    let dgram_capable = flags & OPEN_FLAG_DGRAM_CAPABLE != 0;
    let has_device_id = flags & OPEN_FLAG_HAS_DEVICE_ID != 0;

    if has_resume && has_home_affinity {
        return Err(OwfDecodeError::ProtocolViolation(
            "HAS_RESUME incompatible with HAS_HOME_AFFINITY",
        ));
    }
    if has_resume && resume_capable {
        return Err(OwfDecodeError::ProtocolViolation(
            "HAS_RESUME incompatible with RESUME_CAPABLE",
        ));
    }
    if dgram_capable && !is_udp {
        return Err(OwfDecodeError::ProtocolViolation("DGRAM_CAPABLE requires IS_UDP"));
    }

    let mut pos = 2usize;
    let mode = if !has_resume {
        let (target, consumed) = TargetAddr::from_wire_bytes(&body[pos..])?;
        pos += consumed;
        let home_affinity = if has_home_affinity {
            Some(read_session_id(body, &mut pos)?)
        } else {
            None
        };
        let device_id = if has_device_id {
            Some(read_device_id(body, &mut pos)?)
        } else {
            None
        };
        OwfOpenMode::Fresh {
            is_udp,
            resume_capable,
            dgram_capable,
            target,
            home_affinity,
            device_id,
        }
    } else {
        let session_id = read_session_id(body, &mut pos)?;
        let down_acked = if is_udp {
            0
        } else {
            let (ack, consumed) = decode_canonical_varint(&body[pos..])
                .ok_or(OwfDecodeError::ProtocolViolation("truncated OPEN down_acked"))?
                .map_err(OwfDecodeError::ProtocolViolation)?;
            pos += consumed;
            ack
        };
        let device_id = if has_device_id {
            Some(read_device_id(body, &mut pos)?)
        } else {
            None
        };
        OwfOpenMode::Resume {
            is_udp,
            dgram_capable,
            session_id,
            down_acked,
            device_id,
        }
    };

    if pos != body.len() {
        return Err(OwfDecodeError::ProtocolViolation("trailing bytes in OPEN"));
    }
    Ok(mode)
}

fn decode_open_ok(body: &[u8], stream_is_udp: Option<bool>) -> Result<OwfOpenOk, OwfDecodeError> {
    if body.len() < 2 {
        return Err(OwfDecodeError::ProtocolViolation("truncated OPEN_OK header"));
    }
    let status = OwfOpenStatus::from_byte(body[0])
        .ok_or(OwfDecodeError::ProtocolViolation("unknown OPEN_OK status"))?;
    let flags = body[1];
    if flags & OPEN_OK_FLAGS_RESERVED_MASK != 0 {
        return Err(OwfDecodeError::ProtocolViolation("reserved OPEN_OK flags set"));
    }
    if status != OwfOpenStatus::Ok && flags != 0 {
        return Err(OwfDecodeError::ProtocolViolation("non-OK OPEN_OK must have zero flags"));
    }
    let dgram_ok = flags & OPEN_OK_FLAG_DGRAM_OK != 0;
    if dgram_ok && stream_is_udp != Some(true) {
        return Err(OwfDecodeError::ProtocolViolation("OPEN_OK DGRAM_OK on non-UDP stream"));
    }

    let mut pos = 2usize;
    let issued_session = if flags & OPEN_OK_FLAG_SESSION_ISSUED != 0 {
        Some(read_session_id(body, &mut pos)?)
    } else {
        None
    };
    let resume_hit = if flags & OPEN_OK_FLAG_RESUME_HIT != 0 {
        if pos == body.len() {
            if stream_is_udp == Some(false) {
                return Err(OwfDecodeError::ProtocolViolation(
                    "OPEN_OK UDP RESUME_HIT on TCP stream",
                ));
            }
            Some(OwfResumeHit::Udp)
        } else {
            if stream_is_udp == Some(true) {
                return Err(OwfDecodeError::ProtocolViolation(
                    "OPEN_OK TCP RESUME_HIT on UDP stream",
                ));
            }
            let (up_acked, c1) = decode_canonical_varint(&body[pos..])
                .ok_or(OwfDecodeError::ProtocolViolation("truncated OPEN_OK up_acked"))?
                .map_err(OwfDecodeError::ProtocolViolation)?;
            pos += c1;
            let (replay_len, c2) = decode_canonical_varint(&body[pos..])
                .ok_or(OwfDecodeError::ProtocolViolation("truncated OPEN_OK replay_len"))?
                .map_err(OwfDecodeError::ProtocolViolation)?;
            pos += c2;
            Some(OwfResumeHit::Tcp { up_acked, replay_len })
        }
    } else {
        None
    };

    if pos != body.len() {
        return Err(OwfDecodeError::ProtocolViolation("trailing bytes in OPEN_OK"));
    }

    Ok(OwfOpenOk {
        status,
        issued_session,
        resume_hit,
        dgram_ok,
    })
}

fn decode_udp(mut body: Bytes) -> Result<OwfFrame, OwfDecodeError> {
    let Some(&addr_flag) = body.first() else {
        return Err(OwfDecodeError::ProtocolViolation("empty UDP frame"));
    };
    let (target, consumed) = match addr_flag {
        UDP_ADDR_OMITTED => (None, 1),
        UDP_ADDR_PRESENT => {
            let (addr, c) = TargetAddr::from_wire_bytes(&body[1..])?;
            (Some(addr), 1 + c)
        },
        _ => return Err(OwfDecodeError::ProtocolViolation("invalid UDP addr_flag")),
    };
    let payload = body.split_off(consumed);
    Ok(OwfFrame::Udp { target, payload })
}
