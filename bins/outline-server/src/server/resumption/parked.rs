//! Parked upstream state that is reattached to a resuming client stream.
//!
//! Three variants are implemented today:
//! - `Tcp` — single-target SS-over-WS or single-target VLESS-over-WS.
//! - `VlessUdpSingle` — single-target VLESS-UDP-over-WS, where one
//!   `UdpSocket` is pinned to one upstream target for the lifetime of
//!   the WS stream.
//! - `VlessMux` — atomic park of an entire VLESS mux session, including
//!   every TCP and UDP sub-connection multiplexed inside it.
//!
//! - `SsUdpStream` — an SS-UDP-over-WS stream, preserved as the set of
//!   NAT keys it was the registered responder of.
//!
//! Direct SS-UDP is a non-goal per the spec.

use std::{collections::HashMap, net::SocketAddr, sync::Arc, sync::atomic::AtomicU64};

use bytes::BytesMut;
use tokio::net::{
    UdpSocket,
    tcp::{OwnedReadHalf, OwnedWriteHalf},
};

use parking_lot::Mutex;

use crate::{
    metrics::{PerUserCounters, TcpUpstreamGuard},
    protocol::vless::VlessUser,
    server::{nat::NatKey, resumption::downlink_ring::DownlinkRing},
};

use super::owf_udp_park::ParkedOwfUdp;

/// Variant-erased payload of a parked session entry.
pub(crate) enum Parked {
    Tcp(ParkedTcp),
    VlessUdpSingle(ParkedVlessUdpSingle),
    VlessMux(ParkedVlessMux),
    SsUdpStream(ParkedSsUdpStream),
    #[allow(dead_code)] // Wired in OWF resumption phase 3.2.
    OwfTcp(ParkedOwfTcp),
    #[allow(dead_code)] // Wired in OWF resumption phase 3.3.
    OwfUdp(ParkedOwfUdp),
}

impl Parked {
    /// Stable label used as the `kind` metric dimension.
    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Self::Tcp(_) => "tcp",
            Self::VlessUdpSingle(_) => "vless_udp_single",
            Self::VlessMux(_) => "vless_mux",
            Self::SsUdpStream(_) => "ss_udp_stream",
            Self::OwfTcp(_) => "owf_tcp",
            Self::OwfUdp(_) => "owf_udp",
        }
    }

    /// All kind labels the registry can produce. Used by the sweeper to
    /// refresh per-kind gauges after evictions.
    pub(crate) fn all_kinds() -> &'static [&'static str] {
        &["tcp", "vless_udp_single", "vless_mux", "ss_udp_stream", "owf_tcp", "owf_udp"]
    }
}

/// Which proxy protocol authenticated the session a byte-stream park came
/// from. **Diagnostic only** — it never decides whether a resume is served.
///
/// A parked byte-stream carries no protocol-specific state to begin with: the
/// upstream socket halves, the acked-byte counter and the v2 downlink ring are
/// all plaintext-level, and the framing each carrier owes its client — a VLESS
/// response header, a fresh SS response cipher — is minted from the *resuming*
/// stream's own authenticated user, never from the park. So a session parked
/// under one protocol reattaches to a carrier of the other unchanged, which is
/// what a client whose uplink rerolls its active wire (`shuffle_wires` over a
/// set mixing SS and VLESS wires) needs on every reroll.
///
/// This once carried the parking SS user's [`UserKey`], and the three resume
/// paths refused any park whose variant disagreed with the resuming carrier.
/// The premise was that agreement on the owner label but not the protocol meant
/// two different people sharing an identifier. It is the opposite: one
/// `[[users]]` entry holds both `password` and `vless_id`, and both legs park
/// under that entry's `id`, so an owner match across protocols is one account
/// reached two ways. See `docs/SESSION-RESUMPTION.md` § Cross-protocol resume
/// for what the owner check guarantees on its own.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ParkedProtocol {
    /// Shadowsocks-over-WebSocket / -XHTTP session.
    Ss,
    /// VLESS-over-WebSocket / -XHTTP session (single-target).
    Vless,
}

impl ParkedProtocol {
    /// Stable label for metrics and structured logs.
    pub(crate) fn label(&self) -> &'static str {
        match self {
            Self::Ss => "ss",
            Self::Vless => "vless",
        }
    }
}

/// Upstream TCP relay state preserved for cross-transport resumption.
///
/// At park time the relay loop has already split the upstream `TcpStream`
/// into `(reader, writer)` halves; both halves move into this struct and
/// remain idle while the session is parked.
pub(crate) struct ParkedTcp {
    pub(crate) upstream_writer: OwnedWriteHalf,
    pub(crate) upstream_reader: OwnedReadHalf,
    /// Human-readable target host:port, kept for logging only.
    pub(crate) target_display: Arc<str>,
    pub(crate) owner: Arc<str>,
    /// Which protocol authenticated the session that parked this upstream.
    /// Carried for logs and metrics only — see [`ParkedProtocol`].
    pub(crate) protocol: ParkedProtocol,
    pub(crate) user_counters: Arc<PerUserCounters>,
    pub(crate) upstream_guard: TcpUpstreamGuard,
    /// Cumulative bytes the relay successfully wrote to
    /// [`Self::upstream_writer`] over the lifetime of this session.
    /// Survives parks (the same `Arc` is moved back into the relay
    /// state on resume hit) so the Ack-Prefix Protocol's `up_acked`
    /// counter is monotonic across reattaches. See
    /// `docs/SESSION-RESUMPTION.md` § Ack-Prefix Protocol (v1).
    pub(crate) upstream_bytes_acked: Arc<AtomicU64>,
    /// Per-session bounded ring buffer of recently-emitted downstream
    /// bytes, backing the v2 Symmetric Downlink Replay protocol.
    /// Allocated when `session_resumption.downlink_buffer_bytes > 0`
    /// at session-handshake time and shared with the relay loop;
    /// `None` when v2 is disabled. Survives parks alongside the
    /// upstream halves: the same `Arc` is moved back into the relay
    /// state on resume hit so `total_sent` is monotonic across
    /// reattaches. See `docs/SESSION-RESUMPTION.md` § Symmetric
    /// Downlink Replay (v2).
    pub(crate) downlink_ring: Option<Arc<Mutex<DownlinkRing>>>,
}

/// Atomic park of a VLESS mux session. The whole multiplex — every
/// TCP and UDP sub-connection inside it — is preserved as a single
/// unit; partial resume is not supported.
///
/// At park time each sub-connection's reader task has been cancelled
/// and its harvested half (TCP reader / UDP socket reference) lives
/// under [`ParkedMuxSubConn::kind`]. On resume the relay code re-
/// spawns one reader task per sub-connection against the new client
/// stream's outbound channel, restoring the multiplex without
/// reopening any upstream socket.
pub(crate) struct ParkedVlessMux {
    pub(crate) sub_conns: HashMap<u16, ParkedMuxSubConn>,
    /// Partially-parsed mux frame buffer. Carrying it across the park
    /// preserves any half-decoded inbound frame the client already
    /// sent before the WebSocket dropped — without this the resume
    /// would have to re-buffer the partial frame from scratch.
    pub(crate) buffer: BytesMut,
    pub(crate) user: VlessUser,
    pub(crate) owner: Arc<str>,
    pub(crate) user_counters: Arc<PerUserCounters>,
}

/// One entry in a parked mux's `sub_conns` map. Mirrors the live
/// `MuxSubConn` shape but with the reader-task replaced by its
/// harvested handle (`OwnedReadHalf` for TCP, `Arc<UdpSocket>` for
/// UDP — already shared, so no harvest required).
pub(crate) struct ParkedMuxSubConn {
    pub(crate) kind: ParkedMuxSubKind,
}

pub(crate) enum ParkedMuxSubKind {
    Tcp {
        writer: OwnedWriteHalf,
        reader: OwnedReadHalf,
    },
    Udp {
        socket: Arc<UdpSocket>,
        default_target: SocketAddr,
    },
}

/// Single-target VLESS UDP session over WebSocket. The whole upstream
/// is one connected `UdpSocket` plus the partial 2-byte-length-prefixed
/// frame buffer that was being decoded when the WS stream dropped.
///
/// No back-buffer for upstream-bound packets is kept while parked:
/// the kernel UDP receive buffer fills, and overflow packets drop
/// silently. UDP is loss-tolerant by design.
pub(crate) struct ParkedVlessUdpSingle {
    pub(crate) socket: Arc<UdpSocket>,
    /// Display string for the target — cheaper than re-formatting.
    pub(crate) target_display: Arc<str>,
    pub(crate) owner: Arc<str>,
    /// VLESS user identity. Unlike the SS-TCP path we do not need a
    /// full `crypto::UserKey` here — VLESS doesn't encrypt the relay
    /// payload — but keeping the original `VlessUser` lets the resume
    /// path log/account against the same identity without re-running
    /// UUID match against the route.
    pub(crate) user: VlessUser,
    pub(crate) user_counters: Arc<PerUserCounters>,
    /// Partially-decoded inbound 2-byte-length-prefixed buffer. Carrying
    /// it across the park preserves any half-frame the client already
    /// pushed before disconnect; without this the resume would have to
    /// re-buffer it from scratch on the new stream.
    pub(crate) udp_client_buffer: BytesMut,
}

/// Park bundle for a single SS-UDP-over-WebSocket stream. The
/// underlying `NatEntry` records live in the process-wide `NatTable`
/// and continue to age normally — `Parked::SsUdpStream` only keeps
/// the *list of NAT keys* that this stream had registered as the
/// active outbound responder, plus the owner identity used for the
/// authenticate-then-resume check.
///
/// Park behaviour: for each key, the relay called
/// `entry.detach_session_for_stream(stream_id)` so upstream-bound
/// packets fall on the floor while no client is attached.
/// Resume behaviour: on the next authenticated packet, the relay
/// calls `entry.register_session(new_sender, coding, new_stream_id)`
/// for each preserved key — re-pointing the NAT entry's sender slot
/// at the new client without re-binding the UDP socket.
pub(crate) struct ParkedSsUdpStream {
    /// NAT keys the original stream was the registered owner of.
    /// Stored as a `Vec` (insertion order, possible duplicates after
    /// dedup) — the full `HashSet`-style guarantee is maintained at
    /// build time.
    pub(crate) nat_keys: Vec<NatKey>,
    pub(crate) owner: Arc<str>,
}

/// Upstream TCP relay state preserved for OWF cross-carrier resumption.
#[allow(dead_code)] // Wired in OWF resumption phase 3.2.
pub(crate) struct ParkedOwfTcp {
    pub(crate) read_half: OwnedReadHalf,
    pub(crate) write_half: OwnedWriteHalf,
    pub(crate) up_acked: u64,
    pub(crate) downlink_ring: DownlinkRing,
    pub(crate) client_fin_received: bool,
    pub(crate) target_host: Arc<str>,
    pub(crate) owner: Arc<str>,
    pub(crate) user_counters: Arc<PerUserCounters>,
    pub(crate) upstream_guard: TcpUpstreamGuard,
}
