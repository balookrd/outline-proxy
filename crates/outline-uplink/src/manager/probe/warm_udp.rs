//! Long-lived UDP transport reused across DNS probe cycles.
//!
//! The DNS probe used to dial a fresh `VlessUdpTransport` for every cycle,
//! which on the server side meant: bind a new NAT socket, spawn a new reader
//! task, and pay a cold DNS resolve for the probe target. With one probe
//! every few seconds those costs dominate the measured latency and skew
//! UDP probe RTT well above what the data path actually exhibits.
//!
//! This module owns one slot per uplink that caches a single open VLESS UDP
//! transport. The DNS probe takes the transport out, sends + reads through
//! it, and puts it back if both halves succeeded. On any error — or when
//! the manager records a UDP `mode_downgrade` (the cached carrier is no
//! longer the one fresh dials would pick) — the slot is cleared so the
//! next probe re-establishes from scratch.
//!
//! Scope is intentionally narrow: only the VLESS-XHTTP/WS family uses the
//! warm slot. Plain Shadowsocks paths still dial fresh; the
//! cost profile there differs and is not the bottleneck this module
//! targets.

use std::sync::Arc;

use parking_lot::Mutex;

use outline_transport::owf::OwfUdpTransport;
use outline_transport::{UdpCarrierTransport, VlessUdpTransport};

use crate::config::TransportMode;

/// Cached UDP transport reused by the DNS probe.
///
/// The variant stores the carrier mode the transport was dialled with;
/// [`take_if_matches`] discards it if the next probe would request a
/// different mode (a `mode_downgrade` clamp shifted the effective carrier
/// while the slot was idle).
///
/// `VlessUdpTransport` underlies both VLESS/WS and VLESS/XHTTP carriers
/// (the type alias name is a historical leftover from the WS-only era); a
/// single `Vless` variant covers both because the only thing that
/// distinguishes them at this layer is `mode`.
///
/// `Ws` covers Shadowsocks-over-WebSocket UDP. The wire form already
/// encodes the target on every datagram (per SS-UDP framing), so reuse
/// is just "keep the WS open" — no per-session prefix to worry about.
pub(crate) enum WarmUdpProbe {
    Vless {
        transport: VlessUdpTransport,
        mode: TransportMode,
    },
    Ws {
        transport: UdpCarrierTransport,
        mode: TransportMode,
    },
    Owf {
        transport: Box<OwfUdpTransport>,
        mode: TransportMode,
    },
}

impl WarmUdpProbe {
    fn mode(&self) -> TransportMode {
        match self {
            Self::Vless { mode, .. } | Self::Ws { mode, .. } | Self::Owf { mode, .. } => *mode,
        }
    }

    pub(crate) async fn close(self) {
        match self {
            Self::Vless { transport, .. } => {
                let _ = transport.close().await;
            },
            Self::Ws { transport, .. } => {
                let _ = transport.close().await;
            },
            Self::Owf { transport, .. } => {
                let _ = transport.cancel_local_close().await;
            },
        }
    }

    fn close_in_background(self) {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                self.close().await;
            });
        }
    }
}

/// Per-uplink slot guarding at most one cached transport.
///
/// `Arc` so the scheduler can clone it into the spawned probe task without
/// holding a borrow on `UplinkManagerInner`.
pub(crate) type WarmUdpProbeSlot = Arc<Mutex<Option<WarmUdpProbe>>>;

pub(crate) fn new_slot() -> WarmUdpProbeSlot {
    Arc::new(Mutex::new(None))
}

/// Take the cached transport iff it was dialled with `expected_mode`.
///
/// A mode mismatch drops the cached transport on the floor — its carrier
/// is no longer the one fresh dials should use, so reusing it would defeat
/// the point of the downgrade window.
pub(crate) fn take_if_matches(
    slot: &WarmUdpProbeSlot,
    expected_mode: TransportMode,
) -> Option<WarmUdpProbe> {
    let stale = {
        let mut guard = slot.lock();
        match guard.as_ref().map(WarmUdpProbe::mode) {
            Some(mode) if mode == expected_mode => return guard.take(),
            Some(_) => guard.take(),
            None => None,
        }
    };
    if let Some(warm) = stale {
        warm.close_in_background();
    }
    None
}

/// Re-insert the transport after a successful probe round-trip.
///
/// If the slot already holds a value (a concurrent probe attempt put one
/// back first) the newer transport is closed in the background —
/// single-flight semantics are sufficient here.
pub(crate) fn put_back(slot: &WarmUdpProbeSlot, warm: WarmUdpProbe) {
    let mut guard = slot.lock();
    if guard.is_none() {
        *guard = Some(warm);
        return;
    }
    drop(guard);
    warm.close_in_background();
}

/// True when the slot holds a transport whose carrier mode matches
/// `expected_mode`. Used by the UDP WS sub-probe to skip a redundant
/// fresh handshake when a cached pipe already proves the UDP side
/// handshake works.
pub(crate) fn peek_matches(slot: &WarmUdpProbeSlot, expected_mode: TransportMode) -> bool {
    matches!(slot.lock().as_ref(), Some(w) if w.mode() == expected_mode)
}

/// Clear the slot (e.g. after a UDP `mode_downgrade` so the next probe
/// re-dials on the new effective carrier).
pub(crate) fn clear(slot: &WarmUdpProbeSlot) {
    let stale = slot.lock().take();
    if let Some(warm) = stale {
        warm.close_in_background();
    }
}

/// Send a single DNS query through the cached transport (if any) and
/// re-stash it on success. Used by the keepalive loop to keep the
/// server-side NAT entry's `last_active_secs` ticking between regular
/// probe cycles. An empty slot is left empty — keepalive does not dial.
///
/// Errors are intentionally swallowed: a failed keepalive just drops
/// the cached transport, and the next regular probe will dial fresh.
/// The caller logs the outcome at debug level. Returns `true` if the
/// slot was non-empty and the round-trip succeeded.
/// Returns `Some(rtt)` if the slot held a transport and the round-trip
/// succeeded, where `rtt` is the wall-clock send→validated-recv time.
/// Returns `None` if the slot was empty or the round-trip failed.
/// Callers feed the rtt into the status `latency` / `rtt_ewma` fields so
/// the dashboard sees fresh measurements even when the regular probe
/// cycle is skipped because real traffic shows the uplink is alive.
pub(crate) async fn keepalive_tick(
    slot: &WarmUdpProbeSlot,
    query: &[u8],
    ss_payload: &[u8],
) -> Option<std::time::Duration> {
    let warm = slot.lock().take()?;
    let started = std::time::Instant::now();
    match warm {
        WarmUdpProbe::Vless { transport, mode } => {
            let ok = vless_round_trip(&transport, query).await;
            if ok {
                let rtt = started.elapsed();
                put_back(slot, WarmUdpProbe::Vless { transport, mode });
                Some(rtt)
            } else {
                let _ = transport.close().await;
                None
            }
        },
        WarmUdpProbe::Ws { transport, mode } => {
            let ok = ws_round_trip(&transport, ss_payload, query).await;
            if ok {
                let rtt = started.elapsed();
                put_back(slot, WarmUdpProbe::Ws { transport, mode });
                Some(rtt)
            } else {
                let _ = transport.close().await;
                None
            }
        },
        WarmUdpProbe::Owf { transport, mode } => {
            let ok = owf_round_trip(&transport, ss_payload, query).await;
            if ok {
                let rtt = started.elapsed();
                put_back(slot, WarmUdpProbe::Owf { transport, mode });
                Some(rtt)
            } else {
                let _ = transport.cancel_local_close().await;
                None
            }
        },
    }
}

async fn owf_round_trip(transport: &OwfUdpTransport, ss_payload: &[u8], query: &[u8]) -> bool {
    use crate::config::TargetAddr;
    async {
        transport.send_packet(ss_payload).await.ok()?;
        let response = transport.read_packet().await.ok()?;
        let (_, consumed) = TargetAddr::from_wire_bytes(&response).ok()?;
        validate_dns_response_inline(&response[consumed..], query)
    }
    .await
    .is_some()
}

async fn vless_round_trip(transport: &VlessUdpTransport, query: &[u8]) -> bool {
    async {
        transport.send_packet(query).await.ok()?;
        let response = transport.read_packet().await.ok()?;
        validate_dns_response_inline(&response, query)
    }
    .await
    .is_some()
}

async fn ws_round_trip(transport: &UdpCarrierTransport, ss_payload: &[u8], query: &[u8]) -> bool {
    use crate::config::TargetAddr;
    async {
        transport.send_packet(ss_payload).await.ok()?;
        let response = transport.read_packet().await.ok()?;
        // SS-UDP framing prefixes upstream replies with the source
        // address; strip it before validating the DNS payload.
        let (_, consumed) = TargetAddr::from_wire_bytes(&response).ok()?;
        validate_dns_response_inline(&response[consumed..], query)
    }
    .await
    .is_some()
}

/// Inline `transaction id match + rcode == 0` check. Avoids depending on
/// the probe-internal helper from this manager-side module.
fn validate_dns_response_inline(dns: &[u8], query: &[u8]) -> Option<()> {
    if dns.len() < 4 || dns[..2] != query[..2] || dns[3] & 0x0f != 0 {
        None
    } else {
        Some(())
    }
}
