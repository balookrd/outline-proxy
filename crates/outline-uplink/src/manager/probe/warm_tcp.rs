//! Long-lived TCP transport reused across HTTP probe cycles.
//!
//! Mirrors [`super::warm_udp`] for the TCP/HEAD probe path. The original HTTP
//! probe re-dialled a fresh VLESS TCP tunnel each cycle, which on the server
//! cost: a fresh upstream TCP `connect()` to the probe URL host:port, a fresh
//! VLESS handshake on the tunnel, and a fresh HTTP/1.1 request from the
//! upstream server's perspective.
//!
//! Caching the dialled `(TcpWriter, TcpReader)` pair plus switching the probe
//! request to `Connection: keep-alive` lets all three layers stay warm across
//! probe cycles. The slot is invalidated on any error, on a TCP
//! `mode_downgrade` (cached carrier no longer matches), or when the upstream
//! server signals it intends to close (`Connection: close` or HTTP/1.0).
//!
//! Scope: VLESS, SS-over-WS, and OWF `stream-one` (`XhttpH2` / `XhttpH3`).
//! OWF `XhttpH1` (`packet-up`) and plain Shadowsocks TCP probes still dial fresh.

use std::sync::Arc;

use parking_lot::Mutex;

use outline_transport::{TcpReader, TcpWriter};

use crate::config::TransportMode;

/// Cached TCP probe pipe.
///
/// `Vless` covers both VLESS/WS and VLESS/XHTTP carriers; the difference
/// is only in the `mode` field which [`take_if_matches`] uses to discard
/// a stale clamp.
///
/// `Ws` covers Shadowsocks-over-WebSocket. Reuse there relies on HTTP
/// keep-alive on the upstream HEAD request and on the SOCKS5 target
/// prefix being sent only on the first request of the cached pipe's
/// lifetime (already gated by the `dialed_fresh` flag in the probe path).
///
/// `Owf` covers OWF `stream-one` carriers (`XhttpH2` and `XhttpH3`). `XhttpH1`
/// (`packet-up`) is never cached because each session holds 2 TLS sockets and
/// a slot in `OWF_H1_MAX_CONCURRENT_FLOWS`.
pub(crate) enum WarmTcpProbe {
    Vless {
        writer: TcpWriter,
        reader: TcpReader,
        mode: TransportMode,
        target: (String, u16),
    },
    Ws {
        writer: TcpWriter,
        reader: TcpReader,
        mode: TransportMode,
        target: (String, u16),
    },
    Owf {
        writer: TcpWriter,
        reader: TcpReader,
        mode: TransportMode,
        target: (String, u16),
    },
}

impl WarmTcpProbe {
    fn mode(&self) -> TransportMode {
        match self {
            Self::Vless { mode, .. } | Self::Ws { mode, .. } | Self::Owf { mode, .. } => *mode,
        }
    }

    fn target(&self) -> (&str, u16) {
        match self {
            Self::Vless { target, .. } | Self::Ws { target, .. } | Self::Owf { target, .. } => {
                (&target.0, target.1)
            },
        }
    }

    fn into_parts(self) -> (TcpWriter, TcpReader) {
        match self {
            Self::Vless { writer, reader, .. }
            | Self::Ws { writer, reader, .. }
            | Self::Owf { writer, reader, .. } => (writer, reader),
        }
    }

    async fn close(self) {
        let (mut writer, mut reader) = self.into_parts();
        crate::probe::transport::cancel_probe_tcp_transport(
            "warm-tcp-probe",
            "http",
            &mut writer,
            &mut reader,
        )
        .await;
    }

    fn close_in_background(self) {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                self.close().await;
            });
        }
    }
}

pub(crate) type WarmTcpProbeSlot = Arc<Mutex<Option<WarmTcpProbe>>>;

pub(crate) fn new_slot() -> WarmTcpProbeSlot {
    Arc::new(Mutex::new(None))
}

/// Take the cached pipe iff its carrier mode and HTTP probe target `(host, port)`
/// match. A mismatch drops the stored pipe (the carrier or probe target moved
/// while we were idle — the next dial will pick the new target/mode and the
/// cached pipe is stale).
pub(crate) fn take_if_matches(
    slot: &WarmTcpProbeSlot,
    expected_mode: TransportMode,
    expected_host: &str,
    expected_port: u16,
) -> Option<WarmTcpProbe> {
    let stale = {
        let mut guard = slot.lock();
        match guard.as_ref().map(|w| (w.mode(), w.target())) {
            Some((mode, (host, port)))
                if mode == expected_mode && host == expected_host && port == expected_port =>
            {
                return guard.take();
            },
            Some(_) => guard.take(),
            None => None,
        }
    };
    if let Some(warm) = stale {
        // A carrier/target change discarded the cached pipe. Close/cancel it
        // instead of dropping an OWF writer/reader pair unclassified.
        warm.close_in_background();
    }
    None
}

/// Re-insert the pipe after a successful probe round-trip *and* a
/// keep-alive-capable response.
pub(crate) fn put_back(slot: &WarmTcpProbeSlot, warm: WarmTcpProbe) {
    let mut guard = slot.lock();
    if guard.is_none() {
        *guard = Some(warm);
        return;
    }
    drop(guard);
    warm.close_in_background();
}

/// True when the slot holds a transport whose carrier mode and probe target
/// match `expected_mode` and `(expected_host, expected_port)`.
pub(crate) fn peek_matches(
    slot: &WarmTcpProbeSlot,
    expected_mode: TransportMode,
    expected_host: &str,
    expected_port: u16,
) -> bool {
    matches!(
        slot.lock().as_ref(),
        Some(w) if w.mode() == expected_mode && w.target() == (expected_host, expected_port)
    )
}

/// Return the `(host, port)` target of the currently cached pipe, if any.
pub(crate) fn peek_target(slot: &WarmTcpProbeSlot) -> Option<(String, u16)> {
    slot.lock().as_ref().map(|w| {
        let (host, port) = w.target();
        (host.to_string(), port)
    })
}

/// Drop the cached pipe (UDP `mode_downgrade` analog for TCP).
pub(crate) fn clear(slot: &WarmTcpProbeSlot) {
    let stale = slot.lock().take();
    if let Some(warm) = stale {
        warm.close_in_background();
    }
}

/// Send a HEAD/keep-alive request through the cached pipe (if any) and
/// re-stash it on success. Used by the keepalive loop so the upstream
/// HTTP server's keep-alive idle timer (and the VLESS tunnel's WS-level
/// keepalive) does not lapse between regular probe cycles. An empty slot
/// is left empty — keepalive does not dial.
///
/// Returns `true` if the slot was non-empty and the request succeeded
/// with a status the regular probe would have accepted *and* the server
/// signalled keep-alive. Otherwise the cached pipe is closed.
/// Returns `Some(rtt)` on a successful round-trip, `None` if the slot was
/// empty or the request failed. See `warm_udp::keepalive_tick` for why the
/// timing is surfaced.
pub(crate) async fn keepalive_tick(
    slot: &WarmTcpProbeSlot,
    request: &[u8],
) -> Option<std::time::Duration> {
    let warm = slot.lock().take()?;
    let started = std::time::Instant::now();
    #[derive(Clone, Copy)]
    enum WarmTcpKind {
        Vless,
        Ws,
        Owf,
    }
    let (mut writer, mut reader, mode, target, kind) = match warm {
        WarmTcpProbe::Vless { writer, reader, mode, target } => {
            (writer, reader, mode, target, WarmTcpKind::Vless)
        },
        WarmTcpProbe::Ws { writer, reader, mode, target } => {
            (writer, reader, mode, target, WarmTcpKind::Ws)
        },
        WarmTcpProbe::Owf { writer, reader, mode, target } => {
            (writer, reader, mode, target, WarmTcpKind::Owf)
        },
    };
    // `reader` must stay mutable for the failure-path cancel teardown.
    let outcome = async {
        writer.send_chunk(request).await.ok()?;
        const MAX_HEADER_BYTES: usize = 16 * 1024;
        let mut accum: Vec<u8> = Vec::with_capacity(256);
        loop {
            let chunk = reader.read_chunk().await.ok()?;
            if chunk.is_empty() {
                return None;
            }
            accum.extend_from_slice(&chunk);
            if accum.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
            if accum.len() >= MAX_HEADER_BYTES {
                return None;
            }
        }
        // Status check: 2xx/3xx is acceptable.
        let head = String::from_utf8_lossy(&accum);
        let mut lines = head.split("\r\n");
        let status_line = lines.next()?;
        let mut status_parts = status_line.split_whitespace();
        let version = status_parts.next().unwrap_or("");
        let status = status_parts.next().and_then(|s| s.parse::<u16>().ok())?;
        if !(200..400).contains(&status) {
            return None;
        }
        // Keep-alive check.
        let mut explicit_close = false;
        let mut explicit_keepalive = false;
        for line in lines {
            if let Some((name, value)) = line.split_once(':')
                && name.trim().eq_ignore_ascii_case("connection")
            {
                let v = value.trim();
                if v.eq_ignore_ascii_case("close") {
                    explicit_close = true;
                } else if v.eq_ignore_ascii_case("keep-alive") {
                    explicit_keepalive = true;
                }
            }
        }
        let server_will_close = if explicit_close {
            true
        } else if explicit_keepalive {
            false
        } else {
            !version.eq_ignore_ascii_case("HTTP/1.1")
        };
        if server_will_close { None } else { Some(()) }
    }
    .await;
    if outcome.is_some() {
        let rtt = started.elapsed();
        let warm = match kind {
            WarmTcpKind::Vless => WarmTcpProbe::Vless { writer, reader, mode, target },
            WarmTcpKind::Ws => WarmTcpProbe::Ws { writer, reader, mode, target },
            WarmTcpKind::Owf => WarmTcpProbe::Owf { writer, reader, mode, target },
        };
        put_back(slot, warm);
        Some(rtt)
    } else {
        crate::probe::transport::cancel_probe_tcp_transport(
            "warm-tcp-probe",
            "http",
            &mut writer,
            &mut reader,
        )
        .await;
        None
    }
}
