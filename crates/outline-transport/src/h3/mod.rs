// HTTP/3 client plumbing — only compiled when the `h3` feature is enabled.
// After the WebSocket carriers were removed this holds the generic pieces the
// XHTTP/OWF HTTP/3 carriers share: the stream datagram channel, the QUIC
// endpoint / TLS fingerprint surface, and the close classifier.
//
// Layout:
//   mod.rs     — `H3ConnectionGuard`, the shared QUIC endpoint (`client_endpoint`
//                / `TrackedEndpoint`), the close classifier and the datagram
//                drop counter.
//   datagram   — client UDP over HTTP/3 datagrams (RFC 9297) on one request
//                stream, with the stream channel as per-packet fallback.
//   no_gso     — QUIC socket wrapper that keeps quinn off UDP GSO, for egress
//                devices without TX checksum offload (`disable_udp_gso`).
//   vendored   — gate over the patched `h3` API surface; every direct patched-API
//                reference lives there (CI-enforced).

mod datagram;
mod no_gso;
pub(crate) mod vendored;

pub(crate) use datagram::{H3DatagramBinding, H3DatagramChannel};

use std::sync::Arc;

use anyhow::{Context, Result};
use outline_metrics as metrics;
use outline_wire::h3_datagram::DropReason;

pub(crate) use crate::shared_cache::choose_slot;

/// Classify a connection-close error by substring match against `table`.
/// Returns the first matching category (table order), or `fallback`. The H3
/// close strings retain mixed case, so callers pass them as-is.
fn classify_by_substrings(
    err: &str,
    table: &[(&[&str], &'static str)],
    fallback: &'static str,
) -> &'static str {
    for (needles, category) in table {
        if needles.iter().any(|n| err.contains(n)) {
            return category;
        }
    }
    fallback
}

/// Sends QUIC `CONNECTION_CLOSE` when dropped so the server is notified
/// immediately rather than waiting for its idle timeout to fire.
pub(crate) struct H3ConnectionGuard(pub(crate) quinn::Connection);

impl Drop for H3ConnectionGuard {
    fn drop(&mut self) {
        // H3_NO_ERROR = 0x100 per RFC 9114 §8.1. Using 0 is not a valid H3
        // application error code and causes some servers to respond with
        // H3_INTERNAL_ERROR, triggering a reconnect storm under load.
        self.0.close(0x100u32.into(), b"h3 stream closed");
    }
}

// ── Dial endpoints ────────────────────────────────────────────────────────────

/// Endpoint for one H3 dial, shared by the XHTTP-over-H3 and OWF-over-H3
/// carriers.
///
/// Every fresh dial binds its own UDP socket, so every new QUIC connection
/// leaves from a fresh local port. A NAT device on the path keeps a UDP
/// translation alive as long as packets keep flowing through it; with a
/// process-wide shared socket a translation stuck on a dead destination
/// (e.g. a re-pointed port-forward) pinned every future dial to that dead
/// path — the constant dial retries themselves kept refreshing the stale
/// entry, so only a process restart changed the source port. A per-dial
/// port makes each retry negotiate a fresh translation instead.
///
/// The endpoint stays alive for exactly the lifetime of its connection:
/// the XHTTP/OWF driver task moves it in. Socket count therefore tracks the
/// number of live H3 connections, which the carrier pool already bounds.
///
/// `disable_udp_gso` wraps the socket in [`super::no_gso::NoGsoUdpSocket`] so
/// quinn never issues a segmented (`UDP_SEGMENT`) send on it — see that module
/// for the egress devices that need it.
#[derive(Debug)]
struct RxCountingUdpSocket {
    inner: Arc<dyn quinn::AsyncUdpSocket>,
    rx_datagrams: Arc<std::sync::atomic::AtomicU64>,
}

impl quinn::AsyncUdpSocket for RxCountingUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        Arc::clone(&self.inner).create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut std::task::Context,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let poll = self.inner.poll_recv(cx, bufs, meta);
        if let std::task::Poll::Ready(Ok(n)) = poll
            && n > 0
        {
            self.rx_datagrams
                .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
        }
        poll
    }

    fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

pub(crate) fn client_endpoint(
    bind_addr: std::net::SocketAddr,
    mark: crate::SocketMark,
    disable_udp_gso: bool,
    kind: &'static str,
) -> Result<TrackedEndpoint> {
    let socket = crate::bind_udp_socket(bind_addr, mark)?;
    let runtime: Arc<dyn quinn::Runtime> = Arc::new(quinn::TokioRuntime);
    let mut udp: Arc<dyn quinn::AsyncUdpSocket> = runtime
        .wrap_udp_socket(socket)
        .with_context(|| format!("failed to wrap QUIC client socket on {bind_addr}"))?;
    if disable_udp_gso {
        udp = Arc::new(no_gso::NoGsoUdpSocket::new(udp));
    }
    let rx_datagrams = Arc::new(std::sync::atomic::AtomicU64::new(0));
    udp = Arc::new(RxCountingUdpSocket {
        inner: udp,
        rx_datagrams: Arc::clone(&rx_datagrams),
    });
    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        crate::quic::h3_endpoint_config(),
        None,
        udp,
        runtime,
    )
    .with_context(|| format!("failed to bind QUIC client endpoint on {bind_addr}"))?;
    Ok(TrackedEndpoint::new(endpoint, kind, rx_datagrams))
}

/// A [`quinn::Endpoint`] counted while it lives.
///
/// An endpoint is far from free: besides the UDP socket it allocates a receive
/// buffer of `max_udp_payload_size * gro_segments * BATCH_SIZE` — 2.87 MiB on
/// Linux once GRO is available. With one endpoint per dial, the endpoint count
/// sizes this process's memory more than the flow count does, and nothing
/// reported it. The gauge splits by dialer because the two paths have very
/// different lifetimes.
///
/// Dereferences to the endpoint, so callers dial through it as before.
pub(crate) struct TrackedEndpoint {
    endpoint: quinn::Endpoint,
    kind: &'static str,
    rx_datagrams: Arc<std::sync::atomic::AtomicU64>,
}

impl TrackedEndpoint {
    fn new(
        endpoint: quinn::Endpoint,
        kind: &'static str,
        rx_datagrams: Arc<std::sync::atomic::AtomicU64>,
    ) -> Self {
        metrics::record_h3_endpoint_opened(kind);
        Self { endpoint, kind, rx_datagrams }
    }

    pub(crate) fn rx_datagrams_counter(&self) -> Arc<std::sync::atomic::AtomicU64> {
        Arc::clone(&self.rx_datagrams)
    }
}

impl std::ops::Deref for TrackedEndpoint {
    type Target = quinn::Endpoint;

    fn deref(&self) -> &quinn::Endpoint {
        &self.endpoint
    }
}

impl Drop for TrackedEndpoint {
    fn drop(&mut self) {
        metrics::record_h3_endpoint_closed(self.kind);
    }
}

// ── Close classification & datagram drop counter ──────────────────────────────

/// `on_drop` of every client datagram demux (xhttp_h3 and owf_h3 carriers).
pub(crate) fn record_datagram_drop(reason: DropReason) {
    metrics::record_udp_h3_datagram_dropped(match reason {
        DropReason::UnknownStream => "unknown_stream",
        DropReason::ClosedStream => "closed_stream",
        DropReason::Malformed => "malformed",
        DropReason::QueueFull => "queue_full",
        DropReason::QueueStalled => "queue_stalled",
    });
}

pub(crate) fn classify_h3_close(err: &str) -> &'static str {
    // H3 close strings are produced by h3/quinn and retain mixed case; match
    // as-is rather than normalizing so categories remain precise (e.g.
    // `Timeout` is quinn's idle-timeout enum variant).
    classify_by_substrings(
        err,
        &[
            (&["H3_NO_ERROR"], "h3_no_error"),
            (&["H3_INTERNAL_ERROR"], "h3_internal"),
            (&["H3_REQUEST_REJECTED"], "h3_rejected"),
            (&["H3_CONNECT_ERROR"], "h3_connect_error"),
            (&["ApplicationClose"], "app_close"),
            (&["Timeout", "timed out"], "timeout"),
            (&["closed by client", "Connection closed by client"], "local_close"),
            (&["reset", "Reset"], "rst"),
            (&["tls", "TLS", "certificate"], "tls"),
        ],
        "other",
    )
}

pub(crate) fn is_expected_h3_close(err: &str) -> bool {
    err.contains("H3_NO_ERROR")
        || err.contains("Connection closed by client")
        || err.contains("connection closed by client")
        // H3 application-level closes from the server (e.g. H3_INTERNAL_ERROR
        // when the backend crashes under load). These are already reported as
        // runtime uplink failures via closed_cleanly=false in the flow reader;
        // logging them as ERROR here would just add noise.
        || err.contains("H3_INTERNAL_ERROR")
        || err.contains("H3_REQUEST_REJECTED")
        || err.contains("H3_CONNECT_ERROR")
        || err.contains("ApplicationClose")
        // QUIC idle timeout: Quinn surfaces this as the plain string "Timeout".
        // The session side already records a runtime failure; the driver task
        // logging it again at ERROR is redundant noise.
        || err.contains("Timeout")
}
