//! Upper bounds on how long a carrier dial may take, and the single knob that
//! scales them.
//!
//! Every branch of the dial fan-out needs a bound of its own: neither
//! `TcpStream::connect`, nor the TLS/h2/h3 handshakes, nor opening a stream on a
//! pooled connection enforces a deadline. Without one, a server in a network
//! black hole stalls the `h3 → h2 → h1` chain for the OS SYN-retransmit budget
//! (Linux ~127 s, macOS ~75 s) or a QUIC `max_idle_timeout`, and the failover
//! that `report_runtime_failure` drives never gets its turn.
//!
//! The defaults suit a broadband or LTE path, where a fresh TLS dial is a
//! handful of round trips over a fat pipe. They do **not** suit an edge-class
//! link: on 2G a single round trip runs close to a second and the certificate
//! chain alone takes seconds to clock out, so a 10 s budget expires
//! mid-handshake. Every attempt is then scored a failure, the uplink is marked
//! down, and the retries consume the little bandwidth the handshake needed in
//! the first place — the tunnel converges on carrying nothing at all. Raising
//! `[dial] timeout_secs` trades worst-case failover latency for the
//! ability to complete a handshake on such a link.
//!
//! The budget is not fixed for the process: [`set_dial_timeout`] re-sizes it
//! when the link underneath changes, so a phone that starts on Wi-Fi and walks
//! into a 2G cell widens the bound instead of failing every dial until someone
//! reconnects it.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tracing::info;

/// Bound for establishing a fresh carrier (TCP + TLS + HTTP upgrade, or the
/// QUIC + HTTP/3 handshake) when nothing is configured.
pub const DEFAULT_DIAL_TIMEOUT: Duration = Duration::from_secs(10);

/// Never let configuration shrink a dial below this: under a couple of seconds
/// even a healthy LTE path loses handshakes, which would turn the knob into a
/// self-inflicted outage.
const MIN_DIAL_TIMEOUT: Duration = Duration::from_secs(2);

/// Nor stretch it past this: beyond a couple of minutes the bound stops being a
/// bound — the OS retransmit budget takes over and failover is masked anyway.
const MAX_DIAL_TIMEOUT: Duration = Duration::from_secs(120);

/// H3 opens its stream on a connection whose handshake is already done, so it
/// keeps the proportion the hand-tuned constants had: 7 s against 10 s. H2 keeps
/// the full budget, as its constant did.
#[cfg_attr(not(feature = "h3"), allow(dead_code))]
const H3_STREAM_NUMERATOR: u32 = 7;
#[cfg_attr(not(feature = "h3"), allow(dead_code))]
const H3_STREAM_DENOMINATOR: u32 = 10;

/// Configured budget in milliseconds, or `0` for "nothing set — use the
/// default".
///
/// An atomic rather than a `OnceLock` because the right budget is a property of
/// the *network*, not of the process: a phone that starts on Wi-Fi and walks
/// into a 2G cell needs the wider bound without tearing the tunnel down, and an
/// embedder that can see the link change is the only party that knows. Each
/// dial reads the value once when it starts, so a change applies to dials that
/// begin after it and never moves the deadline of one already in flight.
static DIAL_TIMEOUT_MS: AtomicU64 = AtomicU64::new(0);

/// Install the configured dial budget from config. `None` leaves the default.
pub fn init_dial_timeout(timeout: Option<Duration>) {
    if let Some(configured) = timeout {
        store_dial_timeout(configured);
    }
}

/// Re-size the budget for the link now underneath the tunnel.
///
/// Meant for an embedder that watches the platform's network state (the Android
/// `VpnService`). Takes effect on the next dial; in-flight handshakes keep the
/// deadline they started with. `None` restores the default — the caller saying
/// "this link needs nothing special", not "leave whatever was there".
pub fn set_dial_timeout(timeout: Option<Duration>) {
    match timeout {
        Some(configured) => store_dial_timeout(configured),
        None => {
            if DIAL_TIMEOUT_MS.swap(0, Ordering::Relaxed) != 0 {
                info!("carrier-dial budget reset to the default");
            }
        },
    }
}

fn store_dial_timeout(configured: Duration) {
    let clamped = clamp_dial_timeout(configured);
    let millis = clamped.as_millis() as u64;
    if DIAL_TIMEOUT_MS.swap(millis, Ordering::Relaxed) != millis {
        info!(budget_secs = clamped.as_secs(), "carrier-dial budget set");
    }
}

/// Bound for establishing a fresh carrier of any family.
pub(crate) fn fresh_connect_timeout() -> Duration {
    match DIAL_TIMEOUT_MS.load(Ordering::Relaxed) {
        0 => DEFAULT_DIAL_TIMEOUT,
        millis => Duration::from_millis(millis),
    }
}

/// Share of the fresh-connect budget granted to bare L4 reachability
/// (TCP `connect()` or receiving the first UDP datagram of a QUIC handshake):
/// 2/10 of `fresh_connect_timeout()`, clamped to `[1500ms, 15s]`.
///
/// At the default 10s budget this is 2.0s; on Android 3G (30s) it scales to
/// 6.0s; on 2G (60s) to 12.0s.
const L4_CONNECT_NUMERATOR: u32 = 2;
const L4_CONNECT_DENOMINATOR: u32 = 10;
const MIN_L4_CONNECT_TIMEOUT: Duration = Duration::from_millis(1500);
const MAX_L4_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Minimum floor for opening a stream on an existing shared H3/H2 connection on
/// desktop/server (10s dial budget), scaling up to 3s on slow mobile links.
const MIN_REUSED_H3_OPEN_FLOOR: Duration = Duration::from_millis(1500);
const MAX_REUSED_H3_OPEN_FLOOR: Duration = Duration::from_secs(3);

/// Bound for bare L4 reachability (TCP `connect()` or QUIC initial peer
/// response), scaled proportionally to [`fresh_connect_timeout`].
pub(crate) fn l4_connect_timeout() -> Duration {
    let base = fresh_connect_timeout();
    let scaled = (base * L4_CONNECT_NUMERATOR) / L4_CONNECT_DENOMINATOR;
    scaled.clamp(MIN_L4_CONNECT_TIMEOUT, MAX_L4_CONNECT_TIMEOUT)
}

/// Overall budget for an H3 dial attempt (stale-pool probe + fresh redial across
/// dual-stack addresses) when a TCP fallback (H2/H1) follows. Leaves at least
/// 40% of `fresh_connect_timeout()` for the TCP fallback so an outer
/// `tun.tcp.connect_timeout` (10s default) does not cancel the dial before H2/H1
/// gets a turn.
#[cfg_attr(not(feature = "h3"), allow(dead_code))]
pub(crate) fn h3_attempt_budget() -> Duration {
    ((fresh_connect_timeout() * 6) / 10).max(MIN_DIAL_TIMEOUT)
}

/// Adaptive floor for opening a stream on an existing shared H3/H2 connection.
pub(crate) fn reused_h3_open_floor() -> Duration {
    let base = fresh_connect_timeout();
    let scaled = (base * 3) / 20;
    scaled.clamp(MIN_REUSED_H3_OPEN_FLOOR, MAX_REUSED_H3_OPEN_FLOOR)
}

/// Bound for issuing a CONNECT/upgrade request on an already-established H2
/// connection and reading its response.
pub(crate) fn open_stream_timeout() -> Duration {
    fresh_connect_timeout()
}

/// The H3 flavour of [`open_stream_timeout`].
#[cfg_attr(not(feature = "h3"), allow(dead_code))]
pub(crate) fn h3_open_stream_timeout() -> Duration {
    h3_stream_from(fresh_connect_timeout())
}

/// Least time a session gets to open on a pooled H3 connection before the
/// connection is taken for dead. Opening a request on a live connection is one
/// round trip plus server-side bookkeeping that never waits on the upstream, so
/// this sits far above any healthy path while still being well short of the
/// whole dial budget.
#[allow(dead_code)]
pub const REUSED_H3_OPEN_FLOOR: Duration = Duration::from_millis(1500);

/// Round trips a pooled H3 connection gets to open a session, on top of the
/// floor's worth for slow links where the floor alone would be too tight.
#[cfg_attr(not(feature = "h3"), allow(dead_code))]
const REUSED_H3_OPEN_RTTS: u32 = 8;

/// Bound for opening a session on an H3 connection taken from a pool.
///
/// A pooled connection whose peer went quiet (a dead path, a rebinding NAT, a
/// server restarted on the same port) still reads as open until QUIC's idle
/// timeout fires, and a request sent on it never gets an answer. Without a bound
/// of its own the session waits out [`fresh_connect_timeout`] and then falls back
/// to a lower carrier family; with this one it gives up after a few round trips
/// and the caller redials on a fresh connection. `rtt` is the connection's own
/// smoothed estimate. Never above [`h3_open_stream_timeout`], the bound a stream
/// open had before.
#[cfg_attr(not(feature = "h3"), allow(dead_code))]
pub(crate) fn reused_h3_open_budget(rtt: Duration) -> Duration {
    reused_h3_open_budget_within(rtt, h3_open_stream_timeout())
}

#[cfg_attr(not(feature = "h3"), allow(dead_code))]
fn reused_h3_open_budget_within(rtt: Duration, ceiling: Duration) -> Duration {
    (rtt * REUSED_H3_OPEN_RTTS).max(reused_h3_open_floor()).min(ceiling)
}

fn clamp_dial_timeout(configured: Duration) -> Duration {
    configured.clamp(MIN_DIAL_TIMEOUT, MAX_DIAL_TIMEOUT)
}

#[cfg_attr(not(feature = "h3"), allow(dead_code))]
fn h3_stream_from(base: Duration) -> Duration {
    (base * H3_STREAM_NUMERATOR / H3_STREAM_DENOMINATOR).max(Duration::from_secs(1))
}

#[cfg(test)]
#[path = "tests/dial_timeouts.rs"]
mod tests;
