//! QUIC endpoint / TLS plumbing for the HTTP/3 carrier.
//!
//! The raw-QUIC forward carriers (VLESS / Shadowsocks framed directly over
//! QUIC) have been removed; the only remaining consumer of this module is the
//! HTTP/3 carrier (`crate::h3`), which negotiates the [`ALPN_H3`] ALPN and
//! takes its browser-shaped client and endpoint configs from [`tls_config`]
//! (each dial owns its endpoint).

#![cfg(feature = "quic")]

#[cfg(feature = "h3")]
pub(crate) mod dial_race;
#[cfg(all(test, unix))]
#[path = "tests/dscp.rs"]
mod dscp_tests;
#[cfg(test)]
#[path = "tests/loopback.rs"]
mod loopback;
#[cfg(feature = "h3")]
pub(crate) mod pmtu_cache;
mod tls_config;
pub(crate) mod tls_profile;
mod tp_profile;
mod vendored;

#[cfg(feature = "h3")]
pub use pmtu_cache::init_pmtu_cache;
#[cfg(feature = "h3")]
pub(crate) use tls_config::h3_dial_offers_udp_datagrams;
#[cfg(test)]
pub(crate) use tls_config::h3_quic_client_config;
pub(crate) use tls_config::{
    h3_endpoint_config, h3_quic_client_config_with_first_probe, raise_h3_receive_window,
};
pub use tls_config::{
    init_quic_idle_timeout, init_quic_keepalive_interval, init_quic_udp_datagrams,
    init_quic_window_sizes,
};

/// ALPN identifier for HTTP/3 (used by the `crate::h3` module).
pub const ALPN_H3: &[u8] = b"h3";

/// Lower bound for a pooled HTTP/3 carrier's soft-retirement lifetime (15 min).
/// After `retire_at`, the carrier stops accepting *new* streams (triggering a
/// fresh QUIC handshake on a new ephemeral UDP source port) while existing
/// streams drain undisturbed. Rotating source ports on a jittered cadence keeps
/// long-lived carriers from sitting on a single 5-tuple for hours under
/// per-flow UDP/QUIC shapers or sticky ECMP hashes.
#[cfg(feature = "h3")]
pub(crate) const H3_CARRIER_MAX_AGE_MIN: std::time::Duration =
    std::time::Duration::from_secs(15 * 60);

/// Upper bound for a pooled HTTP/3 carrier's soft-retirement lifetime (30 min).
/// Wide jitter prevents sibling slots in the same pool from expiring in unison.
#[cfg(feature = "h3")]
pub(crate) const H3_CARRIER_MAX_AGE_MAX: std::time::Duration =
    std::time::Duration::from_secs(30 * 60);

/// Draw a jittered soft-retirement lifetime in
/// `[H3_CARRIER_MAX_AGE_MIN, H3_CARRIER_MAX_AGE_MAX]` for a freshly dialed
/// pooled HTTP/3 carrier.
#[cfg(feature = "h3")]
pub(crate) fn sample_h3_carrier_max_age() -> std::time::Duration {
    use rand::RngExt;
    let min_secs = H3_CARRIER_MAX_AGE_MIN.as_secs();
    let max_secs = H3_CARRIER_MAX_AGE_MAX.as_secs();
    std::time::Duration::from_secs(rand::rng().random_range(min_secs..=max_secs))
}
