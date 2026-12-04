//! Lazy per-target VLESS-UDP session multiplexer that exposes a
//! Shadowsocks-shaped (SOCKS5-framed) datagram API.
//!
//! Shadowsocks UDP multiplexes all destinations through one encrypted session
//! (the target address is carried as a SOCKS-style atyp prefix in every
//! datagram). VLESS UDP has no such prefix: the target is locked into the
//! request header at session open, so each destination needs its own
//! WebSocket session. `VlessUdpSessionMux` provides an SS-shaped API
//! (`send_packet(socks5_framed_payload)` / `read_packet() -> socks5_framed`)
//! on top of a lazy map of per-target VLESS sessions.
//!
//! The session map, janitor and downlink fan-in live in the carrier-generic
//! [`super::udp_mux_core::VlessUdpMuxCore`];
//! this module contributes the WS dial path and its side-channel
//! bookkeeping: per-target resume IDs and the H3-downgrade latch.
//!
//! Per-target resume IDs are held in a [`UdpResumeStore`] — the process-wide
//! VLESS-UDP cache by default, or a slot private to this mux's owner (see
//! [`VlessUdpSessionMux::with_resume_store`]) — keyed by
//! `<resume-scope>#<target>`, not in a per-mux map. That durability is what lets
//! a VLESS-UDP session survive an
//! edge switch: when the active UDP wire moves to another edge the manager
//! builds a fresh mux, but the parked (shard-carrying) id is still cached, so
//! the new edge relays the resumed carrier to the session's home shard. The
//! scope mirrors the SS-UDP resume scope (group name under `shared_resume`, else
//! the uplink name), set via [`VlessUdpSessionMux::with_resume_scope`].

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use bytes::Bytes;
use socks5_proto::TargetAddr;
use url::Url;

use crate::{
    DnsCache, SessionId, TransportOperation, UplinkConnectionBinding, config::TransportMode,
    resumption::UdpResumeStore,
};

use super::udp::VlessUdpWsTransport;
#[cfg(all(test, feature = "metrics"))]
use super::udp_mux_core::VlessUdpMuxSessionEntry;
use super::udp_mux_core::{
    VlessUdpMuxCore, VlessUdpMuxDial, VlessUdpMuxLimits, VlessUdpMuxSession,
};
use crate::DialNetworkOptions;

/// Durable-cache key for one VLESS-UDP `(resume-scope, target)` session id.
/// The scope isolates cluster groups (and standalone uplinks) from each other;
/// the target keeps every destination's parked id in its own slot.
fn vless_udp_resume_key(scope: &str, target: &TargetAddr) -> String {
    format!("{scope}#{target}")
}

impl VlessUdpMuxSession for VlessUdpWsTransport {
    async fn send_packet(&self, payload: &[u8]) -> Result<()> {
        VlessUdpWsTransport::send_packet(self, payload).await
    }

    async fn read_packet(&self) -> Result<Bytes> {
        VlessUdpWsTransport::read_packet(self).await
    }

    async fn close(&self) -> Result<()> {
        VlessUdpWsTransport::close(self).await
    }
}

/// Synchronous callback fired by the mux the first time a per-target dial
/// silently downgrades from H3 to H2/H1 (host-level `ws_mode_cache` clamp
/// or inline H3-handshake fallback inside `connect_transport`).
/// Receives the originally-requested mode so the uplink-manager caller can
/// record it via `note_silent_transport_fallback`. The dial succeeded but at
/// a lower mode, so passing the requested mode directly is cleaner than
/// synthesising an error to extract the mode from.
pub type VlessUdpDowngradeNotifier = Arc<dyn Fn(TransportMode) + Send + Sync>;

/// Hook fired once per successful per-target dial, carrying that carrier's
/// loss probe (`None` when the carrier family cannot surrender one).
///
/// VLESS-UDP is the one carrier family with no other way to be measured: it
/// has no warm-standby pool and opens a session lazily per destination, so
/// there is no single stream the uplink manager can register up front. Without
/// this hook a VLESS-only fleet — which is what the fleet this was built for
/// turned out to be — leaves its entire UDP plane unmeasured, and UDP is where
/// video rides.
pub type VlessUdpCarrierNotifier = Arc<dyn Fn(Option<crate::CarrierLossProbe>) + Send + Sync>;

pub struct VlessUdpSessionMux {
    core: VlessUdpMuxCore<WsVlessUdpDialer>,
}

/// Captured connection parameters used to dial a new per-target VLESS UDP
/// session on demand, plus the WS-specific per-dial side channels.
struct WsVlessUdpDialer {
    dns_cache: Arc<DnsCache>,
    url: Url,
    mode: TransportMode,
    uuid: [u8; 16],
    network: DialNetworkOptions,
    source: &'static str,
    keepalive_interval: Option<Duration>,
    /// Resume scope this mux keys its durable per-target Session IDs by
    /// (see [`UdpResumeStore`]): the group name under
    /// `shared_resume`, else the uplink name. `None` disables VLESS-UDP resume
    /// entirely (no id is presented or stored) — used by test muxes that never
    /// set a scope. On a real dial the cached id for `<scope>#<target>` is
    /// presented as `X-Outline-Resume` so a feature-enabled outline-server
    /// server (or its home shard, after a mesh relay) re-attaches the parked
    /// `Arc<UdpSocket>` instead of binding a fresh source port.
    resume_scope: Option<String>,
    /// Which [`ResumeCache`](crate::ResumeCache) this mux's per-target ids live
    /// in. A mux dialled per TUN flow must not read another flow's ids, so the
    /// TUN path hands it a [`UdpResumeStore::Private`] slot; the process-wide
    /// default is kept for callers that really do own one carrier per scope.
    resume_store: UdpResumeStore,
    /// Optional hook fired the first time a per-target dial returns a
    /// stream that was silently downgraded from H3 to H2/H1 by the
    /// transport layer. Latched: subsequent downgraded dials are
    /// suppressed by `downgrade_reported` so we don't spam the
    /// uplink-manager once per target. Set via
    /// [`VlessUdpSessionMux::with_on_downgrade`].
    on_downgrade: Option<VlessUdpDowngradeNotifier>,
    /// Fired on every successful per-target dial — see
    /// [`VlessUdpSessionMux::with_on_carrier`]. Not latched, unlike
    /// `on_downgrade`: every carrier needs filing, and the registry
    /// de-duplicates by carrier identity when several targets end up
    /// multiplexed on one connection.
    on_carrier: Option<VlessUdpCarrierNotifier>,
    /// Latch for `on_downgrade`: ensures the notifier fires at most once
    /// per mux instance regardless of how many per-target sessions are
    /// dialed during the H3 outage.
    downgrade_reported: AtomicBool,
    /// Per-uplink carrier-padding override applied around every per-target
    /// dial. The mux dials lazily (on the first packet to a target), outside
    /// the manager's acquire scope, so a dial-scoped task-local would not
    /// survive — the override is captured here and re-applied per dial.
    /// `None` inherits the global `[padding]` default.
    padding_override: Option<bool>,
    /// Carrier control-signal handler installed on every per-target VLESS-UDP
    /// transport this mux dials, so a server downstream-throttle notice on any
    /// target's carrier penalises the uplink. `None` keeps the transports
    /// inert. Set via [`VlessUdpSessionMux::with_throttle_handle`].
    throttle: Option<crate::ThrottleSignalHandle>,
    /// Optional provider for `x-outline-home-affinity` on brand-new dials.
    home_affinity_fn: Option<Arc<dyn Fn() -> Option<SessionId> + Send + Sync>>,
    /// Optional sink invoked with `(sent_home_affinity, issued_session_id)`.
    on_session_id_fn: Option<Arc<dyn Fn(Option<SessionId>, Option<SessionId>) + Send + Sync>>,
}

impl VlessUdpMuxDial for WsVlessUdpDialer {
    type Session = VlessUdpWsTransport;

    async fn dial(&self, target: &TargetAddr) -> Result<Arc<VlessUdpWsTransport>> {
        // Cross-transport / cross-node resumption: present the previously-issued
        // Session ID for this `<scope>#<target>` so a feature-enabled server can
        // re-attach its parked `Arc<UdpSocket>` instead of binding a fresh
        // source port — and, in a cluster, so the edge relays the resumed
        // carrier to the id's home shard. The id lives in the process-wide
        // durable cache, so it survives this mux being re-created on an edge
        // switch.
        let resume_key = self
            .resume_scope
            .as_deref()
            .map(|scope| vless_udp_resume_key(scope, target));
        let resume_request = resume_key
            .as_deref()
            .and_then(|key| self.resume_store.vless().get(key));
        let home_affinity = if resume_request.is_none() {
            self.home_affinity_fn.as_ref().and_then(|f| f())
        } else {
            None
        };
        let connect = VlessUdpWsTransport::connect_with_resume_and_affinity(
            &self.dns_cache,
            &self.url,
            self.mode,
            &self.uuid,
            target,
            self.network,
            self.source,
            self.keepalive_interval,
            resume_request,
            home_affinity,
        );
        // Apply the per-uplink padding override around the dial + transport
        // build (VLESS-UDP pads per-datagram, and `connect_with_resume` builds
        // the transport, which reads `effective_carrier_padding`). `None`
        // inherits the global default.
        let dial_result = match self.padding_override {
            Some(on) => crate::carrier_padding::with_uplink_padding_override(on, connect).await,
            None => connect.await,
        };
        let (raw_transport, issued, downgraded_from, loss_probe) =
            dial_result.with_context(|| TransportOperation::Connect {
                target: format!("vless udp session to {target}"),
            })?;
        if let Some(ref on_session) = self.on_session_id_fn {
            on_session(home_affinity, issued);
        }
        if let Some(key) = resume_key {
            self.resume_store.vless().store_if_issued(key, issued);
        }
        // Mirror a transport-level WS-mode downgrade (clamp or inline
        // H3→H2/H1 fallback) into the uplink-manager via the latched
        // hook. The compare_exchange ensures the notifier fires at
        // most once per mux instance even if multiple per-target
        // dials race during the same H3 outage window.
        //
        // Reset the latch on the first dial that succeeds at the
        // requested mode after a previous downgrade — this lets the
        // hook fire again if H3 recovers and then drops out a second
        // time during the lifetime of this mux instance.  Without
        // this the latch would be one-shot for the lifetime of the
        // process under long-lived muxes, hiding subsequent outages
        // from the per-uplink window.
        match downgraded_from {
            Some(requested) => {
                if let Some(hook) = self.on_downgrade.as_ref()
                    && self
                        .downgrade_reported
                        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                {
                    hook(requested);
                }
            },
            None => {
                // Cheap relaxed-style store; racing with a Some-branch
                // CAS just means the next downgraded dial flips it
                // back to true via the same CAS.
                self.downgrade_reported.store(false, Ordering::Release);
            },
        }
        // File this carrier's loss probe. Unconditional: a `None` probe is
        // passed through so the manager's own diagnostics can tell "no probe
        // was offered" apart from "no dial happened".
        if let Some(hook) = self.on_carrier.as_ref() {
            hook(loss_probe);
        }
        // Install the carrier control-signal handler before sharing the
        // transport (no-op unless padding is on and a handle was set).
        let raw_transport = match &self.throttle {
            Some(handle) => raw_transport.with_throttle_handle(handle.clone()),
            None => raw_transport,
        };
        Ok(Arc::new(raw_transport))
    }
}

impl VlessUdpSessionMux {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        dns_cache: Arc<DnsCache>,
        url: Url,
        mode: TransportMode,
        uuid: [u8; 16],
        network: DialNetworkOptions,
        source: &'static str,
        keepalive_interval: Option<Duration>,
    ) -> Self {
        Self::new_with_limits(
            dns_cache,
            url,
            mode,
            uuid,
            network,
            source,
            keepalive_interval,
            VlessUdpMuxLimits::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_limits(
        dns_cache: Arc<DnsCache>,
        url: Url,
        mode: TransportMode,
        uuid: [u8; 16],
        network: DialNetworkOptions,
        source: &'static str,
        keepalive_interval: Option<Duration>,
        limits: VlessUdpMuxLimits,
    ) -> Self {
        let dialer = WsVlessUdpDialer {
            dns_cache,
            url,
            mode,
            uuid,
            network,
            source,
            keepalive_interval,
            resume_scope: None,
            resume_store: UdpResumeStore::default(),
            on_downgrade: None,
            on_carrier: None,
            downgrade_reported: AtomicBool::new(false),
            padding_override: None,
            throttle: None,
            home_affinity_fn: None,
            on_session_id_fn: None,
        };
        Self {
            core: VlessUdpMuxCore::new(dialer, limits, "vless udp", source),
        }
    }

    /// Set the resume scope this mux keys its durable per-target Session IDs
    /// by: the group name under `shared_resume` (so a session migrates to the
    /// new edge and is relayed to its home shard), else the uplink name (durable
    /// per-uplink resume across mux re-creation). Unset (the default) disables
    /// VLESS-UDP resume — the manager always sets it on a real acquire.
    pub fn with_resume_scope(mut self, scope: impl Into<String>) -> Self {
        self.core.dial.resume_scope = Some(scope.into());
        self
    }

    pub fn with_home_affinity_fn(
        mut self,
        f: Arc<dyn Fn() -> Option<SessionId> + Send + Sync>,
    ) -> Self {
        self.core.dial.home_affinity_fn = Some(f);
        self
    }

    pub fn with_on_session_id_fn(
        mut self,
        f: Arc<dyn Fn(Option<SessionId>, Option<SessionId>) + Send + Sync>,
    ) -> Self {
        self.core.dial.on_session_id_fn = Some(f);
        self
    }

    /// Point this mux's per-target Session IDs at `store` instead of the
    /// process-wide VLESS-UDP cache.
    ///
    /// Load-bearing wherever a mux is built **per flow** rather than per uplink:
    /// the process-wide cache is keyed `<scope>#<target>`, so two TUN flows to
    /// the same destination share one slot and the second would present the
    /// first's parked id. On a hit the server hands it that flow's `UdpSocket`
    /// — a different flow's session. A private store keys the same strings into
    /// a slot only this mux's owner can see.
    pub fn with_resume_store(mut self, store: UdpResumeStore) -> Self {
        self.core.dial.resume_store = store;
        self
    }

    /// Attach a downgrade-detection hook fired the first time a per-target
    /// dial returns a stream that was silently downgraded from H3 to H2/H1
    /// by the transport layer (host-level `ws_mode_cache` clamp or inline
    /// fallback inside `connect_transport`). Latched: fires at
    /// most once per mux instance regardless of how many subsequent dials
    /// also see the downgrade. Without this, `effective_udp_mode` keeps
    /// reporting H3 in the uplink-manager while every actual session dial
    /// is silently clamped to H2 — the "vless/ws/h3 stays put" symptom.
    /// Set the per-dial carrier hook. The uplink manager uses it to register
    /// each per-target carrier's loss probe, which is the only opportunity to
    /// measure this transport at all — see [`VlessUdpCarrierNotifier`].
    pub fn with_on_carrier(mut self, hook: Option<VlessUdpCarrierNotifier>) -> Self {
        self.core.dial.on_carrier = hook;
        self
    }

    pub fn with_on_downgrade(mut self, hook: Option<VlessUdpDowngradeNotifier>) -> Self {
        self.core.dial.on_downgrade = hook;
        self
    }

    /// Set the per-uplink carrier-padding override applied around every
    /// per-target dial. `None` (default) inherits the global `[padding]`
    /// default; `Some(true)`/`Some(false)` force padding on/off for this
    /// uplink's VLESS-UDP sessions. The uplink manager sets this from the
    /// uplink's `padding` config so a lazy per-target dial — which runs
    /// outside the dial-scoped override — still pads correctly.
    pub fn with_padding_override(mut self, padding: Option<bool>) -> Self {
        self.core.dial.padding_override = padding;
        self
    }

    /// Install a carrier control-signal handler on every per-target VLESS-UDP
    /// transport this mux dials, so a server downstream-throttle notice nudges
    /// the uplink switch. No-op at runtime unless padding is on.
    pub fn with_throttle_handle(mut self, handle: Option<crate::ThrottleSignalHandle>) -> Self {
        self.core.dial.throttle = handle;
        self
    }

    /// Attribute the mux's lifetime guard to a concrete uplink so it
    /// participates in `outline_ws_uplink_open_connections` and the
    /// matching close-classification counter alongside per-session lifetimes.
    /// Same constraints as [`crate::UdpWsTransport::with_uplink_binding`].
    pub fn with_uplink_binding(mut self, binding: UplinkConnectionBinding) -> Self {
        self.core.attach_uplink_binding(binding);
        self
    }

    /// Send a SOCKS5-framed UDP payload (`atyp || addr || port || data`).
    /// The target is parsed out to select an existing VLESS session or open
    /// a new one; only the `data` portion crosses the VLESS wire, since the
    /// target is already bound into the session's request header.
    pub async fn send_packet(&self, socks5_payload: &[u8]) -> Result<()> {
        self.core.send_packet(socks5_payload).await
    }

    /// Read the next downlink datagram as a SOCKS5-framed payload, with the
    /// originating session's `TargetAddr` prepended so the caller can parse
    /// it exactly like the SS UDP path.
    pub async fn read_packet(&self) -> Result<Bytes> {
        self.core.read_packet().await
    }

    /// Non-blocking dequeue of an already-queued downlink datagram, if any.
    pub fn try_read_packet(&self) -> Result<Option<Bytes>> {
        self.core.try_read_packet()
    }

    pub async fn close(&self) -> Result<()> {
        self.core.close().await
    }

    #[cfg(all(test, feature = "metrics"))]
    pub(crate) fn downgrade_latch_for_test(&self) -> bool {
        self.core.dial.downgrade_reported.load(Ordering::Acquire)
    }

    /// Test-only entry point that simulates the latch-reset path the mux
    /// runs whenever a per-target dial succeeds at the requested mode after
    /// a previous downgrade. Used by `vless_udp_mux_resets_downgrade_latch_*`
    /// to drive the recovery branch without standing up a server that can
    /// alternate between H3-up and H3-down on demand.
    #[cfg(all(test, feature = "metrics"))]
    pub(crate) fn force_reset_downgrade_latch_for_test(&self) {
        self.core.dial.downgrade_reported.store(false, Ordering::Release);
    }

    /// Test-only delegate: the downgrade-latch tests drive per-target
    /// dials directly, without the SOCKS5 framing `send_packet` needs.
    /// Gated like its only callers (`vless_udp_mux_*` in the crate test
    /// module are `feature = "metrics"`), so a default-feature clippy
    /// pass does not see it as dead code.
    #[cfg(all(test, feature = "metrics"))]
    pub(crate) async fn session_for(
        &self,
        target: &TargetAddr,
    ) -> Result<Arc<VlessUdpMuxSessionEntry<VlessUdpWsTransport>>> {
        self.core.session_for(target).await
    }
}
