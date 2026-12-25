//! Single source of truth for the per-uplink mode-downgrade window.
//!
//! The window is family-aware: it covers the WS chain (`H3` → `H2`,
//! raw `QUIC` → `H2`) and the XHTTP chain (`XhttpH3` → `XhttpH2`,
//! `XhttpH2` → `XhttpH1`). Four independent events can (re)set the
//! slot's downgrade window: runtime traffic failure, probe transport
//! failure, probe connect failure, and a recovery re-probe that failed
//! to confirm recovery. All of them go through
//! [`UplinkManager::extend_mode_downgrade`] so the guard conditions
//! (Ws/Vless transport, downgrade-eligible mode), the "set or extend —
//! never shorten" rule, and the "log once per window start" rule live
//! in exactly one place.
//!
//! Multi-step downgrades (`XhttpH3` → `XhttpH2` → `XhttpH1`) converge
//! over consecutive dials: each fallback observed by the dispatcher
//! lowers the slot's cap by one family rank, never raising it inside an
//! active window. After two dials the cap reaches the deepest fallback
//! the chain can produce, so probe / refill / fresh-dial paths stop
//! paying the doomed handshake cost for the broken upper carriers.
//!
//! This module is the *driver*: it owns the config-derived guards
//! (transport family, `carrier_downgrade` opt-out, ladder lookups), the
//! warm-probe invalidation and the logging. The slot bookkeeping itself
//! (window, cap, cooldown, grace budget, recovery streak) lives in
//! [`super::carrier_descent_state::CarrierDescentState`], one instance
//! per `(uplink, transport)` on
//! [`PerTransportStatus::descent`](super::status::PerTransportStatus::descent).
//!
//! That slot belongs to the **primary wire**. An uplink declared with
//! `[[outline.uplinks.fallbacks]]` gives every other wire its own,
//! thinner slot in
//! [`PerTransportStatus::fallback_mode_downgrades`](super::status::PerTransportStatus::fallback_mode_downgrades)
//! — cap plus TTL, no grace budget and no recovery streak. A failure the
//! caller can pin to a wire must therefore enter through
//! [`UplinkManager::extend_mode_downgrade_for_wire`], which picks the slot
//! by wire index; entering through [`UplinkManager::extend_mode_downgrade`]
//! directly would charge the primary for a fallback's broken carrier and
//! leave the fallback's own slot empty (which strands the shuffle_wires
//! rotation gate below its floor). Each wire's slot is fed by its own probe
//! streaks — sharing primary's would reintroduce the same cross-wire
//! contamination through the descent gate.
//!
//! One asymmetry remains: primary has a configured-carrier recovery probe,
//! a fallback wire does not. A fallback's cap is therefore walked back up a
//! rank at a time by [`UplinkManager::walk_up_mode_downgrade_for_wire`],
//! and the final hop onto the configured rank is left to the window's TTL.

use std::time::Duration;

use tokio::time::Instant;
use tracing::{debug, warn};

use crate::config::{TransportMode, UplinkTransport};

use super::super::types::{TransportKind, UplinkManager};
use super::carrier_descent::{
    family, is_carrier_floor_mode_for_transport, one_step_down_for_transport, rank,
};
use super::carrier_descent_state::{DescentDecision, DescentTrigger, WalkUpOutcome};

/// Transports whose outer carrier participates in the per-wire downgrade
/// ladder on a given plane.
fn supports_carrier_downgrade(transport: UplinkTransport, _kind: TransportKind) -> bool {
    match transport {
        UplinkTransport::Ss | UplinkTransport::Vless | UplinkTransport::Owf => true,
    }
}

/// Why a downgrade window is being set or extended.  Controls the log
/// message and level emitted when the call starts a *new* window (silent
/// when it extends one that is already active).
pub(crate) enum ModeDowngradeTrigger<'a> {
    /// Real traffic observed a transport-level failure on an H3 session.
    RuntimeFailure(&'a anyhow::Error),
    /// Probe task completed but the per-transport check failed
    /// (e.g. `tcp_ok=false` in `ProbeOutcome`). Carries the **effective**
    /// mode the probe actually attempted — when a downgrade window is
    /// active the probe runs against the capped carrier (e.g. `xhttp_h2`
    /// after a previous `xhttp_h3 → xhttp_h2` cap), not the configured
    /// one. Threading the actually-failed carrier through here lets the
    /// monotonic downward cap continue (`xhttp_h2 → xhttp_h1`) instead
    /// of stalling at the first downgrade step forever.
    ProbeTransportFailure(TransportMode),
    /// Probe task itself errored out (ws connect failure, timeout).
    /// Carries the effective mode that was attempted — same reasoning as
    /// [`Self::ProbeTransportFailure`].
    ProbeConnectFailure(&'a anyhow::Error, TransportMode),
    /// Explicit H3 recovery re-probe failed to confirm H3 liveness.
    RecoveryReprobeFail,
    /// A dial succeeded but at a lower mode than requested — the host-level
    /// `ws_mode_cache` clamp or inline H3→H2/H1 fallback inside
    /// `connect_transport` silently produced a downgraded
    /// stream. Carries the originally-requested mode for the log message.
    /// Fired from probe / refill / fresh-dial / mux paths so the per-uplink
    /// `mode_downgrade_until` window stays in sync with the actually-dialable
    /// transport even when the operation itself reports success.
    SilentTransportFallback(TransportMode),
}

impl UplinkManager {
    /// Set or extend the H3→H2 downgrade window for `(index, transport)`.
    ///
    /// No-op when the uplink is not a WS transport or its WS mode for this
    /// transport is not H3.  The deadline is only advanced (never shortened),
    /// so a fresh trigger with a shorter configured duration cannot cut an
    /// already-longer window short.
    ///
    /// A log line is emitted only when this call *starts* a new window
    /// (previous deadline absent or expired).  Extensions inside an active
    /// window are silent, except [`ModeDowngradeTrigger::RecoveryReprobeFail`]
    /// which still emits a debug breadcrumb when it actually advances the
    /// deadline (preserves the pre-refactor recovery log).
    pub(crate) fn extend_mode_downgrade(
        &self,
        index: usize,
        transport: TransportKind,
        trigger: ModeDowngradeTrigger<'_>,
    ) {
        let uplink = &self.inner.uplinks[index];
        if !supports_carrier_downgrade(uplink.transport, transport) {
            return;
        }
        // Operator-opt-out of the per-wire `h3 → h2 → h1` carrier
        // cascade. When this uplink has `carrier_downgrade = false`,
        // no descent window is installed: failures keep firing
        // `extend_mode_downgrade` from upstream callers (dial /
        // runtime / probe paths), but the cap state never changes and
        // `wire_is_at_carrier_floor` reports the wire as "at floor"
        // for the wire-rotation gate, so the next wire (or the next
        // uplink) is tried immediately. Useful when intermediate
        // ranks are known-useless on this uplink (DPI drops the
        // whole upstream regardless of HTTP version, for example).
        if !uplink.carrier_downgrade {
            return;
        }
        let configured_mode = match transport {
            TransportKind::Tcp => uplink.tcp_dial_mode(),
            TransportKind::Udp => uplink.udp_dial_mode(),
        };
        // The "what just failed" mode: explicit for `SilentTransportFallback`
        // (which carries the originally-requested carrier from the dial
        // result), otherwise the configured dial mode — probe and runtime
        // triggers don't carry their own mode field, but for those triggers
        // the failure is by definition on the configured carrier.
        let failed_mode = match &trigger {
            ModeDowngradeTrigger::SilentTransportFallback(requested) => *requested,
            ModeDowngradeTrigger::ProbeTransportFailure(attempted)
            | ModeDowngradeTrigger::ProbeConnectFailure(_, attempted) => *attempted,
            ModeDowngradeTrigger::RuntimeFailure(error) => {
                outline_transport::find_typed::<outline_transport::OwfCarrierFailure>(error)
                    .map_or(configured_mode, |failure| failure.mode)
            },
            _ => configured_mode,
        };
        if family(failed_mode) != family(configured_mode)
            || rank(failed_mode) > rank(configured_mode)
        {
            return;
        }
        // Map the failed carrier to the carrier the next dial should
        // try. Returning `None` here means the failed carrier is already
        // the deepest fallback in its family — there is nothing left to
        // cap to, so skip the window update entirely.
        let new_cap = match one_step_down_for_transport(uplink.transport, failed_mode) {
            Some(cap) => cap,
            None => return,
        };
        // Sanity gate: cap must be a real downgrade relative to the
        // configured mode and live in the same family. This catches
        // two bogus shapes:
        //
        // * A `SilentTransportFallback(WsH3)` trigger fired against an
        //   uplink configured at `WsH2` (or below) would otherwise
        //   *raise* the effective mode from `WsH1` to `WsH2`.
        // * A cross-family trigger (an `XhttpH3` failure note arriving
        //   on a `WsH3`-configured uplink) would clamp the WS uplink
        //   to an XHTTP carrier the dispatcher cannot dial.
        //
        // Both indicate a wiring bug somewhere upstream; the right
        // response is to ignore the trigger rather than mis-park the
        // uplink.
        //
        // Comparing against `configured_mode` (rather than `failed_mode`)
        // here is important: under multi-step downgrades the failed mode
        // may already be a previous cap (`xhttp_h2`), and the new cap
        // (`xhttp_h1`) ranks below configured (`xhttp_h3`) — so the
        // multi-step `xhttp_h3 → h2 → h1` walk is admitted, while a
        // mis-wired cross-family or above-configured trigger is still
        // rejected.
        if family(new_cap) != family(configured_mode) || rank(new_cap) >= rank(configured_mode) {
            return;
        }

        let now = Instant::now();
        let duration = self.inner.load_balancing.mode_downgrade_duration;
        let probe_trigger = matches!(
            trigger,
            ModeDowngradeTrigger::ProbeTransportFailure(_)
                | ModeDowngradeTrigger::ProbeConnectFailure(_, _)
        );
        let probe_min_failures = self.inner.probe.min_failures.max(1) as u32;
        let is_recovery_fail = matches!(trigger, ModeDowngradeTrigger::RecoveryReprobeFail);

        // The slot owns the window/cap/grace bookkeeping (see
        // `CarrierDescentState::apply_descent_trigger` for the gating
        // rules); this driver feeds it the trigger shape plus the
        // probe-owned failure streak, and resets the probe-owned
        // success streak when the cap moves — `walk_up_mode_downgrade`
        // must observe a fresh `min_failures`-long streak of successes
        // against the **new** rank before lifting it again.
        let decision = self.inner.with_status_mut(index, |status| {
            let per = match transport {
                TransportKind::Tcp => &mut status.tcp,
                TransportKind::Udp => &mut status.udp,
            };
            let decision = per.descent.apply_descent_trigger(DescentTrigger {
                now,
                duration,
                new_cap,
                failed_mode,
                probe_trigger,
                is_recovery_fail,
                probe_min_failures,
                probe_consecutive_failures: per.consecutive_failures,
            });
            if let DescentDecision::Applied(applied) = &decision
                && applied.cap_changed
            {
                per.consecutive_successes = 0;
            }
            decision
        });
        let applied = match decision {
            // Absorbed by the post-recovery grace window: the cap was
            // not re-installed, nothing to log or invalidate.
            DescentDecision::AbsorbedByGrace => return,
            DescentDecision::Applied(applied) => applied,
        };
        let newly_started = applied.newly_started;
        let advances_deadline = applied.advances_deadline;
        let updated_cap = applied.updated_cap;

        if advances_deadline || applied.cap_changed || is_recovery_fail {
            // The cached probe transport (if any) was dialled with the
            // old effective mode; the next probe will request the new
            // capped carrier, so a stale cached transport would either
            // mismatch and be discarded anyway or — worse — keep the
            // probe pinned to the failing carrier. Clear it now so the
            // refresh is unambiguous.
            match transport {
                TransportKind::Udp => {
                    super::probe::warm_udp::clear(self.inner.warm_udp_probe_slot(index));
                },
                TransportKind::Tcp => {
                    super::probe::warm_tcp::clear(self.inner.warm_tcp_probe_slot(index));
                },
            }
        }

        let downgrade_secs = duration.as_secs();
        let kind_label = match transport {
            TransportKind::Tcp => "TCP",
            TransportKind::Udp => "UDP",
        };
        if newly_started {
            match &trigger {
                ModeDowngradeTrigger::RuntimeFailure(err) => warn!(
                    uplink = %uplink.name,
                    error = %format!("{err:#}"),
                    failed_mode = %failed_mode,
                    capped_to = %updated_cap,
                    downgrade_secs,
                    "{kind_label} runtime error on {failed_mode}, capping carrier to {updated_cap}"
                ),
                ModeDowngradeTrigger::ProbeTransportFailure(_) => warn!(
                    uplink = %uplink.name,
                    failed_mode = %failed_mode,
                    capped_to = %updated_cap,
                    downgrade_secs,
                    "{kind_label} probe failed on {failed_mode}, capping carrier to {updated_cap} for next probe cycle"
                ),
                ModeDowngradeTrigger::ProbeConnectFailure(err, _) => warn!(
                    uplink = %uplink.name,
                    error = %format!("{err:#}"),
                    failed_mode = %failed_mode,
                    capped_to = %updated_cap,
                    downgrade_secs,
                    "{kind_label} probe connection failed on {failed_mode}, capping carrier to {updated_cap}"
                ),
                ModeDowngradeTrigger::RecoveryReprobeFail => debug!(
                    uplink = %uplink.name,
                    kind = ?transport,
                    failed_mode = %failed_mode,
                    capped_to = %updated_cap,
                    downgrade_secs,
                    "advanced carrier still unreachable, starting downgrade window after recovery probe"
                ),
                ModeDowngradeTrigger::SilentTransportFallback(requested) => warn!(
                    uplink = %uplink.name,
                    requested_mode = %requested,
                    capped_to = %updated_cap,
                    downgrade_secs,
                    "{kind_label} dial silently fell back from {requested}, syncing per-uplink downgrade window to {updated_cap}"
                ),
            }
        } else if matches!(trigger, ModeDowngradeTrigger::RecoveryReprobeFail) && advances_deadline
        {
            debug!(
                uplink = %uplink.name,
                kind = ?transport,
                failed_mode = %failed_mode,
                capped_to = %updated_cap,
                downgrade_secs,
                "advanced carrier still unreachable after recovery probe, extending downgrade window"
            );
        }
    }

    /// Test seam: drive a [`ModeDowngradeTrigger::RuntimeFailure`] into the
    /// primary slot, the way a synchronous advanced-carrier dial failure once
    /// did.
    ///
    /// **Not a production entry-point.** It was one — a QUIC/H3 dial that
    /// failed synchronously called it to open the window — but the dial paths
    /// now report through `report_runtime_failure_for_wire`, which attributes
    /// the failure to the wire it happened on rather than unconditionally to
    /// primary. Nothing in the data plane has called this since; it survives
    /// only because it is the one entry point that hands the descent machinery
    /// a *runtime* trigger, which is what several tests need to exercise
    /// (post-recovery grace absorbs runtime failures, and a mid-session retry
    /// must ignore the cap a carrier death installed). Reaching for it from
    /// production code would reintroduce the mis-parking bug: use
    /// [`Self::report_runtime_failure_for_wire`] instead.
    #[cfg(any(test, feature = "test-helpers"))]
    #[doc(hidden)]
    pub fn note_advanced_mode_dial_failure(
        &self,
        index: usize,
        transport: TransportKind,
        error: &anyhow::Error,
    ) {
        self.extend_mode_downgrade(index, transport, ModeDowngradeTrigger::RuntimeFailure(error));
    }

    /// Public entry-point for callers that observe a transport-level WS-mode
    /// downgrade after a *successful* dial — the `ws_mode_cache` clamped the
    /// requested mode or `connect_transport` ran an inline
    /// fallback. Distinct from `note_advanced_mode_dial_failure` so the log
    /// reflects "silent fallback" rather than "runtime error", which makes
    /// the operational signal accurate when this fires from the probe loop,
    /// the standby-refill loop, or fresh-dial paths.
    pub fn note_silent_transport_fallback(
        &self,
        index: usize,
        transport: TransportKind,
        requested: TransportMode,
    ) {
        self.extend_mode_downgrade(
            index,
            transport,
            ModeDowngradeTrigger::SilentTransportFallback(requested),
        );
    }

    /// Wire-aware variant of [`Self::note_silent_transport_fallback`]: when
    /// `wire_index == 0`, identical to the primary entry-point; when
    /// `wire_index >= 1`, the downgrade observation is stored against
    /// `fallback_mode_downgrades[wire_index - 1]` instead of primary's
    /// slot. Used by fallback-wire dial paths so a fallback that observes
    /// (e.g.) `XhttpH3 → XhttpH2` doesn't mis-park the primary's mode
    /// while still letting subsequent dials of the same fallback wire
    /// honour the cap.
    pub fn note_silent_transport_fallback_for_wire(
        &self,
        index: usize,
        transport: TransportKind,
        wire_index: u8,
        requested: TransportMode,
    ) {
        self.extend_mode_downgrade_for_wire(
            index,
            transport,
            wire_index,
            ModeDowngradeTrigger::SilentTransportFallback(requested),
        );
    }

    /// Record a confirmed L4 UDP blackhole on H3 (0 UDP datagrams received while
    /// TCP fallback succeeded) for uplink `index`.
    ///
    /// Caps all H3 wires across both TCP and UDP planes for every uplink in this
    /// group sharing the same `fwmark` (so a UDP-blocking Wi-Fi immediately moves
    /// DNS and sibling uplinks/wires to TCP, while dual-ISP uplinks with distinct
    /// `fwmark` remain isolated), with exponential backoff up to
    /// `mode_downgrade_max_duration`.
    pub fn note_udp_blocked_h3_fallback(&self, index: usize) {
        let Some(source_uplink) = self.inner.uplinks.get(index) else {
            return;
        };
        let target_fwmark = source_uplink.fwmark;
        let now = Instant::now();
        let base_duration = self.inner.load_balancing.mode_downgrade_duration;
        let max_duration = self.inner.load_balancing.mode_downgrade_max_duration;

        for (u_idx, uplink) in self.inner.uplinks.iter().enumerate() {
            if !uplink.carrier_downgrade || uplink.fwmark != target_fwmark {
                continue;
            }
            for transport in [TransportKind::Tcp, TransportKind::Udp] {
                if !supports_carrier_downgrade(uplink.transport, transport) {
                    continue;
                }
                let primary_configured = match transport {
                    TransportKind::Tcp => uplink.tcp_dial_mode(),
                    TransportKind::Udp => uplink.udp_dial_mode(),
                };
                let mut invalidate_warm = false;
                let mut capped_any = false;
                let mut applied_duration = Duration::ZERO;
                let mut applied_escalation = 0u32;

                self.inner.with_status_mut(u_idx, |status| {
                    let per = status.of_mut(transport);
                    let target_until = if is_h3_mode(primary_configured) {
                        if let Some(new_cap) =
                            one_step_down_for_transport(uplink.transport, primary_configured)
                        {
                            let applied = per.descent.apply_loss_downgrade(
                                now,
                                base_duration,
                                max_duration,
                                new_cap,
                            );
                            applied_duration = applied.duration;
                            applied_escalation = applied.escalation;
                            capped_any = true;
                            if applied.cap_changed {
                                per.consecutive_successes = 0;
                            }
                            if applied.advances_deadline || applied.cap_changed {
                                invalidate_warm = true;
                            }
                            applied.until
                        } else {
                            return;
                        }
                    } else {
                        let (dur, esc) =
                            per.descent.compute_loss_window(now, base_duration, max_duration);
                        applied_duration = dur;
                        applied_escalation = esc;
                        now + dur
                    };

                    for (slot_idx, fb) in uplink.fallbacks.iter().enumerate() {
                        if fb.fwmark != target_fwmark
                            || !supports_carrier_downgrade(fb.transport, transport)
                        {
                            continue;
                        }
                        let fb_cfg = match transport {
                            TransportKind::Tcp => fb.tcp_dial_mode(),
                            TransportKind::Udp => fb.udp_dial_mode(),
                        };
                        if !is_h3_mode(fb_cfg) {
                            continue;
                        }
                        let Some(fb_cap) = one_step_down_for_transport(fb.transport, fb_cfg) else {
                            continue;
                        };
                        if per.fallback_mode_downgrades.len() <= slot_idx {
                            per.fallback_mode_downgrades
                                .resize_with(slot_idx + 1, Default::default);
                        }
                        let (cap_changed, advances, _) = per.fallback_mode_downgrades[slot_idx]
                            .descent
                            .apply_loss_cap_until(now, target_until, fb_cap);
                        capped_any = true;
                        if cap_changed || advances {
                            invalidate_warm = true;
                        }
                    }
                });

                if invalidate_warm {
                    match transport {
                        TransportKind::Udp => {
                            super::probe::warm_udp::clear(self.inner.warm_udp_probe_slot(u_idx));
                        },
                        TransportKind::Tcp => {
                            super::probe::warm_tcp::clear(self.inner.warm_tcp_probe_slot(u_idx));
                        },
                    }
                }
                if capped_any && u_idx == index && transport == TransportKind::Tcp {
                    warn!(
                        group = %self.inner.group_name,
                        uplink = %uplink.name,
                        downgrade_secs = applied_duration.as_secs(),
                        escalation = applied_escalation,
                        "UDP L4 block detected on H3; capping H3 wires across TCP/UDP to TCP carriers"
                    );
                }
            }
        }
    }

    /// Reset network-scoped state (DNS cache, active carrier-downgrade windows,
    /// warm-standby pools and warm probe slots) after the OS switches underlying
    /// networks (e.g. public Wi-Fi ⇄ cellular on Android).
    pub async fn reset_for_network_change(&self) {
        self.inner.dns_cache.clear();
        for u_idx in 0..self.inner.uplinks.len() {
            self.inner.with_status_mut(u_idx, |status| {
                status.tcp.descent.reset();
                status.udp.descent.reset();
                for slot in &mut status.tcp.fallback_mode_downgrades {
                    slot.descent.reset();
                }
                for slot in &mut status.udp.fallback_mode_downgrades {
                    slot.descent.reset();
                }
            });
            super::probe::warm_tcp::clear(self.inner.warm_tcp_probe_slot(u_idx));
            super::probe::warm_udp::clear(self.inner.warm_udp_probe_slot(u_idx));
        }
        self.clear_all_standby_pools().await;
    }

    /// Wire-aware variant of [`Self::extend_mode_downgrade`]: routes the
    /// descent into the slot owned by `wire_index` instead of
    /// unconditionally into the primary's.
    ///
    /// `wire_index == 0` delegates to [`Self::extend_mode_downgrade`]
    /// verbatim; `wire_index >= 1` drives the same
    /// [`CarrierDescentState`](super::carrier_descent_state::CarrierDescentState)
    /// bookkeeping against `fallback_mode_downgrades[wire_index - 1]`,
    /// fed by that wire's own probe streak rather than primary's.
    ///
    /// Reuses the same family/rank sanity checks as the primary path: the
    /// cap must live in the same family as *this wire's* configured mode
    /// and rank strictly below it, so a cross-family or above-configured
    /// trigger is dropped rather than mis-parking the wire.
    ///
    /// Unlike primary, there is no configured-carrier recovery probe for a
    /// fallback wire; the cap is lifted by
    /// [`Self::walk_up_mode_downgrade_for_wire`] one rank at a time, and the
    /// final hop onto the configured rank is left to the window's TTL.
    pub(crate) fn extend_mode_downgrade_for_wire(
        &self,
        index: usize,
        transport: TransportKind,
        wire_index: u8,
        trigger: ModeDowngradeTrigger<'_>,
    ) {
        if wire_index == 0 {
            self.extend_mode_downgrade(index, transport, trigger);
            return;
        }
        let slot_idx = (wire_index - 1) as usize;
        let uplink = &self.inner.uplinks[index];
        // Same operator opt-out as the primary path: with
        // `carrier_downgrade = false` no descent window is installed on any
        // wire, and `wire_is_at_carrier_floor` reports every wire as "at
        // floor" so rotation goes straight wire → wire.
        if !uplink.carrier_downgrade {
            return;
        }
        let Some(fallback) = uplink.fallbacks.get(slot_idx) else {
            return;
        };
        if !supports_carrier_downgrade(fallback.transport, transport) {
            return;
        }
        let configured_mode = match transport {
            TransportKind::Tcp => fallback.tcp_dial_mode(),
            TransportKind::Udp => fallback.udp_dial_mode(),
        };
        // The "what just failed" carrier, where the trigger carries it: a
        // silent fallback names the mode the dial requested, a probe trigger
        // the mode it attempted. Runtime failures carry no mode, so the
        // wire's *effective* carrier is resolved from the slot below.
        let carried_mode = match &trigger {
            ModeDowngradeTrigger::SilentTransportFallback(requested) => Some(*requested),
            ModeDowngradeTrigger::ProbeTransportFailure(attempted)
            | ModeDowngradeTrigger::ProbeConnectFailure(_, attempted) => Some(*attempted),
            ModeDowngradeTrigger::RuntimeFailure(error) => {
                outline_transport::find_typed::<outline_transport::OwfCarrierFailure>(error)
                    .map(|failure| failure.mode)
            },
            _ => None,
        };
        let now = Instant::now();
        let duration = self.inner.load_balancing.mode_downgrade_duration;
        let probe_trigger = matches!(
            trigger,
            ModeDowngradeTrigger::ProbeTransportFailure(_)
                | ModeDowngradeTrigger::ProbeConnectFailure(_, _)
        );
        let is_recovery_fail = matches!(trigger, ModeDowngradeTrigger::RecoveryReprobeFail);
        let probe_min_failures = self.inner.probe.min_failures.max(1) as u32;

        let applied = self.inner.with_status_mut(index, |status| {
            let per = match transport {
                TransportKind::Tcp => &mut status.tcp,
                TransportKind::Udp => &mut status.udp,
            };
            // Lazy-extend the per-wire vec; entries default to empty slots.
            while per.fallback_mode_downgrades.len() <= slot_idx {
                per.fallback_mode_downgrades
                    .push(super::status::ModeDowngradeSlot::default());
            }
            let slot = &mut per.fallback_mode_downgrades[slot_idx];
            // A trigger that names no carrier (runtime failure) failed on
            // whatever this wire currently dials: the cap while a window is
            // in force, else the configured mode. Resolving it here is what
            // lets consecutive runtime failures walk the wire down
            // `h3 → h2 → h1` instead of re-deriving `h2` from configured
            // forever and pinning `wire_is_at_carrier_floor` below the floor.
            let failed_mode =
                carried_mode.unwrap_or(slot.descent.active_cap(now).unwrap_or(configured_mode));
            if family(failed_mode) != family(configured_mode)
                || rank(failed_mode) > rank(configured_mode)
            {
                return None;
            }
            let new_cap = one_step_down_for_transport(fallback.transport, failed_mode)?;
            if family(new_cap) != family(configured_mode) || rank(new_cap) >= rank(configured_mode)
            {
                return None;
            }
            let decision = slot.descent.apply_descent_trigger(DescentTrigger {
                now,
                duration,
                new_cap,
                failed_mode,
                probe_trigger,
                is_recovery_fail,
                probe_min_failures,
                // This wire's own probe streak — never primary's.
                probe_consecutive_failures: slot.probe_failures,
            });
            match decision {
                DescentDecision::AbsorbedByGrace => None,
                DescentDecision::Applied(applied) => {
                    if applied.cap_changed {
                        // The cap moved: a walk-up must observe a fresh streak
                        // of successes against the *new* rank before lifting it.
                        slot.probe_successes = 0;
                    }
                    Some((applied, failed_mode))
                },
            }
        });
        let Some((applied, failed_mode)) = applied else { return };
        let updated_cap = applied.updated_cap;
        if !applied.newly_started && !applied.cap_changed {
            // Pure deadline extension inside an active window at the same
            // rank — nothing new to tell the operator.
            return;
        }
        let kind_label = match transport {
            TransportKind::Tcp => "TCP",
            TransportKind::Udp => "UDP",
        };
        match &trigger {
            ModeDowngradeTrigger::RuntimeFailure(err) => warn!(
                uplink = %uplink.name,
                wire_index,
                error = %format!("{err:#}"),
                failed_mode = %failed_mode,
                capped_to = %updated_cap,
                downgrade_secs = duration.as_secs(),
                "{kind_label} runtime error on {failed_mode} (fallback wire {wire_index}), capping that wire's carrier to {updated_cap}"
            ),
            ModeDowngradeTrigger::SilentTransportFallback(requested) => debug!(
                uplink = %uplink.name,
                wire_index,
                requested = %requested,
                capped_to = %updated_cap,
                duration_secs = duration.as_secs(),
                "fallback wire mode-downgrade window opened"
            ),
            _ => debug!(
                uplink = %uplink.name,
                wire_index,
                transport = ?transport,
                failed_mode = %failed_mode,
                capped_to = %updated_cap,
                duration_secs = duration.as_secs(),
                "fallback wire carrier capped"
            ),
        }
    }

    /// Per-wire counterpart of [`Self::walk_up_mode_downgrade`]: lift this
    /// fallback wire's cap one rank after its own probe has confirmed the
    /// capped carrier healthy `min_failures` times in a row.
    ///
    /// This is the only path that lifts a fallback wire's cap early. Primary
    /// has two (this walk-up plus a configured-carrier recovery probe); a
    /// fallback wire has no recovery probe, so the last hop — from
    /// one-rank-below-configured back onto configured — is left to the
    /// window's TTL, exactly as [`CarrierDescentState::walk_up`] leaves it
    /// for primary. Without this, a wire whose cap keeps getting extended by
    /// intermittent failures at the *upper* rank would ride its deepest
    /// fallback for the full window even while the capped carrier is fine.
    ///
    /// [`CarrierDescentState::walk_up`]: super::carrier_descent_state::CarrierDescentState::walk_up
    pub(crate) fn walk_up_mode_downgrade_for_wire(
        &self,
        index: usize,
        transport: TransportKind,
        wire_index: u8,
    ) {
        if wire_index == 0 {
            self.walk_up_mode_downgrade(index, transport);
            return;
        }
        let slot_idx = (wire_index - 1) as usize;
        let uplink = &self.inner.uplinks[index];
        let Some(fallback) = uplink.fallbacks.get(slot_idx) else {
            return;
        };
        let configured_mode = match transport {
            TransportKind::Tcp => fallback.tcp_dial_mode(),
            TransportKind::Udp => fallback.udp_dial_mode(),
        };
        let min_successes = self.inner.probe.min_failures.max(1) as u32;
        let now = Instant::now();
        let duration = self.inner.load_balancing.mode_downgrade_duration;
        let outcome = self.inner.with_status_mut(index, |status| {
            let per = match transport {
                TransportKind::Tcp => &mut status.tcp,
                TransportKind::Udp => &mut status.udp,
            };
            let slot = per.fallback_mode_downgrades.get_mut(slot_idx)?;
            let outcome = slot.descent.walk_up(
                now,
                duration,
                configured_mode,
                min_successes,
                slot.probe_successes,
            );
            if !matches!(outcome, WalkUpOutcome::NoOp) {
                slot.probe_successes = 0;
            }
            Some(outcome)
        });
        let kind_label = match transport {
            TransportKind::Tcp => "TCP",
            TransportKind::Udp => "UDP",
        };
        match outcome {
            None | Some(WalkUpOutcome::NoOp) => {},
            Some(WalkUpOutcome::Cleared { from }) => debug!(
                uplink = %uplink.name,
                wire_index,
                kind = ?transport,
                from = %from,
                configured = %configured_mode,
                "{kind_label} fallback wire mode-downgrade cap cleared by walk-up — capped carrier confirmed healthy"
            ),
            Some(WalkUpOutcome::SteppedUp { from, to }) => debug!(
                uplink = %uplink.name,
                wire_index,
                kind = ?transport,
                from = %from,
                to = %to,
                "{kind_label} fallback wire mode-downgrade cap walked up after consecutive successes on capped carrier"
            ),
        }
    }

    /// Read the effective TCP / UDP mode for a specific wire on this uplink:
    /// configured mode for that wire, capped by any active downgrade window
    /// in the wire's slot. Wire 0 reuses the existing primary path; wire >= 1
    /// reads `fallback_mode_downgrades[wire_index - 1]`. Out-of-range wires
    /// return their configured mode unchanged (no slot, no downgrade).
    pub async fn effective_tcp_mode_for_wire(
        &self,
        index: usize,
        wire_index: u8,
    ) -> crate::config::TransportMode {
        self.effective_tcp_mode_for_wire_now(index, wire_index)
    }

    /// Synchronous counterpart of [`Self::effective_tcp_mode_for_wire`].
    pub(crate) fn effective_tcp_mode_for_wire_now(
        &self,
        index: usize,
        wire_index: u8,
    ) -> crate::config::TransportMode {
        if wire_index == 0 {
            return self.effective_tcp_mode_now(index);
        }
        let uplink = &self.inner.uplinks[index];
        let slot_idx = (wire_index - 1) as usize;
        let Some(fallback) = uplink.fallbacks.get(slot_idx) else {
            return uplink.tcp_dial_mode();
        };
        let configured = fallback.tcp_dial_mode();
        if !supports_carrier_downgrade(fallback.transport, TransportKind::Tcp) {
            return configured;
        }
        let status = self.inner.read_status(index);
        wire_capped_or_configured(&status.tcp, slot_idx, configured)
    }

    /// UDP counterpart to [`Self::effective_tcp_mode_for_wire`].
    pub async fn effective_udp_mode_for_wire(
        &self,
        index: usize,
        wire_index: u8,
    ) -> crate::config::TransportMode {
        self.effective_udp_mode_for_wire_now(index, wire_index)
    }

    /// Synchronous counterpart of [`Self::effective_udp_mode_for_wire`].
    pub(crate) fn effective_udp_mode_for_wire_now(
        &self,
        index: usize,
        wire_index: u8,
    ) -> crate::config::TransportMode {
        if wire_index == 0 {
            return self.effective_udp_mode_now(index);
        }
        let uplink = &self.inner.uplinks[index];
        let slot_idx = (wire_index - 1) as usize;
        let Some(fallback) = uplink.fallbacks.get(slot_idx) else {
            return uplink.udp_dial_mode();
        };
        let configured = fallback.udp_dial_mode();
        if !supports_carrier_downgrade(fallback.transport, TransportKind::Udp) {
            return configured;
        }
        let status = self.inner.read_status(index);
        wire_capped_or_configured(&status.udp, slot_idx, configured)
    }

    /// Walk the active mode-downgrade cap up by one carrier rank when
    /// the regular probe has succeeded against the capped (effective)
    /// carrier `min_failures` times in a row. Used as the
    /// reactive-recovery counterpart to the configured-carrier
    /// recovery probe: while `run_h3_recovery_probes` tests the
    /// configured carrier directly, this path lets the system claw
    /// back **intermediate** ranks when only the capped carrier has
    /// been confirmed healthy by the ordinary probe loop.
    ///
    /// Behaviour:
    /// * No active window or no cap set → no-op.
    /// * Counter `consecutive_successes < min_failures` → no-op (the
    ///   regular probe success increments the counter, so this builds
    ///   up over `min_failures` cycles before each step).
    /// * Otherwise the cap moves one rank up via [`one_step_up`]
    ///   **only when the new rank is still strictly below configured**.
    ///   The final hop from `one-step-below-configured` to configured
    ///   is owned by the configured-carrier recovery probe alone
    ///   ([`Self::run_h3_recovery_probes`]) — promoting the cap there
    ///   from the regular probe loop would let an intermittent
    ///   configured carrier oscillate the cap every `interval +
    ///   min_failures*interval` cycles (a probe success at H2 walks
    ///   the cap up, the next probe targets H3 and fails, descent
    ///   sets cap=H2, walk-up succeeds again on the next H2 success
    ///   streak, …). Recovery probes specifically test the
    ///   configured rank, so leaving the top-step exclusively to them
    ///   keeps the cap pinned at the deepest stable rank when
    ///   configured is genuinely intermittent.
    /// * The success counter is reset on each step so the next step
    ///   requires a fresh `min_failures` streak.
    ///
    /// Without this path the cap could only fall through TTL expiry,
    /// which in combination with `extend_mode_downgrade` re-firing on
    /// every cycle's H2 probe failure traps real traffic on the
    /// deepest fallback for `mode_downgrade_duration` at a stretch
    /// even when the capped carrier itself is healthy.
    pub(crate) fn walk_up_mode_downgrade(&self, index: usize, transport: TransportKind) {
        let uplink = &self.inner.uplinks[index];
        if !supports_carrier_downgrade(uplink.transport, transport) {
            return;
        }
        let configured_mode = match transport {
            TransportKind::Tcp => uplink.tcp_dial_mode(),
            TransportKind::Udp => uplink.udp_dial_mode(),
        };
        let min_successes = self.inner.probe.min_failures.max(1) as u32;
        let now = Instant::now();
        let duration = self.inner.load_balancing.mode_downgrade_duration;

        // Outcome captured inside the critical section so the log can
        // run after the lock is released — `tracing` macros allocate
        // and we'd rather not hold the status lock across that. The
        // walk itself (streak gate, hold-below-configured arm, the
        // defensive cross-family clear) lives on the slot; this driver
        // resets the probe-owned success streak and invalidates the
        // warm probe transport whenever the cap actually moved.
        let outcome = self.inner.with_status_mut(index, |status| {
            let per = match transport {
                TransportKind::Tcp => &mut status.tcp,
                TransportKind::Udp => &mut status.udp,
            };
            let outcome = per.descent.walk_up(
                now,
                duration,
                configured_mode,
                min_successes,
                per.consecutive_successes,
            );
            if !matches!(outcome, WalkUpOutcome::NoOp) {
                per.consecutive_successes = 0;
                // The cached probe transport (if any) was dialled at the
                // old cap; clear it so the next probe refreshes against
                // the walked-up carrier. Skip in the hold-at-pre-configured
                // arm — cap didn't move there, the warm pipe is still valid.
                match transport {
                    TransportKind::Udp => {
                        super::probe::warm_udp::clear(self.inner.warm_udp_probe_slot(index));
                    },
                    TransportKind::Tcp => {
                        super::probe::warm_tcp::clear(self.inner.warm_tcp_probe_slot(index));
                    },
                }
            }
            outcome
        });

        let kind_label = match transport {
            TransportKind::Tcp => "TCP",
            TransportKind::Udp => "UDP",
        };
        match outcome {
            WalkUpOutcome::NoOp => {},
            WalkUpOutcome::Cleared { from } => debug!(
                uplink = %uplink.name,
                kind = ?transport,
                from = %from,
                configured = %configured_mode,
                "{kind_label} mode-downgrade cap cleared by walk-up — capped carrier confirmed healthy"
            ),
            WalkUpOutcome::SteppedUp { from, to } => debug!(
                uplink = %uplink.name,
                kind = ?transport,
                from = %from,
                to = %to,
                "{kind_label} mode-downgrade cap walked up after consecutive successes on capped carrier"
            ),
        }
    }

    /// Clear the downgrade window for `(index, transport)`. Resets the
    /// deadline, the cap, the recovery-probe cooldown, the recovery
    /// success streak, and the post-recovery grace counter so the
    /// next dial returns to the configured mode and the next descent
    /// → recovery cycle starts clean. Stamps `last_recovery_success_at`
    /// so `extend_mode_downgrade` can apply the post-recovery grace
    /// window. Called by the reactive walk-up's defensive clear arms
    /// and indirectly via [`Self::note_recovery_probe_success`] once
    /// the streak threshold is met.
    pub(crate) fn clear_mode_downgrade(&self, index: usize, transport: TransportKind) {
        let now = Instant::now();
        self.inner.with_status_mut(index, |status| match transport {
            TransportKind::Tcp => status.tcp.descent.clear_and_open_grace(now),
            TransportKind::Udp => status.udp.descent.clear_and_open_grace(now),
        });
        match transport {
            TransportKind::Tcp => {
                super::probe::warm_tcp::clear(self.inner.warm_tcp_probe_slot(index));
            },
            TransportKind::Udp => {
                super::probe::warm_udp::clear(self.inner.warm_udp_probe_slot(index));
            },
        }
    }

    /// Threshold (consecutive successful recovery probes) required
    /// before the cap is cleared. A single recovery success only
    /// proves handshake-level connectivity to the configured carrier;
    /// on uplinks where the data plane is flaky (server emits stream
    /// errors after handshake completes — the `xhttp/h3 stream-one
    /// downlink ended` pattern in the field) the cap would otherwise
    /// clear after every cap install and immediately re-install on
    /// the next descent trigger, producing a permanent `H3 ↔ H2` flap.
    /// Two consecutive recovery successes (separated by at least
    /// `probe.interval`) raise the bar enough to break the flap.
    const RECOVERY_SUCCESS_STREAK_THRESHOLD: u32 = 2;

    /// Record a successful configured-carrier recovery probe. The
    /// cap is cleared **only** when the streak counter reaches
    /// [`Self::RECOVERY_SUCCESS_STREAK_THRESHOLD`] consecutive
    /// successes; before that, this is a tentative-success record.
    /// On a flaky configured carrier this filters out the
    /// "handshake works once, data plane breaks" cycle that drives
    /// visible flapping.
    pub(crate) fn note_recovery_probe_success(&self, index: usize, transport: TransportKind) {
        // shuffle_wires "stay on the capped carrier" gate. With the
        // vertical cascade (xhttp_h3 → xhttp_h2 → xhttp_h1) the operator
        // explicitly wants traffic to settle at the deepest working
        // carrier on the current wire before any rotation away from
        // it. A handshake-only recovery probe on the *configured*
        // carrier (e.g. xhttp_h3) routinely succeeds even when real
        // data-plane traffic still fails (the production case in the
        // log this branch was built for); clearing the cap on that
        // signal yanks user-flows back onto the broken configured
        // carrier and re-triggers the same descent on the next
        // failure, looping at the upper rank instead of walking
        // down. With `shuffle_wires = true` we therefore refuse to
        // clear the cap from this path entirely — the cap can still
        // expire naturally via its window deadline (default 60 s,
        // controlled by `mode_downgrade_secs`).
        let uplink = &self.inner.uplinks[index];
        let shuffle_wires = uplink.shuffle_wires;
        let hold_owf_h2 = uplink.transport == UplinkTransport::Owf
            && matches!(transport, TransportKind::Tcp)
            && uplink.tcp_dial_mode() == TransportMode::XhttpH3;
        let new_streak = self.inner.with_status_mut(index, |status| {
            let per = match transport {
                TransportKind::Tcp => &mut status.tcp,
                TransportKind::Udp => &mut status.udp,
            };
            if hold_owf_h2 && per.descent.active_cap(Instant::now()) == Some(TransportMode::XhttpH2)
            {
                return None;
            }
            Some(per.descent.note_recovery_success_streak())
        });
        let Some(new_streak) = new_streak else {
            debug!(uplink = %uplink.name, "OWF TCP H3 recovery probe succeeded; keeping H2 until window expiry");
            return;
        };
        let should_clear = new_streak >= Self::RECOVERY_SUCCESS_STREAK_THRESHOLD && !shuffle_wires;
        let kind_label = match transport {
            TransportKind::Tcp => "TCP",
            TransportKind::Udp => "UDP",
        };
        if shuffle_wires && new_streak >= Self::RECOVERY_SUCCESS_STREAK_THRESHOLD {
            debug!(
                uplink = %uplink.name,
                kind = ?transport,
                streak = new_streak,
                "{kind_label} recovery probe streak met but shuffle_wires = true: \
                 leaving cap in place so the vertical carrier cascade keeps walking \
                 the wire down to its floor before rotating to the next wire"
            );
        }
        if should_clear {
            debug!(
                uplink = %uplink.name,
                kind = ?transport,
                streak = new_streak,
                "{kind_label} recovery probe streak met — clearing downgrade window"
            );
            self.clear_mode_downgrade(index, transport);
        } else {
            debug!(
                uplink = %uplink.name,
                kind = ?transport,
                streak = new_streak,
                threshold = Self::RECOVERY_SUCCESS_STREAK_THRESHOLD,
                "{kind_label} recovery probe tentatively succeeded — awaiting another consecutive success before clearing cap"
            );
        }
    }
}

/// Mirror of `capped_or_configured` (in standby/mod.rs) but for a
/// fallback wire's per-wire slot in `fallback_mode_downgrades`.
/// Returns the cap when the per-wire window is active and the cap is
/// set; falls back to the configured mode in any other case (no slot,
/// expired window, missing cap — defensive).
fn wire_capped_or_configured(
    status: &super::status::PerTransportStatus,
    slot_idx: usize,
    configured: TransportMode,
) -> TransportMode {
    let Some(slot) = status.fallback_mode_downgrades.get(slot_idx) else {
        return configured;
    };
    slot.descent.active_cap(Instant::now()).unwrap_or(configured)
}

/// Returns `true` when `mode` is a QUIC/HTTP3 carrier eligible for
/// loss-driven H3→H2 downgrade.
pub(crate) fn is_h3_mode(mode: TransportMode) -> bool {
    matches!(mode, TransportMode::WsH3 | TransportMode::XhttpH3)
}

impl UplinkManager {
    /// Downgrade all H3-configured wires of `(index, transport)` to H2
    /// (`WsH3 → WsH2`, `XhttpH3 → XhttpH2`) when sustained QUIC packet loss
    /// exceeds `loss_downgrade_ratio` for `loss_downgrade_duration`.
    ///
    /// Returns `true` when at least one H3 wire was capped, `false` when the
    /// trigger is a no-op (opt-out via `carrier_downgrade = false`, active wire
    /// is not currently running H3, or no H3 wire exists on this uplink).
    pub(crate) fn downgrade_h3_wires_on_loss(
        &self,
        index: usize,
        transport: TransportKind,
        observed_ratio: f64,
        now: Instant,
    ) -> bool {
        let uplink = &self.inner.uplinks[index];
        if !uplink.carrier_downgrade {
            return false;
        }
        if !supports_carrier_downgrade(uplink.transport, transport) {
            return false;
        }
        let base_duration = self.inner.load_balancing.mode_downgrade_duration;
        let max_duration = self.inner.load_balancing.mode_downgrade_max_duration;

        let primary_configured = match transport {
            TransportKind::Tcp => uplink.tcp_dial_mode(),
            TransportKind::Udp => uplink.udp_dial_mode(),
        };

        let mut capped_wires: u32 = 0;
        let mut applied_duration = Duration::ZERO;
        let mut applied_escalation: u32 = 0;
        let mut invalidate_warm = false;

        self.inner.with_status_mut(index, |status| {
            let per = status.of_mut(transport);
            let active_wire = per.active_wire;

            // Only fire when the active wire's *effective* carrier is still H3.
            // TCP packet loss on an already-downgraded H2 (or H2-configured)
            // wire must never push H2 down to H1.
            let active_effective = if active_wire == 0 {
                per.descent.active_cap(now).unwrap_or(primary_configured)
            } else {
                let slot_idx = (active_wire - 1) as usize;
                match uplink.fallbacks.get(slot_idx) {
                    Some(fb) if supports_carrier_downgrade(fb.transport, transport) => {
                        let cfg = match transport {
                            TransportKind::Tcp => fb.tcp_dial_mode(),
                            TransportKind::Udp => fb.udp_dial_mode(),
                        };
                        per.fallback_mode_downgrades
                            .get(slot_idx)
                            .and_then(|s| s.descent.active_cap(now))
                            .unwrap_or(cfg)
                    },
                    _ => return,
                }
            };
            if !is_h3_mode(active_effective) {
                return;
            }

            // Compute backoff window on the primary descent slot (which holds
            // the uplink-level escalation state for this transport). If wire 0
            // itself is H3, install its cap at the same time; otherwise just
            // advance the backoff state and apply the resulting deadline to all
            // H3 fallback wires.
            let target_until = if is_h3_mode(primary_configured) {
                if let Some(new_cap) =
                    one_step_down_for_transport(uplink.transport, primary_configured)
                {
                    let applied =
                        per.descent
                            .apply_loss_downgrade(now, base_duration, max_duration, new_cap);
                    applied_duration = applied.duration;
                    applied_escalation = applied.escalation;
                    capped_wires += 1;
                    if applied.cap_changed {
                        per.consecutive_successes = 0;
                    }
                    if applied.advances_deadline || applied.cap_changed {
                        invalidate_warm = true;
                    }
                    applied.until
                } else {
                    return;
                }
            } else {
                let (dur, esc) = per.descent.compute_loss_window(now, base_duration, max_duration);
                applied_duration = dur;
                applied_escalation = esc;
                now + dur
            };

            // Cap every H3 fallback wire on this uplink to the same deadline so
            // `shuffle_timer` cannot rotate traffic onto an uncapped H3 sibling.
            for (slot_idx, fb) in uplink.fallbacks.iter().enumerate() {
                if !supports_carrier_downgrade(fb.transport, transport) {
                    continue;
                }
                let fb_cfg = match transport {
                    TransportKind::Tcp => fb.tcp_dial_mode(),
                    TransportKind::Udp => fb.udp_dial_mode(),
                };
                if !is_h3_mode(fb_cfg) {
                    continue;
                }
                let Some(fb_cap) = one_step_down_for_transport(fb.transport, fb_cfg) else {
                    continue;
                };
                if per.fallback_mode_downgrades.len() <= slot_idx {
                    per.fallback_mode_downgrades
                        .resize_with(slot_idx + 1, Default::default);
                }
                let (cap_changed, advances, _) = per.fallback_mode_downgrades[slot_idx]
                    .descent
                    .apply_loss_cap_until(now, target_until, fb_cap);
                capped_wires += 1;
                if active_wire == (slot_idx as u8 + 1) && (cap_changed || advances) {
                    invalidate_warm = true;
                }
            }

            if capped_wires > 0 {
                per.loss_downgrade_elevated_since = None;
            }
        });

        if capped_wires == 0 {
            return false;
        }
        if invalidate_warm {
            match transport {
                TransportKind::Udp => {
                    super::probe::warm_udp::clear(self.inner.warm_udp_probe_slot(index));
                },
                TransportKind::Tcp => {
                    super::probe::warm_tcp::clear(self.inner.warm_tcp_probe_slot(index));
                },
            }
        }
        warn!(
            uplink = %uplink.name,
            transport = ?transport,
            loss_pct = format_args!("{:.1}", observed_ratio * 100.0),
            downgrade_secs = applied_duration.as_secs(),
            escalation = applied_escalation,
            capped_wires,
            "sustained H3 carrier packet loss, capping H3 wires to H2 with backoff"
        );
        true
    }
}

/// Synchronous "is the wire at the floor of its carrier-downgrade
/// stack?" helper, callable from inside an already-held
/// `with_status_mut` closure — `record_wire_outcome` needs this gate
/// without re-entering the per-uplink status lock that
/// [`UplinkManager::effective_tcp_mode_for_wire`] /
/// [`UplinkManager::effective_udp_mode_for_wire`] take.
///
/// Mirrors the dispatch logic of the async helpers: wire 0 reads the
/// primary cap on `status.<transport>`; wire ≥ 1 reads
/// `fallback_mode_downgrades[wire - 1]`. Returns:
///
/// * `true` when the wire's family is **not** Ws/XHTTP (Shadowsocks,
///   raw VLESS) — those carriers have no descent stack, so the gate
///   should never block wire-rotation on them;
/// * `true` when the wire's effective mode is the floor of its family
///   (`WsH1` or `XhttpH1`) — no further descent possible;
/// * `false` otherwise.
///
/// The wire's *configured* mode comes from the parent uplink's
/// primary fields (wire 0) or the matching
/// `UplinkConfig::fallbacks[wire - 1]` entry. The *effective* mode is
/// the cap when an in-window downgrade is installed, else the
/// configured mode.
pub(crate) fn wire_is_at_carrier_floor(
    uplink: &crate::config::UplinkConfig,
    status: &super::status::PerTransportStatus,
    transport: TransportKind,
    wire_index: u8,
) -> bool {
    // Operator-opt-out of the vertical cascade: when this uplink has
    // `carrier_downgrade = false`, every wire counts as "at the floor"
    // for the rotation gate. The matching `extend_mode_downgrade` guard
    // also no-ops, so no descent window is installed and the wire's
    // effective mode is always the configured one — there is nothing
    // to walk down, the gate must release.
    if !uplink.carrier_downgrade {
        return true;
    }
    if wire_index == 0 {
        let (family_transport, configured) = match transport {
            TransportKind::Tcp => (uplink.transport, uplink.tcp_dial_mode()),
            TransportKind::Udp => (uplink.transport, uplink.udp_dial_mode()),
        };
        // Only WS / VLESS families participate in the carrier-downgrade
        // stack (see `extend_mode_downgrade` guard). Any other transport
        // family counts as "at floor" so wire-rotation is not held back
        // (kept defensive: the transport enum is WS / VLESS today).
        if !supports_carrier_downgrade(family_transport, transport) {
            return true;
        }
        let effective = status.descent.active_cap(Instant::now()).unwrap_or(configured);
        return is_carrier_floor_mode_for_transport(family_transport, effective);
    }
    let slot_idx = (wire_index - 1) as usize;
    let Some(fallback) = uplink.fallbacks.get(slot_idx) else {
        return true;
    };
    if !supports_carrier_downgrade(fallback.transport, transport) {
        return true;
    }
    let configured = match transport {
        TransportKind::Tcp => fallback.tcp_dial_mode(),
        TransportKind::Udp => fallback.udp_dial_mode(),
    };
    let effective = wire_capped_or_configured(status, slot_idx, configured);
    is_carrier_floor_mode_for_transport(fallback.transport, effective)
}
