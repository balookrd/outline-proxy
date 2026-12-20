//! Per-(uplink, transport) carrier-descent slot state.
//!
//! Companion to the state-free transition table in
//! [`super::carrier_descent`]: that module owns *which* carrier follows
//! which, this one owns the bookkeeping of a single descent slot — the
//! downgrade window, the cap, the recovery cooldown, the post-recovery
//! grace budget and the recovery success streak. Every transition is a
//! method, so the pairing invariant (window deadline and cap are set and
//! cleared together) and the counter-reset rules live in exactly one
//! place instead of being spread over ad-hoc field writes.
//!
//! The slot deliberately does **not** own the probe streak counters
//! (`consecutive_failures` / `consecutive_successes` on
//! [`super::status::PerTransportStatus`]) — those belong to the probe
//! machinery and are shared with health gating. Methods that need them
//! take the current value as a parameter; callers reset them based on
//! the returned outcome.
//!
//! Driven by [`super::mode_downgrade`], which keeps the config-derived
//! guards (transport family, `carrier_downgrade` opt-out, ladder
//! lookups), the warm-probe-slot invalidation and all logging.

use std::time::Duration;

use tokio::time::Instant;

use crate::config::TransportMode;

use super::carrier_descent::{family, one_step_up, rank};

/// One descent slot: the primary wire of one `(uplink, transport)` pair.
///
/// `until` / `capped_to` move together: either both are `Some` (a window
/// is installed) or both are `None`. An expired-but-set window counts as
/// inactive for every read path ([`Self::window_active`],
/// [`Self::active_cap`]).
#[derive(Clone, Debug, Default)]
pub(crate) struct CarrierDescentState {
    /// Deadline of the downgrade window. While in the future,
    /// connections must use [`Self::capped_to`] instead of the
    /// configured carrier.
    until: Option<Instant>,
    /// Family-aware ceiling for the window — what `effective_*_mode`
    /// returns while [`Self::until`] is in the future. Updates
    /// monotonically downward inside an active window.
    capped_to: Option<TransportMode>,
    /// Start of the current continuous downgrade episode: stamped when a
    /// window opens over no (or an expired) previous window, preserved by
    /// in-window extensions and walk-up steps, cleared with the window.
    /// Lets selection ask "how long has this uplink been continuously
    /// degraded" without confusing a stream of 60 s extensions with a
    /// single isolated flap.
    window_started_at: Option<Instant>,
    /// Cooldown after a failed configured-carrier recovery re-probe.
    /// While in the future, no new recovery probe is scheduled.
    recovery_probe_cooldown_until: Option<Instant>,
    /// Timestamp of the most recent successful configured-carrier
    /// recovery (or grace renewal). Anchors the post-recovery grace
    /// window that absorbs isolated descent triggers right after a
    /// recovery cleared the cap.
    last_recovery_success_at: Option<Instant>,
    /// Descent triggers absorbed by the post-recovery grace window
    /// since the last clear / cap install. Releases the gate when it
    /// reaches the operator's `min_failures`.
    post_recovery_grace_descent_attempts: u32,
    /// Consecutive successful configured-carrier recovery probes. The
    /// cap is cleared only when this reaches the caller's streak
    /// threshold.
    recovery_probe_success_streak: u32,
    /// Exponential backoff level for repeated loss-driven H3→H2 downgrade
    /// episodes (`0` → `1×`, `1` → `2×`, `2` → `4×`, …, capped at
    /// `mode_downgrade_max_duration`).
    loss_escalation: u32,
    /// Deadline of the most recent loss-driven H3→H2 downgrade window.
    /// Used both to preserve the route-wide H3 cap across `shuffle_timer`
    /// wire rotations while active, and to decide whether a subsequent
    /// loss episode qualifies for backoff escalation.
    last_loss_window_until: Option<Instant>,
    /// Duration of the most recent loss-driven H3→H2 downgrade window.
    /// Paired with [`Self::last_loss_window_until`]: if a new loss episode
    /// fires within `2 × last_loss_window_duration` after the previous
    /// window expired, [`Self::loss_escalation`] increments; otherwise it
    /// resets to `0`.
    last_loss_window_duration: Option<Duration>,
}

/// Inputs for one descent trigger, precomputed by the caller from the
/// trigger kind, the config and the ladder ([`super::carrier_descent`]).
pub(crate) struct DescentTrigger {
    pub(crate) now: Instant,
    /// Configured `mode_downgrade_duration`; also seeds the 2× grace
    /// window length.
    pub(crate) duration: Duration,
    /// The carrier the next dial should be capped to (already one step
    /// below the failed mode, family/rank-validated by the caller).
    pub(crate) new_cap: TransportMode,
    /// The carrier that actually failed (for the at-cap probe gate).
    pub(crate) failed_mode: TransportMode,
    /// Whether the trigger came from the probe loop (probe failures are
    /// gated on the probe streak; runtime / silent-fallback triggers
    /// descend immediately).
    pub(crate) probe_trigger: bool,
    /// Whether the trigger is a failed configured-carrier recovery
    /// re-probe (parks the recovery cooldown, resets the streak).
    pub(crate) is_recovery_fail: bool,
    /// Operator's `probe.min_failures`, already clamped to >= 1.
    pub(crate) probe_min_failures: u32,
    /// Current probe failure streak (owned by the probe machinery).
    pub(crate) probe_consecutive_failures: u32,
}

/// Outcome of [`CarrierDescentState::apply_descent_trigger`].
pub(crate) enum DescentDecision {
    /// The post-recovery grace window absorbed the trigger: the cap was
    /// **not** re-installed, the grace budget was charged and the grace
    /// deadline slid forward.
    AbsorbedByGrace,
    /// The window/cap state was evaluated (and possibly updated) — the
    /// flags tell the caller what changed for logging and warm-probe
    /// invalidation.
    Applied(DescentApplied),
}

pub(crate) struct DescentApplied {
    /// The call started a new window (no previous deadline, or the
    /// previous one had already expired).
    pub(crate) newly_started: bool,
    /// The deadline moved forward ("set or extend — never shorten").
    pub(crate) advances_deadline: bool,
    /// The cap value changed (first install or a step further down).
    pub(crate) cap_changed: bool,
    /// The cap now in effect.
    pub(crate) updated_cap: TransportMode,
}

/// Outcome of [`CarrierDescentState::apply_loss_downgrade`].
pub(crate) struct LossDowngradeApplied {
    /// Effective duration chosen for this episode (after exponential backoff).
    pub(crate) duration: Duration,
    /// Resulting window deadline (never shortened relative to an existing window).
    pub(crate) until: Instant,
    /// Backoff escalation level applied (`0` = base, `1` = 2×, `2` = 4×, ...).
    pub(crate) escalation: u32,
    /// Whether the cap value changed on this slot.
    pub(crate) cap_changed: bool,
    /// Whether the deadline moved forward.
    pub(crate) advances_deadline: bool,
}

/// Outcome of [`CarrierDescentState::walk_up`].
pub(crate) enum WalkUpOutcome {
    /// Nothing to do: no active window, streak not met, or the next
    /// rank up is owned by the configured-carrier recovery probe.
    NoOp,
    /// The cap was dropped entirely (cross-family defensive clear, or
    /// the cap was already at the family's top).
    Cleared { from: TransportMode },
    /// The cap moved one rank up and the window was refreshed.
    SteppedUp { from: TransportMode, to: TransportMode },
}

impl CarrierDescentState {
    /// Deadline of the downgrade window, raw (`Some` even when already
    /// expired). Use [`Self::window_active`] for the time-gated check.
    pub(crate) fn until(&self) -> Option<Instant> {
        self.until
    }

    /// Clear all downgrade/backoff state (e.g. after a network handover).
    pub(crate) fn reset(&mut self) {
        *self = Self::default();
    }

    /// Cap value, raw (`Some` even when the window has expired) — test-only,
    /// for asserting *which* cap a descent step installed without having to
    /// keep its window open. Production code, including the metrics/topology
    /// snapshot, reads [`Self::active_cap`]: a raw read there published an
    /// expired cap forever and made a single flap look like a permanently
    /// degraded carrier.
    #[cfg(test)]
    pub(crate) fn capped_to(&self) -> Option<TransportMode> {
        self.capped_to
    }

    /// `true` while the downgrade window deadline is in the future.
    pub(crate) fn window_active(&self, now: Instant) -> bool {
        self.until.is_some_and(|t| t > now)
    }

    /// The cap to apply right now: `Some` only when the window is
    /// active **and** the cap is set; `None` otherwise (no window,
    /// expired window, or — defensively — a missing cap).
    pub(crate) fn active_cap(&self, now: Instant) -> Option<TransportMode> {
        match (self.until, self.capped_to) {
            (Some(until), Some(cap)) if until > now => Some(cap),
            _ => None,
        }
    }

    /// Start of the current continuous downgrade episode, or `None` when
    /// no window is active right now. An episode spans every extension of
    /// an uninterrupted window; a window that expired and was later
    /// re-installed starts a fresh episode. The production time-gate lives
    /// in `selection::carrier_degraded_since` (off the `Copy` view); this
    /// method is the state-level equivalent for tests.
    #[cfg(test)]
    pub(crate) fn degraded_since(&self, now: Instant) -> Option<Instant> {
        if self.window_active(now) {
            self.window_started_at
        } else {
            None
        }
    }

    /// Episode anchor, raw (`Some` even when the window has expired) —
    /// the [`Self::until`] counterpart for `Copy` projections that apply
    /// the time gate themselves. Use [`Self::degraded_since`] for the
    /// time-gated value.
    pub(crate) fn window_started_at(&self) -> Option<Instant> {
        self.window_started_at
    }

    /// `true` while the recovery-probe cooldown deadline is in the
    /// future (a configured-carrier recovery attempt recently failed).
    pub(crate) fn recovery_cooldown_active(&self, now: Instant) -> bool {
        self.recovery_probe_cooldown_until.is_some_and(|t| t > now)
    }

    #[cfg(test)]
    pub(crate) fn recovery_probe_cooldown_until(&self) -> Option<Instant> {
        self.recovery_probe_cooldown_until
    }

    /// Timestamp anchoring the post-recovery grace window.
    #[cfg(test)]
    pub(crate) fn last_recovery_success_at(&self) -> Option<Instant> {
        self.last_recovery_success_at
    }

    #[cfg(test)]
    pub(crate) fn grace_attempts(&self) -> u32 {
        self.post_recovery_grace_descent_attempts
    }

    #[cfg(test)]
    pub(crate) fn recovery_streak(&self) -> u32 {
        self.recovery_probe_success_streak
    }

    #[cfg(test)]
    pub(crate) fn loss_escalation(&self) -> u32 {
        self.loss_escalation
    }

    /// `true` while a route-wide loss-driven H3→H2 downgrade window is active.
    /// Used by `shuffle_timer` wire rotation to avoid clearing the cap when
    /// rotating across H3 wires that share the same lossy ISP→exit route.
    pub(crate) fn loss_window_active(&self, now: Instant) -> bool {
        self.last_loss_window_until.is_some_and(|t| t > now)
    }

    /// Compute and record the next exponential-backoff window duration for a
    /// loss-driven H3→H2 downgrade episode.
    ///
    /// If the previous loss window expired (or is still active) within
    /// `2 × prev_duration` of `now`, [`Self::loss_escalation`] increments
    /// (`base → 2× → 4× → …`, clamped to `max_duration`); otherwise it resets
    /// to `0`.
    pub(crate) fn compute_loss_window(
        &mut self,
        now: Instant,
        base: Duration,
        max: Duration,
    ) -> (Duration, u32) {
        let within_observation = self
            .last_loss_window_until
            .zip(self.last_loss_window_duration)
            .is_some_and(|(until, prev_dur)| now <= until + prev_dur.saturating_mul(2));
        if within_observation {
            self.loss_escalation = self.loss_escalation.saturating_add(1);
        } else {
            self.loss_escalation = 0;
        }
        let max_bound = max.max(base);
        let multiplier = 1u32.checked_shl(self.loss_escalation).unwrap_or(u32::MAX);
        let duration = base.saturating_mul(multiplier).min(max_bound);
        self.last_loss_window_until = Some(now + duration);
        self.last_loss_window_duration = Some(duration);
        (duration, self.loss_escalation)
    }

    /// Install or extend a cap until an already-chosen `new_until` deadline
    /// for a loss-driven downgrade, parking the recovery probe cooldown until
    /// window expiry so light H3 recovery probes cannot lift the cap early.
    pub(crate) fn apply_loss_cap_until(
        &mut self,
        now: Instant,
        new_until: Instant,
        new_cap: TransportMode,
    ) -> (bool, bool, Instant) {
        let prev_until = self.until;
        let prev_cap = self.capped_to;
        let window_active = prev_until.is_some_and(|t| t > now);
        let newly_started = prev_until.is_none_or(|t| t < now);
        let advances_deadline = prev_until.is_none_or(|t| t < new_until);
        let updated_until = prev_until.map_or(new_until, |prev| prev.max(new_until));

        let updated_cap = match prev_cap {
            Some(prev)
                if window_active
                    && family(prev) == family(new_cap)
                    && rank(prev) < rank(new_cap) =>
            {
                prev
            },
            _ => new_cap,
        };
        let cap_changed = prev_cap != Some(updated_cap);

        if advances_deadline {
            self.until = Some(updated_until);
        }
        if newly_started {
            self.window_started_at = Some(now);
        }
        self.capped_to = Some(updated_cap);
        self.recovery_probe_cooldown_until = Some(
            self.recovery_probe_cooldown_until
                .map_or(updated_until, |c| c.max(updated_until)),
        );
        self.recovery_probe_success_streak = 0;
        self.post_recovery_grace_descent_attempts = 0;
        self.last_recovery_success_at = None;

        (cap_changed, advances_deadline, updated_until)
    }

    /// Apply a loss-driven H3→H2 downgrade with exponential backoff on this
    /// primary slot.
    pub(crate) fn apply_loss_downgrade(
        &mut self,
        now: Instant,
        base: Duration,
        max: Duration,
        new_cap: TransportMode,
    ) -> LossDowngradeApplied {
        let (duration, escalation) = self.compute_loss_window(now, base, max);
        let (cap_changed, advances_deadline, until) =
            self.apply_loss_cap_until(now, now + duration, new_cap);
        LossDowngradeApplied {
            duration,
            until,
            escalation,
            cap_changed,
            advances_deadline,
        }
    }

    /// Apply one descent trigger to the slot. The caller has already
    /// validated the trigger against the config and the ladder (same
    /// family, `new_cap` strictly below configured) — this method owns
    /// the window/cap/grace bookkeeping:
    ///
    /// * the post-recovery grace gate (cap currently `None`) absorbs
    ///   the trigger, charges the budget and slides the grace anchor;
    /// * the at-cap probe gate holds the cap in place until the probe
    ///   failure streak reaches `min_failures`;
    /// * otherwise the cap updates monotonically downward inside an
    ///   active window and the deadline only ever moves forward;
    /// * a cap change invalidates the grace budget and the recovery
    ///   streak; a failed recovery re-probe parks the recovery
    ///   cooldown and resets the streak.
    ///
    /// The caller must reset the (probe-owned) `consecutive_successes`
    /// counter when [`DescentApplied::cap_changed`] is reported, and
    /// invalidate warm probe transports when the state mutated
    /// (`advances_deadline || cap_changed || is_recovery_fail`).
    pub(crate) fn apply_descent_trigger(&mut self, trigger: DescentTrigger) -> DescentDecision {
        let DescentTrigger {
            now,
            duration,
            new_cap,
            failed_mode,
            probe_trigger,
            is_recovery_fail,
            probe_min_failures,
            probe_consecutive_failures,
        } = trigger;
        let new_until = now + duration;

        let prev_until = self.until;
        let prev_cap = self.capped_to;
        let window_active = prev_until.is_some_and(|t| t > now);
        let newly_started = prev_until.is_none_or(|t| t < now);
        let advances_deadline = prev_until.is_none_or(|t| t < new_until);

        // Min-failures gate for further descent (cap currently set):
        // when a **probe** trigger arrives in an already-capped window
        // and the failed mode is the same as (or below) the current
        // cap — i.e. the probe tested the capped carrier and failed —
        // hold the cap in place until the probe failure streak reaches
        // `min_failures`. Without this a single flaky probe at the
        // capped rank pushes the cap one step deeper for a full TTL
        // even when the capped carrier is mostly healthy. Limited to
        // probe triggers because the streak is the probe-only counter;
        // runtime / silent-fallback triggers are stronger real-traffic
        // signals and descend immediately.
        let probe_at_or_below_cap = match prev_cap {
            Some(prev) => {
                window_active
                    && family(prev) == family(failed_mode)
                    && rank(failed_mode) <= rank(prev)
            },
            None => false,
        };
        let descent_gated_at_cap = probe_trigger
            && probe_consecutive_failures < probe_min_failures
            && probe_at_or_below_cap;

        // Post-recovery grace gate (cap currently None): a recovery
        // probe recently cleared the cap. The grace window absorbs
        // descent triggers so an isolated post-clear flap doesn't
        // immediately re-install the cap:
        //
        // 1. Window length = 2 × `duration` — covers the common "one
        //    flaky probe every 70-90 s" pattern a single window misses.
        // 2. Renewable on absorbed attempts — each absorbed trigger
        //    slides the anchor forward, so the window stays alive as
        //    long as descent signals arrive less than the window apart.
        // 3. Budget = `min_failures` absorbed attempts without an
        //    intervening success (successes reset the counter via
        //    [`Self::renew_grace_if_active`]) — a real all-fail streak
        //    still releases the gate and re-installs the cap.
        let grace_window = duration.saturating_mul(2);
        let in_post_recovery_grace = self
            .last_recovery_success_at
            .is_some_and(|t| now.duration_since(t) < grace_window);
        let grace_gate_active = prev_cap.is_none()
            && in_post_recovery_grace
            && self.post_recovery_grace_descent_attempts < probe_min_failures;
        if grace_gate_active {
            self.post_recovery_grace_descent_attempts =
                self.post_recovery_grace_descent_attempts.saturating_add(1);
            self.last_recovery_success_at = Some(now);
            return DescentDecision::AbsorbedByGrace;
        }

        // Cap update rule: monotonically downward inside an active
        // window — an in-window re-trigger at a higher rank must not
        // raise the ceiling. Outside an active window the previous cap
        // is stale, so always overwrite. The at-cap gate above pins the
        // cap in place while probe failures haven't stacked yet (the
        // deadline still refreshes so the window survives until the
        // gate releases).
        let updated_cap = match prev_cap {
            Some(prev) if descent_gated_at_cap => prev,
            Some(prev)
                if window_active
                    && family(prev) == family(new_cap)
                    && rank(prev) < rank(new_cap) =>
            {
                prev
            },
            _ => new_cap,
        };

        let cap_changed = prev_cap != Some(updated_cap);
        if advances_deadline || cap_changed || is_recovery_fail {
            if advances_deadline {
                self.until = Some(new_until);
            }
            if newly_started {
                // A window over no (or an expired) previous window opens a
                // fresh continuous-degradation episode; in-window extensions
                // keep the existing anchor.
                self.window_started_at = Some(now);
            }
            self.capped_to = Some(updated_cap);
            if cap_changed {
                // Cap is back in place — the post-recovery grace window
                // is implicitly over; the next clear starts a fresh
                // budget. Any recovery streak accumulated for the
                // previous cap is moot — descent invalidated its
                // premise.
                self.post_recovery_grace_descent_attempts = 0;
                self.recovery_probe_success_streak = 0;
            }
            if is_recovery_fail {
                // A failed recovery probe restarts the streak and parks
                // the cooldown so the next recovery push waits out the
                // window instead of re-running every probe cycle on a
                // flaky configured carrier.
                self.recovery_probe_success_streak = 0;
                self.recovery_probe_cooldown_until = Some(new_until);
            }
        }

        DescentDecision::Applied(DescentApplied {
            newly_started,
            advances_deadline,
            cap_changed,
            updated_cap,
        })
    }

    /// Walk the active cap one rank up after the probe loop confirmed
    /// the capped carrier healthy `min_successes` times in a row
    /// (`consecutive_successes` is the probe-owned counter, passed in
    /// by the caller). The hop onto the configured rank itself is owned
    /// by the configured-carrier recovery probe — walking there from
    /// here would let an intermittent configured carrier oscillate the
    /// cap, so the step below configured holds ([`WalkUpOutcome::NoOp`]).
    ///
    /// The caller must reset `consecutive_successes` and invalidate the
    /// warm probe transport on [`WalkUpOutcome::Cleared`] /
    /// [`WalkUpOutcome::SteppedUp`] (the hold arm keeps both valid).
    pub(crate) fn walk_up(
        &mut self,
        now: Instant,
        duration: Duration,
        configured_mode: TransportMode,
        min_successes: u32,
        consecutive_successes: u32,
    ) -> WalkUpOutcome {
        let Some(prev_cap) = self.capped_to else {
            return WalkUpOutcome::NoOp;
        };
        if self.until.is_none_or(|t| t <= now) {
            return WalkUpOutcome::NoOp;
        }
        if consecutive_successes < min_successes {
            return WalkUpOutcome::NoOp;
        }
        // Defensive: a cross-family cap shouldn't exist alongside the
        // current configured family (the descent path enforces same-
        // family writes), but if it does we'd rather clear it than
        // mis-walk into the wrong chain.
        if family(prev_cap) != family(configured_mode) {
            self.clear_window_keep_grace_anchor();
            return WalkUpOutcome::Cleared { from: prev_cap };
        }
        match one_step_up(prev_cap) {
            None => {
                // Already at the family's top — nothing higher to walk
                // to. Drop the cap; configured carrier is the ceiling.
                self.clear_window_keep_grace_anchor();
                WalkUpOutcome::Cleared { from: prev_cap }
            },
            Some(next) if rank(next) >= rank(configured_mode) => {
                // The final hop is the recovery probe's alone — hold.
                WalkUpOutcome::NoOp
            },
            Some(next) => {
                self.capped_to = Some(next);
                // Refresh the deadline so the new rank gets a full
                // window's worth of probe cycles to prove itself before
                // the natural TTL fires.
                self.until = Some(now + duration);
                WalkUpOutcome::SteppedUp { from: prev_cap, to: next }
            },
        }
    }

    /// Walk-up's clear: drops the window, the cooldown and the grace
    /// budget but does **not** stamp a fresh grace anchor — the cap was
    /// lifted by ordinary probe successes on the capped carrier, not by
    /// a configured-carrier recovery, so no post-recovery grace opens.
    fn clear_window_keep_grace_anchor(&mut self) {
        self.until = None;
        self.capped_to = None;
        self.window_started_at = None;
        self.recovery_probe_cooldown_until = None;
        self.post_recovery_grace_descent_attempts = 0;
    }

    /// Full clear after a confirmed configured-carrier recovery (or an
    /// explicit reset): drops the window, the cooldown and both
    /// counters, and stamps `last_recovery_success_at` so the
    /// post-recovery grace window opens with a fresh budget.
    pub(crate) fn clear_and_open_grace(&mut self, now: Instant) {
        self.until = None;
        self.capped_to = None;
        self.window_started_at = None;
        self.recovery_probe_cooldown_until = None;
        self.last_recovery_success_at = Some(now);
        self.post_recovery_grace_descent_attempts = 0;
        self.recovery_probe_success_streak = 0;
    }

    /// Wipe the window when the active wire changes: the new wire's
    /// carrier stack is independent and starts at the configured rank.
    /// Keeps the grace anchor and budget — wire rotation is not a
    /// recovery event.
    pub(crate) fn reset_window_for_wire_change(&mut self) {
        self.until = None;
        self.capped_to = None;
        self.window_started_at = None;
        self.recovery_probe_success_streak = 0;
        self.recovery_probe_cooldown_until = None;
    }

    /// Probe success inside the post-recovery grace window resets the
    /// absorbed-attempts budget AND renews the grace anchor, so an
    /// isolated flap with successes between stays absorbed indefinitely
    /// while a pure-fail streak still releases. No-op when the grace
    /// window has already expired (or never opened).
    pub(crate) fn renew_grace_if_active(&mut self, now: Instant, grace_window: Duration) {
        if self
            .last_recovery_success_at
            .is_some_and(|t| now.duration_since(t) < grace_window)
        {
            self.post_recovery_grace_descent_attempts = 0;
            self.last_recovery_success_at = Some(now);
        }
    }

    /// Record one successful configured-carrier recovery probe.
    /// Returns the new streak value; the clear decision (threshold,
    /// `shuffle_wires` hold) stays with the caller. When no window is
    /// installed at all (a previous success in this cycle already
    /// cleared it), resets the streak and reports `0` — a stray
    /// duplicate success must not double-stamp grace.
    pub(crate) fn note_recovery_success_streak(&mut self) -> u32 {
        if self.capped_to.is_none() && self.until.is_none() {
            self.recovery_probe_success_streak = 0;
            return 0;
        }
        self.recovery_probe_success_streak = self.recovery_probe_success_streak.saturating_add(1);
        self.recovery_probe_success_streak
    }

    /// Test seam: install a window directly so tests can pre-stage a
    /// "previously degraded" slot without converging through synthetic
    /// failures. The episode anchor is stamped "now" — use
    /// [`Self::seed_window_with_episode`] to back-date it.
    #[cfg(any(test, feature = "test-helpers"))]
    pub(crate) fn seed_window(&mut self, until: Instant, cap: TransportMode) {
        self.seed_window_with_episode(until, cap, Instant::now());
    }

    /// Test seam: like [`Self::seed_window`] but with an explicit episode
    /// start, so selection tests can stage an uplink that has been
    /// continuously degraded for longer than the failover threshold.
    #[cfg(any(test, feature = "test-helpers"))]
    pub(crate) fn seed_window_with_episode(
        &mut self,
        until: Instant,
        cap: TransportMode,
        started_at: Instant,
    ) {
        self.until = Some(until);
        self.capped_to = Some(cap);
        self.window_started_at = Some(started_at);
    }
}

#[cfg(test)]
#[path = "tests/carrier_descent_state.rs"]
mod tests;
