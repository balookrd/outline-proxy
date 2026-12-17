//! Plain-data snapshot types that cross the boundary between the main
//! binary (producer of probe / uplink / process state) and the metrics
//! rendering code in this crate (consumer).
//!
//! Kept outside any feature gate so the producers in the main binary can
//! build these values regardless of whether the `prometheus` feature is
//! enabled — they just happen to be handed to a no-op renderer in that
//! case.

use serde::Serialize;

// ── Uplink snapshots ──────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize)]
pub struct UplinkManagerSnapshot {
    /// Group this snapshot was generated for. Surfaced as the `group`
    /// Prometheus label on snapshot-rendered metrics.
    pub group: String,
    pub generated_at_unix_ms: u128,
    pub load_balancing_mode: String,
    pub routing_scope: String,
    pub auto_failback: bool,
    /// `shared_resume` group flag: the group's uplinks are edges of one mesh
    /// cluster that share a resume id, so a session can migrate between them
    /// with continuity. Gates the dashboard's soft-switch control.
    pub shared_resume: bool,
    /// `bypass_when_down` group flag: traffic routed to this group is
    /// dispatched direct (tunnel bypass) while the group has no healthy
    /// uplink. Configuration surface, not live state — see the
    /// `bypass_active_*` fields for the current decision.
    pub bypass_when_down: bool,
    /// True while the bypass is currently diverting new TCP flows direct:
    /// `bypass_when_down` is set AND no uplink in the group is
    /// TCP-healthy (the same `has_any_healthy` signal the dispatch layer
    /// uses). Always `false` when `bypass_when_down` is off.
    pub bypass_active_tcp: bool,
    /// UDP counterpart of [`Self::bypass_active_tcp`]. The TUN path
    /// bypasses only when *both* transports are down — i.e. when both
    /// of these fields are `true`.
    pub bypass_active_udp: bool,
    pub global_active_uplink: Option<String>,
    pub global_active_reason: Option<String>,
    /// Active uplink for TCP in per_uplink routing scope.
    pub tcp_active_uplink: Option<String>,
    pub tcp_active_reason: Option<String>,
    /// Active uplink for UDP in per_uplink routing scope.
    pub udp_active_uplink: Option<String>,
    pub udp_active_reason: Option<String>,
    pub uplinks: Vec<UplinkSnapshot>,
    /// Bounded sample of the group's live sticky routes, longest remaining TTL
    /// first. The map behind it holds up to 100k entries and a snapshot is
    /// rebuilt on every scrape / dashboard poll, so this list is deliberately
    /// capped — read [`Self::sticky_routes_total`] and
    /// [`Self::sticky_routes_by_uplink`] for counts, never `sticky_routes.len()`.
    pub sticky_routes: Vec<StickyRouteSnapshot>,
    /// Exact number of live sticky routes in the group, including entries the
    /// capped [`Self::sticky_routes`] sample left out.
    pub sticky_routes_total: usize,
    /// Exact live sticky-route count per uplink, indexed by
    /// [`UplinkSnapshot::index`]. Counted over the whole map, not the sample.
    pub sticky_routes_by_uplink: Vec<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UplinkSnapshot {
    pub index: usize,
    pub name: String,
    /// Name of the uplink group this entry belongs to. Emitted as the
    /// `group` Prometheus label alongside `uplink`.
    pub group: String,
    /// Inner protocol / encapsulation (`ws`, `shadowsocks`, `vless`) — what
    /// payload format the uplink speaks. Surfaced on dashboards as the
    /// "encapsulation" layer.
    pub transport: String,
    /// Outer transport mode for TCP-style sessions (`ws_h1`, `ws_h2`,
    /// `ws_h3`, `quic`, `xhttp_h1`, `xhttp_h2`, `xhttp_h3`). `Some`
    /// whenever the uplink has a dial URL on TCP — i.e. for `ws` and
    /// `vless`. `None` for plain `shadowsocks`.
    pub tcp_mode: Option<String>,
    /// Outer transport mode for UDP-style sessions. Same semantics as
    /// `tcp_mode`. `Some` only when the uplink supports UDP via WS/QUIC.
    pub udp_mode: Option<String>,
    pub weight: f64,
    pub tcp_healthy: Option<bool>,
    pub udp_healthy: Option<bool>,
    /// Effective health on this transport — `tcp_healthy` (probe-only) OR
    /// "any wire recently dialed successfully" for uplinks with at least
    /// one fallback configured. Single-wire uplinks have this equal to
    /// `tcp_healthy`. The point is "visualization truth": an uplink whose
    /// primary wire is down but whose fallback is doing the actual work
    /// shows `Some(true)` here even though `tcp_healthy` is `Some(false)`.
    /// Dashboards that just want "is this uplink delivering traffic?"
    /// should read this field; dashboards that specifically care about
    /// the primary wire's probe verdict should keep reading `tcp_healthy`.
    /// `None` when neither signal has produced a verdict yet (e.g. a
    /// just-started instance whose first probe cycle hasn't completed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_health_effective: Option<bool>,
    /// UDP counterpart to [`Self::tcp_health_effective`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_health_effective: Option<bool>,
    pub tcp_latency_ms: Option<u128>,
    pub udp_latency_ms: Option<u128>,
    pub tcp_rtt_ewma_ms: Option<u128>,
    pub udp_rtt_ewma_ms: Option<u128>,
    /// RTT EWMA for the wire that **new TCP sessions** currently land on
    /// (i.e. `tcp_active_wire`). Equals `tcp_rtt_ewma_ms` when the active
    /// wire is primary; reads the corresponding per-fallback-wire slot
    /// when the dial loop / probe walk has flipped onto a fallback. The
    /// legacy `tcp_rtt_ewma_ms` field stays primary-only for the
    /// Prometheus consumers that already rely on its semantics; the
    /// dashboard prefers this field so the operator sees the latency of
    /// the wire actually carrying traffic.
    ///
    /// Goes back to `None` once the slot has gone unmeasured for four
    /// `rtt_ewma_halflife`s: at that point no current measurement exists for
    /// this wire, which is exactly what `None` has always meant here. Ranking
    /// does not stop at that point — it keeps walking the chain — so a `None`
    /// here alongside a `Some` in [`Self::tcp_inflated_latency_ms`] is the
    /// normal reading for a wire nobody has probed lately, not a bug.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_active_wire_rtt_ewma_ms: Option<u128>,
    /// UDP counterpart to [`Self::tcp_active_wire_rtt_ewma_ms`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_active_wire_rtt_ewma_ms: Option<u128>,
    /// How long ago the TCP active wire's RTT slot last moved, in
    /// milliseconds. `None` when that wire has never been measured.
    ///
    /// Published because the two latency fields above can legitimately
    /// disagree, and their disagreement is only interpretable with the age in
    /// hand: a large gap between `tcp_active_wire_rtt_ewma_ms` and
    /// `tcp_inflated_latency_ms` means "this slot is old and ranking has
    /// largely stopped believing it", while the same gap at a small age means
    /// carrier loss is inflating a fresh measurement. Diagnosing the 2026-08-10
    /// field incident — an uplink starved by a four-second sample nothing was
    /// refreshing — took a manual uplink recreation precisely because this
    /// number was not observable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_active_wire_rtt_age_ms: Option<u128>,
    /// UDP counterpart to [`Self::tcp_active_wire_rtt_age_ms`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_active_wire_rtt_age_ms: Option<u128>,
    /// Smoothed carrier loss ratio on the wire currently carrying TCP traffic,
    /// in `[0, 1]`. `None` until a sampling window clears the volume
    /// threshold — absence means "not measured", never "no loss".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_carrier_loss_ratio: Option<f64>,
    /// UDP counterpart to [`Self::tcp_carrier_loss_ratio`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_carrier_loss_ratio: Option<f64>,
    /// Packets the TCP loss verdict is based on. Published so a dashboard can
    /// tell a confident verdict from one drawn on a handful of packets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_carrier_loss_packets: Option<u64>,
    /// UDP counterpart to [`Self::tcp_carrier_loss_packets`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_carrier_loss_packets: Option<u64>,
    /// How long the TCP active-wire loss ratio has been continuously above
    /// `loss_failover_ratio` (the loss-driven strict-mode failover episode;
    /// see `docs/UPLINK-CONFIGURATIONS.md` "Loss-driven failover for a
    /// pinned active uplink"), in milliseconds. `None` while no episode is
    /// running — either the ratio is not currently above the threshold, the
    /// feature is off (`loss_failover_ratio = 0.0`), or the last qualifying
    /// measurement has gone stale. Lets an operator answer "is this uplink
    /// about to fail over on loss" — by comparing against
    /// `loss_failover_secs` — before it actually does, not only from the log
    /// line after.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_loss_elevated_ms: Option<u128>,
    /// UDP counterpart to [`Self::tcp_loss_elevated_ms`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_loss_elevated_ms: Option<u128>,
    /// How long the TCP active uplink has continuously lagged behind the
    /// fastest healthy stable sibling beyond `latency_failover_delta_ms` /
    /// `latency_failover_ratio`, in milliseconds. `None` when disabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_latency_elevated_ms: Option<u128>,
    /// UDP counterpart to [`Self::tcp_latency_elevated_ms`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_latency_elevated_ms: Option<u128>,
    /// Latency selection actually ranks TCP by: the active wire's RTT EWMA,
    /// falling back to primary's EWMA and then the last probe sample, after
    /// carrier-loss inflation and age-weighting. At `loss_latency_penalty_k =
    /// 0` and a fresh slot this is that base latency uninflated — but it is
    /// not always equal to [`Self::tcp_active_wire_rtt_ewma_ms`], for two
    /// reasons. Right after a wire flip, before the active wire has its own
    /// RTT sample, this field still falls back to primary's EWMA / the last
    /// probe sample and publishes `Some`, while `tcp_active_wire_rtt_ewma_ms`
    /// (active-wire EWMA only, no fallback) publishes `None`. And as a slot
    /// ages, ranking blends it toward the next link of that chain on the
    /// `0.5^(age / rtt_ewma_halflife)` curve, so this field drifts away from
    /// the measured value it started at — read [`Self::tcp_active_wire_rtt_age_ms`]
    /// to tell the two causes apart. `None` only when no latency measurement
    /// exists at all for this uplink.
    pub tcp_inflated_latency_ms: Option<u128>,
    /// UDP counterpart to [`Self::tcp_inflated_latency_ms`].
    pub udp_inflated_latency_ms: Option<u128>,
    pub tcp_penalty_ms: Option<u128>,
    pub udp_penalty_ms: Option<u128>,
    pub tcp_effective_latency_ms: Option<u128>,
    pub udp_effective_latency_ms: Option<u128>,
    pub tcp_score_ms: Option<u128>,
    pub udp_score_ms: Option<u128>,
    pub cooldown_tcp_ms: Option<u128>,
    pub cooldown_udp_ms: Option<u128>,
    pub last_checked_ago_ms: Option<u128>,
    pub last_error: Option<String>,
    /// `notAfter` of the soonest-expiring TLS certificate among this uplink's
    /// endpoints (Unix milliseconds), populated by the periodic cert-check
    /// loop. `None` until the first check completes, for uplinks with no TLS
    /// endpoint (e.g. a plaintext `ws://` uplink), or when the `cert-check` feature is off.
    /// Surfaced as the `outline_ws_uplink_cert_expiry_timestamp_seconds`
    /// gauge and on the control topology so the dashboard can warn before an
    /// expired cert silently breaks the uplink.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_not_after_unix_ms: Option<u64>,
    /// `host:port` (or `[ipv6]:port`) of the endpoint whose TLS certificate
    /// backs `cert_not_after_unix_ms`. Exposed as the `endpoint` label on
    /// `outline_ws_uplink_cert_expiry_timestamp_seconds` so alerts name the
    /// exact expiring certificate instead of only the uplink alias.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_endpoint: Option<String>,
    pub standby_tcp_ready: usize,
    pub standby_udp_ready: usize,
    pub tcp_consecutive_failures: u32,
    pub udp_consecutive_failures: u32,
    /// Cumulative count of server-initiated downstream-throttle signals that
    /// nudged traffic off this uplink (TCP / UDP), and how long ago the last
    /// one arrived. Surfaced on the dashboard as a throttle chip. `0` / `None`
    /// when the uplink has never been throttled.
    #[serde(default)]
    pub tcp_downstream_throttle_count: u64,
    #[serde(default)]
    pub udp_downstream_throttle_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_throttle_ago_ms: Option<u128>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_throttle_ago_ms: Option<u128>,
    pub h3_tcp_downgrade_until_ms: Option<u128>,
    pub h3_udp_downgrade_until_ms: Option<u128>,
    /// Family-aware ceiling carrier the dispatcher returns from
    /// `effective_tcp_mode` while the per-uplink downgrade window is
    /// active (see `h3_tcp_downgrade_until_ms`). `Some` only when the
    /// window is set; `None` clears to whatever `tcp_mode` carries.
    /// Stringified `TransportMode` (`ws_h2`, `xhttp_h2`, `xhttp_h1`).
    pub tcp_mode_capped_to: Option<String>,
    /// UDP counterpart to [`Self::tcp_mode_capped_to`].
    pub udp_mode_capped_to: Option<String>,
    /// XHTTP submode the TCP dial URL configures (`packet-up` or
    /// `stream-one`, parsed from the `?mode=` query). `None` for
    /// non-XHTTP transports — the concept does not apply outside the
    /// XHTTP family.
    pub tcp_xhttp_submode: Option<String>,
    /// UDP counterpart to [`Self::tcp_xhttp_submode`].
    pub udp_xhttp_submode: Option<String>,
    /// Milliseconds remaining on the per-host stream-one block in the
    /// XHTTP submode cache for the TCP dial URL. `Some(_)` when a
    /// recent stream-one failure has clamped subsequent dials to
    /// packet-up; `None` when stream-one is currently allowed (or the
    /// uplink is not XHTTP, or the URL is not configured for
    /// stream-one in the first place).
    pub tcp_xhttp_submode_block_remaining_ms: Option<u128>,
    /// UDP counterpart to [`Self::tcp_xhttp_submode_block_remaining_ms`].
    pub udp_xhttp_submode_block_remaining_ms: Option<u128>,
    pub last_active_tcp_ago_ms: Option<u128>,
    pub last_active_udp_ago_ms: Option<u128>,
    /// Ordered list of fallback transport names configured under
    /// `[[outline.uplinks.fallbacks]]` for this uplink. Empty when no
    /// fallbacks are configured. Surfaced on the dashboard as a chip chain
    /// next to the uplink name (e.g. `vless → ws → ss`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub configured_fallbacks: Vec<String>,
    /// Ordered, fully-resolved view of every wire on this uplink — primary
    /// at index 0 followed by `fallbacks[0..]`. Each entry exposes the
    /// transport family and the configured TCP / UDP mode for that wire,
    /// so the dashboard's top pill can render the **active wire**'s mode
    /// (e.g. `VLESS/WS/H2` when `tcp_active_wire == 1` and the first
    /// fallback is `vless` over `ws_h2`) rather than primary's mode.
    /// Without this, the snapshot only carried per-fallback transport
    /// strings, forcing the dashboard to fall back to the bare transport
    /// label and lose the carrier shape that the chain visualisation
    /// otherwise depends on.
    ///
    /// Always exactly `1 + configured_fallbacks.len()` entries when
    /// fallbacks are configured; empty (skipped on the wire) when no
    /// fallbacks exist — single-wire uplinks already carry their primary
    /// mode in the existing `tcp_mode` / `udp_mode` fields.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub configured_wire_chain: Vec<WireSnapshot>,
    /// Index into `[primary, fallbacks[0], ..., fallbacks[N-1]]` of the
    /// wire that **new TCP sessions** start with. `0` is primary; non-zero
    /// means a sticky-fallback is in effect after consecutive primary
    /// failures. Always `0` for uplinks without fallbacks.
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub tcp_active_wire: u8,
    /// UDP counterpart to [`Self::tcp_active_wire`].
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub udp_active_wire: u8,
    /// Milliseconds remaining on the TCP active-wire pin: time until the
    /// active wire snaps back to primary. `Some(_)` only while a non-primary
    /// wire is sticky; `None` when active is on primary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_active_wire_pin_remaining_ms: Option<u128>,
    /// UDP counterpart to [`Self::tcp_active_wire_pin_remaining_ms`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_active_wire_pin_remaining_ms: Option<u128>,
    /// Whether this uplink runs in shuffle_wires mode: the wire chain
    /// was randomly reshuffled at process start, and the active-wire
    /// state machine surrenders to uplink-failover after one full
    /// forward pass through the chain without a single success. The
    /// dashboard uses this flag to decide whether to paint preceding
    /// wires in the current round (see
    /// [`Self::tcp_wires_failed_in_round`] /
    /// [`Self::udp_wires_failed_in_round`]) as already-tried-and-
    /// failed in the chain pill.
    #[serde(default, skip_serializing_if = "is_false")]
    pub shuffle_wires: bool,
    /// Per-uplink carrier-downgrade switch. `true` (default) keeps the
    /// legacy `h3 → h2 → h1` (and `xhttp_h3 → xhttp_h2 → xhttp_h1`)
    /// descent inside each WS / VLESS-XHTTP wire; `false` disables the
    /// vertical cascade on this uplink — no `mode_downgrade_*` state
    /// is ever installed and `wire_is_at_carrier_floor` reports every
    /// wire as "at floor". Surfaced so the dashboard can hide the
    /// `↘ ↘` carrier-downgrade arrows on uplinks that have opted out.
    /// Serialised as `true` always (no `skip_serializing_if`) because
    /// the field-not-present default would be ambiguous — older
    /// clients reading the JSON would have to assume one of the two
    /// settings; making the field explicit removes the guess.
    pub carrier_downgrade: bool,
    /// Whether this uplink is eligible to be selected as the cluster exit
    /// node in `single_exit` mode (`active_active` + `shared_resume`).
    pub allow_exit: bool,
    /// Per-uplink carrier-padding *override* (`[[outline.uplinks]] padding`):
    /// `Some(true)`/`Some(false)` force padding on/off for this uplink, `None`
    /// inherits the global `[padding] enabled` default. Surfaced so the
    /// control/topology layer can resolve the *effective* padding state
    /// (`override ?? global_default`) for the dashboard. `None` is the common
    /// case (inherit), so it is omitted from the JSON when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub padding_override: Option<bool>,
    /// Configured `shuffle_timer` interval in seconds, or `None` when
    /// the periodic active-wire reroll is disabled on this uplink.
    /// Surfaced so the dashboard can show "rotates every 1h" next to
    /// the wire-chain pill and so operators can confirm the runtime
    /// interval matches what they configured in TOML.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shuffle_timer_secs: Option<u64>,
    /// Number of `active_wire` advancements observed on the TCP
    /// transport since the last successful wire dial / probe. Only
    /// meaningful when [`Self::shuffle_wires`] is `true` — for the
    /// legacy wrap-forever mode the counter stays at `0`. The
    /// dashboard pairs this with [`Self::tcp_active_wire`] to
    /// highlight the wires that have been the active wire of a
    /// failed round so far: indices
    /// `[active - count, …, active - 1] mod total_wires` were
    /// tried and dropped this round. Reset to `0` on any wire
    /// success (dial / probe) or on chain exhaustion.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub tcp_wires_failed_in_round: u32,
    /// UDP counterpart to [`Self::tcp_wires_failed_in_round`].
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub udp_wires_failed_in_round: u32,
    /// Effective browser-fingerprint diversification strategy on this
    /// uplink: the per-uplink override when set, otherwise the
    /// process-wide default from `init_fingerprint_profile_strategy`
    /// (CLI `--fingerprint-profile` or top-level `fingerprint_profile`
    /// TOML key). One of the lowercase tokens `none`, `per_host_stable`,
    /// `random`. Surfaced as the `strategy` label on
    /// `outline_ws_uplink_fingerprint_profile_strategy_info` and
    /// as a JSON field on the `/snapshot` control endpoint.
    pub fingerprint_profile_strategy: String,
    /// Active profile **name** (e.g. `chrome-158-macos`) for the
    /// uplink's primary dial URL under the effective strategy. Lets
    /// the dashboard render `Chrome 158 macOS` instead of the bare
    /// strategy token, so an operator sees what's actually on the
    /// wire. The exact value comes from
    /// `outline_transport::fingerprint_profile::select_with_strategy`
    /// against `UplinkConfig::tcp_dial_url()` (or `udp_dial_url()`
    /// when no TCP URL is configured).
    ///
    /// `Some("chrome-158-macos")` — strategy = `per_host_stable`,
    /// stable per `(host, port)`.
    /// `Some("random")` — strategy = `random`, no fixed profile
    /// applies (the snapshot can't show "the" active profile because
    /// it changes per dial), but the chip still surfaces "rotation
    /// in effect".
    /// `None` — strategy = `none`, or the uplink has no URL-based
    /// dial path (Shadowsocks-over-raw-socket — fingerprint never
    /// applies there).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint_profile_name: Option<String>,
    /// Operator-set administrative disable. `true` means the uplink has been
    /// taken out of *all* automatic machinery via `/control/uplink_enabled`
    /// (dashboard on/off button): the probe loop skips it, candidate selection
    /// and failover never consider it, and warm-standby refill stops. It is a
    /// runtime override (not persisted across restarts) and is independent of
    /// probe health — a disabled uplink reports its last known health but is
    /// simply not eligible. Surfaced so the dashboard can render the on/off
    /// state and grey out the row. Defaults to `false` (enabled); skipped from
    /// JSON when `false` so older dashboards keep working unchanged.
    #[serde(default, skip_serializing_if = "is_false")]
    pub admin_disabled: bool,
}

#[doc(hidden)]
fn is_zero_u8(v: &u8) -> bool {
    *v == 0
}

#[doc(hidden)]
fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

/// One entry in [`UplinkSnapshot::configured_wire_chain`]. Represents a
/// single wire (primary OR a fallback) with the transport family,
/// configured TCP / UDP mode strings, the **effective** modes after the
/// per-wire mode-downgrade window is applied (so a fallback wire that
/// has been capped from `xhttp_h3` to `xhttp_h2` shows the cap here),
/// and per-wire XHTTP submode state (configured submode + remaining
/// block on stream-one).
///
/// `*_mode` / `*_mode_effective` are `None` for Shadowsocks wires —
/// those don't carry a TransportMode enum (their TCP/UDP shape is fixed
/// by the address fields). `*_xhttp_submode*` are `None` for non-VLESS
/// wires (only XHTTP carriers under VLESS have a submode axis).
#[derive(Debug, Clone, Serialize)]
pub struct WireSnapshot {
    pub transport: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_mode: Option<String>,
    /// Effective TCP mode after the per-wire mode-downgrade slot is
    /// applied. Equals `tcp_mode` when no downgrade is active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_mode_effective: Option<String>,
    /// `true` when this wire is currently serving a downgraded TCP
    /// carrier (`tcp_mode_effective` ranks below `tcp_mode`). Skipped
    /// from the wire when `false` to keep the JSON small.
    #[serde(default, skip_serializing_if = "is_false")]
    pub tcp_downgrade_active: bool,
    /// Configured XHTTP submode on this wire's TCP dial URL — `(S)` for
    /// stream-one, `(P)` for packet-up, `None` for non-XHTTP wires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_xhttp_submode: Option<String>,
    /// Remaining time on this wire's per-host stream-one block. `Some`
    /// means a recent stream-one failure has the next dial silently
    /// served by packet-up; `None` means stream-one is dial-able.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_xhttp_submode_block_remaining_ms: Option<u128>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_mode_effective: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub udp_downgrade_active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_xhttp_submode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_xhttp_submode_block_remaining_ms: Option<u128>,
}

#[doc(hidden)]
fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, Serialize)]
pub struct StickyRouteSnapshot {
    pub key: String,
    pub uplink_index: usize,
    pub uplink_name: String,
    pub expires_in_ms: u128,
}

// ── Process-memory snapshots ──────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct ProcessMemorySnapshot {
    pub rss_bytes: Option<u64>,
    pub virtual_bytes: Option<u64>,
    pub heap_bytes: Option<u64>,
    pub heap_allocated_bytes: Option<u64>,
    pub heap_free_bytes: Option<u64>,
    pub heap_mode: &'static str,
    pub open_fds: Option<u64>,
    pub thread_count: Option<u64>,
    pub fd_snapshot: Option<ProcessFdSnapshot>,
}

impl Default for ProcessMemorySnapshot {
    fn default() -> Self {
        Self {
            rss_bytes: None,
            virtual_bytes: None,
            heap_bytes: None,
            heap_allocated_bytes: None,
            heap_free_bytes: None,
            heap_mode: "unavailable",
            open_fds: None,
            thread_count: None,
            fd_snapshot: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ProcessFdSnapshot {
    pub total: u64,
    pub sockets: u64,
    pub pipes: u64,
    pub anon_inodes: u64,
    pub regular_files: u64,
    pub other: u64,
    /// Per-(protocol, family, state) counts of TCP/UDP sockets currently
    /// owned by this process. See the producer in the main binary for the
    /// precise Linux-specific sampling rules.
    pub socket_states: Option<Vec<SocketStateCount>>,
}

#[derive(Debug, Clone)]
pub struct SocketStateCount {
    pub protocol: &'static str,
    pub family: &'static str,
    pub state: &'static str,
    pub count: u64,
}
